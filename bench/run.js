#!/usr/bin/env node
// Run every frozen upgrade pair and retain raw reports plus independent scores.
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { run } = require('../core/tools');

// Defaults are the published protocol: bench/cases.json, 3 workers, 120 s.
//   GUARDEFI_BENCH_SUITE     folder under bench/ with its own cases.json and FROZEN
//   GUARDEFI_BENCH_WORKERS   cases run at once
//   GUARDEFI_BENCH_LIMIT     seconds per case
//   GUARDEFI_BENCH_CASES     comma-separated case ids to run (default: all)
//   GUARDEFI_BENCH_OUT       results file (default: results.json beside cases.json)
//   GUARDEFI_BENCH_MAX_LOAD  wait before each case until the 1-minute load average is at most this
//   GUARDEFI_BENCH_MAX_WAIT  seconds to wait for that before starting anyway (default 900)
//   GUARDEFI_BENCH_CGROUP    delegated Linux cgroup v2 parent for per-case accounting
//   GUARDEFI_MODE            gate (default) or audit
const env = process.env;
const suite = path.join(__dirname, env.GUARDEFI_BENCH_SUITE || '');
const WORKERS = Number(env.GUARDEFI_BENCH_WORKERS) || 3;
const LIMIT = Number(env.GUARDEFI_BENCH_LIMIT) || 120;
const MAX_LOAD = Number(env.GUARDEFI_BENCH_MAX_LOAD) || 0;
const MAX_WAIT = Number(env.GUARDEFI_BENCH_MAX_WAIT) || 900;
const HALMOS_JOBS = Number(env.GUARDEFI_HALMOS_JOBS) || 3;
const CGROUP = env.GUARDEFI_BENCH_CGROUP ? path.resolve(env.GUARDEFI_BENCH_CGROUP) : null;
const casesPath = path.join(suite, 'cases.json');
const frozen = fs.readFileSync(path.join(suite, 'FROZEN'), 'utf8').trim();
const hash = crypto.createHash('sha256').update(fs.readFileSync(casesPath)).digest('hex');
if (hash !== frozen) throw new Error(`benchmark cases changed since freeze: ${hash}`);
const only = env.GUARDEFI_BENCH_CASES ? new Set(env.GUARDEFI_BENCH_CASES.split(',')) : null;
const cases = JSON.parse(fs.readFileSync(casesPath, 'utf8')).cases.filter((c) => !only || only.has(c.id));
if (only && cases.length !== only.size) throw new Error('unknown case id in GUARDEFI_BENCH_CASES');
if (!env.GUARDEFI_BENCH_OUT) throw new Error('Set GUARDEFI_BENCH_OUT to a new results file.');
const output = path.resolve(env.GUARDEFI_BENCH_OUT);
if (fs.existsSync(output)) throw new Error('Benchmark output already exists.');
const results = new Map();
let snapshot;
let source;
let toolchain;
let started;

// Every child loads the same source bytes even if another workspace task edits
// the app during a long run. Artifact folders remain the original projects.
function snapshotEngine() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-benchmark-'));
  try {
    const files = ['core/tools.js', 'core/generic.js', 'core/canonical-json.js', 'bench/try.js', 'bench/run.js', ...fs.readdirSync(path.join(__dirname, '..', 'core', 'engine')).filter((f) => /\.(js|json)$/.test(f)).map((f) => `core/engine/${f}`)].sort();
    const hashes = {};
    const digest = crypto.createHash('sha256');
    // The suite's cases are copied to a fixed name: project folders are links.
    const sources = Object.fromEntries([...files.map((f) => [f, path.join(__dirname, '..', f)]), ['bench/cases.json', casesPath]]);
    for (const file of Object.keys(sources).sort()) {
      const bytes = fs.readFileSync(sources[file]);
      const target = path.join(root, file);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, bytes);
      hashes[file] = crypto.createHash('sha256').update(bytes).digest('hex');
      digest.update(file).update('\0').update(bytes).update('\0');
    }
    for (const project of new Set(cases.map((c) => c.project))) {
      fs.symlinkSync(path.join(__dirname, project), path.join(root, 'bench', project), 'dir');
    }
    if (hashes['bench/cases.json'] !== frozen) throw new Error('benchmark cases changed while creating source snapshot');
    source = { sha256: digest.digest('hex'), files: hashes };
    return root;
  } catch (error) {
    fs.rmSync(root, { recursive: true, force: true });
    throw error;
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
async function quiet() {
  const start = Date.now();
  while (MAX_LOAD && os.loadavg()[0] > MAX_LOAD && Date.now() - start < MAX_WAIT * 1000) await sleep(5000);
  const load = os.loadavg()[0];
  return { waitedSeconds: Math.round((Date.now() - start) / 1000), start: load, gateMet: !MAX_LOAD || load <= MAX_LOAD };
}

function score(c, report) {
  if (report.error || report.verdict === 'UNVERIFIED') return 'unsupported';
  const confirmed = report.findings.filter((f) => c.category?.includes(f.category));
  const unverified = report.properties.some((p) => p.mandatory && ['unsupported', 'timeout', 'error', 'unresolved'].includes(p.status));
  if (unverified && confirmed.length === 0) return 'unsupported';
  if (c.expect === 'SHIP') return report.verdict === 'SHIP' ? 'pass' : 'false-positive';
  if (c.expect === 'CHANGE') {
    return report.verdict === 'NO_SHIP' && report.findings.length > 0 && !unverified &&
      report.findings.every((f) => ['access', 'asset'].includes(f.category)) ? 'pass' : 'miss';
  }
  if (confirmed.length) return 'pass';
  return report.verdict === 'SHIP' ? 'false-SHIP' : 'unsupported';
}

function save() {
  const ordered = cases.map((c) => results.get(c.id)).filter(Boolean);
  const counts = Object.fromEntries([...new Set(ordered.map((r) => r.score))].map((s) => [s, ordered.filter((r) => r.score === s).length]));
  const temporary = output + '.tmp';
  try {
    fs.writeFileSync(temporary, JSON.stringify({ suite: env.GUARDEFI_BENCH_SUITE || 'main', frozen, source, toolchain, limitSeconds: LIMIT, workers: WORKERS, halmosJobs: HALMOS_JOBS, maxLoad: MAX_LOAD || null, mode: env.GUARDEFI_MODE || 'gate', cpus: os.cpus().length, resourceAccounting: CGROUP ? 'linux-cgroup-v2' : null, runWallSeconds: (performance.now() - started) / 1000, total: cases.length, completed: ordered.length, counts, cases: ordered }, null, 2) + '\n');
    fs.renameSync(temporary, output);
  } finally { fs.rmSync(temporary, { force: true }); }
}

function caseAccounting() {
  if (!CGROUP) return null;
  const group = fs.mkdtempSync(path.join(CGROUP, 'guardefi-'));
  const read = (file) => fs.readFileSync(path.join(group, file), 'utf8').trim();
  const kill = () => fs.writeFileSync(path.join(group, 'cgroup.kill'), '1');
  return {
    command: '/bin/sh',
    args: ['-c', 'printf "%s\\n" "$$" > "$1/cgroup.procs" || exit 125; shift; exec "$@"', 'guardefi', group, process.execPath],
    kill,
    finish() {
      try {
        const populated = read('cgroup.events').includes('populated 1');
        if (populated) kill();
        const cpu = Object.fromEntries(read('cpu.stat').split('\n').map((row) => row.split(' ')));
        const peak = Number(read('memory.peak'));
        if (!/^\d+$/.test(cpu.usage_usec) || !Number.isSafeInteger(peak) || peak <= 0) throw new Error('Case resource accounting is incomplete.');
        return { cpuSeconds: Number(cpu.usage_usec) / 1e6, peakMemoryBytes: peak };
      } finally {
        fs.rmdirSync(group);
      }
    },
  };
}

async function runCase(c) {
  const load = await quiet();
  if (CGROUP && !load.gateMet) throw new Error('Controlled run load threshold was not met.');
  return new Promise((resolve, reject) => {
    const start = performance.now();
    let timedOut = false;
    let stdout = '';
    let stderr = '';
    const scratch = fs.mkdtempSync(path.join(snapshot, 'case-'));
    const accounting = caseAccounting();
    const child = spawn(accounting?.command || process.execPath, [...(accounting?.args || []), path.join(snapshot, 'bench', 'try.js'), c.id], {
      cwd: path.join(__dirname, '..'), detached: true,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, GUARDEFI_BENCH_PREBUILT: '1', GUARDEFI_BENCH_CASES_FILE: path.join(snapshot, 'bench', 'cases.json'), TMPDIR: scratch, TMP: scratch, TEMP: scratch },
    });
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    child.on('close', (code) => {
      clearTimeout(timer);
      // SIGKILL skips the engine's finally blocks. The parent owns all case
      // scratch and removes it even when the whole process group timed out.
      fs.rmSync(scratch, { recursive: true, force: true });
      let report;
      try {
        if (timedOut) throw new Error(`timeout after ${LIMIT}s`);
        if (code !== 0) throw new Error(`case process exited ${code}: ${stderr.slice(-500)}`);
        report = JSON.parse(stdout);
      } catch (e) {
        report = { error: String(e.message), stderr: stderr.slice(-1500) };
      }
      try {
        const resources = accounting?.finish() || null;
        const item = { id: c.id, expect: c.expect, category: c.category || [], score: score(c, report), seconds: (performance.now() - start) / 1000, resources, load: { ...load, end: os.loadavg()[0] }, report };
        results.set(c.id, item);
        save();
        console.log(`${results.size}/${cases.length} ${c.id} ${item.score} ${item.seconds}s`);
        resolve();
      } catch (error) {
        reject(error);
      }
    });
    child.on('error', (error) => { stderr += error.message; });
    const timer = setTimeout(() => {
      timedOut = true;
      if (accounting) {
        try { accounting.kill(); } catch (error) { stderr += error.message; }
      }
      try { process.kill(-child.pid, 'SIGKILL'); } catch { /* process already exited */ }
    }, LIMIT * 1000);
  });
}

async function main() {
  if (![WORKERS, LIMIT, HALMOS_JOBS].every((value) => Number.isSafeInteger(value) && value > 0)) throw new Error('Invalid benchmark concurrency or time limit.');
  if (CGROUP && (process.platform !== 'linux' || WORKERS !== 1 || HALMOS_JOBS !== 1 || !(MAX_LOAD > 0))) {
    throw new Error('Controlled accounting requires Linux, one case worker, one Halmos job, and a positive load threshold.');
  }
  toolchain = Object.fromEntries(await Promise.all(['forge', 'cast', 'halmos'].map(async (name) => {
    const version = await run(name, ['--version']);
    if (version.code !== 0) throw new Error(`Could not identify ${name}.`);
    return [name, version.stdout.trim()];
  })));
  toolchain.node = process.version;
  for (const project of [...new Set(cases.map((c) => c.project))]) {
    const built = await run('forge', ['build', '--root', path.join(__dirname, project), '--extra-output', 'storageLayout']);
    if (built.code !== 0) throw new Error(`forge build ${project} failed: ${built.stderr.slice(-400)}`);
  }
  snapshot = snapshotEngine();
  started = performance.now();
  console.log(`source ${source.sha256}; frozen ${hash}; ${WORKERS} workers; ${LIMIT}s per case; mode ${env.GUARDEFI_MODE || 'gate'}${MAX_LOAD ? `; load gate ${MAX_LOAD}` : ''}`);
  const groups = [...new Set(cases.map((c) => c.project))].map((project) => cases.filter((c) => c.project === project));
  const ordered = [];
  while (groups.some((group) => group.length)) {
    for (const group of groups) if (group.length) ordered.push(group.shift());
  }
  let cursor = 0;
  await Promise.all(Array.from({ length: WORKERS }, async () => {
    while (cursor < ordered.length) await runCase(ordered[cursor++]);
  }));
  const failed = [...results.values()].filter((r) => r.score !== 'pass');
  console.log(`${cases.length} completed; ${failed.length} misses or unsupported`);
  if (failed.length) process.exitCode = 1;
}

main().catch((error) => { console.error(error); process.exitCode = 1; }).finally(() => {
  if (snapshot) fs.rmSync(snapshot, { recursive: true, force: true });
});
