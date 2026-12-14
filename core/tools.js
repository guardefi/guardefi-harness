// Thin wrappers around the external tools (forge, cast, halmos).
// Everything goes through execFile with an argument array: no shell.
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const { createHash } = require('node:crypto');
const os = require('node:os');
const path = require('node:path');

const home = os.homedir();
// Windows spells the variable `Path`; update that key rather than adding a second one.
const pathKey = Object.keys(process.env).find((key) => key.toUpperCase() === 'PATH') || 'PATH';
const env = {
  ...process.env,
  [pathKey]: [path.join(home, '.foundry', 'bin'), path.join(home, '.local', 'bin'), process.env[pathKey]]
    .filter(Boolean).join(path.delimiter),
};

// Tracked active child processes + configurable local resource guardrails so Stop/Cancel
// kills the entire process tree (forge, halmos, z3, cvc5) cleanly with zero zombie solvers.
const activeChildren = new Set();
const runtimeGuardrails = {
  maxWorkers: Math.max(1, Math.min(4, os.cpus().length)),
  maxMemoryMb: 4096,
  perInvariantTimeoutSec: 120,
};

function getRuntimeGuardrails() {
  return { ...runtimeGuardrails };
}

function setRuntimeGuardrails(next = {}) {
  const workers = Number(next.maxWorkers);
  const mem = Number(next.maxMemoryMb);
  const timeout = Number(next.perInvariantTimeoutSec);
  if (Number.isInteger(workers) && workers >= 1 && workers <= 32) runtimeGuardrails.maxWorkers = workers;
  if (Number.isInteger(mem) && mem >= 512 && mem <= 65536) runtimeGuardrails.maxMemoryMb = mem;
  if (Number.isInteger(timeout) && timeout >= 5 && timeout <= 3600) runtimeGuardrails.perInvariantTimeoutSec = timeout;
  return getRuntimeGuardrails();
}

function killProcessTree(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  const pid = child.pid;
  if (!pid) return;
  try {
    if (process.platform === 'win32') {
      execFile('taskkill', ['/PID', String(pid), '/T', '/F'], () => {});
    } else {
      // Detached POSIX child owns its own process group (-pid), catching forge/z3/cvc5 grandchildren.
      try { process.kill(-pid, 'SIGTERM'); } catch { child.kill('SIGTERM'); }
      const force = setTimeout(() => {
        if (child.exitCode === null && child.signalCode === null) {
          try { process.kill(-pid, 'SIGKILL'); } catch { try { child.kill('SIGKILL'); } catch {} }
        }
      }, 1500);
      force.unref?.();
    }
  } catch {
    try { child.kill('SIGKILL'); } catch {}
  }
}

function cancelActiveRuns() {
  const count = activeChildren.size;
  for (const child of [...activeChildren]) killProcessTree(child);
  return count;
}

function activeProcessCount() {
  return activeChildren.size;
}

process.once('exit', () => {
  for (const child of [...activeChildren]) {
    try {
      if (process.platform !== 'win32' && child.pid) process.kill(-child.pid, 'SIGKILL');
      else child.kill('SIGKILL');
    } catch {}
  }
});

/** Run a tool. Never throws: returns { code, stdout, stderr, interrupted, canceled }. */
function run(cmd, args, { input, signal, ...opts } = {}) {
  return new Promise((resolve) => {
    if (signal?.aborted) {
      resolve({ code: 130, interrupted: true, canceled: true, stdout: '', stderr: 'Run canceled by user.' });
      return;
    }
    const mergedEnv = {
      ...env,
      RAYON_NUM_THREADS: String(runtimeGuardrails.maxWorkers),
      HALMOS_SOLVER_THREADS: String(runtimeGuardrails.maxWorkers),
      GUARDEFI_MAX_WORKERS: String(runtimeGuardrails.maxWorkers),
      GUARDEFI_MAX_MEMORY_MB: String(runtimeGuardrails.maxMemoryMb),
      GUARDEFI_TIMEOUT_SEC: String(runtimeGuardrails.perInvariantTimeoutSec),
      ...(opts.env || {}),
    };
    const timeoutMs = opts.timeout ?? Math.max(60_000, runtimeGuardrails.perInvariantTimeoutSec * 1000 * 5);
    let canceled = false;
    const child = execFile(
      cmd,
      args,
      {
        maxBuffer: 64 * 1024 * 1024,
        detached: process.platform !== 'win32',
        ...opts,
        env: mergedEnv,
        timeout: timeoutMs,
      },
      (err, stdout, stderr) => {
        activeChildren.delete(child);
        if (signal) signal.removeEventListener('abort', onAbort);
        resolve({
          code: canceled ? 130 : err ? (typeof err.code === 'number' ? err.code : 1) : 0,
          interrupted: canceled || Boolean(err && typeof err.code !== 'number'),
          canceled,
          stdout: String(stdout),
          stderr: canceled
            ? 'Run canceled by user.'
            : String(stderr || (err && typeof err.code !== 'number' ? err.message : '')),
        });
      },
    );
    activeChildren.add(child);
    const onAbort = () => {
      canceled = true;
      killProcessTree(child);
    };
    if (signal) signal.addEventListener('abort', onAbort, { once: true });
    if (input !== undefined) {
      // execFile reports the command failure even if the child closes stdin early.
      child.stdin.on('error', () => {});
      child.stdin.end(input);
    }
  });
}

/** Run cast and return trimmed stdout, or throw with cast's own message. */
async function cast(args, { execPath = 'cast', ...opts } = {}) {
  const r = await run(execPath, args, opts);
  if (r.code !== 0) throw new Error((r.stderr || r.stdout).trim().split('\n').pop() || `cast ${args[0]} failed`);
  return r.stdout.trim();
}

/**
 * Solver to request from Halmos. Bitwuzla decides more queries, but Halmos does not ship it and will not
 * download it without a prompt: on a fresh machine every query then errors and real violations show up
 * as REVIEW. Yices is installed with Halmos, so use it when Bitwuzla is absent.
 */
function halmosSolver() {
  const name = process.platform === 'win32' ? 'bitwuzla.exe' : 'bitwuzla';
  const dirs = [path.join(home, '.halmos', 'solvers'), ...env[pathKey].split(path.delimiter).filter(Boolean)];
  const found = dirs.some((dir) => {
    try { fs.accessSync(path.join(dir, name), fs.constants.X_OK); return true; } catch { return false; }
  });
  return found ? 'bitwuzla' : 'yices';
}

/**
 * Run Halmos on one harness. Returns a map: property name -> { proven, counterexample }.
 * Properties missing from Halmos' output are absent from the map, so callers
 * must treat "absent" as not proven.
 */
async function runHalmos(dir, harness, extraArgs = [], options = {}) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-'));
  const json = path.join(tmp, 'halmos.json');
  try {
    const { receipt, includeRaw = false, executable = 'halmos', ...execOptions } = options;
    const r = await run(executable, ['--root', dir, '--contract', harness, '--json-output', json, ...extraArgs], execOptions);
    if (process.env.GUARDEFI_DEBUG) console.error(r.stdout + r.stderr);
    const diagnostic = (r.stderr || r.stdout).trim().slice(0, 4000);
    if (!fs.existsSync(json)) {
      receipt?.({ exitCode: r.code, interrupted: r.interrupted, outputSha256: null, diagnostic });
      return {};
    }
    const raw = fs.readFileSync(json);
    receipt?.({
      exitCode: r.code, interrupted: r.interrupted, outputSha256: createHash('sha256').update(raw).digest('hex'),
      ...(r.interrupted ? { diagnostic } : {}),
      ...(includeRaw ? { output: raw.toString('base64') } : {}),
    });
    return r.interrupted ? {} : parseHalmosOutput(raw);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function parseHalmosOutput(raw) {
  // Keep 256-bit counterexample values lossless.
  const text = raw.toString('utf8').replace(/"value":\s*(-?\d+)/g, '"value":"$1"');
  const results = Object.create(null);
  const count = (n) => Number.isSafeInteger(n) && n >= 0;
  for (const tests of Object.values(JSON.parse(text)?.test_results || {})) {
    for (const t of tests) {
      const name = t.name.replace(/\(.*/, '');
      if (Object.hasOwn(results, name)) throw new Error(`Ambiguous checker result name: ${name}`);
      const models = (t.models || []).map((m) => {
        const counterexample = Object.create(null);
        for (const v of Object.values(m.model || {})) {
          if (v.variable_name) counterexample[v.variable_name] = formatValue(v);
        }
        return { counterexample, valid: m.is_valid === true };
      });
      const best = models.find((m) => m.valid) || models[0];
      const paths = Array.isArray(t.num_paths) && t.num_paths.length === 3 && t.num_paths.every(count) ? t.num_paths : null;
      const boundedLoops = count(t.num_bounded_loops) ? t.num_bounded_loops : null;
      const proven = t.exitcode === 0 && t.num_models === 0 && models.length === 0 &&
        boundedLoops !== null && paths !== null && paths[1] > 0 && paths[0] >= paths[1] && paths[2] === 0;
      results[name] = {
        proven,
        counterexample: best?.counterexample || {},
        exitcode: t.exitcode === 0 && !proven ? 5 : t.exitcode,
        boundedLoops,
        paths,
        validModel: best?.valid === true,
        seconds: Array.isArray(t.time) ? t.time[0] : 0,
        models,
      };
    }
  }
  return results;
}

function checkerStatus(result) {
  if (!result) return 'error';
  if (result.exitcode === 0 && Number.isSafeInteger(result.boundedLoops) && result.boundedLoops >= 0) {
    return result.boundedLoops > 0 ? 'bounded' : 'proven';
  }
  if (result.exitcode === 1) return result.validModel ? 'violated' : 'timeout';
  if (result.exitcode === 2) return 'timeout';
  return 'error';
}

function formatValue(v) {
  const n = BigInt(v.value);
  if (v.solidity_type === 'address') return '0x' + n.toString(16).padStart(40, '0');
  return n > 0xffffffffn ? '0x' + n.toString(16) : n.toString();
}

const isAddress = (s) => typeof s === 'string' && /^0x[0-9a-fA-F]{40}$/.test(s);
const isName = (s) => typeof s === 'string' && /^[A-Za-z_][A-Za-z0-9_]*$/.test(s);
const isRpcUrl = (s) => typeof s === 'string' && /^https?:\/\/[^\s]+$/.test(s);

// Every Foundry artifact JSON under out/ (optionally only <name>.json), sorted, build-info excluded.
// Foundry nests artifacts (out/<dir>/<File>.sol/<Name>.json) when two sources share a basename.
function artifactFiles(outDir, name) {
  if (!fs.existsSync(outDir)) return [];
  return fs.readdirSync(outDir, { recursive: true, withFileTypes: true })
    .map((e) => ({ e, file: path.join(e.parentPath ?? e.path, e.name) }))
    .filter(({ e, file }) => e.isFile() && (name ? e.name === `${name}.json` : e.name.endsWith('.json'))
      && path.relative(outDir, file).split(path.sep)[0] !== 'build-info')
    .map(({ file }) => file)
    .sort();
}

module.exports = {
  run,
  cast,
  runHalmos,
  halmosSolver,
  parseHalmosOutput,
  checkerStatus,
  isAddress,
  isName,
  isRpcUrl,
  artifactFiles,
  cancelActiveRuns,
  activeProcessCount,
  getRuntimeGuardrails,
  setRuntimeGuardrails,
  killProcessTree,
};
