#!/usr/bin/env node
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { createHash } = require('node:crypto');
const protocol = require('./protocol.json');

const root = __dirname;
const digest = (value) => createHash('sha256').update(value).digest('hex');
const table = fs.readFileSync(path.join(root, 'preregistered.sha256'), 'utf8');
function verifyFreeze() {
  for (const line of table.trim().split('\n')) {
    const [sha256, relative] = line.split('  ');
    if (!relative || digest(fs.readFileSync(path.join(root, relative))) !== sha256) throw new Error('Preregistration input changed: ' + relative);
  }
}
const startTime = () => performance.now();
const elapsed = (start) => Math.round(performance.now() - start);
const toolEnv = {
  ...process.env,
  PATH: [path.join(os.homedir(), '.foundry/bin'), path.join(os.homedir(), '.local/bin'), process.env.PATH].join(path.delimiter),
  FOUNDRY_OFFLINE: 'true', NO_COLOR: '1',
};

function execute(command, args, cwd, deadline) {
  return new Promise((resolve) => {
    const remaining = Math.floor(deadline - performance.now());
    if (remaining < 1) return resolve({ code: null, issue: 'case deadline exhausted', stdout: '', ms: 0 });
    const start = startTime();
    const subprocess = spawn(command, args, { cwd, env: toolEnv, detached: true, stdio: ['ignore', 'pipe', 'pipe'] });
    let issue = null;
    let bytes = 0;
    const stdout = [];
    function stop(reason) {
      issue = reason;
      if (subprocess.pid) {
        try { process.kill(-subprocess.pid, 'SIGKILL'); } catch (error) { if (error.code !== 'ESRCH') throw error; }
      }
    }
    const timer = setTimeout(() => stop('case budget exceeded'), remaining);
    subprocess.stdout.on('data', (chunk) => {
      bytes += chunk.length;
      if (bytes > 4 * 1024 * 1024) stop('tool output limit exceeded');
      else stdout.push(chunk);
    });
    subprocess.stderr.resume();
    subprocess.on('error', (error) => { issue = error.code === 'ENOENT' ? 'executable unavailable' : 'tool launch failed'; });
    subprocess.on('close', (code) => {
      clearTimeout(timer);
      resolve({ code, issue, stdout: Buffer.concat(stdout).toString(), ms: elapsed(start) });
    });
  });
}

function readFoundry(output, contract, check) {
  const suites = Object.entries(output).filter(([id]) => id.endsWith(':' + contract));
  const test = suites.length === 1 && suites[0][1]?.test_results?.[check + '()'];
  if (test?.status === 'Success') return 'satisfied';
  if (test?.status === 'Failure' && /panic: assertion failed \(0x01\)/.test(test.reason || '')) return 'violated';
  return 'inconclusive';
}
function readHalmos(output, contract, check) {
  const suites = Object.entries(output.test_results || {}).filter(([id]) => id.endsWith(':' + contract));
  const tests = suites.length === 1 && suites[0][1].filter((test) => test.name === check + '()');
  if (!tests || tests.length !== 1) return 'inconclusive';
  const [test] = tests;
  if (test.exitcode === 0 && test.num_bounded_loops === 0 && test.num_paths?.[0] > 0 && test.num_paths[0] === test.num_paths[1] && test.num_paths[2] === 0) return 'satisfied';
  if (test.exitcode === 1 && test.models?.some((model) => model.is_valid === true)) return 'violated';
  return 'inconclusive';
}

function wrapper(target) {
  const name = target === 'foundry' ? 'Foundry' : 'Halmos';
  return `// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {Configuration} from "../src/Configuration.sol";
import {Guardefi${name}} from "./GENERATED";
contract Benchmark${name} is Guardefi${name} {
    Configuration private fixture;
    function setUp() public { fixture = new Configuration(); }
    function _guardefiTarget() internal view override returns (address) { return address(fixture); }
}
`;
}

async function collect(caseId, arm, versions, outputDir) {
  const start = startTime();
  const deadline = start + protocol.wallBudgetMsPerArmCase;
  const row = { caseId, arm, verdict: 'inconclusive', reason: null, wallMs: null, observations: [] };
  if (arm === 'cvl') {
    row.reason = versions.certoraRun ? 'CVL verifier environment and execution budget unavailable' : 'Certora/CVL executable unavailable';
    return row;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-isl-compare-'));
  const raw = path.join(outputDir, caseId, arm);
  fs.mkdirSync(raw, { recursive: true });
  try {
    fs.mkdirSync(path.join(dir, 'src')); fs.mkdirSync(path.join(dir, 'test'));
    fs.copyFileSync(path.join(root, 'fixtures', caseId + '.sol'), path.join(dir, 'src/Configuration.sol'));
    fs.writeFileSync(path.join(dir, 'foundry.toml'), `[profile.default]\nsolc = "${protocol.solc}"\nast = true\nlibs = []\noffline = true\n`);
    const engines = arm === 'foundry' ? ['foundry'] : ['foundry', 'halmos'];
    if (arm === 'isl') {
      const abi = await execute('forge', ['inspect', '--offline', '--json', 'src/Configuration.sol:Configuration', 'abi'], dir, deadline);
      if (abi.issue || abi.code !== 0) throw new Error(abi.issue || 'ABI build failed');
      const { compileISL } = require('../../core/isl-compiler');
      const compiled = compileISL(fs.readFileSync(path.join(root, 'constitution.isl'), 'utf8'), JSON.parse(abi.stdout));
      row.compile = { compiler: compiled.compiler, sourceSha256: compiled.sourceSha256, artifacts: [] };
      for (const target of engines) {
        const artifact = compiled.artifacts.find((item) => item.target === target);
        if (!artifact || !/^[A-Za-z0-9_.-]+\.sol$/.test(artifact.file)) throw new Error('Compiler omitted usable verification artifact');
        const name = target === 'foundry' ? 'Foundry' : 'Halmos';
        fs.writeFileSync(path.join(dir, 'test', artifact.file), artifact.source);
        fs.writeFileSync(path.join(dir, 'test', name + '.t.sol'), wrapper(target).replace('GENERATED', artifact.file));
        row.compile.artifacts.push({ target, file: artifact.file, sha256: digest(artifact.source) });
      }
    } else {
      fs.copyFileSync(path.join(root, 'native.sol'), path.join(dir, 'test/Checks.t.sol'));
    }

    for (const engine of engines) {
      const forge = engine === 'foundry';
      const contract = arm === 'isl' ? (forge ? 'BenchmarkFoundry' : 'BenchmarkHalmos') : 'NativeChecks';
      const check = (forge ? 'test_' : 'check_') + (arm === 'isl' ? 'isl_1' : 'decimals');
      const args = forge ? ['test', '--offline', '--json', '--match-contract', '^' + contract + '$', '--match-test', '^' + check + '\\(\\)$'] :
        ['--contract', contract, '--function', check, '--solver-timeout-assertion', protocol.solverBudgetSeconds + 's',
          '--solver-timeout-branching', protocol.solverBudgetSeconds + 's', '--solver-threads', '1', '--json-output', path.join(dir, 'halmos.json')];
      const execution = await execute(forge ? 'forge' : 'halmos', args, dir, deadline);
      const observation = { engine, contract, check, verdict: 'inconclusive', ms: execution.ms, code: execution.code };
      row.observations.push(observation);
      if (execution.issue) { observation.issue = execution.issue; continue; }
      try {
        const bytes = forge ? execution.stdout : fs.readFileSync(path.join(dir, 'halmos.json'), 'utf8');
        const decoded = JSON.parse(bytes);
        const verdict = forge ? readFoundry(decoded, contract, check) : readHalmos(decoded, contract, check);
        if ((verdict === 'satisfied' && execution.code === 0) || (verdict === 'violated' && execution.code === 1)) observation.verdict = verdict;
        observation.evidenceSha256 = digest(bytes);
        fs.writeFileSync(path.join(raw, engine + '.json'), bytes);
      } catch { observation.issue = 'Named result unavailable or invalid'; }
    }
    const verdicts = new Set(row.observations.map((item) => item.verdict));
    if (verdicts.size === 1 && !verdicts.has('inconclusive') && performance.now() < deadline) row.verdict = [...verdicts][0];
    else row.reason = 'Engine disagreement, unavailable evidence, or budget limit';
  } catch (error) {
    row.reason = error.code === 'MODULE_NOT_FOUND' ? 'ISL compiler unavailable' : error.message;
  } finally {
    row.wallMs = elapsed(start);
    fs.rmSync(dir, { recursive: true, force: true });
  }
  return row;
}

async function main() {
  verifyFreeze();
  const output = process.argv[2] ? path.resolve(process.argv[2]) : null;
  if (!output) throw new Error('Supply a new destination directory for observations and raw evidence.');
  fs.mkdirSync(output, { mode: 0o700 });
  const setupStart = startTime();
  const versions = {};
  for (const [tool, flag] of [['forge', '--version'], ['halmos', '--version'], ['certoraRun', '--version']]) {
    const probe = await execute(tool, [flag], root, performance.now() + 5000);
    versions[tool] = !probe.issue && probe.code === 0 ? probe.stdout.split('\n')[0].trim() || 'available' : null;
  }
  const report = { schema: 'guardefi.isl-comparison-observations.v1', recordedAt: new Date().toISOString(),
    registrationSha256: digest(table), versions, setupMs: elapsed(setupStart), rows: [] };
  for (const [i, caseId] of protocol.caseOrder.entries()) {
    const arms = protocol.arms.slice(i).concat(protocol.arms.slice(0, i));
    for (const arm of arms) {
      const row = await collect(caseId, arm, versions, output);
      report.rows.push(row);
      console.log([caseId, arm, row.verdict, row.reason || '', row.wallMs ?? 'unavailable'].join('  '));
      fs.writeFileSync(path.join(output, 'observations.json'), JSON.stringify(report, null, 2) + '\n');
    }
  }
}

if (require.main === module) main().catch((error) => { console.error(error.message); process.exitCode = 1; });
module.exports = { execute, readFoundry, readHalmos, verifyFreeze };
