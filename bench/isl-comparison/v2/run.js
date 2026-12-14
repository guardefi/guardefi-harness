#!/usr/bin/env node
// v2 corpus: 24 fixtures x 4 getter properties x 4 arms. One engine invocation per (case, arm)
// runs all four checks; each property is graded on its own.
//   node bench/isl-comparison/v2/run.js <new-output-dir>
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { execute, readFoundry, readHalmos } = require('../run');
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
const now = () => performance.now();

const engineContract = (engine, arm) => arm === 'isl' ? (engine === 'foundry' ? 'BenchmarkFoundry' : 'BenchmarkHalmos') : 'NativeChecks';
const checkName = (engine, arm, property) =>
  (engine === 'foundry' ? 'test_' : 'check_') + (arm === 'isl' ? 'isl_' + property.isl : property.native);
const enginesFor = (arm) => arm === 'foundry' ? ['foundry'] : arm === 'cvl' ? [] : ['foundry', 'halmos'];

/** Per-property verdicts from one engine output. A clean exit code cannot carry a violation. */
function readEngine(engine, arm, decoded, code) {
  const read = engine === 'foundry' ? readFoundry : readHalmos;
  const contract = engineContract(engine, arm);
  const verdicts = Object.fromEntries(protocol.properties.map((p) => [p.id, read(decoded, contract, checkName(engine, arm, p))]));
  const consistent = (code === 0 && !Object.values(verdicts).includes('violated')) || code === 1;
  return consistent ? verdicts : Object.fromEntries(protocol.properties.map((p) => [p.id, 'inconclusive']));
}

function combine(perEngine, withinBudget) {
  return Object.fromEntries(protocol.properties.map(({ id }) => {
    const values = perEngine.map((verdicts) => verdicts[id]);
    const unanimous = values.length > 0 && values.every((value) => value === values[0]);
    return [id, unanimous && withinBudget && values[0] !== 'inconclusive' ? values[0] : 'inconclusive'];
  }));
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
  const start = now();
  const deadline = start + protocol.wallBudgetMsPerArmCase;
  const row = { caseId, arm, verdicts: null, reason: null, wallMs: null, observations: [] };
  const inconclusive = () => Object.fromEntries(protocol.properties.map((p) => [p.id, 'inconclusive']));
  if (arm === 'cvl') {
    row.verdicts = inconclusive();
    row.reason = versions.certoraRun ? 'CVL verifier environment and execution budget unavailable' : 'Certora/CVL executable unavailable';
    row.wallMs = 0;
    return row;
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-isl-compare-v2-'));
  const raw = path.join(outputDir, caseId, arm);
  fs.mkdirSync(raw, { recursive: true });
  const perEngine = [];
  try {
    fs.mkdirSync(path.join(dir, 'src')); fs.mkdirSync(path.join(dir, 'test'));
    fs.copyFileSync(path.join(root, 'fixtures', caseId + '.sol'), path.join(dir, 'src/Configuration.sol'));
    fs.writeFileSync(path.join(dir, 'foundry.toml'), `[profile.default]\nsolc = "${protocol.solc}"\nast = true\nlibs = []\noffline = true\n`);
    if (arm === 'isl') {
      const abi = await execute('forge', ['inspect', '--offline', '--json', 'src/Configuration.sol:Configuration', 'abi'], dir, deadline);
      if (abi.issue || abi.code !== 0) throw new Error(abi.issue || 'ABI build failed');
      const { compileISL } = require('../../../core/isl-compiler');
      const compiled = compileISL(fs.readFileSync(path.join(root, 'constitution.isl'), 'utf8'), JSON.parse(abi.stdout));
      row.compile = { compiler: compiled.compiler, sourceSha256: compiled.sourceSha256, artifacts: [] };
      for (const target of ['foundry', 'halmos']) {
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

    for (const engine of enginesFor(arm)) {
      const forge = engine === 'foundry';
      const contract = engineContract(engine, arm);
      const args = forge ? ['test', '--offline', '--json', '--match-contract', '^' + contract + '$'] :
        ['--contract', contract, '--solver-timeout-assertion', protocol.solverBudgetSeconds + 's',
          '--solver-timeout-branching', protocol.solverBudgetSeconds + 's', '--solver-threads', '1', '--json-output', path.join(dir, 'halmos.json')];
      const execution = await execute(forge ? 'forge' : 'halmos', args, dir, deadline);
      const observation = { engine, contract, ms: execution.ms, code: execution.code };
      row.observations.push(observation);
      if (execution.issue) { observation.issue = execution.issue; perEngine.push(inconclusive()); continue; }
      try {
        const bytes = forge ? execution.stdout : fs.readFileSync(path.join(dir, 'halmos.json'), 'utf8');
        perEngine.push(readEngine(engine, arm, JSON.parse(bytes), execution.code));
        observation.evidenceSha256 = digest(bytes);
        fs.writeFileSync(path.join(raw, engine + '.json'), bytes);
      } catch {
        observation.issue = 'Named results unavailable or invalid';
        perEngine.push(inconclusive());
      }
    }
    row.verdicts = combine(perEngine, now() < deadline);
    if (Object.values(row.verdicts).includes('inconclusive')) row.reason = 'Engine disagreement, unavailable evidence, or budget limit';
  } catch (error) {
    row.verdicts = inconclusive();
    row.reason = error.code === 'MODULE_NOT_FOUND' ? 'ISL compiler unavailable' : error.message;
  } finally {
    row.wallMs = Math.round(now() - start);
    fs.rmSync(dir, { recursive: true, force: true });
  }
  return row;
}

async function main() {
  verifyFreeze();
  const output = process.argv[2] ? path.resolve(process.argv[2]) : null;
  if (!output) throw new Error('Supply a new destination directory for observations and raw evidence.');
  fs.mkdirSync(output, { mode: 0o700 });
  const setupStart = now();
  const versions = {};
  for (const [tool, flag] of [['forge', '--version'], ['halmos', '--version'], ['certoraRun', '--version']]) {
    const probe = await execute(tool, [flag], root, now() + 5000);
    versions[tool] = !probe.issue && probe.code === 0 ? probe.stdout.split('\n')[0].trim() || 'available' : null;
  }
  const report = {
    schema: 'guardefi.isl-comparison-observations.v2', recordedAt: new Date().toISOString(),
    registrationSha256: digest(table), runnerSha256: digest(fs.readFileSync(__filename)),
    versions, setupMs: Math.round(now() - setupStart), rows: [],
  };
  for (const [i, caseId] of protocol.caseOrder.entries()) {
    const arms = protocol.arms.slice(i % protocol.arms.length).concat(protocol.arms.slice(0, i % protocol.arms.length));
    for (const arm of arms) {
      const row = await collect(caseId, arm, versions, output);
      report.rows.push(row);
      console.log([caseId, arm, JSON.stringify(row.verdicts), row.reason || '', row.wallMs].join('  '));
      fs.writeFileSync(path.join(output, 'observations.json'), JSON.stringify(report, null, 2) + '\n');
    }
  }
}

if (require.main === module) main().catch((error) => { console.error(error.message); process.exitCode = 1; });
module.exports = { verifyFreeze, readEngine, combine, engineContract, checkName, enginesFor };
