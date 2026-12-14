// Build a copy of the project, have Halmos prove which storage each granted
// getter reads, run the generated checks, and reduce them to one status that
// is proven only when every expected check is.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { canonical } = require('../canonical-json');
const { compileBehaviorISL } = require('../isl-compiler');
const defaultTools = require('../tools');
const { storageWords, unsupportedReasons, readBuild } = require('./behavior-storage');
const { emitBase, emitMaps, emitChecks, emitFoundry } = require('./behavior-solidity');

const { checkerStatus } = defaultTools;
const HALMOS = ['--storage-layout', 'solidity', '--loop', '8', '--solver-timeout-assertion', '30000'];
const ORDER = ['UNSUPPORTED', 'VIOLATED', 'INCONCLUSIVE', 'PROVEN_UNDER_ASSUMPTIONS', 'PROVEN'];
const LIMITS = [
  'Each result covers one canonical ABI call that sends zero ETH.',
  'A violation with startState "any" may start from a state the contract cannot reach.',
  'Hash collisions are excluded, and dynamic arrays are assumed short enough not to wrap storage.',
  'Dynamic storage frame checks cover only data word offsets below 2**64.',
  'Logs, gas and other contracts are outside every result.',
  'A result grants no authority to approve or deploy.',
];
const sha = value => createHash('sha256').update(value).digest('hex');
const own = (object, key) => Object.hasOwn(object, key) ? object[key] : undefined;
const proven = status => status === 'PROVEN' || status === 'PROVEN_UNDER_ASSUMPTIONS';

function reduceStatus({ reasons, expected, results, assumptions }) {
  const checks = expected.map(({ name, kind, startState }) => {
    const result = own(results, name);
    return { name, kind, startState, status: checkerStatus(result), ...(result?.counterexample ? { counterexample: result.counterexample } : {}) };
  });
  const violated = checks.filter(check => check.status === 'violated');
  const status = reasons.length ? 'UNSUPPORTED'
    : violated.length ? 'VIOLATED'
      : !checks.length || checks.some(check => check.status !== 'proven') ? 'INCONCLUSIVE'
        : assumptions.length ? 'PROVEN_UNDER_ASSUMPTIONS' : 'PROVEN';
  const startState = status !== 'VIOLATED' ? null : violated.some(check => check.startState === 'deployed') ? 'deployed' : 'any';
  return { status, startState, checks };
}

function describe(value, inputs) {
  const show = item => describe(item, inputs);
  if (value.op) return `${value.when ? `${show(value.when)} implies ` : ''}${show(value.left)} ${value.op} ${show(value.right)}`;
  switch (value.kind) {
    case 'input': return value.index === 0 ? 'caller' : inputs[value.index - 1].name;
    case 'literal': return value.type === 'bool' ? String(value.word === '1') : value.word;
    case 'getter': return `${value.signature.split('(')[0]}(${value.params.map(show).join(', ')})`;
    default: return `${show(value.left)} ${value.kind === 'add' ? '+' : '-'} ${show(value.right)}`;
  }
}

/** Foundry's JSON in the shape of Halmos results. Only an assertion failure is a violation. */
function foundryResults(stdout) {
  const results = Object.create(null);
  let suites;
  try { suites = JSON.parse(stdout); } catch { return results; }
  const suite = Object.entries(suites).find(([key]) => key.endsWith(':GuardefiFoundry'))?.[1];
  for (const [signature, test] of Object.entries(suite?.test_results || {})) {
    results[signature.replace(/\(.*/, '')] = test.status === 'Success' ? { exitcode: 0, boundedLoops: 0 }
      : /assertion failed/.test(test.reason || '') ? { exitcode: 1, validModel: true, counterexample: { calldata: test.counterexample?.Single?.calldata ?? null } }
        : { exitcode: 3 };
  }
  return results;
}

// Without a project adapter only the checks that start from an arbitrary state can run. The adapter is
// synthesized: it places the exact built runtime at a fixed address. Deployed-state availability and the
// concrete example are then not checked, and the report says so.
const ANY_STATE_LIMIT = 'No project adapter: availability from the deployed state and the concrete example were not checked.';
const SYNTH_TARGET = 'address(uint160(0xA11CE))';

function synthesizeAdapter(properties, runtimeHex) {
  const examples = properties.map((_, i) => `    function _guardefiExample${i + 1}() internal view override returns (Behavior${i + 1}Input memory s) {}`);
  return ['// SPDX-License-Identifier: MIT', 'pragma solidity ^0.8.20;', '',
    'import {GuardefiBehaviorBase} from "./GuardefiBehaviorBase.sol";', '',
    'abstract contract GuardefiAdapter is GuardefiBehaviorBase {',
    `    function setUp() public { vm.etch(${SYNTH_TARGET}, hex"${runtimeHex.replace(/^0x/, '')}"); }`,
    `    function _guardefiTarget() internal view override returns (address) { return ${SYNTH_TARGET}; }`,
    ...examples, '}', ''].join('\n');
}

async function verifyBehaviors({ policyFile, policySource, project: root, contract, adapterFile, adapterSource, tools = defaultTools }) {
  const project = path.resolve(root);
  const policy = policySource ?? fs.readFileSync(policyFile, 'utf8');
  let adapter = adapterSource ?? (adapterFile ? fs.readFileSync(adapterFile, 'utf8') : null);
  const anyStateOnly = adapter === null;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-behavior-'));
  const report = { contract, status: 'INCONCLUSIVE', mode: anyStateOnly ? 'any-state' : 'full', behaviors: [], notes: [],
    limits: anyStateOnly ? [...LIMITS, ANY_STATE_LIMIT] : LIMITS, digests: { policy: sha(policy), adapter: anyStateOnly ? null : sha(adapter) }, tools: {} };
  const inMode = check => !anyStateOnly || check.startState === 'any' || check.kind === 'target';
  const execOptions = { cwd: dir };
  const build = async () => {
    const { code, stdout, stderr } = await tools.run('forge', ['build', '--force', '--root', dir, '--out', 'out', '--ast', '--extra-output', 'storageLayout'], execOptions);
    if (code !== 0) report.notes.push(`Build failed. ${(stderr || stdout).trim().slice(0, 4000)}`);
    return code === 0;
  };
  const solve = async (harness) => {
    try {
      let diagnostic = '';
      const receipt = result => { diagnostic = result.diagnostic || ''; };
      const results = await tools.runHalmos(dir, harness, HALMOS, { ...execOptions, receipt });
      if (!Object.keys(results).length) report.notes.push(`Halmos returned no checks for ${harness}. ${diagnostic}`.trim());
      return results;
    } catch (err) {
      report.notes.push(`Halmos failed for ${harness}. ${err.message}`);
      return {};
    }
  };
  try {
    const skipped = new Set(['out', 'cache', '.git', 'lib', 'node_modules'].map(name => path.join(project, name)));
    fs.cpSync(project, dir, { recursive: true, filter: source => !skipped.has(source) });
    for (const name of ['lib', 'node_modules']) {
      const source = path.join(project, name);
      if (fs.existsSync(source)) fs.symlinkSync(fs.realpathSync(source), path.join(dir, name));
    }
    for (const name of ['forge', 'halmos']) {
      const { code, stdout } = await tools.run(name, ['--version']);
      report.tools[name] = code === 0 ? stdout.trim().split('\n')[0] : null;
      if (code !== 0) report.notes.push(`${name} is not available.`);
    }
    if (!await build()) return report;

    const { artifacts, asts } = readBuild(dir);
    const matches = artifacts.filter(({ name }) => name === contract);
    if (matches.length !== 1) throw new Error(`The project needs exactly one contract named ${contract}; found ${matches.length}.`);
    const { artifact } = matches[0];
    const compiled = compileBehaviorISL(policy, artifact.abi);
    const { properties } = compiled;
    Object.assign(report, { compiler: compiled.compiler });
    Object.assign(report.digests, { abi: compiled.abiSha256, artifact: sha(canonical(artifact)) });
    report.tools.solc = artifact.metadata?.compiler?.version ?? null;

    const reasons = unsupportedReasons(artifact, asts);
    const { words } = storageWords(artifact.storageLayout || {});
    const immutables = Object.values(artifact.deployedBytecode?.immutableReferences || {}).flat();
    const finish = (expected, results, perBehavior = () => ({ reasons: [], blocked: false, maps: {} })) => {
      report.behaviors = properties.map((property) => {
        const { reasons: own, blocked, maps } = perBehavior(property);
        const assumptions = [...property.assumptions.map(item => describe(item, property.inputs)),
          ...(immutables.length ? ['Immutable values are those the test setup deployed.'] : [])];
        const all = [...reasons, ...own];
        const reduced = reduceStatus({ reasons: all, assumptions, results, expected: blocked ? [] : expected.filter(check => check.behavior === property.id) });
        return { id: property.id, ...reduced, reasons: all, assumptions, maps };
      });
      const statuses = report.behaviors.map(({ status }) => status);
      report.status = ORDER.find(status => statuses.includes(status)) || 'INCONCLUSIVE';
      return report;
    };
    if (reasons.length) return finish([], {});

    const folder = path.join(dir, 'test', 'guardefi');
    if (fs.existsSync(folder)) throw new Error('The project already has test/guardefi, which verification needs.');
    fs.mkdirSync(folder, { recursive: true });
    const written = {};
    const write = ({ file, source }) => { written[file] = source; fs.writeFileSync(path.join(folder, file), source); };
    if (anyStateOnly) {
      if (immutables.length) reasons.push('immutables need a project adapter that deploys the contract');
      adapter = synthesizeAdapter(properties, artifact.deployedBytecode.object);
      report.digests.adapter = sha(adapter);
    }
    if (reasons.length) return finish([], {});
    const maps = emitMaps(properties, words, { hex: artifact.deployedBytecode.object, immutables });
    fs.writeFileSync(path.join(folder, 'GuardefiAdapter.sol'), adapter);
    // The checks are only meaningful for the files they were built from: anything that rewrites the adapter
    // or harness between stages (and so could deploy a different runtime) makes the result unsupported.
    const tampered = () => {
      const files = { 'GuardefiAdapter.sol': adapter, ...written };
      return Object.entries(files).some(([file, source]) => {
        try { return fs.readFileSync(path.join(folder, file), 'utf8') !== source; } catch { return true; }
      });
    };
    const TAMPERED = 'the adapter target runtime differs from the built contract: verification files changed during the run';
    write(emitBase(properties));
    write(maps);
    if (!await build()) return finish([], {});
    const mapResults = await solve('GuardefiMaps');
    if (tampered()) reasons.push(TAMPERED);
    const target = checkerStatus(own(mapResults, 'check_target'));
    if (target === 'violated') reasons.push('the adapter target runtime differs from the built contract');
    const located = new Map();
    const failures = new Map();
    for (const signature of new Set(properties.flatMap(property => property.grants.map(({ getter }) => getter.signature)))) {
      const tried = maps.checks.filter(check => check.getter === signature).map(check => ({ check, status: checkerStatus(own(mapResults, check.name)) }));
      const found = tried.filter(({ status }) => status === 'proven');
      if (found.length === 1) located.set(signature, found[0].check);
      else if (found.length || tried.every(({ status }) => status === 'violated')) failures.set(signature, `no single declared variable is proven to back ${signature}`);
    }
    const signatures = property => [...new Set(property.grants.map(({ getter }) => getter.signature))];
    const perBehavior = property => ({
      reasons: signatures(property).filter(name => failures.has(name)).map(name => failures.get(name)),
      blocked: target !== 'proven' || signatures(property).some(name => !located.has(name)),
      maps: Object.fromEntries(signatures(property).filter(name => located.has(name)).map(name => [name, located.get(name).field.label])),
    });
    const checks = emitChecks(properties, words, located);
    const foundry = emitFoundry(properties);
    const expected = [...checks.checks, ...(anyStateOnly ? [] : foundry.checks)].filter(inMode);
    if (reasons.length || properties.every(property => perBehavior(property).blocked)) return finish(expected, {}, perBehavior);

    write(checks);
    write(foundry);
    report.digests.harness = sha(canonical(written));
    if (!await build()) return finish(expected, {}, perBehavior);
    const halmosResults = await solve('GuardefiChecks');
    if (tampered() && !reasons.includes(TAMPERED)) reasons.push(TAMPERED);
    if (anyStateOnly || reasons.length) return finish(expected, halmosResults, perBehavior);
    const { code, interrupted, stdout, stderr } = await tools.run('forge',
      ['test', '--root', dir, '--out', 'out', '--match-contract', '^GuardefiFoundry$', '--fuzz-seed', '1', '--json'], execOptions);
    const concrete = interrupted ? {} : foundryResults(stdout);
    if (tampered()) { reasons.push(TAMPERED); return finish(expected, halmosResults, perBehavior); }
    if (interrupted || (code !== 0 && !Object.values(concrete).some(result => result.exitcode === 1))) {
      const message = interrupted ? 'Foundry was interrupted.' : `Foundry exited with code ${code}.`;
      report.notes.push(`${message} ${stderr.trim().slice(0, 4000)}`.trim());
      return finish(expected, halmosResults, perBehavior);
    }
    return finish(expected, Object.assign(Object.create(null), halmosResults, concrete), perBehavior);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

module.exports = { verifyBehaviors, reduceStatus, proven };
