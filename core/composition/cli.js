#!/usr/bin/env node
const fs = require('node:fs');
const { parseArgs } = require('node:util');
const { inspectProofPackage, replayProofPackage } = require('../engine/proof-package');
const { repeatControlled } = require('./controlled');
const { compareExecutions } = require('./outcomes');
const { classifyObligations, inputIdentities, invalidationPlan, replayLayoutRejection } = require('./obligations');
const { verifyStaticDependency, checkDependencyUse } = require('./dependency');

function readText(file, limit = 256 * 1024 * 1024) {
  if (!fs.statSync(file).isFile() || fs.statSync(file).size > limit) throw new Error('Input file exceeds allowed size.');
  return fs.readFileSync(file, 'utf8');
}

function readJson(file) {
  return JSON.parse(readText(file));
}

async function main() {
  const [command, ...args] = process.argv.slice(2);
  const { positionals, values } = parseArgs({
    args, allowPositionals: true,
    options: {
      expected: { type: 'string' }, jobs: { type: 'string' }, repeat: { type: 'string' }, 'wall-ms': { type: 'string' },
      cgroup: { type: 'string' }, 'memory-bytes': { type: 'string' }, isl: { type: 'string' },
      'reviewer-key': { type: 'string' }, 'previous-expected': { type: 'string' },
    },
  });
  const [file, previous] = positionals;
  if (!file || positionals.length > 2) throw new Error('Supply an input file and any required pinned digests.');
  if (command === 'compare-replay-series') {
    if (!previous) throw new Error('Supply two controlled replay series.');
    const one = readJson(file);
    const two = readJson(previous);
    const results = two.runs.map((run) => compareExecutions(one.runs[0], run));
    if (results.some(({ status }) => status !== 'MATCHED')) process.exitCode = 1;
    return { results, authorization: 'BLOCKED' };
  }
  if (command === 'dependency-frame') {
    const input = readJson(file);
    if (!values.isl) throw new Error('Dependency verification requires --isl.');
    const inputs = { runtime: input.runtime, scope: input.scope, observation: input.observation,
      isl: readText(values.isl, 24 * 1024),
      trustedPublicKey: values['reviewer-key'] ? readText(values['reviewer-key'], 16 * 1024) : null };
    return input.call ? checkDependencyUse(inputs, input.call) : verifyStaticDependency(inputs);
  }
  if (!values.expected || !/^[0-9a-f]{64}$/i.test(values.expected)) throw new Error('Supply an independently obtained --expected package digest.');
  const expected = values.expected.toLowerCase();
  if (command === 'controlled-replay') {
    const result = await repeatControlled(file, expected, {
      jobs: values.jobs === undefined ? 1 : Number(values.jobs),
      repeat: values.repeat === undefined ? 2 : Number(values.repeat),
      wallMs: values['wall-ms'] === undefined ? 180000 : Number(values['wall-ms']),
      cgroup: values.cgroup ?? null,
      ...(values['memory-bytes'] ? { memoryBytes: Number(values['memory-bytes']) } : {}),
    });
    if (result.comparisons.some(({ status }) => status !== 'MATCHED')) process.exitCode = 1;
    return result;
  }
  const packet = readJson(file);
  const body = inspectProofPackage(packet, expected);
  if (command === 'obligation-graph') return { packageDigest: expected, ...classifyObligations(body) };
  if (command === 'trusted-handoff') {
    return {
      schema: 'guardefi.shipgate-handoff.v1',
      subject: { packageDigest: expected, archiveDigest: body.archive.digest, islSha256: body.isl.sha256,
        baseline: body.archive.manifest.baseline, candidate: body.archive.manifest.candidate,
        checker: body.archive.toolchain.engine, registry: body.archive.report.integrity.registryDigest },
      openObligations: body.archive.report.integrity.obligations,
      requirements: [
        'Exact admitted source tree and sealed semantic proof coverage',
        'Independent verifier receipt scoped to the exact live chain, proxy, implementation addresses and deployed bytecode',
        'Trusted ShipGate SHIP for the same subject and an independently controlled attester quorum',
      ],
      authorization: 'BLOCKED',
    };
  }
  if (command === 'invalidation-plan') {
    if (!previous || !values['previous-expected']) throw new Error('Supply the previous package and --previous-expected digest.');
    return invalidationPlan(classifyObligations(body),
      inputIdentities(inspectProofPackage(readJson(previous), values['previous-expected'].toLowerCase())), inputIdentities(body));
  }
  if (command === 'layout-replay-cost') {
    const started = performance.now();
    const full = await replayProofPackage(packet, expected);
    const fullMs = performance.now() - started;
    const end = performance.now();
    const selective = replayLayoutRejection(packet, expected);
    return { packageDigest: expected, full, fullMs, selective, selectiveMs: performance.now() - end, authorization: 'BLOCKED' };
  }
  throw new Error('Choose controlled-replay, compare-replay-series, obligation-graph, invalidation-plan, layout-replay-cost, dependency-frame or trusted-handoff.');
}

main().then((result) => console.log(JSON.stringify(result))).catch((error) => {
  console.log(JSON.stringify({ status: 'INFRASTRUCTURE_FAILURE', reason: error.message, authorization: 'BLOCKED' }));
  process.exitCode = 1;
});
