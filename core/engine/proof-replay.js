const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { canonical } = require('../canonical-json');
const { isName, parseHalmosOutput, checkerStatus } = require('../tools');
const { verifyUpgrade } = require('./index');
const { parsePolicy } = require('./policy');
const { hash, digest, createReplayRuntime } = require('./replay-runtime');

const SCHEMA = 'guardefi.upgrade-replay.v1';
const SHA256 = /^[0-9a-f]{64}$/;
const MAX_INPUT_BYTES = 256 * 1024 * 1024;
const determinate = new Set(['proven', 'bounded', 'violated']);
const ADDRESS = /^0x[0-9a-f]{40}$/i;

/** The deployed proxy a report is bound to, without the RPC URL (an archive must not carry endpoints or keys). */
function deploymentOf(deployment) {
  if (deployment == null) return null;
  const { chainId, block, proxy, proxyAdmin, baselineImplementation, candidateImplementation } = deployment;
  if (typeof chainId !== 'string' || !/^[1-9][0-9]*$/.test(chainId) || typeof block !== 'string' || !/^(0|[1-9][0-9]*)$/.test(block) ||
      ![proxy, proxyAdmin, baselineImplementation, candidateImplementation].every((a) => typeof a === 'string' && ADDRESS.test(a))) {
    throw new Error('Deployment binding needs a chain ID, a pinned block and four addresses.');
  }
  return { chainId, block, proxy: proxy.toLowerCase(), proxyAdmin: proxyAdmin.toLowerCase(),
    baselineImplementation: baselineImplementation.toLowerCase(), candidateImplementation: candidateImplementation.toLowerCase() };
}

function recipeOf({ baseline, candidate, init = '0x', policy = null, deployment = null }) {
  if (!isName(baseline) || !isName(candidate) || baseline === candidate) throw new Error('Choose distinct baseline and candidate artifact names.');
  if (typeof init !== 'string' || !/^0x(?:[0-9a-f]{2})*$/i.test(init)) throw new Error('Invalid initializer calldata.');
  const recipe = { baseline, candidate, init: init.toLowerCase(), policy: policy === null ? null : parsePolicy(canonical(policy)) };
  // Older archives have no deployment key; keep their recipe (and digest) unchanged.
  return deployment == null ? recipe : { ...recipe, deployment: deploymentOf(deployment) };
}

const callKey = (method, params) => canonical([method, params]);

/** Reads chain data live and records every answer, for the archive. */
function recordingReader(rpcUrl) {
  const { rpcReader } = require('../rpc');
  const read = rpcReader(rpcUrl);
  const calls = [];
  const recording = async (method, params = []) => {
    const result = await read(method, params);
    if (!calls.some((c) => callKey(c.method, c.params) === callKey(method, params))) calls.push({ method, params, result });
    return result;
  };
  recording.calls = calls;
  return recording;
}

/** Answers only the chain reads the archive recorded; anything else is refused. */
function archivedReader(calls) {
  if (!Array.isArray(calls) || !calls.every((c) => c && typeof c.method === 'string' && Array.isArray(c.params) && Object.hasOwn(c, 'result'))) {
    throw new Error('Invalid archived chain reads.');
  }
  const answers = new Map(calls.map((c) => [callKey(c.method, c.params), c.result]));
  if (answers.size !== calls.length) throw new Error('Archived chain reads contain duplicates.');
  return async (method, params = []) => {
    const key = callKey(method, params);
    if (!answers.has(key)) throw new Error(`Replay needs chain data the archive did not record (${method}).`);
    return answers.get(key);
  };
}

function snapshotArtifacts(project, dest, recipe) {
  const source = path.join(project, 'out');
  if (!fs.lstatSync(source).isDirectory()) throw new Error('Replay requires a regular prebuilt Foundry out directory.');
  fs.mkdirSync(path.join(dest, 'out'));
  const list = [];
  const implementations = { baseline: [], candidate: [] };
  let size = 0;
  for (const directory of fs.readdirSync(source).sort()) {
    if (directory === 'build-info') continue;
    const src = path.join(source, directory);
    if (!fs.lstatSync(src).isDirectory()) throw new Error(`Unexpected entry in the artifact tree: ${directory}`);
    const dst = path.join(dest, 'out', directory);
    fs.mkdirSync(dst);
    for (const filename of fs.readdirSync(src).sort()) {
      if (!filename.endsWith('.json')) continue;
      const file = path.join(src, filename);
      const stat = fs.lstatSync(file);
      if (!stat.isFile()) throw new Error('Replay artifact inputs must be regular files.');
      size += stat.size;
      if (size > MAX_INPUT_BYTES) throw new Error('Replay artifact snapshot exceeds 256 MiB.');
      const bytes = fs.readFileSync(file);
      const entry = { id: `${directory}/${filename}`, sha256: hash(bytes) };
      list.push(entry);
      fs.writeFileSync(path.join(dst, filename), bytes);
      for (const side of ['baseline', 'candidate']) {
        if (filename === recipe[side] + '.json') implementations[side].push({ entry, artifact: JSON.parse(bytes) });
      }
    }
  }
  for (const side of ['baseline', 'candidate']) {
    if (implementations[side].length !== 1) throw new Error(`Expected exactly one prebuilt artifact named ${recipe[side]}.`);
  }
  return {
    manifest: { baseline: implementations.baseline[0].entry, candidate: implementations.candidate[0].entry, artifacts: list },
    baseArtifact: implementations.baseline[0].artifact,
    artifact: implementations.candidate[0].artifact,
  };
}

function batchOutcome(batch) {
  const { harnessSha256, configSha256, compiled, solc, args, timeoutMs, checks, receipt } = batch;
  if (!SHA256.test(harnessSha256) || !SHA256.test(configSha256) || !Array.isArray(args) ||
      !args.every((arg) => typeof arg === 'string') || !Number.isSafeInteger(timeoutMs) ||
      timeoutMs <= 0 || !Array.isArray(checks) || !checks.length) throw new Error('Invalid checker batch.');
  if (checks.some(({ result }) => determinate.has(result)) &&
      (!SHA256.test(compiled?.creationSha256) || !SHA256.test(compiled?.runtimeSha256))) {
    throw new Error('Checker outcome is missing compiled harness identity.');
  }
  let results = {};
  if (receipt?.outputSha256) {
    if (typeof receipt.output !== 'string') throw new Error('Checker output is missing.');
    const raw = Buffer.from(receipt.output, 'base64');
    if (raw.toString('base64') !== receipt.output || hash(raw) !== receipt.outputSha256) {
      throw new Error('Checker output digest mismatch.');
    }
    if (!receipt.interrupted) results = parseHalmosOutput(raw);
  }
  const actual = Object.keys(results);
  const expected = checks.map(({ name }) => `check_${name}`);
  if (new Set(expected).size !== expected.length || actual.some((name) => !expected.includes(name))) {
    throw new Error('Recorded checker output has an unexpected or duplicate check.');
  }
  return { harnessSha256, configSha256, compiled, solc, args, timeoutMs, exitCode: receipt?.exitCode ?? null,
    interrupted: receipt?.interrupted ?? true,
    checks: checks.map(({ name, result }) => {
      const raw = results[`check_${name}`];
      if (checkerStatus(raw) !== result) throw new Error(`Recorded outcome for ${name} differs from checker output.`);
      return { name, result, paths: raw?.paths ?? null, boundedLoops: raw?.boundedLoops ?? null };
    }) };
}

function reportOutcome(report) {
  const batches = (report.batches ?? []).map(batchOutcome).map(canonical).sort();
  const claims = (entries) => entries.map(({ detail, witness, ...finding }) => canonical(finding)).sort();
  const { seconds, ...coverage } = report.coverage;
  return {
    engine: report.engine, mode: report.mode, verdict: report.verdict, integrity: report.integrity,
    findings: claims(report.findings), accepted: claims(report.accepted),
    unusedExceptions: report.unusedExceptions, coverage, notes: report.notes,
    externalEffects: report.externalEffects ?? null, batches, deployment: report.deployment ?? null,
    ...(Object.hasOwn(report, 'callees') ? { callees: report.callees } : {}),
  };
}

function completeCheckerRun(report) {
  if (!report.batches?.length) {
    return report.verdict === 'NO_SHIP' && report.findings.some((finding) => finding.evidence === 'artifact-policy-violation');
  }
  return report.batches.every(({ receipt, checks }) =>
    receipt?.outputSha256 && !receipt.interrupted && checks.every(({ result }) => determinate.has(result)));
}

async function withInputs(project, recipe, run) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-replay-'));
  try {
    const snapshot = snapshotArtifacts(project, tmp, recipe);
    const runtime = await createReplayRuntime(tmp);
    // `read` answers the deployment checks: live and recorded when archiving, from the archive when replaying.
    const verify = (read = null) => verifyUpgrade({
      dir: tmp, artifact: snapshot.artifact, baseArtifact: snapshot.baseArtifact,
      init: recipe.init, policy: recipe.policy, mode: 'audit', replayRuntime: runtime,
      ...(recipe.deployment ? { deployment: { ...recipe.deployment, rpcUrl: null }, deploymentRead: read } : {}),
    });
    return await run(snapshot.manifest, runtime.identity, verify);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

/**
 * `options.deployment` ({ rpcUrl, chainId, block, proxy, proxyAdmin, baselineImplementation,
 * candidateImplementation }) binds the report to a deployed proxy at a pinned block. The chain
 * answers are archived, so a replay recomputes the deployment checks without a node.
 */
async function archiveUpgradeProof(project, options) {
  const recipe = recipeOf(options);
  if (recipe.deployment && !options.deployment.rpcUrl) throw new Error('Deployment binding needs an RPC URL to read the pinned block.');
  return withInputs(project, recipe, async (manifest, toolchain, verify) => {
    const read = recipe.deployment ? recordingReader(options.deployment.rpcUrl) : null;
    const report = await verify(read);
    reportOutcome(report);
    const body = { schema: SCHEMA, recipe, manifest, toolchain, report, ...(read ? { chain: read.calls } : {}) };
    return { ...body, digest: digest(body) };
  });
}

function inspectUpgradeProof(packet, expected) {
  if (typeof expected !== 'string' || !SHA256.test(expected)) throw new Error('An independently obtained archive digest is required.');
  const { digest: recorded, ...body } = packet;
  if (body.schema !== SCHEMA || recorded !== expected || digest(body) !== recorded) throw new Error('Upgrade replay archive digest or schema mismatch.');
  const recipe = recipeOf(body.recipe);
  if (canonical(recipe) !== canonical(body.recipe)) throw new Error('Upgrade replay archive has an invalid recipe.');
  if (Boolean(recipe.deployment) !== Object.hasOwn(body, 'chain')) throw new Error('Upgrade replay archive deployment binding and chain reads disagree.');
  if (recipe.deployment) archivedReader(body.chain);
  if (Boolean(recipe.deployment) !== Boolean(body.report.deployment)) throw new Error('Upgrade replay archive report is not bound to its recipe deployment.');
  reportOutcome(body.report);
  return body;
}

/**
 * Replays an archive. A deployment-bound archive is checked against its archived chain reads,
 * or, with `rpcUrl`, against a live node at the same pinned block (its hash must match).
 */
async function replayUpgradeProof(project, packet, expected, { rpcUrl = null } = {}) {
  const { recipe, manifest, toolchain, report, chain } = inspectUpgradeProof(packet, expected);
  return withInputs(project, recipe, async (localManifest, localToolchain, verify) => {
    if (canonical(manifest) !== canonical(localManifest)) throw new Error('Local artifact snapshot differs from the archived inputs.');
    if (canonical(toolchain) !== canonical(localToolchain)) throw new Error('Local verifier or toolchain differs from the archived inputs.');
    const replayed = await verify(recipe.deployment ? (rpcUrl ? require('../rpc').rpcReader(rpcUrl) : archivedReader(chain)) : null);
    const recordedOutcome = reportOutcome(report);
    const replayedOutcome = reportOutcome(replayed);
    const differences = Object.keys(recordedOutcome)
      .filter((key) => canonical(recordedOutcome[key]) !== canonical(replayedOutcome[key]));
    const matched = differences.length === 0;
    const complete = completeCheckerRun(report) && completeCheckerRun(replayed);
    return {
      digest: expected, status: !matched ? 'MISMATCH' : complete ? 'MATCHED' : 'INCONCLUSIVE',
      scope: 'differential-checker-execution', verdict: replayed.verdict,
      recordedBatches: report.batches?.length ?? 0, replayedBatches: replayed.batches?.length ?? 0,
      openDeploymentObligations: replayed.integrity.obligations.length,
      ...(recipe.deployment ? { deployment: { status: replayed.deployment?.status ?? null, chain: rpcUrl ? 'live' : 'archived',
        block: recipe.deployment.block, blockHash: replayed.deployment?.evidence?.blockHash ?? null } } : {}),
      ...(matched ? {} : { differences }),
    };
  });
}

module.exports = { archiveUpgradeProof, inspectUpgradeProof, replayUpgradeProof };
