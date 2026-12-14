const fs = require('node:fs/promises');
const { readFileSync, constants } = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { digestOf } = require('./evidence');
const { recognizePackage } = require('./isl/packages');

const { validateSnapshot, reviewReference, evaluatorDigest, replayObservation } = require('./isl-lock-observation');

const OBSERVED_SCHEMA = 'guardefi.isl-security-lock.v2';
const OBSERVED_SCOPE = 'approved-source-compiled-targets-and-historical-observation';
const SCHEMA = 'guardefi.isl-security-lock.v1';
const DIGEST = /^[0-9a-f]{64}$/;
const SAFE_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,150}$/;
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const unknown = ['packages', 'evidence', 'deployment', 'attesters', 'enforcement'];
const LIMIT = 8 * 1024 * 1024;

function compilation(source, abi, includeTypescript = false) {
  if (!Array.isArray(abi)) throw new Error('Supply a contract ABI array.');
  const compiled = require('./isl-compiler').compileISL(source, abi);
  if (!compiled || compiled.sourceSha256 !== sha256(source) || !Array.isArray(compiled.artifacts) ||
      !compiled.artifacts.length || !Array.isArray(compiled.properties) || !compiled.compiler) throw new Error('Compiler returned incomplete artifact records.');
  if (includeTypescript) compiled.artifacts.push(require('./isl/typescript').compileTypescript(compiled));
  const artifacts = compiled.artifacts.map(({ target, file, source: contents, sha256: digest }) => {
    if (!['foundry', 'halmos', 'typescript'].includes(target) || !SAFE_NAME.test(file) || typeof contents !== 'string' || sha256(contents) !== digest)
      throw new Error('Compiler artifact name or contents failed integrity validation.');
    return { target, file, digest };
  });
  const toolchain = {
    compilerSha256: sha256(readFileSync(require.resolve('./isl-compiler'))),
    profileSha256: sha256(readFileSync(require.resolve('./isl/getter-profile'))),
    ...(includeTypescript ? { typescriptSha256: sha256(readFileSync(require.resolve('./isl/typescript'))) } : {}),
    parserSha256: sha256(readFileSync(require.resolve('./isl/vendor/isl-parser.cjs'))),
  };
  return { compiler: compiled.compiler, toolchain, domain: compiled.domain, version: compiled.version, entity: compiled.entity,
    properties: compiled.properties, artifacts };
}

function createSecurityLock({ revision, abi, includeTypescript = false, includeObservation = false, ...extra }) {
  if (typeof includeTypescript !== 'boolean' || typeof includeObservation !== 'boolean' || Object.keys(extra).length) throw new Error('This lock supports approved source and ABI inputs only.');
  if (revision?.status !== 'approved' || typeof revision.source !== 'string' || sha256(revision.source) !== revision.digest ||
      !Number.isSafeInteger(revision.revision) || revision.revision < 1 || typeof revision.owner !== 'string' ||
      !revision.owner || typeof revision.reviewer !== 'string' || !revision.reviewer || revision.reviewer.toLowerCase() === revision.owner.toLowerCase() ||
      typeof revision.decided !== 'string' || !Number.isFinite(Date.parse(revision.decided))) {
    throw new Error('An approved revision with matching source, separate local reviewer and decision date is required.');
  }
  const compiled = compilation(revision.source, abi, includeTypescript);
  const body = {
    schema: SCHEMA, scope: 'approved-source-and-compiled-targets',
    source: { sha256: revision.digest }, approval: { kind: 'local-review-record', revision: revision.revision, decidedAt: revision.decided },
    inputs: { abiDigest: digestOf(abi), canonicalization: 'sorted-json-v1' }, compilation: compiled,
    bindings: { ...Object.fromEntries(unknown.map((field) => [field, null])), packages: recognizePackage(revision.source) },
  };
  if (includeObservation) {
    body.schema = OBSERVED_SCHEMA;
    body.scope = OBSERVED_SCOPE;
    body.approval.reference = reviewReference(revision);
    body.bindings.deployment = revision.observation;
    validateSnapshot(revision.observation, body);
    if (revision.observation.revisionBinding.evaluatorSha256 !== evaluatorDigest()) throw new Error('Getter evaluator changed. Run a new deployment comparison.');
  }
  const lock = { ...body, integrity: { algorithm: 'SHA-256', canonicalization: 'sorted-json-v1', digest: digestOf(body) } };
  inspectLock(lock);
  return lock;
}

function inspectLock(lock, expected) {
  const digest = lock?.integrity?.digest;
  const observed = lock?.schema === OBSERVED_SCHEMA;
  if (!lock || Object.keys(lock).some(key => !['schema','scope','source','approval','inputs','compilation','bindings','integrity'].includes(key)) ||
      !(observed ? lock.scope === OBSERVED_SCOPE : lock.schema === SCHEMA && lock.scope === 'approved-source-and-compiled-targets') ||
      lock.integrity?.algorithm !== 'SHA-256' || lock.integrity.canonicalization !== 'sorted-json-v1' || !DIGEST.test(digest)) {
    throw new Error('Unsupported security.lock schema.');
  }
  const { integrity, ...body } = lock;
  if (digestOf(body) !== digest || (expected !== undefined && expected !== digest)) throw new Error('security.lock checksum mismatch.');
  const c = lock.compilation;
  if (!DIGEST.test(lock.source?.sha256) || !DIGEST.test(lock.inputs?.abiDigest) || lock.inputs.canonicalization !== 'sorted-json-v1' ||
      lock.approval?.kind !== 'local-review-record' || !Number.isSafeInteger(lock.approval.revision) || lock.approval.revision < 1 ||
      typeof lock.approval.decidedAt !== 'string' || !Number.isFinite(Date.parse(lock.approval.decidedAt)) || !c?.compiler ||
      !DIGEST.test(c.toolchain?.compilerSha256) || !DIGEST.test(c.toolchain?.parserSha256) || !Array.isArray(c.properties) ||
      !Array.isArray(c.artifacts) || !c.artifacts.length || c.artifacts.length > 12 || !lock.bindings ||
      Object.keys(lock.bindings).length !== unknown.length || unknown.some((field) => field !== 'packages' && !(observed && field === 'deployment') && lock.bindings[field] !== null) ||
      (lock.bindings.packages !== null && (!DIGEST.test(lock.bindings.packages?.sha256) || typeof lock.bindings.packages.name !== 'string' || typeof lock.bindings.packages.version !== 'string'))) {
    throw new Error('Incomplete or unsupported security.lock claims.');
  }
  const files = new Set();
  for (const artifact of c.artifacts) {
    if (!artifact || !['foundry', 'halmos', 'typescript'].includes(artifact.target) || typeof artifact.file !== 'string' || !SAFE_NAME.test(artifact.file) ||
        !DIGEST.test(artifact.digest) || files.has(artifact.file)) throw new Error('Invalid or duplicate compiler artifact pins.');
    files.add(artifact.file);
  }
  if (observed) validateSnapshot(lock.bindings.deployment, lock);
  return digest;
}

function verifySecurityLock(lock, { expected, source, abi, artifacts, observation } = {}) {
  const digest = inspectLock(lock, expected);
  const field = (actual, compare) => actual === undefined ? 'unknown' : compare(actual) ? 'matches' : 'changed';
  const checks = {
    source: field(source, (value) => typeof value === 'string' && sha256(value) === lock.source.sha256),
    abi: field(abi, (value) => Array.isArray(value) && digestOf(value) === lock.inputs.abiDigest),
    compilation: 'unknown', suppliedArtifacts: 'unknown',
  };
  if (source !== undefined && abi !== undefined) {
    try {
      checks.compilation = digestOf(compilation(source, abi, lock.compilation.artifacts.some(file => file.target === 'typescript'))) === digestOf(lock.compilation) && digestOf(recognizePackage(source)) === digestOf(lock.bindings.packages) ? 'matches' : 'changed';
    } catch { checks.compilation = 'changed'; }
  }
  if (artifacts !== undefined) {
    if (!(artifacts instanceof Map)) throw new Error('Supply compiler target files as a map of filenames to bytes.');
    const pins = lock.compilation.artifacts.map(({ file, digest: pin }) => {
      const bytes = artifacts.get(file);
      if (bytes === undefined) return 'unknown';
      if (typeof bytes !== 'string' && !Buffer.isBuffer(bytes)) throw new Error('Invalid compiler target file content.');
      return sha256(bytes) === pin ? 'matches' : 'changed';
    });
    checks.suppliedArtifacts = pins.includes('changed') ? 'changed' : pins.includes('unknown') ? 'unknown' : 'matches';
  }
  const compiledInputsMatch = checks.source === 'matches' && checks.abi === 'matches' && checks.compilation === 'matches';
  const suppliedTargetsMatch = checks.suppliedArtifacts === 'matches';
  const observed = lock.schema === OBSERVED_SCHEMA;
  if (observed) {
    checks.companion = field(observation, value => digestOf(value) === digestOf(lock.bindings.deployment));
    checks.getterEvaluator = lock.bindings.deployment.revisionBinding.evaluatorSha256 === evaluatorDigest() ? 'matches' : 'changed';
    checks.historicalReplay = 'unknown';
    checks.currentDeployment = 'unknown';
  } else if (observation !== undefined) throw new Error('This source-only lock has no deployment observation.');
  const status = !observed && compiledInputsMatch && suppliedTargetsMatch ? 'compiled-artifacts-match' : 'reverification-required';
  return { digest, status, checks, compiledInputsMatch, suppliedTargetsMatch,
    historicalReview: 'local record; reviewer identity and signature are not independently attested',
    ...(observed ? { historicalObservation: { type: 'read-only getter comparison', chainId: lock.bindings.deployment.chainId,
      block: lock.bindings.deployment.block, blockHash: lock.bindings.deployment.blockHash,
      violated: ['current','proposed'].map(side => ({ side, getterIds: lock.bindings.deployment[side].results.filter(r => r.status === 'violated').map(r => r.id) })) },
      observationScope: 'Getter values and identified runtime components at the recorded blocks. Provider trust and local review provenance require independent evaluation.' } : {}),
    currentDeployment: 'unknown', requiresProductionReverification: true };
}

async function replaySecurityLock(lock, options = {}) {
  const report = verifySecurityLock(lock, options);
  if (!options.rpcUrl) return report;
  if (lock.schema !== OBSERVED_SCHEMA) throw new Error('This source-only lock has no deployment to replay.');
  if (!report.compiledInputsMatch || !report.suppliedTargetsMatch || report.checks.companion !== 'matches' ||
      report.checks.getterEvaluator !== 'matches') return report;
  const compiled = require('./isl-compiler').compileISL(options.source, options.abi);
  const replay = await replayObservation(lock.bindings.deployment, compiled, options.rpcUrl);
  report.checks.historicalReplay = replay.historicalReplay;
  report.checks.currentDeployment = replay.currentDeployment;
  report.currentDeployment = replay.currentDeployment;
  report.currentAnchor = replay.currentAnchor;
  if (replay.historicalReplay === 'matches' && replay.currentDeployment === 'matches') report.status = 'artifacts-and-observations-match';
  return report;
}

function diffSecurityLocks(reference, candidate) {
  const before = inspectLock(reference); const after = inspectLock(candidate);
  const changes = [];
  function compare(field, left, right) {
    if (digestOf(left) !== digestOf(right)) changes.push({ field, before: left, after: right });
  }
  compare('deploymentObservation', reference.bindings.deployment?.digest ?? null, candidate.bindings.deployment?.digest ?? null);
  compare('source', reference.source.sha256, candidate.source.sha256);
  compare('revision', reference.approval, candidate.approval);
  compare('abi', reference.inputs.abiDigest, candidate.inputs.abiDigest);
  compare('packages', reference.bindings.packages, candidate.bindings.packages);
  for (const field of ['compiler', 'toolchain', 'domain', 'version', 'entity', 'properties', 'artifacts']) {
    compare(field, reference.compilation[field] ?? null, candidate.compilation[field] ?? null);
  }
  return { reference: before, candidate: after, changes, requiresProductionReverification: true };
}

async function readBytes(file, noFollow = false) {
  const flags = constants.O_RDONLY | constants.O_NONBLOCK | (noFollow ? constants.O_NOFOLLOW : 0);
  const handle = await fs.open(file, flags);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > LIMIT) throw new Error('Select a regular input file under 8 MiB.');
    const buffer = Buffer.alloc(stat.size + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const { bytesRead } = await handle.read(buffer, offset, buffer.length - offset, offset);
      if (!bytesRead) break;
      offset += bytesRead;
    }
    if (offset !== stat.size) throw new Error('Input size changed during verification.');
    return buffer.subarray(0, offset);
  } finally { await handle.close(); }
}
async function runCLI(args) {
  const [op, filename, ...flags] = args;
  const usage = 'Usage: node core/isl-lock.js verify <security.lock> [--expected <sha256>] [--source <policy.isl>] [--abi <abi.json>] [--targets <dir>] [--observation <comparison.json>] [--rpc-env <variable>] | inspect <security.lock> | diff <old.lock> <new.lock>';
  if (!filename || !['verify','inspect','diff'].includes(op)) throw new Error(usage);
  const locked = JSON.parse((await readBytes(filename)).toString('utf8'));
  if (op === 'inspect') {
    if (flags.length) throw new Error(usage);
    return verifySecurityLock(locked);
  }
  if (op === 'diff') {
    if (flags.length !== 1) throw new Error(usage);
    return diffSecurityLocks(locked, JSON.parse((await readBytes(flags[0])).toString('utf8')));
  }
  if (flags.length % 2) throw new Error(usage);
  const values = new Map();
  for (let i = 0; i < flags.length; i += 2) {
    const key = flags[i];
    if (!['--expected','--source','--abi','--targets','--observation','--rpc-env'].includes(key) || values.has(key)) throw new Error(usage);
    values.set(key, flags[i + 1]);
  }
  const options = {};
  if (values.has('--expected')) options.expected = values.get('--expected').toLowerCase();
  inspectLock(locked, options.expected);
  if (values.has('--source')) options.source = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(await readBytes(values.get('--source')));
  if (values.has('--abi')) {
    const artifact = JSON.parse((await readBytes(values.get('--abi'))).toString('utf8'));
    options.abi = Array.isArray(artifact) ? artifact : artifact?.abi;
    if (!Array.isArray(options.abi)) throw new Error('Supply an ABI array or a Foundry artifact.');
  }
  if (values.has('--targets')) {
    const dir = await fs.realpath(values.get('--targets'));
    options.artifacts = new Map();
    for (const { file } of locked.compilation.artifacts) {
      try {
        const input = path.join(dir, file);
        if ((await fs.lstat(input)).isSymbolicLink()) throw new Error('Compiler targets must be regular files in the selected directory.');
        options.artifacts.set(file, await readBytes(input, true));
      } catch (error) { if (error.code !== 'ENOENT') throw error; }
    }
  }
  if (values.has('--observation')) options.observation = JSON.parse((await readBytes(values.get('--observation'))).toString('utf8'));
  if (values.has('--rpc-env')) {
    const name = values.get('--rpc-env');
    if (!/^[A-Za-z_][A-Za-z0-9_]{0,80}$/.test(name) || !process.env[name]) throw new Error('Supply the environment variable containing your trusted RPC URL.');
    options.rpcUrl = process.env[name];
  }
  const result = await replaySecurityLock(locked, options);
  if (result.status === 'reverification-required') process.exitCode = Object.values(result.checks).includes('changed') ? 1 : 2;
  return result;
}
if (require.main === module) runCLI(process.argv.slice(2)).then((result) => console.log(JSON.stringify(result, null, 2))).catch((error) => {
  console.error(error.message); process.exitCode = 1;
});
module.exports = { createSecurityLock, verifySecurityLock, replaySecurityLock, diffSecurityLocks };
