const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createPublicKey, verify } = require('node:crypto');
const { canonical } = require('../canonical-json');
const { parseISL, COMPILER } = require('../isl-compiler');
const { inspectUpgradeProof, replayUpgradeProof } = require('./proof-replay');
const { hash, digest } = require('./replay-runtime');

const SCHEMA = 'guardefi.portable-proof.v1';
const RECEIPT = 'guardefi.portable-replay-receipt.v1';
const SHA256 = /^[0-9a-f]{64}$/;
const LIMIT = 256 * 1024 * 1024;

function artifactPath(root, id) {
  if (typeof id !== 'string' || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_$.-]+\.json$/.test(id)) {
    throw new Error('Invalid portable artifact identifier.');
  }
  const [directory, filename] = id.split('/');
  if (directory === '.' || directory === '..') throw new Error('Invalid artifact directory.');
  return path.join(root, 'out', directory, filename);
}

function identities(artifact) {
  const bytecode = (unit) => {
    const code = unit?.object;
    if (typeof code !== 'string' || !/^0x(?:[a-f0-9]{2})+$/i.test(code)) {
      return { status: 'unbound', sha256: null };
    }
    const immutable = Object.keys(unit.immutableReferences || {}).length > 0;
    const linked = Object.keys(unit.linkReferences || {}).length > 0;
    return { status: immutable || linked ? 'compiler-template' : 'compiled-bytes',
      sha256: hash(Buffer.from(code.slice(2), 'hex')) };
  };
  const metadata = artifact.metadata ?? artifact.rawMetadata;
  const parsed = typeof metadata === 'string' ? JSON.parse(metadata) : metadata;
  return { compiler: parsed?.compiler?.version ?? null,
    creation: bytecode(artifact.bytecode), runtime: bytecode(artifact.deployedBytecode) };
}

function specification(source) {
  if (typeof source !== 'string' || !source.trim() || Buffer.byteLength(source) > 24 * 1024) {
    throw new Error('A portable package requires an ISL source of 1–24576 bytes.');
  }
  const record = { source, sha256: hash(source), parser: COMPILER, evaluation: 'unverified' };
  try {
    return { ...record, declaredProperties: parseISL(source).properties };
  } catch (error) {
    return { ...record, declaredProperties: [], unsupported: error.message };
  }
}

function checkedInputs(archive, entries) {
  const { manifest } = archive;
  if (!Array.isArray(entries) || entries.length !== manifest.artifacts.length) throw new Error('Portable artifact inventory mismatch.');
  const seen = new Set();
  const implementations = {};
  let size = 0;
  for (let index = 0; index < entries.length; index++) {
    const { id, sha256, contents } = entries[index];
    artifactPath('.', id);
    if (!SHA256.test(sha256) || manifest.artifacts[index].id !== id ||
        manifest.artifacts[index].sha256 !== sha256 || seen.has(id) || typeof contents !== 'string') {
      throw new Error('Portable artifact inventory mismatch.');
    }
    seen.add(id);
    const bytes = Buffer.from(contents, 'base64');
    size += bytes.length;
    if (size > LIMIT || bytes.toString('base64') !== contents || hash(bytes) !== sha256) {
      throw new Error('Portable artifact content or digest mismatch.');
    }
    for (const side of ['baseline', 'candidate']) {
      if (manifest[side].id === id && manifest[side].sha256 === sha256) implementations[side] = identities(JSON.parse(bytes));
    }
  }
  if (!implementations.baseline || !implementations.candidate) throw new Error('Missing portable implementation identity.');
  return implementations;
}

/** The deployed proxy the archive is bound to, restated for readers; absent for unbound archives. */
function deploymentClaim(archive) {
  if (!archive.recipe.deployment) return {};
  const { status, evidence } = archive.report.deployment;
  return { deployment: { ...archive.recipe.deployment, status, blockHash: evidence?.blockHash ?? null, chainReads: archive.chain.length } };
}

function packUpgradeProof(project, archive, expectedArchiveDigest, islSource) {
  const checked = inspectUpgradeProof(archive, expectedArchiveDigest);
  let size = 0;
  const artifacts = checked.manifest.artifacts.map(({ id, sha256 }) => {
    const file = artifactPath(project, id);
    if (!fs.lstatSync(path.join(project, 'out')).isDirectory() ||
        !fs.lstatSync(path.dirname(file)).isDirectory() || !fs.lstatSync(file).isFile()) {
      throw new Error('Portable proof input must be a regular artifact file.');
    }
    if (size + fs.statSync(file).size > LIMIT) throw new Error('Portable artifact inventory exceeds size limit.');
    const contents = fs.readFileSync(file);
    size += contents.length;
    if (size > LIMIT) throw new Error('Portable artifact inventory exceeds size limit.');
    return { id, sha256, contents: contents.toString('base64') };
  });
  const body = {
    schema: SCHEMA, archive, artifacts, compilation: checkedInputs(checked, artifacts), isl: specification(islSource),
    replay: { command: 'replay-proof-package', requiresMatchingToolchain: true, scope: 'differential-checker-execution' },
    ...deploymentClaim(checked),
    authorization: { status: 'BLOCKED', obligations: checked.report.integrity.obligations.length,
      proofCertificate: null, reason: 'Independent deployment-scope proof and attester authorization are required.' },
  };
  return { ...body, digest: digest(body), receipts: [] };
}

function inspectProofPackage(packet, expected) {
  if (typeof expected !== 'string' || !SHA256.test(expected)) throw new Error('An independently obtained portable package digest is required.');
  const { digest: recorded, receipts, ...body } = packet;
  if (body.schema !== SCHEMA || recorded !== expected || digest(body) !== expected || !Array.isArray(receipts)) {
    throw new Error('Portable proof package digest or schema mismatch.');
  }
  const archive = inspectUpgradeProof(body.archive, body.archive.digest);
  const compilation = checkedInputs(archive, body.artifacts);
  if (canonical(compilation) !== canonical(body.compilation) ||
      canonical(specification(body.isl.source)) !== canonical(body.isl) ||
      body.authorization.status !== 'BLOCKED' || body.authorization.proofCertificate !== null ||
      body.authorization.obligations !== archive.report.integrity.obligations.length ||
      canonical(deploymentClaim(archive).deployment ?? null) !== canonical(body.deployment ?? null)) {
    throw new Error('Portable proof package claims differ from embedded evidence.');
  }
  return { ...body, receipts };
}

async function replayProofPackage(packet, expected) {
  const body = inspectProofPackage(packet, expected);
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-package-'));
  try {
    for (const { id, contents } of body.artifacts) {
      const file = artifactPath(root, id);
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, Buffer.from(contents, 'base64'), { flag: 'wx' });
    }
    const replay = await replayUpgradeProof(root, body.archive, body.archive.digest);
    return { schema: RECEIPT, packageDigest: expected, replay, authorization: 'BLOCKED' };
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

function verifyReviewerReceipt(receipt, { publicKey, packageDigest, archive }) {
  const { signature, ...statement } = receipt;
  const key = createPublicKey(publicKey);
  const recordedBatches = archive.report.batches?.length ?? 0;
  if (key.asymmetricKeyType !== 'ed25519' || statement.schema !== RECEIPT ||
      !SHA256.test(packageDigest) || statement.packageDigest !== packageDigest ||
      !SHA256.test(archive.digest) || statement.replay?.digest !== archive.digest ||
      statement.replay.status !== 'MATCHED' || statement.replay.scope !== 'differential-checker-execution' ||
      statement.replay.verdict !== archive.report.verdict || statement.replay.recordedBatches !== recordedBatches ||
      statement.replay.replayedBatches !== recordedBatches ||
      statement.replay.openDeploymentObligations !== archive.report.integrity.obligations.length ||
      statement.authorization !== 'BLOCKED' || typeof signature !== 'string') return false;
  const bytes = Buffer.from(signature, 'base64');
  return bytes.length === 64 && bytes.toString('base64') === signature && verify(null, Buffer.from(canonical(statement)), key, bytes);
}

function attachReviewerReceipt(packet, expected, receipt, publicKey) {
  const body = inspectProofPackage(packet, expected);
  if (!verifyReviewerReceipt(receipt, { publicKey, packageDigest: expected, archive: body.archive })) {
    throw new Error('Reviewer receipt signature or evidence binding is invalid.');
  }
  if (body.receipts.some((existing) => canonical(existing) === canonical(receipt))) return packet;
  return { ...packet, receipts: [...body.receipts, receipt] };
}

module.exports = { packUpgradeProof, inspectProofPackage, replayProofPackage, verifyReviewerReceipt, attachReviewerReceipt };
