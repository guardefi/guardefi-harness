const { createHash } = require('node:crypto');
const { canonical } = require('./canonical-json');

const SCHEMA = 'guardefi.release-evidence.v1';
const ALGORITHM = 'SHA-256';
const CANONICALIZATION = 'sorted-json-v1';
const BYTECODE_HASH = /^0x[0-9a-f]{64}$/i;
const DIGEST = /^[0-9a-f]{64}$/;

function digestOf(body) {
  return createHash('sha256').update(canonical(body), 'utf8').digest('hex');
}

function summarizeEngine(report) {
  if (!report) return null;
  const findingCounts = new Map();
  for (const { rule } of report.findings) findingCounts.set(rule, (findingCounts.get(rule) || 0) + 1);
  return {
    id: report.engine,
    checks: report.properties.map(({ name, status, mandatory, checks, bounded, unverified }) =>
      ({ name, status, mandatory, checks, bounded, unverified })),
    coverage: report.coverage,
    findings: Array.from(findingCounts, ([rule, count]) => ({ rule, count })),
    acceptedCount: report.accepted.length,
    unusedExceptionCount: report.unusedExceptions.length,
    ...(report.batches ? { checkerBatches: report.batches } : {}),
    limits: {
      boundedCount: report.notes.bounded.length,
      unsupportedCount: report.notes.unsupported.length,
      liveStateRecognized: report.notes.liveStateRecognized,
    },
  };
}

function createEvidence(entry, proof, version, proposal) {
  const body = JSON.parse(JSON.stringify({
    schema: SCHEMA,
    run: {
      id: entry.id,
      project: entry.project,
      completedAt: entry.at,
      appVersion: version,
      candidate: { name: proof.contract, bytecodeHash: proof.codehash },
      baseline: proof.baseline ? { name: proof.baseline, bytecodeHash: proof.baselineCodehash } : null,
      specHash: proof.specHash,
      verdict: proof.verdict,
      checks: proof.properties.map(({ name, proven, status }) => ({ name, status: status || (proven ? 'proven' : 'failed') })),
      blockingReasonCount: proof.reasons.length,
      engine: summarizeEngine(proof.engineReport),
      ...(proof.integrity ? { proofIntegrity: proof.integrity } : {}),
      ...(proof.certificate ? { proofCertificate: proof.certificate } : {}),
      ...(proposal ? { proposal } : {}),
    },
  }));
  const packet = { ...body, integrity: { algorithm: ALGORITHM, canonicalization: CANONICALIZATION, digest: digestOf(body) } };
  verifyEvidence(packet);
  return packet;
}

function validContract(contract) {
  return typeof contract?.name === 'string' && typeof contract.bytecodeHash === 'string' && BYTECODE_HASH.test(contract.bytecodeHash);
}

function verifyEvidence(packet, expectedDigest) {
  if (!packet || Array.isArray(packet) || typeof packet !== 'object') throw new Error('Invalid release evidence packet.');
  const { integrity, ...body } = packet;
  const { run } = body;
  if (body.schema !== SCHEMA || typeof run?.id !== 'string' || typeof run.project !== 'string' ||
      typeof run.completedAt !== 'string' || !Number.isFinite(Date.parse(run.completedAt)) ||
      !['SHIP', 'NO_SHIP', 'UNVERIFIED'].includes(run.verdict) || !Array.isArray(run.checks) ||
      typeof run.specHash !== 'string' || !BYTECODE_HASH.test(run.specHash) ||
      !validContract(run.candidate) || (run.baseline !== null && !validContract(run.baseline))) {
    throw new Error('Invalid or unsupported release evidence schema.');
  }
  if (integrity?.algorithm !== ALGORITHM || integrity.canonicalization !== CANONICALIZATION ||
      typeof integrity.digest !== 'string' || !DIGEST.test(integrity.digest)) {
    throw new Error('Invalid release evidence integrity fields.');
  }
  const digest = digestOf(body);
  if (digest !== integrity.digest) throw new Error('Release evidence checksum mismatch.');
  if (expectedDigest !== undefined && digest !== expectedDigest) throw new Error('Release evidence does not match the expected checksum.');
  return digest;
}

function authorizationCommitment(evidence) {
  const checksum = verifyEvidence(evidence);
  return '0x' + createHash('sha256').update('Guardefi.ProtocolFirewall.v1\0' + checksum, 'utf8').digest('hex');
}

function hasBoundEvidence(certificate) {
  try {
    if (authorizationCommitment(certificate.evidence) !== certificate.policyHash) return false;
    const { run } = certificate.evidence;
    const proposal = run.proposal;
    return run.verdict === 'SHIP' && run.blockingReasonCount === 0 && run.checks.length > 0 &&
      run.checks.every(({ status }) => status === 'proven') &&
      proposal.chainId === certificate.chainId && proposal.proxy === certificate.proxy &&
      proposal.nonce === certificate.nonce && proposal.initCall === certificate.initCall &&
      run.specHash === certificate.specHash && proposal.specHash === certificate.specHash &&
      run.candidate.bytecodeHash === certificate.codehash && proposal.candidate.bytecodeHash === certificate.codehash &&
      run.baseline?.bytecodeHash === certificate.baselineCodehash &&
      proposal.baseline.bytecodeHash === certificate.baselineCodehash;
  } catch {
    return false;
  }
}

module.exports = { createEvidence, verifyEvidence, authorizationCommitment, hasBoundEvidence, digestOf };
