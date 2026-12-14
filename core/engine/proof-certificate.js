const { createHash } = require('node:crypto');
const { canonical } = require('../canonical-json');
const { assessIntegrity } = require('./integrity');

const SCHEMA = 'guardefi.proof-certificate.v1';
const SHA256 = /^[0-9a-f]{64}$/;
const RUNTIME = /^0x(?:[0-9a-f]{2})+$/;
const HASH = /^0x[0-9a-f]{64}$/;
const ADDRESS = /^0x[0-9a-f]{40}$/;
const hash = (value) => createHash('sha256').update(value).digest('hex');
const digestOf = (body) => hash(canonical(body));

function hasRequiredBindings(subject, verifier, evidence) {
  const environment = subject?.environment;
  return RUNTIME.test(subject?.baseline?.bytecode) &&
    subject.baseline.sha256 === hash(Buffer.from(subject.baseline.bytecode.slice(2), 'hex')) &&
    RUNTIME.test(subject.candidate?.bytecode) &&
    subject.candidate.sha256 === hash(Buffer.from(subject.candidate.bytecode.slice(2), 'hex')) &&
    /^0x(?:[0-9a-f]{2})*$/.test(subject.initCalldata) &&
    typeof subject.isl?.source === 'string' && subject.isl.source.trim().length > 0 &&
    subject.isl.sha256 === hash(subject.isl.source) &&
    /^[1-9][0-9]*$/.test(environment?.chainId) && typeof environment.fork === 'string' && environment.fork.length > 0 &&
    HASH.test(environment.blockHash) && HASH.test(environment.stateRoot) &&
    ADDRESS.test(environment.proxy) && HASH.test(environment.proxyCodehash) &&
    ADDRESS.test(subject.baseline.address) && ADDRESS.test(subject.candidate.address) &&
    typeof verifier?.version === 'string' && verifier.version.length > 0 && SHA256.test(verifier.sourceSha256) &&
    Array.isArray(verifier.tools) && verifier.tools.length > 0 &&
    verifier.tools.every(({ name, version, sha256 }) => name && version && SHA256.test(sha256)) &&
    Array.isArray(evidence) && evidence.length > 0 && evidence.every(({ property, check, inputSha256, outputSha256, result }) =>
      typeof property === 'string' && typeof check === 'string' && check.length > 0 &&
      SHA256.test(inputSha256) && SHA256.test(outputSha256) && result === 'discharged') &&
    new Set(evidence.map(({ check }) => check)).size === evidence.length;
}

function verifiedInventory(integrity, evidence) {
  const assessed = assessIntegrity(integrity.properties, integrity.assumptions);
  const declared = new Set(assessed.properties.map(({ name }) => name));
  return assessed.status === 'complete' && digestOf(assessed) === digestOf(integrity) &&
    assessed.properties.every(({ name }) => evidence.some(({ property }) => property === name)) &&
    evidence.every(({ property }) => declared.has(property));
}

// The producer must supply bindings and discharged checks from the same run.
// The digest is an integrity commitment. Authenticity requires an externally
// trusted digest and semantic verification requires replay by the consumer.
function issueProofCertificate(report) {
  const { integrity, findings, certificateInputs } = report;
  if (integrity.status !== 'complete' || findings.length || !certificateInputs) return null;
  const { subject, verifier, evidence } = certificateInputs;
  if (!hasRequiredBindings(subject, verifier, evidence)) return null;
  if (!verifiedInventory(integrity, evidence)) return null;
  const body = { schema: SCHEMA, subject, verifier, integrity, evidence };
  return { ...body, digest: digestOf(body) };
}

function inspectProofCertificate(certificate, expectedDigest) {
  if (!SHA256.test(expectedDigest || '')) throw new Error('An independently obtained proof certificate digest is required.');
  const { digest, ...body } = certificate;
  if (body.schema !== SCHEMA || digest !== expectedDigest || digestOf(body) !== digest) {
    throw new Error('Proof certificate schema or digest mismatch.');
  }
  if (!hasRequiredBindings(body.subject, body.verifier, body.evidence)) throw new Error('Proof certificate bindings are incomplete.');
  if (!verifiedInventory(body.integrity, body.evidence)) {
    throw new Error('Proof certificate assumption registry or discharge evidence is incomplete.');
  }
  return { digest, integrity: 'valid', semanticReplay: 'required', subject: body.subject, verifier: body.verifier };
}

module.exports = { issueProofCertificate, inspectProofCertificate };
