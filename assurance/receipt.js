// Security receipts: portable, independently checkable evidence for one reviewed release or transaction.
// Integrity is SHA-256 over sorted JSON. Authenticity needs an Ed25519 signature from a key the
// verifier already trusts; a key carried inside the receipt alone proves nothing.
const { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } = require('node:crypto');
const { canonical } = require('../core/canonical-json');

const SCHEMA = 'guardefi.security-receipt.v1';
const DOMAIN = 'GuardeFi.SecurityReceipt.v1\0';
const DIGEST = /^[0-9a-f]{64}$/;
const HASH = /^0x[0-9a-f]{64}$/;
const SCOPE = 'This receipt records the checks listed in it, for the exact artifacts, transaction and policy it names. ' +
  'It does not state that the protocol, or anything outside that scope, is secure.';

const digestOf = (body) => createHash('sha256').update(canonical(body), 'utf8').digest('hex');
const keyId = (spkiB64) => createHash('sha256').update(Buffer.from(spkiB64, 'base64')).digest('hex').slice(0, 16);

function generateSigningKey() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
  return { privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }), publicKey: spki, keyId: keyId(spki) };
}

function signatureOver(digest, privateKeyPem) {
  const key = createPrivateKey(privateKeyPem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('Receipt signing keys must be Ed25519.');
  const publicKey = createPublicKey(key).export({ format: 'der', type: 'spki' }).toString('base64');
  return { algorithm: 'Ed25519', keyId: keyId(publicKey), publicKey,
    value: sign(null, Buffer.from(DOMAIN + digest), key).toString('base64') };
}

function validSubject(kind, subject) {
  if (!subject || typeof subject !== 'object') return false;
  if (kind === 'release') {
    return Array.isArray(subject.contracts) && subject.contracts.length > 0 &&
      subject.contracts.every((c) => c && typeof c.name === 'string' && typeof c.role === 'string' && HASH.test(c.bytecodeHash));
  }
  if (kind === 'transaction') {
    return /^\d+$/.test(subject.chainId) && HASH.test(subject.transactionHash) && subject.transaction && typeof subject.transaction === 'object' &&
      (subject.block === null || (/^\d+$/.test(subject.block?.number) && HASH.test(subject.block.hash)));
  }
  return false;
}

/**
 * kind: 'release' | 'transaction'. decision: output of release-policy.decide().
 * subject (release): { chainId?, contracts: [{ name, role, bytecodeHash, address? }], specHash?, sourceDigest? }
 * subject (transaction): { chainId, transactionHash, transaction, block: { number, hash } | null, ... }
 */
function createReceipt({ kind, subject, decision, policy, engineGate = null, engines = {}, witnesses = [], unresolved = [], validDays = 30, invalidatedBy = [] },
  { privateKeyPem = null } = {}, now = new Date()) {
  if (!validSubject(kind, subject)) throw new Error(`Receipt subject is not a valid ${kind} subject.`);
  if (!['SHIP', 'REVIEW', 'NO_SHIP'].includes(decision?.verdict)) throw new Error('Receipt needs a release decision.');
  if (require('./release-policy').policyDigest(policy) !== decision.policy.digest) throw new Error('Receipt policy does not match the decision.');
  if (!Number.isInteger(validDays) || validDays < 1 || validDays > 365) throw new Error('validDays must be 1 to 365.');
  const body = JSON.parse(JSON.stringify({
    schema: SCHEMA, kind, issuedAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + validDays * 86_400_000).toISOString(),
    // verdict = stricter of this policy's verdict and the frozen engine's own release gate (when supplied).
    subject, verdict: require('./release-policy').stricter(decision.verdict, engineGate?.decision ?? 'SHIP'),
    policyVerdict: decision.verdict, engineGate, policy: { ...decision.policy, document: policy },
    blocking: decision.blocking, review: decision.review,
    authorized: require('./release-policy').stricter(decision.verdict, engineGate?.decision ?? 'SHIP') === 'SHIP',
    guarantees: decision.guarantees.map(({ id, statement, mandatory, accepts, status, assurance, reason, evidence }) =>
      ({ id, statement, mandatory, accepts, status, assurance, reason, evidence: evidence.map(({ source, status: s, assurance: a, detail }) => ({ source, status: s, assurance: a, detail: detail ?? null })) })),
    unclaimedEvidence: decision.unclaimedEvidence,
    engines, witnesses, unresolved,
    invalidatedBy: [
      'Any byte of the named artifacts, transaction or policy changes.',
      'The expiry time passes.',
      ...(kind === 'transaction' ? ['The chain state the simulation used is no longer canonical, or the transaction nonce is consumed.'] : ['The deployed bytecode at a named address differs from the reviewed hash.']),
      ...invalidatedBy,
    ],
    scope: SCOPE,
  }));
  const digest = digestOf(body);
  const receipt = { ...body, integrity: { algorithm: 'SHA-256', canonicalization: 'sorted-json-v1', digest } };
  if (privateKeyPem) receipt.signature = signatureOver(digest, privateKeyPem);
  return receipt;
}

/**
 * Checks integrity, signature against trusted keys, expiry and optional artifact rebinding.
 * Returns { status: VALID | UNSIGNED | UNTRUSTED | EXPIRED | INVALID, problems, digest, ... } and never throws on bad input.
 */
function verifyReceipt(receipt, { trustedKeys = [], expectedDigest, now = new Date(), bytecodeHashes, transactionHash } = {}) {
  const problems = [];
  const out = (status, extra = {}) => ({ status, problems, ...extra });
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) return out('INVALID', { problems: ['Not a receipt.'] });
  const { integrity, signature, ...body } = receipt;
  if (body.schema !== SCHEMA || !validSubject(body.kind, body.subject)) return out('INVALID', { problems: ['Unsupported receipt schema or subject.'] });
  if (integrity?.algorithm !== 'SHA-256' || integrity.canonicalization !== 'sorted-json-v1' || !DIGEST.test(integrity.digest || '')) {
    return out('INVALID', { problems: ['Missing or unsupported integrity block.'] });
  }
  const digest = digestOf(body);
  if (digest !== integrity.digest) return out('INVALID', { digest, problems: ['Content does not match its checksum: the receipt was modified.'] });
  if (expectedDigest && expectedDigest !== digest) problems.push('Checksum differs from the expected checksum.');

  let signatureStatus = 'absent';
  if (signature) {
    let ok = false;
    try {
      ok = signature.algorithm === 'Ed25519' && keyId(signature.publicKey) === signature.keyId &&
        verify(null, Buffer.from(DOMAIN + digest), createPublicKey({ key: Buffer.from(signature.publicKey, 'base64'), format: 'der', type: 'spki' }),
          Buffer.from(signature.value, 'base64'));
    } catch { ok = false; }
    if (!ok) { signatureStatus = 'invalid'; problems.push('Signature does not verify.'); }
    else signatureStatus = trustedKeys.includes(signature.publicKey) || trustedKeys.includes(signature.keyId) ? 'trusted' : 'untrusted';
  }

  if (bytecodeHashes) {
    for (const [role, hash] of Object.entries(bytecodeHashes)) {
      const named = body.subject.contracts?.find((c) => c.role === role || c.name === role);
      if (!named) problems.push(`Receipt names no contract "${role}".`);
      else if (named.bytecodeHash !== hash.toLowerCase()) problems.push(`Bytecode for ${role} is ${hash.toLowerCase()}, receipt reviewed ${named.bytecodeHash}.`);
    }
  }
  if (transactionHash && transactionHash.toLowerCase() !== body.subject.transactionHash) {
    problems.push(`Transaction hash is ${transactionHash.toLowerCase()}, receipt reviewed ${body.subject.transactionHash}: the transaction changed after review.`);
  }
  // Reproduce the verdict from the embedded policy and evidence instead of trusting the stated one.
  try {
    const { decide, policyDigest, TRANSACTION_POLICY, LEGACY_TRANSACTION_POLICY } = require('./release-policy');
    const { format, verifyManifest } = require('./source-binding');
    if (body.subject.source?.format === format && !verifyManifest(body.subject.source)) problems.push('Source manifest does not reproduce its digest.');
    // A shared source is printed under each referencing guarantee. Keep the
    // complete series of observations from one guarantee per source.
    const observed = new Map();
    for (const guarantee of body.guarantees) {
      for (const source of new Set(guarantee.evidence.map(e => e.source))) {
        if (!observed.has(source)) observed.set(source, guarantee.evidence.filter(e => e.source === source));
      }
    }
    const evidence = [...Array.from(observed.values()).flat(), ...(body.unclaimedEvidence || [])];
    const again = decide(body.policy.document, evidence);
    if (again.policy.digest !== body.policy.digest) problems.push('Embedded policy does not match its digest.');
    if (canonical(again.guarantees) !== canonical(body.guarantees) || canonical(again.blocking) !== canonical(body.blocking) ||
        canonical(again.review) !== canonical(body.review)) problems.push('Reported guarantees or obligations differ from recomputed policy results.');
    const { stricter } = require('./release-policy');
    if (body.kind === 'transaction') require('./transaction-intent').assertRecordedFeeDecoder(receipt);
    if (body.kind === 'transaction' && body.engineGate?.policyDigest) {
      const mandatoryPolicy = body.engineGate.policyDigest === policyDigest(LEGACY_TRANSACTION_POLICY)
        ? LEGACY_TRANSACTION_POLICY : TRANSACTION_POLICY;
      const mandatory = decide(mandatoryPolicy, evidence);
      const intent = body.engineGate.intentGate;
      const expected = intent ? stricter(mandatory.verdict, intent.decision) : mandatory.verdict;
      if ((intent?.digest ?? null) !== (body.subject.intentApprovalDigest ?? null)) problems.push('Signed intent and transaction receipt differ.');
      if (body.engineGate.policyDigest !== mandatory.policy.digest || body.engineGate.decision !== expected ||
          canonical(body.engineGate.blocking) !== canonical(mandatory.blocking)) problems.push('Mandatory transaction policy does not reproduce.');
    }
    if (body.kind === 'release' && body.subject.evidenceDigest) {
      const packets = body.witnesses.filter(w => w?.evidencePacket).map(w => w.evidencePacket);
      if (packets.length !== 1) throw new Error('Expected one bound engine evidence packet.');
      const packet = packets[0];
      require('../core/evidence').verifyEvidence(packet, body.subject.evidenceDigest);
      const engine = require('../core/release-receipt').receiptFromEvidence(packet);
      const proofVerdict = packet.run.verdict === 'UNVERIFIED' ? 'REVIEW' : packet.run.verdict;
      const floor = stricter(proofVerdict, engine.decision);
      if (stricter(floor, body.engineGate.decision) !== body.engineGate.decision ||
          engine.integrity.digest !== body.engineGate.receiptDigest || packet.run.verdict !== body.engineGate.engineVerdict ||
          canonical(engine.epistemicSummary) !== canonical(body.engineGate.epistemicSummary)) problems.push('Bound engine evidence differs from engine gate.');
      if (packet.run.specHash !== body.subject.specHash) problems.push('Evidence uses a different specification.');
      for (const role of ['baseline', 'candidate']) {
        const contracts = body.subject.contracts.filter(c => c.role === role);
        const named = packet.run[role];
        if (contracts.length !== (named ? 1 : 0) || (named && (contracts[0]?.name !== named.name ||
            contracts[0]?.bytecodeHash !== named.bytecodeHash))) problems.push('Evidence differs for ' + role);
      }
    }
    if (again.verdict !== body.policyVerdict) problems.push(`Recomputed verdict is ${again.verdict}, receipt states ${body.policyVerdict}.`);
    if (stricter(again.verdict, body.engineGate?.decision ?? 'SHIP') !== body.verdict) problems.push(`Combined verdict should be ${stricter(again.verdict, body.engineGate?.decision ?? 'SHIP')}, receipt states ${body.verdict}.`);
    if (body.authorized !== (body.verdict === 'SHIP')) problems.push('Authorization flag contradicts the verdict.');
  } catch (error) { problems.push(`Verdict could not be reproduced: ${error.message}`); }
  const issued = Date.parse(body.issuedAt);
  const expiry = Date.parse(body.expiresAt);
  if (!Number.isFinite(issued) || !Number.isFinite(expiry) || expiry <= issued || issued > now.getTime()) {
    problems.push('Receipt validity period is malformed or has not started.');
  }
  if (body.kind === 'transaction') {
    try {
      const ms = require('./multisig');
      const tx = { ...body.subject.transaction };
      if (tx.from === null) delete tx.from;
      const normalized = ms.normalize(tx);
      if (canonical(normalized) !== canonical(body.subject.transaction) || normalized.chainId !== body.subject.chainId ||
          ms.transactionHash(normalized) !== body.subject.transactionHash) problems.push('Transaction fields do not match the signed transaction hash.');
    } catch { problems.push('Invalid transaction fields.'); }
  }
  const expired = now.getTime() >= expiry;
  const status = problems.length || signatureStatus === 'invalid' ? 'INVALID'
    : expired ? 'EXPIRED' : signatureStatus === 'trusted' ? 'VALID' : signatureStatus === 'untrusted' ? 'UNTRUSTED' : 'UNSIGNED';
  return { status, problems, digest, verdict: body.verdict, kind: body.kind, signature: signatureStatus,
    keyId: signature?.keyId ?? null, expiresAt: body.expiresAt, policy: body.policy };
}

const WAIVER_SCHEMA = 'guardefi.review-waiver.v1';

function mandatoryEvidenceIncomplete(receipt) {
  const { POLICY_SCHEMA, TRANSACTION_POLICY, policyDigest } = require('./release-policy');
  return receipt.guarantees?.some(g => g.mandatory && g.status !== 'pass') ||
    (receipt.kind === 'transaction' && receipt.engineGate?.decision === 'REVIEW' &&
      (receipt.policy?.document?.schema === POLICY_SCHEMA ||
        receipt.engineGate?.policyDigest === policyDigest(TRANSACTION_POLICY)));
}

/** A signed human decision to authorize a REVIEW receipt. Never applies to NO_SHIP. */
function createWaiver(receipt, { reason, privateKeyPem, validDays = 7 }, now = new Date()) {
  if (receipt?.verdict !== 'REVIEW') throw new Error('Only a REVIEW receipt can be waived; NO_SHIP is never waivable.');
  if (mandatoryEvidenceIncomplete(receipt)) throw new Error('Mandatory evidence must be resolved before issuing a waiver.');
  if (typeof reason !== 'string' || reason.trim().length < 10) throw new Error('A waiver needs a written reason (at least 10 characters).');
  const body = { schema: WAIVER_SCHEMA, receiptDigest: receipt.integrity.digest, review: receipt.review, reason: reason.trim(),
    issuedAt: now.toISOString(), expiresAt: new Date(now.getTime() + validDays * 86_400_000).toISOString() };
  const digest = digestOf(body);
  return { ...body, integrity: { algorithm: 'SHA-256', canonicalization: 'sorted-json-v1', digest }, signature: signatureOver(digest, privateKeyPem) };
}

/**
 * True when the waiver is intact, signed by a trusted key that is NOT the key that signed the receipt
 * (dual control), covers exactly this receipt, and has not expired.
 */
function verifyWaiver(waiver, receipt, { trustedKeys = [], now = new Date() } = {}) {
  const problems = [];
  try {
    const { integrity, signature, ...body } = waiver;
    if (body.schema !== WAIVER_SCHEMA) problems.push('Not a review waiver.');
    if (digestOf(body) !== integrity?.digest) problems.push('Waiver was modified.');
    if (body.receiptDigest !== receipt.integrity?.digest) problems.push('Waiver covers a different receipt.');
    if (receipt.verdict !== 'REVIEW') problems.push(`Receipt verdict is ${receipt.verdict}; only REVIEW can be waived.`);
    if (mandatoryEvidenceIncomplete(receipt)) problems.push('Mandatory evidence must be resolved before accepting a waiver.');
    const issued = Date.parse(body.issuedAt);
    const expires = Date.parse(body.expiresAt);
    if (!Number.isFinite(issued) || !Number.isFinite(expires) || expires <= issued || issued > now.getTime()) problems.push('Invalid waiver validity period.');
    if (now.getTime() >= expires) problems.push('Waiver expired.');
    const ok = signature?.algorithm === 'Ed25519' && keyId(signature.publicKey) === signature.keyId &&
      verify(null, Buffer.from(DOMAIN + integrity.digest), createPublicKey({ key: Buffer.from(signature.publicKey, 'base64'), format: 'der', type: 'spki' }), Buffer.from(signature.value, 'base64'));
    if (!ok) problems.push('Waiver signature does not verify.');
    else if (!trustedKeys.includes(signature.publicKey) && !trustedKeys.includes(signature.keyId)) problems.push('Waiver signer is not trusted.');
    if (verifyReceipt(receipt, { trustedKeys, now }).status !== 'VALID') problems.push('Dual control requires a current receipt signed by a trusted issuer.');
    if (receipt.signature && signature?.keyId === receipt.signature.keyId) problems.push('Waiver must be signed by a different key than the receipt (dual control).');
  } catch (error) { problems.push(`Invalid waiver: ${error.message}`); }
  return { valid: problems.length === 0, problems };
}

module.exports = { SCHEMA, createReceipt, verifyReceipt, generateSigningKey, digestOf, createWaiver, verifyWaiver };
