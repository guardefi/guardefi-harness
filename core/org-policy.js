// Organization-Level Release Policies (guardefi.org-policy.v1).
// Cryptographically binds protocol-wide authorization rules: trusted Ed25519
// verifiers, minimum quorum, maximum evidence age, approved ISL/spec hashes,
// audit continuity policy, dependency requirements, and bounded waiver rules.
const { createHash, createPrivateKey, createPublicKey, sign, verify } = require('node:crypto');
const { canonical } = require('./canonical-json');
const { keccak256 } = require('./keccak');
const { verifyReleaseReceipt, verifyReceiptExecutionBinding } = require('./release-receipt');
const { SCHEMA: SAFE_PREFLIGHT_SCHEMA } = require('./safe-preflight');
const { checkRevocation } = require('./revocation');
const { evaluateAuthoritativeReleaseGate } = require('./verdict-policy');

const SCHEMA = 'guardefi.org-policy.v1';
const SIGNING_DOMAIN = 'GuardeFi.OrgReleasePolicy.v1\0';
const ADDRESS = /^0x[0-9a-f]{40}$/i;
const HEX32 = /^0x[0-9a-f]{64}$/i;

function sha256(str) {
  return createHash('sha256').update(str, 'utf8').digest('hex');
}

function toSpkiBase64(key) {
  if (typeof key === 'string' && !key.includes('BEGIN PUBLIC KEY')) return key.trim();
  const obj = key?.type === 'public' ? key : createPublicKey(key);
  if (obj.asymmetricKeyType !== 'ed25519') throw new Error('Expected an Ed25519 public key.');
  return obj.export({ format: 'der', type: 'spki' }).toString('base64');
}

function createOrgReleasePolicy({
  organization,
  policyId,
  issuedAt = new Date().toISOString(),
  chainId,
  proxy,
  approvedSpecHashes = [],
  trustedVerifiers = [], // [{ id, role, publicKey }]
  minAttesters = 1,
  maxEvidenceAgeSeconds = 86_400,
  requirePinnedAssumptions = true,
  requireFullAuditContinuity = false,
  allowBoundedReviewWaiver = false,
  forbidUnknownInWaiver = true,
  reviewWaiverSigners = [],
  trustedRevokers = [],
  adminPrivateKey,
} = {}) {
  if (typeof organization !== 'string' || !organization.trim()) throw new Error('Policy requires organization name.');
  if (typeof policyId !== 'string' || !policyId.trim()) throw new Error('Policy requires policyId.');
  if (!Number.isFinite(Date.parse(issuedAt))) throw new Error('Policy requires ISO-8601 issuedAt.');
  if (!/^[1-9][0-9]*$/.test(String(chainId || ''))) throw new Error('Policy requires positive integer chainId.');
  if (!ADDRESS.test(proxy || '')) throw new Error('Policy requires a valid proxy address.');
  if (!Array.isArray(approvedSpecHashes) || approvedSpecHashes.some((h) => !HEX32.test(h))) {
    throw new Error('approvedSpecHashes must contain 32-byte 0x hashes.');
  }
  if (!Array.isArray(trustedVerifiers) || trustedVerifiers.length < minAttesters) {
    throw new Error('trustedVerifiers must have at least minAttesters entries.');
  }
  if (!Number.isSafeInteger(minAttesters) || minAttesters < 1) {
    throw new Error('minAttesters must be >= 1.');
  }
  if (!Number.isSafeInteger(maxEvidenceAgeSeconds) || maxEvidenceAgeSeconds < 60 || maxEvidenceAgeSeconds > 30 * 86_400) {
    throw new Error('maxEvidenceAgeSeconds must be between 60 seconds and 30 days.');
  }

  const normalizedVerifiers = trustedVerifiers.map((v) => ({
    id: String(v.id || '').trim(),
    role: String(v.role || 'verifier').trim(),
    publicKey: toSpkiBase64(v.publicKey),
  }));

  const body = {
    schema: SCHEMA,
    organization: organization.trim(),
    policyId: policyId.trim(),
    issuedAt,
    chainId: String(chainId),
    proxy: proxy.toLowerCase(),
    approvedSpecHashes: approvedSpecHashes.map((h) => h.toLowerCase()),
    trustedVerifiers: normalizedVerifiers,
    minAttesters,
    maxEvidenceAgeSeconds,
    requirePinnedAssumptions: Boolean(requirePinnedAssumptions),
    requireFullAuditContinuity: Boolean(requireFullAuditContinuity),
    allowBoundedReviewWaiver: Boolean(allowBoundedReviewWaiver),
    forbidUnknownInWaiver: Boolean(forbidUnknownInWaiver),
    reviewWaiverSigners: reviewWaiverSigners.map(toSpkiBase64),
    trustedRevokers: trustedRevokers.map(toSpkiBase64),
  };

  const canonicalBody = canonical(body);
  const digest = sha256(canonicalBody);
  const policyHash = keccak256(canonicalBody);

  const keyObj = adminPrivateKey?.type === 'private' ? adminPrivateKey : createPrivateKey(adminPrivateKey);
  if (keyObj.asymmetricKeyType !== 'ed25519') throw new Error('Org policy signing requires an Ed25519 private key.');
  const adminPublicKey = createPublicKey(keyObj).export({ format: 'der', type: 'spki' }).toString('base64');
  const sig = sign(null, Buffer.from(SIGNING_DOMAIN + digest, 'utf8'), keyObj).toString('base64');

  const packet = {
    ...body,
    integrity: { algorithm: 'SHA-256', canonicalization: 'sorted-json-v1', digest, policyHash },
    signature: { algorithm: 'Ed25519', publicKey: adminPublicKey, value: sig },
  };
  verifyOrgReleasePolicy(packet);
  return packet;
}

function verifyOrgReleasePolicy(packet, { expectedPolicyHash, trustedAdminPublicKey } = {}) {
  if (!packet || packet.schema !== SCHEMA) throw new Error('Invalid org release policy schema.');
  const { integrity, signature, ...body } = packet;
  const canonicalBody = canonical(body);
  const digest = sha256(canonicalBody);
  const policyHash = keccak256(canonicalBody);
  if (integrity?.digest !== digest || integrity?.policyHash !== policyHash) {
    throw new Error('Organization release policy checksum or policyHash mismatch.');
  }
  if (expectedPolicyHash && policyHash !== expectedPolicyHash.toLowerCase()) {
    throw new Error('Organization release policy does not match expectedPolicyHash.');
  }
  const pubKey = createPublicKey({ key: Buffer.from(signature.publicKey, 'base64'), format: 'der', type: 'spki' });
  const sigBytes = Buffer.from(signature.value, 'base64');
  if (sigBytes.length !== 64 || !verify(null, Buffer.from(SIGNING_DOMAIN + digest, 'utf8'), pubKey, sigBytes)) {
    throw new Error('Organization release policy Ed25519 signature invalid.');
  }
  if (trustedAdminPublicKey && toSpkiBase64(trustedAdminPublicKey) !== signature.publicKey) {
    throw new Error('Organization release policy signer does not match trustedAdminPublicKey.');
  }
  return { valid: true, digest, policyHash, policyId: body.policyId, organization: body.organization };
}

/**
 * Evaluate a Release Receipt + live operational context against an Organization Release Policy.
 * Separates cryptographic integrity from semantic completeness and policy authorization.
 */
function evaluateOrgPolicy({
  policy,
  trustedAdminPublicKey = null,
  receipt,
  transaction = null,
  revocationList = null,
  assumptionReport = null,
  auditContinuity = null,
  safePreflight = null,
  now = new Date().toISOString(),
} = {}) {
  const verifiedPolicy = verifyOrgReleasePolicy(policy, { trustedAdminPublicKey });
  const verifiedReceipt = verifyReleaseReceipt(receipt, { skipExpirationCheck: true });

  const refMs = typeof now === 'number' ? now : Date.parse(String(now));
  const issuedMs = Date.parse(receipt.issuedAt);
  const ageSeconds = (refMs - issuedMs) / 1000;
  const expiredByPolicy = ageSeconds > policy.maxEvidenceAgeSeconds;
  const expiredByReceipt = Boolean(receipt.policy?.expiresAt && refMs > Date.parse(receipt.policy.expiresAt));
  const expired = expiredByPolicy || expiredByReceipt;

  const rev = checkRevocation(revocationList, receipt, {
    trustedRevokerKeys: policy.trustedRevokers.length ? policy.trustedRevokers : null,
  });

  const envelopeMismatchReasons = [];
  if (receipt.subject.chainId !== policy.chainId) {
    envelopeMismatchReasons.push(`chainId ${receipt.subject.chainId} != policy chainId ${policy.chainId}`);
  }
  if (receipt.subject.proxy !== policy.proxy) {
    envelopeMismatchReasons.push(`proxy ${receipt.subject.proxy} != policy proxy ${policy.proxy}`);
  }
  if (policy.approvedSpecHashes.length > 0 && !policy.approvedSpecHashes.includes(receipt.intent.specHash)) {
    envelopeMismatchReasons.push(`specHash ${receipt.intent.specHash} is not in organization approvedSpecHashes`);
  }
  if (receipt.policy?.policyHash && receipt.policy.policyHash !== verifiedPolicy.policyHash) {
    envelopeMismatchReasons.push(`receipt policyHash ${receipt.policy.policyHash} != org policyHash ${verifiedPolicy.policyHash}`);
  }
  if (transaction) {
    const bind = verifyReceiptExecutionBinding(receipt, transaction);
    if (!bind.valid) envelopeMismatchReasons.push(...bind.mismatches);
  }
  if (safePreflight) {
    const { integrity, ...body } = safePreflight;
    if (body.schema !== SAFE_PREFLIGHT_SCHEMA || integrity?.digest !== sha256(canonical(body)) || body.chainId !== policy.chainId) {
      envelopeMismatchReasons.push('Safe preflight needs a current, integrity-checked report on the policy chain.');
    }
    if (body.status !== 'SAFE_PREFLIGHT_PASSED' || !Array.isArray(body.enabledModules)) {
      envelopeMismatchReasons.push(`Safe preflight did not establish a complete approved inventory (${body.status || 'unknown'}).`);
      for (const reason of [...(body.violations || []), ...(body.warnings || [])]) envelopeMismatchReasons.push(`Safe preflight: ${reason}`);
    }
  }

  // Count distinct trusted verifier attestations (excluding any revoked signer keys)
  const trustedSet = new Set(policy.trustedVerifiers.map((v) => v.publicKey));
  const waiverSet = new Set(policy.reviewWaiverSigners);
  const distinctTrustedSigners = new Set();
  let hasValidReviewWaiver = false;
  for (const att of verifiedReceipt.attestations) {
    if (trustedSet.has(att.publicKey)) distinctTrustedSigners.add(att.publicKey);
    if (att.role === 'release-waiver' && waiverSet.has(att.publicKey)) hasValidReviewWaiver = true;
  }

  const assumptionStatus = assumptionReport
    ? assumptionReport.assumptionStatus || assumptionReport.overallStatus
    : receipt.stateAssumptions ? 'UNPINNED' : 'UNPINNED';

  const gate = evaluateAuthoritativeReleaseGate({
    epistemicSummary: verifiedReceipt.epistemicSummary,
    expired,
    revoked: rev.revoked,
    revocationReason: rev.reason,
    envelopeMismatchReasons,
    assumptionStatus: assumptionStatus === 'ASSUMPTIONS_HOLD' ? 'ASSUMPTIONS_HOLD'
      : assumptionStatus === 'ASSUMPTION_INVALIDATED' ? 'ASSUMPTION_INVALIDATED'
        : 'INCOMPLETE_OBSERVATION',
    auditContinuityStatus: auditContinuity?.overallStatus || null,
    orgPolicy: policy,
    validAttesterCount: distinctTrustedSigners.size,
    hasValidReviewWaiver,
  });

  return {
    schema: 'guardefi.org-policy-evaluation.v1',
    policyId: policy.policyId,
    policyHash: verifiedPolicy.policyHash,
    receiptDigest: verifiedReceipt.digest,
    packetIntegrityValid: true,
    claimsComplete: verifiedReceipt.epistemicSummary.unknown === 0 &&
      verifiedReceipt.epistemicSummary.boundedMandatory === 0 &&
      verifiedReceipt.epistemicSummary.openObligations === 0,
    validTrustedAttesters: distinctTrustedSigners.size,
    requiredAttesters: policy.minAttesters,
    hasValidReviewWaiver,
    expired,
    revoked: rev.revoked,
    ...gate,
  };
}

module.exports = {
  SCHEMA,
  createOrgReleasePolicy,
  verifyOrgReleasePolicy,
  evaluateOrgPolicy,
};
