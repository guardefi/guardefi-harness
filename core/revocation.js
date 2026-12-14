// Evidence Revocation Lists (guardefi.revocation-list.v1).
// Supports emergency offline & CI revocation by receiptDigest, onChainCommitment,
// candidateCodehash, or compromised Ed25519 signerPublicKey.
const { createHash, createPrivateKey, createPublicKey, sign, verify } = require('node:crypto');
const { canonical } = require('./canonical-json');

const SCHEMA = 'guardefi.revocation-list.v1';
const SIGNING_DOMAIN = 'GuardeFi.RevocationList.v1\0';
const TARGET_TYPES = new Set(['receiptDigest', 'onChainCommitment', 'candidateCodehash', 'signerPublicKey']);

function sha256(str) {
  return createHash('sha256').update(str, 'utf8').digest('hex');
}

function createRevocationList({
  id,
  issuedAt = new Date().toISOString(),
  revoker,
  privateKey,
  entries = [],
} = {}) {
  if (typeof id !== 'string' || !id.trim()) throw new Error('Revocation list requires an id.');
  if (!Number.isFinite(Date.parse(issuedAt))) throw new Error('Revocation list requires ISO-8601 issuedAt.');
  if (typeof revoker !== 'string' || !revoker.trim()) throw new Error('Revocation list requires a revoker identifier.');
  if (!Array.isArray(entries)) throw new Error('Revocation entries must be an array.');

  const normalizedEntries = entries.map((e, i) => {
    if (!e || !TARGET_TYPES.has(e.targetType) || typeof e.targetValue !== 'string' || !e.targetValue.trim()) {
      throw new Error(`Invalid revocation entry at index ${i}.`);
    }
    const revokedAt = e.revokedAt || issuedAt;
    if (!Number.isFinite(Date.parse(revokedAt))) throw new Error(`Invalid revokedAt at index ${i}.`);
    return {
      targetType: e.targetType,
      targetValue: e.targetType === 'signerPublicKey' ? e.targetValue.trim() : e.targetValue.trim().toLowerCase(),
      reason: String(e.reason || 'Revoked by security authority').trim(),
      revokedAt,
    };
  });

  const body = {
    schema: SCHEMA,
    id: id.trim(),
    issuedAt,
    revoker: revoker.trim(),
    entries: normalizedEntries,
  };
  const digest = sha256(canonical(body));

  const keyObj = privateKey?.type === 'private' ? privateKey : createPrivateKey(privateKey);
  if (keyObj.asymmetricKeyType !== 'ed25519') throw new Error('Revocation list signing requires an Ed25519 private key.');
  const publicKey = createPublicKey(keyObj).export({ format: 'der', type: 'spki' }).toString('base64');
  const signature = sign(null, Buffer.from(SIGNING_DOMAIN + digest, 'utf8'), keyObj).toString('base64');

  const packet = {
    ...body,
    integrity: { algorithm: 'SHA-256', canonicalization: 'sorted-json-v1', digest },
    signature: { algorithm: 'Ed25519', publicKey, value: signature },
  };
  verifyRevocationList(packet);
  return packet;
}

function verifyRevocationList(packet, { trustedRevokerKeys = null } = {}) {
  if (!packet || packet.schema !== SCHEMA) throw new Error('Invalid revocation list schema.');
  const { integrity, signature, ...body } = packet;
  const computed = sha256(canonical(body));
  if (integrity?.algorithm !== 'SHA-256' || integrity.canonicalization !== 'sorted-json-v1' || integrity.digest !== computed) {
    throw new Error('Revocation list checksum mismatch.');
  }
  if (!signature || signature.algorithm !== 'Ed25519' || typeof signature.publicKey !== 'string' || typeof signature.value !== 'string') {
    throw new Error('Invalid revocation list signature metadata.');
  }
  const pubKey = createPublicKey({ key: Buffer.from(signature.publicKey, 'base64'), format: 'der', type: 'spki' });
  if (pubKey.asymmetricKeyType !== 'ed25519') throw new Error('Revocation list key is not Ed25519.');
  const sigBytes = Buffer.from(signature.value, 'base64');
  if (sigBytes.length !== 64 || !verify(null, Buffer.from(SIGNING_DOMAIN + computed, 'utf8'), pubKey, sigBytes)) {
    throw new Error('Revocation list Ed25519 signature verification failed.');
  }
  if (Array.isArray(trustedRevokerKeys) && trustedRevokerKeys.length > 0) {
    const trustedDers = trustedRevokerKeys.map((k) => {
      if (typeof k === 'string' && !k.includes('BEGIN PUBLIC KEY')) return k.trim();
      const obj = k?.type === 'public' ? k : createPublicKey(k);
      return obj.export({ format: 'der', type: 'spki' }).toString('base64');
    });
    if (!trustedDers.includes(signature.publicKey)) {
      throw new Error('Revocation list signer is not in the trusted revoker set.');
    }
  }
  return { valid: true, digest: computed, revoker: body.revoker, publicKey: signature.publicKey, count: body.entries.length };
}

function checkRevocation(revocationList, receipt, { trustedRevokerKeys = null } = {}) {
  if (!revocationList) return { revoked: false, matches: [] };
  verifyRevocationList(revocationList, { trustedRevokerKeys });

  const digest = receipt?.integrity?.digest?.toLowerCase();
  const commitment = receipt?.integrity?.onChainCommitment?.toLowerCase();
  const candHash = receipt?.subject?.candidate?.bytecodeHash?.toLowerCase();
  const signerKeys = new Set((receipt?.attestations || []).map((a) => a.publicKey));

  const matches = [];
  for (const entry of revocationList.entries) {
    if (entry.targetType === 'receiptDigest' && digest && entry.targetValue === digest) matches.push(entry);
    else if (entry.targetType === 'onChainCommitment' && commitment && entry.targetValue === commitment) matches.push(entry);
    else if (entry.targetType === 'candidateCodehash' && candHash && entry.targetValue === candHash) matches.push(entry);
    else if (entry.targetType === 'signerPublicKey' && signerKeys.has(entry.targetValue)) matches.push(entry);
  }
  return {
    revoked: matches.length > 0,
    reason: matches[0]?.reason || null,
    matches,
  };
}

module.exports = {
  SCHEMA,
  createRevocationList,
  verifyRevocationList,
  checkRevocation,
};
