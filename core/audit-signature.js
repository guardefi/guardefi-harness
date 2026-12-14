'use strict';

const { createHash, createPublicKey, verify } = require('node:crypto');
const { canonical } = require('./canonical-json');

const DOMAIN = 'guardefi.cloud.team-audit.v1';

function auditPublicKey(encoded) {
  const bytes = Buffer.from(encoded, 'base64');
  if (bytes.length !== 32 || bytes.toString('base64') !== encoded) {
    throw new Error('Expected a base64-encoded 32-byte Ed25519 audit public key.');
  }
  const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: bytes.toString('base64url') }, format: 'jwk' });
  return { key, id: createHash('sha256').update(bytes).digest('hex') };
}

function trustedAuditKeys(env = process.env) {
  const value = env.GUARDEFI_AUDIT_TRUSTED_KEYS;
  if (value === undefined) return [];
  const entries = value.split(',');
  if (entries.length > 16) throw new Error('Configure up to 16 trusted audit keys.');
  return entries.map(entry => auditPublicKey(entry.trim()));
}

function signingBytes(team, { seq, digest }, keyId) {
  return Buffer.from(canonical({ domain: DOMAIN, team, seq, digest, keyId }));
}

function verifyCheckpointSignature(team, checkpoint, keys) {
  const signature = checkpoint.signature;
  if (!Object.hasOwn(checkpoint, 'signature')) {
    if (keys.length) throw new Error('An audit signature is required by the configured trust policy.');
    return null;
  }
  if (signature?.scheme !== DOMAIN || typeof signature.value !== 'string' ||
      !/^[A-Za-z0-9+/]{86}==$/.test(signature.value) || Object.keys(signature).length !== 3) {
    throw new Error('Invalid audit signature format.');
  }
  const trusted = keys.find(k => k.id === signature.keyId);
  if (!trusted) throw new Error('Audit signing key is not trusted. Check the independently provisioned public keys.');
  const bytes = Buffer.from(signature.value, 'base64');
  if (bytes.toString('base64') !== signature.value ||
      !verify(null, signingBytes(team, checkpoint, trusted.id), trusted.key, bytes)) {
    throw new Error('Audit checkpoint signature verification failed.');
  }
  return trusted.id;
}

module.exports = { DOMAIN, auditPublicKey, signingBytes, trustedAuditKeys, verifyCheckpointSignature };
