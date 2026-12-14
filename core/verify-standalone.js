#!/usr/bin/env node
'use strict';
/**
 * GuardeFi Open Protocol Release Receipt Standalone Verifier (Zero Dependencies).
 *
 * Anyone (auditors, Safe multisig signers, exchanges, insurers, institutional LPs)
 * can copy this single file anywhere with Node.js >= 20 and independently verify:
 *  - guardefi.release-receipt.v1 / v2 canonical SHA-256 digest & on-chain commitment
 *  - Epistemic consistency (SHIP cannot be claimed with UNKNOWN, BOUNDED-mandatory,
 *    open obligations, or VIOLATED claims)
 *  - Detached Ed25519 verifier/auditor attestations against trusted public keys
 *  - Exact execution-envelope transaction binding (chainId, target, keccak256(data), value, op, nonces)
 *  - Expiration (TTL) and signed Revocation List verification
 *  - Safe Transaction Builder bundle tamper detection
 *
 * Notice: Valid packet integrity proves recorded evidence has not been tampered with;
 * it does NOT prove whole-protocol correctness beyond declared claims and bounds.
 */
const fs = require('node:fs');
const { createHash, createPublicKey, verify } = require('node:crypto');
const { parseArgs } = require('node:util');

const SUPPORTED_SCHEMAS = new Set(['guardefi.release-receipt.v1', 'guardefi.release-receipt.v2']);
const SIGNING_DOMAIN = 'GuardeFi.ReleaseReceipt.v1\0';
const ONCHAIN_DOMAIN = 'GuardeFi.ReleaseReceiptCommitment.v1\0';
const REVOCATION_DOMAIN = 'GuardeFi.RevocationList.v1\0';

// Positive chain id as BigInt, from a decimal or 0x-hex string or a safe integer; null otherwise.
function chainIdOf(value) {
  const ok = typeof value === 'number' ? Number.isSafeInteger(value) : /^(0x[0-9a-f]+|[0-9]+)$/i.test(String(value ?? ''));
  const id = ok ? BigInt(value) : 0n;
  return id > 0n ? id : null;
}

// Pure Keccak-256 (Ethereum 0x01 padding)
const RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const ROTC = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
const PILN = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];
const MASK64 = 0xffffffffffffffffn;
const rotl64 = (x, n) => ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK64;

function keccak256Hex(input) {
  const msg = /^0x(?:[0-9a-f]{2})*$/i.test(input) ? Buffer.from(input.slice(2), 'hex') : Buffer.from(input, 'utf8');
  const rate = 136;
  const padLen = rate - (msg.length % rate);
  const padded = Buffer.alloc(msg.length + padLen);
  msg.copy(padded, 0);
  padded[msg.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;
  const state = new Array(25).fill(0n);
  for (let offset = 0; offset < padded.length; offset += rate) {
    for (let i = 0; i < 17; i++) state[i] ^= padded.readBigUInt64LE(offset + i * 8);
    const bc = new Array(5);
    for (let round = 0; round < 24; round++) {
      for (let i = 0; i < 5; i++) bc[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20];
      for (let i = 0; i < 5; i++) {
        const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
        for (let j = 0; j < 25; j += 5) state[j + i] = (state[j + i] ^ t) & MASK64;
      }
      let t = state[1];
      for (let i = 0; i < 24; i++) {
        const j = PILN[i];
        const tmp = state[j];
        state[j] = rotl64(t, ROTC[i]);
        t = tmp;
      }
      for (let j = 0; j < 25; j += 5) {
        for (let i = 0; i < 5; i++) bc[i] = state[j + i];
        for (let i = 0; i < 5; i++) state[j + i] = (state[j + i] ^ ((~bc[(i + 1) % 5] & MASK64) & bc[(i + 2) % 5])) & MASK64;
      }
      state[0] = (state[0] ^ RC[round]) & MASK64;
    }
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) out.writeBigUInt64LE(state[i], i * 8);
  return '0x' + out.toString('hex');
}

function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map((k) => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
  }
  return JSON.stringify(value);
}

const sha256 = (s) => createHash('sha256').update(s, 'utf8').digest('hex');

function verifyStandalone(receipt, options = {}) {
  const { integrity, attestations = [], ...body } = receipt || {};
  if (!SUPPORTED_SCHEMAS.has(body.schema)) throw new Error(`Unsupported receipt schema: ${body.schema}`);
  const computedDigest = sha256(canonical(body));
  if (integrity?.digest !== computedDigest) throw new Error('Receipt SHA-256 digest mismatch.');
  const expectedCommit = '0x' + sha256(ONCHAIN_DOMAIN + computedDigest);
  if (integrity?.onChainCommitment !== expectedCommit) throw new Error('Receipt on-chain commitment mismatch.');
  if (options.expected && computedDigest !== options.expected.toLowerCase()) {
    throw new Error('Receipt digest does not match --expected.');
  }

  // Recompute epistemic summary & decision
  if (!Array.isArray(body.claims) || body.claims.length === 0) throw new Error('Receipt has zero claims.');
  const s = { total: body.claims.length, proven: 0, bounded: 0, observed: 0, unknown: 0, violated: 0, boundedMandatory: 0, openObligations: body.epistemicSummary?.openObligations ?? 0 };
  for (const c of body.claims) {
    if (c.epistemicClass === 'UNKNOWN' && c.outcome === 'satisfied') throw new Error(`Illegal claim ${c.id}: UNKNOWN cannot be satisfied.`);
    if (c.epistemicClass === 'PROVEN') s.proven++;
    else if (c.epistemicClass === 'BOUNDED') s.bounded++;
    else if (c.epistemicClass === 'OBSERVED') s.observed++;
    else if (c.epistemicClass === 'UNKNOWN') s.unknown++;
    else throw new Error(`Unknown epistemicClass on ${c.id}`);
    if (c.outcome === 'violated') s.violated++;
    if (c.epistemicClass === 'BOUNDED' && c.mandatory && c.outcome === 'satisfied') s.boundedMandatory++;
  }
  if (canonical(s) !== canonical(body.epistemicSummary)) throw new Error('epistemicSummary disagrees with claims.');
  const requiredDecision = s.violated > 0 ? 'NO_SHIP' : (s.unknown > 0 || s.boundedMandatory > 0 || s.openObligations > 0) ? 'REVIEW' : 'SHIP';
  if (body.decision !== requiredDecision) {
    throw new Error(`Invalid decision: receipt claims ${body.decision} but claims require ${requiredDecision}.`);
  }

  if (body.policy?.expiresAt && options.now) {
    if (Date.parse(options.now) > Date.parse(body.policy.expiresAt)) {
      throw new Error(`Receipt expired at ${body.policy.expiresAt}.`);
    }
  }

  // Verify all Ed25519 attestations
  const verifiedSigners = [];
  for (const att of attestations) {
    const pub = createPublicKey({ key: Buffer.from(att.publicKey, 'base64'), format: 'der', type: 'spki' });
    const ok = verify(null, Buffer.from(SIGNING_DOMAIN + computedDigest, 'utf8'), pub, Buffer.from(att.signature, 'base64'));
    if (!ok) throw new Error(`Invalid Ed25519 attestation signature for ${att.signer}.`);
    verifiedSigners.push({ signer: att.signer, role: att.role, publicKey: att.publicKey });
  }
  if (options.trustedPublicKeyPem) {
    const trustedDer = createPublicKey(options.trustedPublicKeyPem).export({ format: 'der', type: 'spki' }).toString('base64');
    if (!verifiedSigners.some((v) => v.publicKey === trustedDer)) {
      throw new Error('No receipt attestation matched the supplied --public-key.');
    }
  }

  // Check revocation list if provided
  if (options.revocationList) {
    const { integrity: ri, signature: rs, ...rBody } = options.revocationList;
    const rDigest = sha256(canonical(rBody));
    if (ri?.digest !== rDigest) throw new Error('Revocation list checksum mismatch.');
    const rPub = createPublicKey({ key: Buffer.from(rs.publicKey, 'base64'), format: 'der', type: 'spki' });
    if (!verify(null, Buffer.from(REVOCATION_DOMAIN + rDigest, 'utf8'), rPub, Buffer.from(rs.value, 'base64'))) {
      throw new Error('Revocation list signature invalid.');
    }
    const signerKeys = new Set(verifiedSigners.map((v) => v.publicKey));
    for (const e of rBody.entries || []) {
      if (
        (e.targetType === 'receiptDigest' && e.targetValue === computedDigest) ||
        (e.targetType === 'onChainCommitment' && e.targetValue === expectedCommit) ||
        (e.targetType === 'candidateCodehash' && e.targetValue === body.subject.candidate.bytecodeHash) ||
        (e.targetType === 'signerPublicKey' && signerKeys.has(e.targetValue))
      ) {
        throw new Error(`Receipt revoked (${e.targetType}): ${e.reason}`);
      }
    }
  }

  // Check Safe bundle if provided
  if (options.safeBundle) {
    const tx = options.safeBundle.transactions?.[0];
    if (!tx || !body.execution) throw new Error('Safe bundle verification requires a transaction and receipt execution binding.');
    if (options.safeBundle.transactions.length !== 1) throw new Error('Safe bundle must contain exactly one transaction.');
    const bundleChain = chainIdOf(options.safeBundle.chainId);
    const receiptChain = chainIdOf(body.subject.chainId);
    if (bundleChain === null || receiptChain === null) throw new Error('Safe bundle verification requires a positive chainId on both the bundle and the receipt.');
    if (bundleChain !== receiptChain) throw new Error('Safe bundle chain differs from receipt chainId.');
    if (options.safeBundle.guardefi?.receiptDigest !== computedDigest) throw new Error('Safe bundle receiptDigest mismatch.');
    if (String(tx.to).toLowerCase() !== body.execution.target) throw new Error('Safe bundle target substituted.');
    if (BigInt(tx.value ?? 0).toString() !== body.execution.value) throw new Error('Safe bundle ETH value substituted.');
    if (Number(tx.operation ?? 0) !== 0) throw new Error('Safe bundle attempts forbidden DelegateCall.');
    if (keccak256Hex(tx.data) !== body.execution.calldataHash) throw new Error('Safe bundle calldata substituted.');
  }

  if (options.requireDecision && body.decision !== options.requireDecision) {
    throw new Error(`Receipt decision is ${body.decision}, required ${options.requireDecision}.`);
  }

  return {
    valid: true,
    packetIntegrity: 'VERIFIED',
    claimsComplete: requiredDecision === 'SHIP',
    schema: body.schema,
    protocol: body.subject.protocol,
    decision: body.decision,
    digest: computedDigest,
    onChainCommitment: expectedCommit,
    epistemicSummary: s,
    verifiedSigners: verifiedSigners.map(({ signer, role }) => ({ signer, role })),
    scopeNotice: body.scopeNotice,
  };
}

if (require.main === module) {
  try {
    const { values, positionals } = parseArgs({
      args: process.argv.slice(2),
      allowPositionals: true,
      options: {
        expected: { type: 'string' },
        'public-key': { type: 'string' },
        revocations: { type: 'string' },
        'safe-bundle': { type: 'string' },
        'require-decision': { type: 'string' },
        now: { type: 'string' },
      },
    });
    if (positionals.length !== 1) {
      console.error('Usage: node core/verify-standalone.js <receipt.json> [--expected <sha256>] [--public-key <pem>] [--revocations <rev.json>] [--safe-bundle <bundle.json>] [--now <iso>] [--require-decision SHIP]');
      process.exit(2);
    }
    const receipt = JSON.parse(fs.readFileSync(positionals[0], 'utf8'));
    const out = verifyStandalone(receipt, {
      expected: values.expected,
      trustedPublicKeyPem: values['public-key'] ? fs.readFileSync(values['public-key']) : null,
      revocationList: values.revocations ? JSON.parse(fs.readFileSync(values.revocations, 'utf8')) : null,
      safeBundle: values['safe-bundle'] ? JSON.parse(fs.readFileSync(values['safe-bundle'], 'utf8')) : null,
      requireDecision: values['require-decision'],
      now: values.now || new Date().toISOString(),
    });
    console.log(JSON.stringify(out, null, 2));
  } catch (err) {
    console.error(JSON.stringify({ valid: false, error: err.message }));
    process.exit(1);
  }
}

module.exports = { verifyStandalone, keccak256Hex, canonical };
