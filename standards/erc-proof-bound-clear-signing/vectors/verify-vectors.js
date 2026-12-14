#!/usr/bin/env node
'use strict';

/**
 * Standalone, Zero-Dependency Test Vector Verifier for ERC Proof-Bound Clear Signing
 * (`standards/erc-proof-bound-clear-signing/vectors/verify-vectors.js`).
 *
 * Uses ONLY Node.js built-in modules (`node:crypto`, `node:fs`, `node:path`) and an
 * embedded pure-JS Ethereum Keccak-256 implementation so any community reviewer,
 * wallet author, or ERC editor can verify every vector bit-for-bit offline.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

// ==================== Pure-JS Ethereum Keccak-256 (0x01 padding) ====================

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

function rotl64(x, n) {
  return ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK64;
}

function keccakF1600(state) {
  const bc = new Array(5);
  for (let round = 0; round < 24; round++) {
    for (let i = 0; i < 5; i++) {
      bc[i] = state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15] ^ state[i + 20];
    }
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
      for (let i = 0; i < 5; i++) {
        state[j + i] = (state[j + i] ^ ((~bc[(i + 1) % 5] & MASK64) & bc[(i + 2) % 5])) & MASK64;
      }
    }
    state[0] = (state[0] ^ RC[round]) & MASK64;
  }
}

function keccak256Bytes(buf) {
  const rate = 136;
  const padLen = rate - (buf.length % rate);
  const padded = Buffer.alloc(buf.length + padLen);
  buf.copy(padded, 0);
  padded[buf.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;
  const state = new Array(25).fill(0n);
  for (let offset = 0; offset < padded.length; offset += rate) {
    for (let i = 0; i < 17; i++) state[i] ^= padded.readBigUInt64LE(offset + i * 8);
    keccakF1600(state);
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) out.writeBigUInt64LE(state[i], i * 8);
  return '0x' + out.toString('hex');
}

function keccak256Utf8(str) {
  return keccak256Bytes(Buffer.from(String(str), 'utf8'));
}

function keccak256Hex(hexStr) {
  const clean = String(hexStr || '').replace(/^0x/i, '');
  if (clean.length % 2 !== 0 || (clean.length > 0 && !/^[0-9a-f]+$/i.test(clean))) {
    throw new Error(`Invalid hex string: ${hexStr}`);
  }
  return keccak256Bytes(Buffer.from(clean, 'hex'));
}

// ==================== Normative Constants & Helpers ====================

const BUNDLE_SCHEMA = 'guardefi.proof-bound-clear-signing.v1';
const CRUX_LOCK_SCHEMA = 'guardefi.solidity-crux-lock.v1';
const BUNDLE_SIGN_DOMAIN = 'GuardeFi.ProofBoundClearSigning.v1\0';
const CRUX_LOCK_SIGN_DOMAIN = 'GuardeFi.SolidityCruxLock.v1\0';
const SPEC_HASH_DOMAIN = 'GuardeFi.ProofBoundSpec.v1\0';
const POLICY_HASH_DOMAIN = 'GuardeFi.ProofBoundPolicy.v1\0';
const COMMITMENT_DOMAIN = 'GuardeFi.ProofBoundCommitment.v1\0';

const GUARD_EIP712_DOMAIN_NAME = 'GuardeFi SafeReleaseGuard';
const GUARD_EIP712_DOMAIN_VERSION = '3';
const DOMAIN_TYPE_STRING = 'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)';
const RELEASE_APPROVAL_TYPE_STRING =
  'ReleaseApproval(address safe,bytes32 specHash,address callTarget,address proxy,address baseline,' +
  'bytes32 baselineCodehash,address candidate,bytes32 candidateCodehash,uint256 value,bytes32 calldataHash,' +
  'bytes32 receiptCommitment,bytes32 policyHash,uint256 safeNonce,uint256 guardNonce,uint256 expiresAt)';

const GUARD_DOMAIN_TYPEHASH = keccak256Utf8(DOMAIN_TYPE_STRING);
const GUARD_RELEASE_APPROVAL_TYPEHASH = keccak256Utf8(RELEASE_APPROVAL_TYPE_STRING);

const SELECTORS = Object.freeze({
  upgradeTo: '3659cfe6',
  upgradeToAndCall: '4f1ef286',
  upgradeAndCall: '9623609d',
});

const FORBIDDEN_SAFE_OVERRIDE_FIELDS = ['safeTxGas', 'baseGas', 'gasPrice', 'gasToken', 'refundReceiver', 'nonce'];
const ADDRESS_RE = /^0x[0-9a-f]{40}$/i;
const BYTES32_RE = /^0x[0-9a-f]{64}$/i;
const HEX_BYTES_RE = /^0x(?:[0-9a-f]{2})*$/i;

function canonicalJson(val) {
  if (val === null || typeof val !== 'object') return JSON.stringify(val);
  if (Array.isArray(val)) return '[' + val.map(canonicalJson).join(',') + ']';
  const keys = Object.keys(val).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(val[k])).join(',') + '}';
}

function sha256Utf8(str) {
  return crypto.createHash('sha256').update(String(str), 'utf8').digest('hex');
}

function sha256Canonical(obj) {
  return sha256Utf8(canonicalJson(obj));
}

function padAddress(addr) {
  if (!ADDRESS_RE.test(addr || '')) throw new Error(`Invalid address: ${addr}`);
  return addr.slice(2).toLowerCase().padStart(64, '0');
}

function padBytes32(hex, label) {
  if (!BYTES32_RE.test(hex || '')) throw new Error(`Invalid bytes32 (${label}): ${hex}`);
  return hex.slice(2).toLowerCase();
}

function padUint(val, label) {
  const n = BigInt(val);
  if (n < 0n || n >= (1n << 256n)) throw new Error(`Out-of-range uint256 (${label}): ${val}`);
  return n.toString(16).padStart(64, '0');
}

function encodeBytesTail(hexBytes) {
  if (!HEX_BYTES_RE.test(hexBytes || '')) throw new Error(`Invalid hex bytes: ${hexBytes}`);
  const raw = hexBytes.slice(2).toLowerCase();
  const byteLen = raw.length / 2;
  const lenWord = padUint(byteLen, 'bytes.length');
  if (byteLen === 0) return lenWord;
  const padded = raw.padEnd(Math.ceil(raw.length / 64) * 64, '0');
  return lenWord + padded;
}

function encodeUpgradeCalldata({ upgradeKind, proxy, candidateAddress, initCalldata = '0x' }) {
  if (upgradeKind === 'erc1967-upgradeTo') {
    if (initCalldata !== '0x') throw new Error('upgradeTo(address) forbids non-empty initCalldata.');
    return '0x' + SELECTORS.upgradeTo + padAddress(candidateAddress);
  }
  if (upgradeKind === 'erc1967-uups') {
    return '0x' + SELECTORS.upgradeToAndCall + padAddress(candidateAddress) + padUint(64, 'offset') + encodeBytesTail(initCalldata);
  }
  if (upgradeKind === 'transparent-proxy-admin') {
    return '0x' + SELECTORS.upgradeAndCall + padAddress(proxy) + padAddress(candidateAddress) + padUint(96, 'offset') + encodeBytesTail(initCalldata);
  }
  throw new Error(`Unsupported upgradeKind: ${upgradeKind}`);
}

function computeGuardEip712(domain, msg) {
  const domainSeparator = keccak256Hex(
    GUARD_DOMAIN_TYPEHASH.slice(2) +
      keccak256Utf8(domain.name).slice(2) +
      keccak256Utf8(domain.version).slice(2) +
      padUint(domain.chainId, 'chainId') +
      padAddress(domain.verifyingContract),
  );
  const structHash = keccak256Hex(
    GUARD_RELEASE_APPROVAL_TYPEHASH.slice(2) +
      padAddress(msg.safe) +
      padBytes32(msg.specHash, 'specHash') +
      padAddress(msg.callTarget) +
      padAddress(msg.proxy) +
      padAddress(msg.baseline) +
      padBytes32(msg.baselineCodehash, 'baselineCodehash') +
      padAddress(msg.candidate) +
      padBytes32(msg.candidateCodehash, 'candidateCodehash') +
      padUint(msg.value, 'value') +
      padBytes32(msg.calldataHash, 'calldataHash') +
      padBytes32(msg.receiptCommitment, 'receiptCommitment') +
      padBytes32(msg.policyHash, 'policyHash') +
      padUint(msg.safeNonce, 'safeNonce') +
      padUint(msg.guardNonce, 'guardNonce') +
      padUint(msg.expiresAt, 'expiresAt'),
  );
  const digest = keccak256Hex('1901' + domainSeparator.slice(2) + structHash.slice(2));
  return { domainSeparator, structHash, digest };
}

function verifyEd25519(domain, digest, sigBase64, trustedPubPem) {
  if (!sigBase64 || !trustedPubPem) return false;
  try {
    const pub = crypto.createPublicKey(trustedPubPem);
    return crypto.verify(null, Buffer.from(`${domain}${digest}`, 'utf8'), pub, Buffer.from(sigBase64, 'base64'));
  } catch {
    return false;
  }
}

// ==================== Standalone 5-Dimension Bundle Verifier ====================

function verifyBundleStandalone(bundle, { trustedReviewerPubPem, nowEpochSeconds }) {
  const blockingReasons = [];
  const p = bundle?.payload;
  if (!p || p.schema !== BUNDLE_SCHEMA || !bundle?.integrity?.digest) {
    return {
      authorizationStatus: 'BLOCK_DO_NOT_SIGN',
      canAuthorizeProductionSigning: false,
      liveStateStatus: 'NOT_VERIFIED_OFFLINE',
      blockingReasons: ['INVALID_SCHEMA'],
    };
  }

  const computedBundleDigest = sha256Canonical(p);
  if (computedBundleDigest !== bundle.integrity.digest) {
    blockingReasons.push('BUNDLE_DIGEST_MISMATCH');
  }
  if (bundle.signature) {
    if (!verifyEd25519(BUNDLE_SIGN_DOMAIN, computedBundleDigest, bundle.signature.signatureBase64, trustedReviewerPubPem)) {
      blockingReasons.push('INVALID_BUNDLE_SIGNATURE');
    }
  }

  // Dimension 1: Locks
  const locks = Array.isArray(p.proofs?.locks) ? p.proofs.locks : [];
  if (locks.length === 0) blockingReasons.push('NO_CRUX_LOCKS_EMBEDDED');
  const lockBindings = [];
  const allUnmodeled = [];
  const computedLockDigests = [];

  for (const lock of locks) {
    const lp = lock?.payload || {};
    if (lp.schema !== CRUX_LOCK_SCHEMA) blockingReasons.push('INVALID_LOCK_SCHEMA');
    const lockDigest = sha256Canonical(lp);
    computedLockDigests.push(lockDigest);
    if (lockDigest !== lock?.integrity?.digest) blockingReasons.push('LOCK_DIGEST_MISMATCH');
    if (sha256Utf8(lp.approvedSource || '') !== lp.approvedSourceSha256) {
      blockingReasons.push('APPROVED_SOURCE_SHA256_MISMATCH');
    }
    if (!verifyEd25519(CRUX_LOCK_SIGN_DOMAIN, lockDigest, lock?.signature?.signatureBase64, trustedReviewerPubPem)) {
      blockingReasons.push('INVALID_REVIEWER_SIGNATURE');
    }
    const killRate = lp.mutantKillAudit?.killRate ?? 0;
    if (killRate < 1) blockingReasons.push('INSUFFICIENT_MUTANT_KILL_RATE');
    const obligationDigests = [];
    for (const ob of lp.portableObligations || []) {
      const smtSha = sha256Utf8(ob.smt2 || '');
      if (smtSha !== ob.smt2Sha256) blockingReasons.push('SMT2_DIGEST_MISMATCH');
      obligationDigests.push(ob.smt2Sha256);
    }
    lockBindings.push({
      digest: lock.integrity.digest,
      contractName: lp.contractName,
      functionName: lp.functionName,
      approvedSourceSha256: lp.approvedSourceSha256,
      approvedBy: lp.approvedBy,
      mutantKillRate: killRate,
      obligationDigests,
    });
    for (const d of lp.unmodeledDimensions || []) allUnmodeled.push(d);
  }

  // Dimension 2 & 3: Safe Transaction + Calldata + Commitments + EIP-712
  const txs = p.safeTransaction?.transactions;
  if (!Array.isArray(txs) || txs.length !== 1) blockingReasons.push('SAFE_TX_COUNT_MUST_BE_ONE');
  const tx = Array.isArray(txs) && txs.length === 1 ? txs[0] : {};
  if (Number(tx.operation) !== 0) {
    blockingReasons.push('FORBIDDEN_SAFE_OPERATION');
  }
  for (const field of FORBIDDEN_SAFE_OVERRIDE_FIELDS) {
    if (field in tx || field in (p.safeTransaction || {})) {
      blockingReasons.push(`UNEXPECTED_SAFE_OVERRIDE_FIELD:${field}`);
    }
  }

  const dom = p.guardReleaseApproval?.typedData?.domain || {};
  const msg = p.guardReleaseApproval?.typedData?.message || {};
  const expectedCallTarget = (p.upgradeKind === 'transparent-proxy-admin' ? p.proxyAdmin : msg.proxy || '').toLowerCase();
  if (String(tx.to || '').toLowerCase() !== expectedCallTarget || String(msg.callTarget || '').toLowerCase() !== expectedCallTarget) {
    blockingReasons.push('CALL_TARGET_MISMATCH');
  }

  let expectedCalldata = null;
  let actualCalldataHash = null;
  try {
    expectedCalldata = encodeUpgradeCalldata({
      upgradeKind: p.upgradeKind,
      proxy: msg.proxy,
      candidateAddress: msg.candidate,
      initCalldata: p.initCalldata || '0x',
    });
    if (String(tx.data || '').toLowerCase() !== expectedCalldata.toLowerCase()) {
      blockingReasons.push('SAFE_CALLDATA_MISMATCH');
    }
    actualCalldataHash = keccak256Hex(tx.data || '0x');
    if (actualCalldataHash !== String(msg.calldataHash || '').toLowerCase()) {
      blockingReasons.push('CALLDATA_HASH_MISMATCH');
    }
  } catch {
    blockingReasons.push('CALLDATA_DECODE_ERROR');
  }

  const unmodeledSorted = [...new Set(allUnmodeled)].sort();
  const unmodeledDimensionsSha256 = sha256Canonical(unmodeledSorted);
  const specHash = keccak256Utf8(`${SPEC_HASH_DOMAIN}${canonicalJson({ locks: lockBindings })}`);
  const policyHash = keccak256Utf8(
    `${POLICY_HASH_DOMAIN}${canonicalJson({ ratchet: p.proofs?.ratchetSummary, unmodeledDimensionsSha256 })}`,
  );
  const receiptCommitment = keccak256Utf8(
    `${COMMITMENT_DOMAIN}${canonicalJson({
      specHash,
      policyHash,
      chainId: String(dom.chainId),
      safeAddress: String(msg.safe || '').toLowerCase(),
      proxy: String(msg.proxy || '').toLowerCase(),
      baselineCodehash: String(msg.baselineCodehash || '').toLowerCase(),
      candidateCodehash: String(msg.candidateCodehash || '').toLowerCase(),
      calldataHash: String(actualCalldataHash || '').toLowerCase(),
    })}`,
  );

  if (
    specHash !== String(msg.specHash || '').toLowerCase() ||
    policyHash !== String(msg.policyHash || '').toLowerCase() ||
    receiptCommitment !== String(msg.receiptCommitment || '').toLowerCase() ||
    specHash !== String(p.proofs?.commitments?.specHash || '').toLowerCase() ||
    policyHash !== String(p.proofs?.commitments?.policyHash || '').toLowerCase() ||
    receiptCommitment !== String(p.proofs?.commitments?.receiptCommitment || '').toLowerCase()
  ) {
    blockingReasons.push('PROOF_COMMITMENT_MISMATCH');
  }

  let eip712 = null;
  try {
    eip712 = computeGuardEip712(dom, msg);
    if (
      eip712.domainSeparator !== String(p.guardReleaseApproval?.domainSeparator || '').toLowerCase() ||
      eip712.structHash !== String(p.guardReleaseApproval?.structHash || '').toLowerCase() ||
      eip712.digest !== String(p.guardReleaseApproval?.digest || '').toLowerCase()
    ) {
      blockingReasons.push('EIP712_DIGEST_MISMATCH');
    }
  } catch {
    blockingReasons.push('EIP712_COMPUTE_ERROR');
  }

  if (Number(msg.expiresAt || 0) <= nowEpochSeconds) {
    blockingReasons.push('APPROVAL_EXPIRED');
  }

  // Dimension 4 & 5: Offline-only non-authorization contract
  const passed = blockingReasons.length === 0;
  return {
    authorizationStatus: passed ? 'OFFLINE_EVIDENCE_ONLY_LIVE_STATE_REQUIRED' : 'BLOCK_DO_NOT_SIGN',
    canAuthorizeProductionSigning: false,
    liveStateStatus: 'NOT_VERIFIED_OFFLINE',
    blockingReasons,
    derived: {
      guardDomainTypehash: GUARD_DOMAIN_TYPEHASH,
      guardReleaseApprovalTypehash: GUARD_RELEASE_APPROVAL_TYPEHASH,
      bundleDigest: computedBundleDigest,
      lockDigest: computedLockDigests[0] || null,
      calldata: expectedCalldata,
      calldataHash: actualCalldataHash,
      unmodeledDimensionsSha256,
      specHash,
      policyHash,
      receiptCommitment,
      domainSeparator: eip712?.domainSeparator || null,
      structHash: eip712?.structHash || null,
      eip712Digest: eip712?.digest || null,
    },
  };
}

// ==================== Main Runner ====================

function runAllVectors(vectorsPath = path.join(__dirname, 'test-vectors.json')) {
  const doc = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));
  const results = [];
  let failures = 0;

  if (GUARD_DOMAIN_TYPEHASH !== doc.constants.guardDomainTypehash) {
    throw new Error(`GUARD_DOMAIN_TYPEHASH mismatch: ${GUARD_DOMAIN_TYPEHASH}`);
  }
  if (GUARD_RELEASE_APPROVAL_TYPEHASH !== doc.constants.guardReleaseApprovalTypehash) {
    throw new Error(`GUARD_RELEASE_APPROVAL_TYPEHASH mismatch: ${GUARD_RELEASE_APPROVAL_TYPEHASH}`);
  }

  for (const vec of doc.vectors) {
    const out = verifyBundleStandalone(vec.bundle, {
      trustedReviewerPubPem: vec.trustedReviewerPublicKeyPem || doc.testTrustRoot.publicKeyPem,
      nowEpochSeconds: vec.nowEpochSeconds,
    });

    const errors = [];
    if (out.canAuthorizeProductionSigning !== false) {
      errors.push('canAuthorizeProductionSigning MUST always be false offline');
    }
    if (out.liveStateStatus !== 'NOT_VERIFIED_OFFLINE') {
      errors.push('liveStateStatus MUST always be NOT_VERIFIED_OFFLINE');
    }
    if (out.authorizationStatus !== vec.expectedVerdict) {
      errors.push(`expected verdict ${vec.expectedVerdict}, got ${out.authorizationStatus} (reasons: ${out.blockingReasons.join(', ')})`);
    }

    if (vec.expectedHashes) {
      for (const [k, want] of Object.entries(vec.expectedHashes)) {
        const got = out.derived[k];
        if (got !== want) {
          errors.push(`hash mismatch for ${k}: expected ${want}, got ${got}`);
        }
      }
    }

    if (Array.isArray(vec.expectedBlockingReasons)) {
      for (const reqReason of vec.expectedBlockingReasons) {
        if (!out.blockingReasons.includes(reqReason)) {
          errors.push(`missing expected blocking reason "${reqReason}" (actual: ${out.blockingReasons.join(', ')})`);
        }
      }
    }

    const ok = errors.length === 0;
    if (!ok) failures++;
    results.push({
      id: vec.id,
      kind: vec.kind,
      ok,
      verdict: out.authorizationStatus,
      blockingReasons: out.blockingReasons,
      eip712Digest: out.derived.eip712Digest,
      errors,
    });
  }

  return {
    ok: failures === 0,
    totalVectors: results.length,
    passedVectors: results.length - failures,
    failedVectors: failures,
    constantsVerified: {
      guardDomainTypehash: GUARD_DOMAIN_TYPEHASH,
      guardReleaseApprovalTypehash: GUARD_RELEASE_APPROVAL_TYPEHASH,
    },
    results,
  };
}

if (require.main === module) {
  const summary = runAllVectors();
  console.log(JSON.stringify(summary, null, 2));
  process.exit(summary.ok ? 0 : 1);
}

module.exports = {
  keccak256Bytes,
  keccak256Utf8,
  keccak256Hex,
  canonicalJson,
  encodeUpgradeCalldata,
  computeGuardEip712,
  verifyBundleStandalone,
  runAllVectors,
};
