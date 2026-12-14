const test = require('node:test');
const assert = require('node:assert/strict');
const { generateKeyPairSync, createHash } = require('node:crypto');
const { canonical } = require('../core/canonical-json');
const { createEvidence } = require('../core/evidence');
const {
  createReleaseReceipt,
  receiptFromEvidence,
  signReleaseReceipt,
  verifyReleaseReceipt,
  onChainReceiptCommitment,
} = require('../core/release-receipt');

const H1 = '0x' + '11'.repeat(32);
const H2 = '0x' + '22'.repeat(32);
const SPEC = '0x' + 'aa'.repeat(32);

test('release receipt separates PROVEN, BOUNDED, OBSERVED, and UNKNOWN claims and enforces SHIP/REVIEW/NO_SHIP', () => {
  const shipReceipt = createReleaseReceipt({
    id: 'rcpt-ship-1',
    issuedAt: '2026-11-25T12:00:00.000Z',
    protocol: 'Treasury',
    chainId: '1',
    proxy: '0x' + '33'.repeat(20),
    block: 19000000,
    blockHash: '0x' + '44'.repeat(32),
    baseline: { name: 'TreasuryV1', bytecodeHash: H1 },
    candidate: { name: 'TreasuryV2', bytecodeHash: H2 },
    intent: { format: 'isl', specHash: SPEC, islSha256: 'b'.repeat(64), declaredInvariants: ['Treasury.State.decimals.eq'] },
    claims: [
      { id: 'layout', status: 'proven', mandatory: true },
      { id: 'isl.decimals', status: 'proven', mandatory: true },
      { id: 'live.proxy', source: 'rpc-observation', status: 'observed', mandatory: true },
    ],
    openObligations: 0,
  });
  assert.equal(shipReceipt.decision, 'SHIP');
  assert.equal(shipReceipt.epistemicSummary.proven, 2);
  assert.equal(shipReceipt.epistemicSummary.observed, 1);
  assert.equal(verifyReleaseReceipt(shipReceipt, { requireDecision: 'SHIP' }).valid, true);

  // Bounded mandatory check -> REVIEW, never SHIP
  const reviewReceipt = createReleaseReceipt({
    id: 'rcpt-review-1',
    issuedAt: '2026-11-25T12:00:00.000Z',
    protocol: 'Treasury',
    baseline: { name: 'TreasuryV1', bytecodeHash: H1 },
    candidate: { name: 'TreasuryV2', bytecodeHash: H2 },
    intent: { format: 'isl', specHash: SPEC },
    claims: [
      { id: 'layout', status: 'proven', mandatory: true },
      { id: 'guards', status: 'bounded', mandatory: true, bounds: ['loop:2', 'calldata:4-words'] },
      { id: 'callbacks', status: 'unsupported', mandatory: true },
    ],
    openObligations: 2,
  });
  assert.equal(reviewReceipt.decision, 'REVIEW');
  assert.equal(reviewReceipt.epistemicSummary.bounded, 1);
  assert.equal(reviewReceipt.epistemicSummary.unknown, 1);
  assert.throws(() => verifyReleaseReceipt(reviewReceipt, { requireDecision: 'SHIP' }), /required SHIP/);

  // Forged receipt attempting to claim SHIP with bounded/unknown checks MUST fail even with recomputed digest
  const { integrity: _old, attestations: _att, ...tamperedBody } = reviewReceipt;
  tamperedBody.decision = 'SHIP';
  const forgedDigest = createHash('sha256').update(canonical(tamperedBody), 'utf8').digest('hex');
  const forged = {
    ...tamperedBody,
    integrity: {
      algorithm: 'SHA-256',
      canonicalization: 'sorted-json-v1',
      digest: forgedDigest,
      onChainCommitment: onChainReceiptCommitment(forgedDigest),
    },
    attestations: [],
  };
  assert.throws(() => verifyReleaseReceipt(forged), /claimed SHIP, but epistemic evidence requires REVIEW/);

  // Violation -> NO_SHIP even if other checks are proven or unknown
  const noShip = createReleaseReceipt({
    id: 'rcpt-noship-1',
    issuedAt: '2026-11-25T12:00:00.000Z',
    protocol: 'Treasury',
    baseline: { name: 'TreasuryV1', bytecodeHash: H1 },
    candidate: { name: 'TreasuryV2Open', bytecodeHash: H2 },
    intent: { format: 'generic', specHash: SPEC },
    claims: [
      { id: 'layout', status: 'proven', mandatory: true },
      { id: 'upgrade_guards', status: 'violated', mandatory: true, detail: 'Anyone can call upgradeToAndCall' },
      { id: 'callbacks', status: 'timeout', mandatory: true },
    ],
  });
  assert.equal(noShip.decision, 'NO_SHIP');
  assert.equal(noShip.epistemicSummary.violated, 1);
});

test('Ed25519 multi-party attestations preserve body digest and convert Release Evidence packets cleanly', () => {
  const auditorKeys = generateKeyPairSync('ed25519');
  const ciKeys = generateKeyPairSync('ed25519');
  const wrongKeys = generateKeyPairSync('ed25519');

  const evidence = createEvidence(
    { id: 'run-42', project: 'Vault', at: '2026-11-25T13:00:00.000Z' },
    {
      contract: 'VaultV2',
      baseline: 'VaultV1',
      codehash: H2,
      baselineCodehash: H1,
      specHash: SPEC,
      verdict: 'UNVERIFIED',
      reasons: ['Proof integrity incomplete.'],
      properties: [
        { name: 'upgrade_layout', proven: true, status: 'proven' },
        { name: 'upgrade_guards', proven: true, status: 'bounded' },
      ],
      engineReport: null,
    },
    '0.1.0',
  );

  const receipt = receiptFromEvidence(evidence);
  assert.equal(receipt.decision, 'REVIEW');
  const originalDigest = receipt.integrity.digest;

  const signedOnce = signReleaseReceipt(receipt, {
    signer: 'github-actions-ci',
    role: 'ci-verifier',
    privateKey: ciKeys.privateKey,
  });
  const signedTwice = signReleaseReceipt(signedOnce, {
    signer: 'spearbit-reviewer',
    role: 'auditor',
    privateKey: auditorKeys.privateKey,
  });

  assert.equal(signedTwice.integrity.digest, originalDigest);
  const verified = verifyReleaseReceipt(signedTwice, {
    expectedDigest: originalDigest,
    trustedPublicKey: auditorKeys.publicKey,
  });
  assert.equal(verified.attestationCount, 2);

  assert.throws(
    () => verifyReleaseReceipt(signedTwice, { trustedPublicKey: wrongKeys.publicKey }),
    /No receipt attestation matched/,
  );
});

test('verify-receipt fails closed on expired receipts and receipts with no trust anchor', () => {
  const { execFileSync } = require('node:child_process');
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const forged = createReleaseReceipt({
    id: 'forged-1', issuedAt: '2020-01-01T00:00:00.000Z', protocol: 'AnyProtocol', chainId: '1',
    baseline: { name: 'V1', bytecodeHash: H1 }, candidate: { name: 'Evil', bytecodeHash: H2 },
    intent: { format: 'isl', specHash: SPEC },
    claims: [{ id: 'everything-is-fine', status: 'proven', mandatory: true }], openObligations: 0,
    policy: { expiresAt: '2020-01-02T00:00:00.000Z' },
  });
  // Omitting `now` must not skip the expiry check.
  assert.throws(() => verifyReleaseReceipt(forged), /expired at 2020-01-02/);
  assert.throws(() => verifyReleaseReceipt(forged, { now: null }), /expired/);
  assert.equal(verifyReleaseReceipt(forged, { skipExpirationCheck: true }).valid, true);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-forged-'));
  const cli = (...args) => execFileSync(process.execPath, [path.join(__dirname, '..', 'core', 'cli.js'), 'verify-receipt', ...args],
    { encoding: 'utf8', stdio: 'pipe' });
  try {
    const file = path.join(tmp, 'forged.json');
    fs.writeFileSync(file, JSON.stringify(forged));
    assert.throws(() => cli(file, '--require-decision', 'SHIP'), (e) => /needs a trust anchor/.test(e.stdout + e.stderr));
    assert.throws(() => cli(file, '--allow-unsigned', '--require-decision', 'SHIP'), (e) => /expired/.test(e.stdout + e.stderr));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
