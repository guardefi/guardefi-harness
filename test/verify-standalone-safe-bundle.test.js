const test = require('node:test');
const assert = require('node:assert/strict');
const { generateKeyPairSync } = require('node:crypto');
const { keccak256 } = require('../core/keccak');
const { createReleaseReceipt, signReleaseReceipt } = require('../core/release-receipt');
const { createSafeTransactionBundle, encodeUpgradeCalldata } = require('../core/safe-multisig');
const { verifyStandalone } = require('../core/verify-standalone');

const SAFE = '0x' + 'aa'.repeat(20);
const PROXY = '0x' + 'bb'.repeat(20);
const CAND = '0x' + 'cc'.repeat(20);

function fixture() {
  const data = encodeUpgradeCalldata({ upgradeKind: 'erc1967-uups', candidateAddress: CAND, initCalldata: '0x' });
  const key = generateKeyPairSync('ed25519');
  const receipt = signReleaseReceipt(createReleaseReceipt({
    schema: 'guardefi.release-receipt.v2',
    id: 'standalone-bundle',
    protocol: 'Vault',
    chainId: '1',
    proxy: PROXY,
    baseline: { name: 'VaultV1', bytecodeHash: '0x' + '11'.repeat(32) },
    candidate: { name: 'VaultV2', bytecodeHash: '0x' + '22'.repeat(32), address: CAND },
    intent: { format: 'isl', specHash: '0x' + 'dd'.repeat(32) },
    execution: { target: PROXY, value: '0', operation: 0, calldataHash: keccak256(data), safeNonce: 0, guardNonce: 0 },
    claims: [{ id: 'layout', status: 'proven', mandatory: true }],
  }), { privateKey: key.privateKey, signer: 'verifier', role: 'release-attester' });
  const bundle = createSafeTransactionBundle({
    safeAddress: SAFE, chainId: '1', proxy: PROXY, candidateAddress: CAND,
    upgradeKind: 'erc1967-uups', initCalldata: '0x', receipt, safeNonce: 0, guardNonce: 0,
  });
  const verify = (safeBundle) => verifyStandalone(receipt, {
    trustedPublicKeyPem: key.publicKey.export({ type: 'spki', format: 'pem' }),
    safeBundle,
    requireDecision: 'SHIP',
  });
  return { bundle, verify, receipt, key };
}

test('standalone verifier accepts the exact Safe bundle bound by the receipt', () => {
  const { bundle, verify } = fixture();
  assert.equal(verify(bundle).valid, true);
});

test('standalone verifier rejects a Safe bundle with an extra transaction appended', () => {
  const { bundle, verify } = fixture();
  const extra = structuredClone(bundle);
  extra.transactions.push({ to: '0x' + 'ee'.repeat(20), value: '0', data: '0xf2fde38b' + '00'.repeat(32) });
  assert.throws(() => verify(extra), /exactly one transaction/);
});

test('standalone verifier rejects a Safe bundle for a different chain', () => {
  const { bundle, verify } = fixture();
  assert.throws(() => verify({ ...bundle, chainId: '10' }), /chain differs/);
  assert.throws(() => verify({ ...bundle, chainId: '0xa' }), /chain differs/);
});

test('standalone verifier accepts the same chain written as hex or a number', () => {
  const { bundle, verify } = fixture();
  assert.equal(verify({ ...bundle, chainId: '0x1' }).valid, true);
  assert.equal(verify({ ...bundle, chainId: 1 }).valid, true);
});

test('standalone verifier rejects a Safe bundle with a missing or malformed chainId', () => {
  const { bundle, verify } = fixture();
  const { chainId, ...noChain } = bundle;
  assert.throws(() => verify(noChain), /positive chainId/);
  assert.throws(() => verify({ ...bundle, chainId: '1.0' }), /positive chainId/);
  assert.throws(() => verify({ ...bundle, chainId: '0' }), /positive chainId/);
});

test('offline verifier matches independent Safe digest and rejects substitutions', async () => {
  const offline = require('../site/verify');
  const { keccak } = require('../site/vendor/keccak.umd.min');
  const { transactionHash, normalize } = require('../assurance/multisig');
  const { receipt, bundle, key } = fixture();
  const pem = key.publicKey.export({ type: 'spki', format: 'pem' });
  const hash = transactionHash(normalize({ ...bundle.transactions[0], chainId: '1', safe: SAFE, nonce: 0 }));
  const check = (b = bundle, r = receipt, h = hash, k = pem) => offline(r, b, h, k, keccak);
  assert.equal((await check()).safeTxHash, hash);
  assert.deepEqual(bundle.guardefi.erc7730.context.eip712.schemas[0].types, bundle.guardefi.eip712Authorization.types);
  await assert.rejects(check(bundle, receipt, '0x' + '0'.repeat(64)), /hash mismatch/);
  await assert.rejects(check(bundle, { ...receipt, claims: [] }), /claims/);
  await assert.rejects(check(bundle, receipt, hash, generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' })), /pinned key/);
  for (const change of [{ data: '0x00' }, { gasPrice: '1' }, { operation: 1 }, { value: '1' }, { to: SAFE }]) {
    await assert.rejects(check({ ...bundle, transactions: [{ ...bundle.transactions[0], ...change }] }));
  }
});

test('external attester must sign the exact domain-separated receipt with pinned key', () => {
  const { receipt, key } = fixture();
  const signExternal = input => require('node:crypto').sign(null, input, key.privateKey);
  const opts = { publicKey: key.publicKey.export({ type: 'spki', format: 'pem' }), signer: 'external', signExternal };
  const next = signReleaseReceipt(receipt, opts);
  assert.equal(next.attestations[1].signature, receipt.attestations[0].signature);
  assert.throws(() => signReleaseReceipt(receipt, { ...opts, signExternal: () => Buffer.alloc(64) }), /signature/);
});
