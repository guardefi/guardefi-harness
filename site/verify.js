'use strict';
// Only the independently supplied key establishes trust. Bundle metadata,
// decoded parameter labels, and signer names are not trusted inputs.
async function verifyOffline(receipt, bundle, expected, pem, keccak) {
  const check = (ok, error) => { if (!ok) throw Error(error); };
  const bytes = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const utf8 = s => new TextEncoder().encode(s);
  const hex = s => Uint8Array.from(s.match(/../g) || [], x => parseInt(x, 16));
  const sha = async s => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(s))),
    b => b.toString(16).padStart(2, '0')).join('');
  function canonical(x) {
    if (Array.isArray(x)) return '[' + x.map(canonical).join(',') + ']';
    if (x && typeof x === 'object') return '{' + Object.keys(x).sort().map(k => JSON.stringify(k) + ':' + canonical(x[k])).join(',') + '}';
    return JSON.stringify(x);
  }
  const { integrity, attestations, ...body } = receipt;
  const e = body.execution;
  check(body.schema === 'guardefi.release-receipt.v2' && e && Array.isArray(body.claims) && body.claims.length, 'Need v2 receipt with claims and execution binding.');
  const digest = await sha(canonical(body));
  check(digest === integrity?.digest && integrity.onChainCommitment === '0x' + await sha('GuardeFi.ReleaseReceiptCommitment.v1\0' + digest), 'Receipt integrity mismatch.');
  const der = pem.trim().replace(/^-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----$/g, '').replace(/\s/g, '');
  check(Array.isArray(attestations), 'Missing signatures.');
  const key = await crypto.subtle.importKey('spki', bytes(der), 'Ed25519', false, ['verify']);
  const att = attestations?.find(a => a.publicKey === der && a.algorithm === 'Ed25519');
  check(att && await crypto.subtle.verify('Ed25519', key, bytes(att.signature), utf8('GuardeFi.ReleaseReceipt.v1\0' + digest)), 'No valid signature from pinned key.');
  if (body.policy?.expiresAt != null) check(Date.parse(body.policy.expiresAt) > Date.now(), 'Expired or invalid receipt.');
  const tx = bundle.transactions?.[0];
  check(Array.isArray(bundle.transactions) && bundle.transactions.length === 1 && bundle.guardefi?.receiptDigest === digest, 'Need single transaction bound to this receipt.');
  const word = n => {
    check((Number.isSafeInteger(n) || typeof n === 'string' && /^\d+$/.test(n)) && BigInt(n) >= 0n && BigInt(n) < 2n ** 256n, 'Invalid unsigned integer.');
    return BigInt(n).toString(16).padStart(64, '0');
  };
  const addr = a => {
    check(typeof a === 'string' && /^0x[0-9a-f]{40}$/i.test(a), 'Invalid address.');
    return a.slice(2).toLowerCase().padStart(64, '0');
  };
  check(word(bundle.chainId) === word(body.subject.chainId) && BigInt(bundle.chainId) > 0n, 'Chain mismatch.');
  check(addr(tx.to) === addr(e.target) && word(tx.value) === word(e.value) && tx.operation === 0 && e.operation === 0, 'Target, value or operation mismatch.');
  check(typeof tx.data === 'string' && /^0x([0-9a-f]{2})+$/i.test(tx.data), 'Invalid calldata.');
  const data = await keccak(hex(tx.data.slice(2)), 256);
  check('0x' + data === e.calldataHash, 'Calldata mismatch.');
  const safe = bundle.meta.createdFromSafeAddress;
  for (const field of ['safeTxGas', 'baseGas', 'gasPrice', 'gasToken', 'refundReceiver', 'nonce']) {
    check(!(field in tx) && !(field in bundle), 'Unexpected override of ' + field + '.');
  }
  const type = s => keccak(utf8(s), 256);
  const domain = await keccak(hex(await type('EIP712Domain(uint256 chainId,address verifyingContract)') + word(bundle.chainId) + addr(safe)), 256);
  const schema = await type('SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)');
  // This profile only accepts CALL with all gas and refund fields zero.
  const struct = await keccak(hex(schema + addr(tx.to) + word(tx.value) + data + word(0).repeat(6) + word(e.safeNonce)), 256);
  const hash = '0x' + await keccak(hex('1901' + domain + struct), 256);
  check(hash === expected.trim().toLowerCase(), 'Safe hash mismatch. Check nonce, Safe, chain and zero gas/refund profile.');
  return { safeTxHash: hash, safe, chain: bundle.chainId, nonce: e.safeNonce, target: e.target, value: e.value,
    calldata: tx.data, receiptDigest: digest, signedDecision: body.decision, expiry: body.policy?.expiresAt ?? 'No expiry',
    claims: body.claims, behavioralDiff: body.behavioralDiff ?? 'Full diff absent', summary: body.behavioralSummary };
}

if (typeof module !== 'undefined') module.exports = verifyOffline;
else {
  const form = document.querySelector('form');
  const result = document.querySelector('pre');
  let revision = 0;
  form.oninput = () => { revision++; result.textContent = 'Ready for verification.'; };
  form.onsubmit = async event => {
    event.preventDefault();
    const current = ++revision;
    result.textContent = 'Checking…';
    try {
      const read = async input => {
        const file = input.files[0];
        if (!file || file.size > 8 * 1024 * 1024) throw Error('Select JSON files under 8 MiB.');
        return JSON.parse(await file.text());
      };
      const f = form.elements;
      const report = await verifyOffline(await read(f.receipt), await read(f.bundle), f.hash.value, f.key.value, hashwasm.keccak);
      if (current === revision) result.textContent = 'Signature and transaction match.\n' + JSON.stringify(report, null, 2);
    } catch (err) {
      if (current === revision) result.textContent = 'Verification failed. ' + err.message;
    }
  };
}
