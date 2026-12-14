// Post-Deployment Reconciliation (Phase 2).
// Verifies after on-chain execution that the mined transaction, live proxy
// implementation address, live EXTCODEHASH, and post-upgrade ISL scalar getters
// match the authorized Protocol Release Receipt.
const { createHash } = require('node:crypto');
const { canonical } = require('./canonical-json');
const { keccak256 } = require('./keccak');
const { quantity, hex, rpcReader, blockRef } = require('./rpc');
const { verifyReleaseReceipt } = require('./release-receipt');
const { parseISL } = require('./isl/getter-profile');

const SCHEMA = 'guardefi.reconciliation-report.v1';
const IMPLEMENTATION_SLOT = '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';

function sha256(val) {
  return createHash('sha256').update(canonical(val), 'utf8').digest('hex');
}

function wordToAddress(word) {
  if (typeof word !== 'string' || !/^0x0{24}[0-9a-f]{40}$/i.test(word)) return null;
  const addr = word.slice(26).toLowerCase();
  return /^0+$/.test(addr) ? null : '0x' + addr;
}

function evaluateGetterPredicate(prop, wordHex) {
  if (typeof wordHex !== 'string' || !/^0x[0-9a-f]{64}$/i.test(wordHex)) {
    return { id: prop.id, signature: prop.signature, status: 'inconclusive', observed: null };
  }
  const value = BigInt(wordHex);
  const expected = prop.kind === 'bool' ? (prop.literal === 'true' ? 1n : 0n) : BigInt(prop.literal);
  if (prop.kind === 'bool' && value > 1n) {
    return { id: prop.id, signature: prop.signature, status: 'inconclusive', observed: value.toString() };
  }
  let ok = false;
  switch (prop.op) {
    case '==': ok = value === expected; break;
    case '!=': ok = value !== expected; break;
    case '<': ok = value < expected; break;
    case '<=': ok = value <= expected; break;
    case '>': ok = value > expected; break;
    case '>=': ok = value >= expected; break;
  }
  return { id: prop.id, signature: prop.signature, status: ok ? 'satisfied' : 'violated', observed: value.toString() };
}

/**
 * Pure deterministic evaluator comparing an authorized Release Receipt against
 * observed post-deployment chain state.
 */
function evaluateReconciliationSnapshot({ receipt, txObservation, liveState, postIslChecks = [] }) {
  const verified = verifyReleaseReceipt(receipt, { skipExpirationCheck: true });
  const discrepancies = [];

  if (receipt.subject.chainId && String(liveState.chainId) !== receipt.subject.chainId) {
    discrepancies.push(`Chain mismatch: receipt=${receipt.subject.chainId}, live=${liveState.chainId}`);
  }
  if (txObservation) {
    if (txObservation.status !== '0x1' && txObservation.status !== 1 && txObservation.status !== true) {
      discrepancies.push(`Upgrade transaction ${txObservation.txHash} failed on-chain (status=${txObservation.status}).`);
    }
    if (receipt.subject.block !== null && Number(txObservation.blockNumber) < Number(receipt.subject.block)) {
      discrepancies.push(`Transaction block ${txObservation.blockNumber} predates receipt anchor block ${receipt.subject.block}.`);
    }
  }

  const expectedAddr = receipt.subject.candidate.address?.toLowerCase() || null;
  const actualAddr = liveState.implementationAddress?.toLowerCase() || null;
  if (expectedAddr && actualAddr !== expectedAddr) {
    discrepancies.push(`Deployed implementation address mismatch: authorized=${expectedAddr}, deployed=${actualAddr || 'none'}`);
  }

  const expectedCodehash = receipt.subject.candidate.bytecodeHash.toLowerCase();
  const actualCodehash = liveState.implementationCodehash?.toLowerCase() || null;
  if (actualCodehash !== expectedCodehash) {
    discrepancies.push(`Deployed EXTCODEHASH mismatch: authorized=${expectedCodehash}, deployed=${actualCodehash || 'empty'}`);
  }

  for (const check of postIslChecks) {
    if (check.status === 'violated') {
      discrepancies.push(`Post-deployment ISL invariant violated: ${check.id} (observed=${check.observed})`);
    } else if (check.status !== 'satisfied') {
      discrepancies.push(`Post-deployment ISL invariant inconclusive: ${check.id}`);
    }
  }

  const txFailed = txObservation && txObservation.status !== '0x1' && txObservation.status !== 1 && txObservation.status !== true;
  const status = txFailed
    ? 'EXECUTION_FAILED'
    : discrepancies.length === 0
      ? 'RECONCILED_MATCH'
      : 'UNAUTHORIZED_DRIFT';

  const body = {
    schema: SCHEMA,
    receiptId: receipt.id,
    receiptDigest: verified.digest,
    authorizedDecision: verified.decision,
    status,
    matchesAuthorizedRelease: status === 'RECONCILED_MATCH',
    chainId: String(liveState.chainId),
    proxy: receipt.subject.proxy,
    txHash: txObservation?.txHash || null,
    reconciledBlock: Number(liveState.block),
    reconciledBlockHash: liveState.blockHash.toLowerCase(),
    authorizedCandidate: {
      address: expectedAddr,
      bytecodeHash: expectedCodehash,
    },
    deployedCandidate: {
      address: actualAddr,
      bytecodeHash: actualCodehash,
    },
    postDeploymentIslChecks: postIslChecks,
    discrepancies,
    boundaryNotice: 'Post-deployment reconciliation proves the live proxy points to the authorized runtime bytecode hash and satisfies observed scalar getters at the reconciled block; it does not extend bounded symbolic verification claims.',
  };

  return {
    ...body,
    integrity: { algorithm: 'SHA-256', canonicalization: 'sorted-json-v1', digest: sha256(body) },
  };
}

/**
 * Live RPC post-deployment reconciliation after an upgrade transaction mines.
 */
async function reconcileDeployedRelease({ receipt, txHash = null, rpcUrl, islSources = [], atBlock = null }) {
  verifyReleaseReceipt(receipt, { skipExpirationCheck: true });
  if (!receipt.subject.proxy) throw new Error('Reconciliation requires a receipt with a target proxy address.');

  const read = rpcReader(rpcUrl);
  const [chainHex, latestBlock] = await Promise.all([
    read('eth_chainId'),
    read('eth_getBlockByNumber', ['latest', false]),
  ]);
  const chainId = quantity(chainHex).toString();
  const head = blockRef(latestBlock);

  let txObservation = null;
  let targetBlockNum = atBlock !== null && atBlock !== undefined ? BigInt(atBlock) : head.number;
  if (txHash) {
    const txReceipt = await read('eth_getTransactionReceipt', [txHash]);
    if (!txReceipt) throw new Error(`Transaction receipt not found for ${txHash}.`);
    txObservation = {
      txHash: txHash.toLowerCase(),
      blockNumber: Number(quantity(txReceipt.blockNumber)),
      blockHash: txReceipt.blockHash.toLowerCase(),
      status: txReceipt.status,
      gasUsed: Number(quantity(txReceipt.gasUsed)),
      to: txReceipt.to?.toLowerCase() || null,
    };
    if (atBlock === null || atBlock === undefined) {
      targetBlockNum = quantity(txReceipt.blockNumber);
    }
  }

  const anchor = targetBlockNum === head.number
    ? head
    : blockRef(await read('eth_getBlockByNumber', [hex(targetBlockNum), false]), targetBlockNum);
  const blockTag = hex(anchor.number);

  let implAddr = wordToAddress(await read('eth_getStorageAt', [receipt.subject.proxy, IMPLEMENTATION_SLOT, blockTag]).catch(() => null));
  if (!implAddr) {
    const ret = await read('eth_call', [{ to: receipt.subject.proxy, data: '0x5c60da1b' }, blockTag]).catch(() => null);
    implAddr = wordToAddress(ret);
  }
  const code = implAddr ? await read('eth_getCode', [implAddr, blockTag]) : '0x';
  const implCodehash = code && code !== '0x' ? keccak256(code) : null;

  const postIslChecks = [];
  for (const src of islSources) {
    const parsed = parseISL(src);
    for (const prop of parsed.properties) {
      const selector = keccak256(prop.signature).slice(0, 10);
      const word = await read('eth_call', [{ to: receipt.subject.proxy, data: selector }, blockTag]).catch(() => null);
      postIslChecks.push(evaluateGetterPredicate(prop, word));
    }
  }

  const recheck = blockRef(await read('eth_getBlockByNumber', [blockTag, false]), anchor.number);
  if (recheck.hash !== anchor.hash) {
    throw new Error('Chain reorganized during post-deployment reconciliation; retry.');
  }

  return evaluateReconciliationSnapshot({
    receipt,
    txObservation,
    liveState: {
      chainId,
      block: Number(anchor.number),
      blockHash: anchor.hash,
      implementationAddress: implAddr,
      implementationCodehash: implCodehash,
    },
    postIslChecks,
  });
}

module.exports = {
  SCHEMA,
  evaluateReconciliationSnapshot,
  reconcileDeployedRelease,
};
