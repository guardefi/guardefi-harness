// Continuous Assumption Monitoring (Phase 2).
// Compares a verified Release Receipt's pinned `stateAssumptions` (proxy
// implementation, codehash, external dependencies, scalar getters) against
// current on-chain state so a previously valid SHIP receipt immediately becomes
// STALE / ASSUMPTION_INVALIDATED when a relevant assumption drifts.
const { createHash } = require('node:crypto');
const { canonical } = require('./canonical-json');
const { keccak256 } = require('./keccak');
const { quantity, hex, rpcReader, blockRef } = require('./rpc');
const { verifyReleaseReceipt } = require('./release-receipt');

const SCHEMA = 'guardefi.assumption-monitor-report.v1';
const IMPLEMENTATION_SLOT = '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';
const BEACON_SLOT = '0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50';

function sha256(val) {
  return createHash('sha256').update(canonical(val), 'utf8').digest('hex');
}

function wordToAddress(word) {
  if (typeof word !== 'string' || !/^0x0{24}[0-9a-f]{40}$/i.test(word)) return null;
  const addr = word.slice(26).toLowerCase();
  return /^0+$/.test(addr) ? null : '0x' + addr;
}

/**
 * Pure evaluator: compare a receipt's pinned stateAssumptions against a fresh
 * block-pinned live observation snapshot.
 */
function evaluateReceiptAssumptions(receipt, liveSnapshot) {
  const verified = verifyReleaseReceipt(receipt, { skipExpirationCheck: true });
  const pinned = receipt.stateAssumptions;
  if (!pinned) {
    const body = {
      schema: SCHEMA,
      receiptDigest: verified.digest,
      assumptionStatus: 'INCOMPLETE_OBSERVATION',
      stale: true,
      drifts: ['Receipt contains no pinned stateAssumptions; freshness cannot be confirmed.'],
      observedBlock: liveSnapshot?.block ?? null,
      observedBlockHash: liveSnapshot?.blockHash ?? null,
    };
    return { ...body, integrity: { algorithm: 'SHA-256', canonicalization: 'sorted-json-v1', digest: sha256(body) } };
  }

  const drifts = [];
  if (receipt.subject.chainId && String(liveSnapshot.chainId) !== receipt.subject.chainId) {
    drifts.push(`Chain ID mismatch: pinned ${receipt.subject.chainId}, observed ${liveSnapshot.chainId}.`);
  }
  if (Number(liveSnapshot.block) < Number(pinned.block)) {
    drifts.push(`Observed block ${liveSnapshot.block} predates receipt anchor block ${pinned.block}.`);
  }

  if (pinned.proxyImplementation) {
    const actualImpl = liveSnapshot.proxyImplementation?.toLowerCase() || null;
    if (actualImpl !== pinned.proxyImplementation) {
      drifts.push(`Proxy implementation drifted before execution: pinned ${pinned.proxyImplementation}, live ${actualImpl || 'none'}.`);
    }
  }
  if (pinned.proxyImplementationHash) {
    const actualHash = liveSnapshot.proxyImplementationHash?.toLowerCase() || null;
    if (actualHash !== pinned.proxyImplementationHash) {
      drifts.push(`Proxy implementation codehash drifted: pinned ${pinned.proxyImplementationHash}, live ${actualHash || 'none'}.`);
    }
  }

  const liveDeps = new Map((liveSnapshot.dependencies || []).map((d) => [d.id, d]));
  for (const dep of pinned.dependencies || []) {
    const obs = liveDeps.get(dep.id);
    if (!obs || obs.error) {
      drifts.push(`External dependency ${dep.id} (${dep.address}) observation unavailable: ${obs?.error || 'missing'}.`);
      continue;
    }
    if (dep.codehash && obs.codehash?.toLowerCase() !== dep.codehash) {
      drifts.push(`External dependency ${dep.id} codehash drifted: pinned ${dep.codehash}, live ${obs.codehash || 'empty'}.`);
    }
    if (dep.implementation && obs.implementation?.toLowerCase() !== dep.implementation) {
      drifts.push(`External dependency ${dep.id} implementation drifted: pinned ${dep.implementation}, live ${obs.implementation || 'none'}.`);
    }
    for (const [selector, expectedWord] of Object.entries(dep.getters || {})) {
      const actualWord = obs.getters?.[selector.toLowerCase()] || obs.getters?.[selector] || null;
      if (!actualWord || actualWord.toLowerCase() !== String(expectedWord).toLowerCase()) {
        drifts.push(`External dependency ${dep.id} getter ${selector} drifted: pinned ${expectedWord}, live ${actualWord || 'failed/empty'}.`);
      }
    }
  }

  const assumptionStatus = drifts.length === 0 ? 'ASSUMPTIONS_HOLD' : 'ASSUMPTION_INVALIDATED';
  const body = {
    schema: SCHEMA,
    receiptDigest: verified.digest,
    pinnedBlock: pinned.block,
    pinnedBlockHash: pinned.blockHash,
    observedBlock: Number(liveSnapshot.block),
    observedBlockHash: liveSnapshot.blockHash.toLowerCase(),
    assumptionStatus,
    stale: drifts.length > 0,
    drifts,
  };
  return {
    ...body,
    integrity: { algorithm: 'SHA-256', canonicalization: 'sorted-json-v1', digest: sha256(body) },
  };
}

/**
 * Live block-pinned RPC monitor for a receipt's stateAssumptions.
 */
async function monitorReceiptAssumptions({ receipt, rpcUrl, atBlock = null }) {
  verifyReleaseReceipt(receipt, { skipExpirationCheck: true });
  const pinned = receipt.stateAssumptions;
  if (!pinned) return evaluateReceiptAssumptions(receipt, null);

  const read = rpcReader(rpcUrl);
  const [chainHex, latestBlock] = await Promise.all([
    read('eth_chainId'),
    read('eth_getBlockByNumber', ['latest', false]),
  ]);
  const chainId = quantity(chainHex).toString();
  const head = blockRef(latestBlock);
  const targetNum = atBlock !== null && atBlock !== undefined ? BigInt(atBlock) : head.number;
  const anchor = targetNum === head.number
    ? head
    : blockRef(await read('eth_getBlockByNumber', [hex(targetNum), false]), targetNum);
  const blockTag = hex(anchor.number);

  let proxyImplementation = null;
  let proxyImplementationHash = null;
  if (receipt.subject.proxy) {
    const slotVal = await read('eth_getStorageAt', [receipt.subject.proxy, IMPLEMENTATION_SLOT, blockTag]).catch(() => null);
    proxyImplementation = wordToAddress(slotVal);
    if (!proxyImplementation) {
      const implRet = await read('eth_call', [{ to: receipt.subject.proxy, data: '0x5c60da1b' }, blockTag]).catch(() => null);
      proxyImplementation = wordToAddress(implRet);
    }
    if (proxyImplementation) {
      const code = await read('eth_getCode', [proxyImplementation, blockTag]);
      proxyImplementationHash = code && code !== '0x' ? keccak256(code) : null;
    }
  }

  const dependencies = await Promise.all((pinned.dependencies || []).map(async (dep) => {
    try {
      const code = await read('eth_getCode', [dep.address, blockTag]);
      const codehash = code && code !== '0x' ? keccak256(code) : null;
      let implementation = null;
      if (dep.implementation) {
        const s = await read('eth_getStorageAt', [dep.address, IMPLEMENTATION_SLOT, blockTag]).catch(() => null);
        implementation = wordToAddress(s);
        if (!implementation) {
          const b = wordToAddress(await read('eth_getStorageAt', [dep.address, BEACON_SLOT, blockTag]).catch(() => null));
          const target = b || dep.address;
          const r = await read('eth_call', [{ to: target, data: '0x5c60da1b' }, blockTag]).catch(() => null);
          implementation = wordToAddress(r);
        }
      }
      const getters = {};
      for (const selector of Object.keys(dep.getters || {})) {
        getters[selector.toLowerCase()] = await read('eth_call', [{ to: dep.address, data: selector }, blockTag]).catch(() => null);
      }
      return { id: dep.id, codehash, implementation, getters };
    } catch (error) {
      return { id: dep.id, error: error.message };
    }
  }));

  const recheck = blockRef(await read('eth_getBlockByNumber', [blockTag, false]), anchor.number);
  if (recheck.hash !== anchor.hash) {
    throw new Error('Chain reorganized while monitoring receipt assumptions; retry observation.');
  }

  return evaluateReceiptAssumptions(receipt, {
    chainId,
    block: Number(anchor.number),
    blockHash: anchor.hash,
    proxyImplementation,
    proxyImplementationHash,
    dependencies,
  });
}

module.exports = {
  SCHEMA,
  evaluateReceiptAssumptions,
  monitorReceiptAssumptions,
};
