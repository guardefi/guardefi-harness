// Safe Multisig Pre-Flight Security Inspector (core/safe-preflight.js).
// Closes the pre-existing Safe module and signer-collusion vectors before
// authorizing or executing a Safe upgrade:
//  1. Zero untrusted Safe modules enabled (since Safe modules bypass GuardManager!)
//  2. Safe owner threshold >= policy minimum
//  3. Safe owners strictly disjoint from SafeReleaseGuard attesters
//  4. Expected SafeReleaseGuard active in SAFE_GUARD_SLOT when required by policy
const { createHash } = require('node:crypto');
const { canonical } = require('./canonical-json');
const { quantity, hex, rpcReader, blockRef } = require('./rpc');

const SCHEMA = 'guardefi.safe-preflight.v2';
const SAFE_GUARD_SLOT = '0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8';
const SAFE_FALLBACK_SLOT = '0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b979918d5';
const SENTINEL_MODULES = '0x0000000000000000000000000000000000000001';
const MODULE_PAGE_SIZE = 50;
const MAX_MODULE_PAGES = 20;
const ADDRESS = /^0x[0-9a-f]{40}$/i;

function sha256(val) {
  return createHash('sha256').update(canonical(val), 'utf8').digest('hex');
}

function wordToAddress(word) {
  if (typeof word !== 'string' || !/^0x0{24}[0-9a-f]{40}$/i.test(word)) return null;
  const a = word.slice(26).toLowerCase();
  return /^0+$/.test(a) ? null : '0x' + a;
}

// Both getOwners() and getModulesPaginated() return one dynamic address array.
// Enforce its canonical offset, exact length and complete ABI words before using it.
function decodeAddressArray(raw, headWords, maxEntries) {
  if (typeof raw !== 'string' || !/^0x[0-9a-f]+$/i.test(raw)) return null;
  const word = (index) => raw.slice(2 + 64 * index, 2 + 64 * (index + 1));
  const count = (raw.length - 2) / 64 - headWords - 1;
  if (!Number.isSafeInteger(count) || count < 0 || count > maxEntries ||
      BigInt('0x' + word(0)) !== BigInt(headWords * 32) || BigInt('0x' + word(headWords)) !== BigInt(count)) return null;
  const addresses = [];
  for (let i = 0; i < count; i++) {
    const address = wordToAddress('0x' + word(headWords + 1 + i));
    if (!address || address === SENTINEL_MODULES) return null;
    addresses.push(address);
  }
  return addresses;
}

async function readSafeModules(call) {
  const seen = new Set();
  let cursor = SENTINEL_MODULES;
  let expectedFirst = null;
  const incomplete = (reason) => ({ modules: [...seen], complete: false, reason });
  for (let page = 0; page < MAX_MODULE_PAGES; page++) {
    const calldata = '0xcc2f8452' + cursor.slice(2).padStart(64, '0') + MODULE_PAGE_SIZE.toString(16).padStart(64, '0');
    const raw = await call(calldata).catch(() => null);
    const modules = decodeAddressArray(raw, 2, MODULE_PAGE_SIZE);
    if (!modules) return incomplete('Module page unavailable or malformed.');
    const next = wordToAddress('0x' + raw.slice(66, 130));
    if (!next || (expectedFirst && modules[0] !== expectedFirst)) return incomplete('Invalid module continuation.');
    for (const module of modules) {
      if (seen.has(module)) return incomplete('Repeated module during pagination.');
      seen.add(module);
    }
    if (next === SENTINEL_MODULES) return { modules: [...seen], complete: true, reason: null };
    if (modules.length !== MODULE_PAGE_SIZE) return incomplete('Short nonterminal module page.');
    // Safe 1.3 reports the first unread entry. Safe 1.4 reports the last returned entry.
    // Both read from the successor of the supplied cursor.
    cursor = modules.at(-1);
    expectedFirst = next === cursor ? null : next;
    if (expectedFirst && seen.has(expectedFirst)) return incomplete('Cyclic module continuation.');
  }
  return incomplete(`Exceeded the limit of ${MAX_MODULE_PAGES} module pages.`);
}

/**
 * Pure deterministic evaluator over observed Safe configuration.
 */
function evaluateSafePreflight({
  safeAddress,
  chainId,
  block,
  blockHash,
  threshold,
  owners = [],
  enabledModules = null, // null means Safe does not expose ModuleManager or read failed
  moduleInventoryError = null,
  activeGuard = null,
  fallbackHandler = null,
  policy = {},
} = {}) {
  if (!ADDRESS.test(safeAddress || '')) throw new Error('Invalid safeAddress.');
  const violations = [];
  const warnings = [];

  const minThreshold = Number(policy.minSafeThreshold ?? 2);
  if (!Number.isSafeInteger(threshold) || threshold < minThreshold) {
    violations.push(`Safe threshold ${threshold} is below required minimum ${minThreshold}.`);
  }

  const normOwners = owners.map((o) => o.toLowerCase());
  if (new Set(normOwners).size !== normOwners.length || normOwners.length < threshold) {
    violations.push('Safe owner set is malformed or smaller than threshold.');
  }

  const attesters = (policy.guardAttesters || []).map((a) => a.toLowerCase());
  const overlapping = normOwners.filter((o) => attesters.includes(o));
  if (overlapping.length > 0) {
    violations.push(`Role separation violation: address(es) ${overlapping.join(', ')} are both Safe owners and Guard attesters.`);
  }

  const allowlistedModules = new Set((policy.allowlistedModules || []).map((m) => m.toLowerCase()));
  if (Array.isArray(enabledModules)) {
    const untrusted = enabledModules.map((m) => m.toLowerCase()).filter((m) => !allowlistedModules.has(m));
    if (untrusted.length > 0) {
      violations.push(`Untrusted Safe module(s) enabled (${untrusted.join(', ')}); modules bypass GuardManager and must be removed.`);
    }
  }
  if (moduleInventoryError || !Array.isArray(enabledModules)) {
    warnings.push(`Safe module inventory incomplete: ${moduleInventoryError || 'Module enumeration unavailable.'}`);
  }

  if (policy.expectedGuard) {
    const exp = policy.expectedGuard.toLowerCase();
    if ((activeGuard || '').toLowerCase() !== exp) {
      violations.push(`Active Safe guard (${activeGuard || 'none'}) does not match required SafeReleaseGuard (${exp}).`);
    }
  }

  const status = violations.length > 0
    ? 'SAFE_PREFLIGHT_FAILED'
    : warnings.length > 0
      ? 'SAFE_PREFLIGHT_REVIEW'
      : 'SAFE_PREFLIGHT_PASSED';

  const body = {
    schema: SCHEMA,
    chainId: String(chainId),
    safeAddress: safeAddress.toLowerCase(),
    block: Number(block),
    blockHash: String(blockHash).toLowerCase(),
    threshold,
    owners: normOwners,
    enabledModules: !moduleInventoryError && Array.isArray(enabledModules) ? enabledModules.map((m) => m.toLowerCase()) : null,
    activeGuard: activeGuard ? activeGuard.toLowerCase() : null,
    fallbackHandler: fallbackHandler ? fallbackHandler.toLowerCase() : null,
    status,
    violations,
    warnings,
  };

  return {
    ...body,
    integrity: { algorithm: 'SHA-256', canonicalization: 'sorted-json-v1', digest: sha256(body) },
  };
}

/**
 * Live block-pinned RPC inspection of a Safe deployment.
 */
async function inspectSafePreflight({ safeAddress, rpcUrl, policy = {}, atBlock = null }) {
  if (!ADDRESS.test(safeAddress || '')) throw new Error('Enter a valid Safe address.');
  const safe = safeAddress.toLowerCase();
  const read = rpcReader(rpcUrl);
  const [chainHex, latest] = await Promise.all([
    read('eth_chainId'),
    read('eth_getBlockByNumber', ['latest', false]),
  ]);
  const chainId = quantity(chainHex).toString();
  const head = blockRef(latest);
  const targetNum = atBlock !== null && atBlock !== undefined ? BigInt(atBlock) : head.number;
  const anchor = targetNum === head.number
    ? head
    : blockRef(await read('eth_getBlockByNumber', [hex(targetNum), false]), targetNum);
  const blockTag = hex(anchor.number);

  // getThreshold() -> 0xe75235b8, getOwners() -> 0xa0e67e2b, getModulesPaginated(address,uint256) -> 0xcc2f8452
  const [threshWord, ownersHex, inventory, guardWord, fallbackWord] = await Promise.all([
    read('eth_call', [{ to: safe, data: '0xe75235b8' }, blockTag]).catch(() => null),
    read('eth_call', [{ to: safe, data: '0xa0e67e2b' }, blockTag]).catch(() => null),
    readSafeModules((data) => read('eth_call', [{ to: safe, data }, blockTag])),
    read('eth_getStorageAt', [safe, SAFE_GUARD_SLOT, blockTag]).catch(() => null),
    read('eth_getStorageAt', [safe, SAFE_FALLBACK_SLOT, blockTag]).catch(() => null),
  ]);

  const recheck = blockRef(await read('eth_getBlockByNumber', [blockTag, false]), anchor.number);
  if (recheck.hash !== anchor.hash) {
    throw new Error('Chain reorganized during Safe preflight inspection; retry.');
  }

  const threshold = threshWord && /^0x[0-9a-f]{64}$/i.test(threshWord) ? Number(BigInt(threshWord)) : 0;
  const owners = decodeAddressArray(ownersHex, 1, Infinity) || [];

  return evaluateSafePreflight({
    safeAddress: safe,
    chainId,
    block: Number(anchor.number),
    blockHash: anchor.hash,
    threshold,
    owners,
    enabledModules: inventory.modules,
    moduleInventoryError: inventory.reason,
    activeGuard: wordToAddress(guardWord),
    fallbackHandler: wordToAddress(fallbackWord),
    policy,
  });
}

module.exports = {
  SCHEMA,
  SAFE_GUARD_SLOT,
  evaluateSafePreflight,
  readSafeModules,
  inspectSafePreflight,
};
