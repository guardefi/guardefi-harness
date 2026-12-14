// Discharge the `proxy` assumption of a transparent-proxy upgrade from chain
// state at one pinned block and from the reviewed bytecode. Every check must
// pass with concrete evidence; any failure, missing input or RPC error leaves
// the assumption open. Nothing here can by itself produce a release verdict.
//
//   admin          the proxy's ERC-1967 admin slot holds the expected ProxyAdmin, which has code
//   implementation the proxy's implementation slot holds the reviewed baseline; no beacon is set
//   code           baseline and candidate implementations on chain match the build artifacts
//                  (immutable ranges masked)
//   clash          no implementation selector collides with the transparent proxy's admin interface
//   initializers   the candidate implementation's recognised Initializable version is at its maximum;
//                  without a recognised lock the check stays open
//   constructor    every storage slot the candidate's constructor can write is a constant slot,
//                  and each is zero on the deployed implementation (other than the Initializable slot)
const { rpcReader, blockRef, hex, quantity } = require('../rpc');
const { explore, immutablesOf } = require('./upgrade-authority');

const SLOTS = {
  implementation: 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbcn,
  admin: 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103n,
  beacon: 0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50n,
  initializable: 0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00n, // OpenZeppelin 5 namespace
};
// The namespace slot ends in a zero byte, which the compiler may shift in, so match its 31 nonzero bytes.
const INITIALIZABLE_PREFIX = SLOTS.initializable.toString(16).slice(0, 62);
// OpenZeppelin 4 and 5 TransparentUpgradeableProxy admin functions.
const PROXY_SELECTORS = {
  'f851a440': 'admin()', '5c60da1b': 'implementation()', '8f283970': 'changeAdmin(address)',
  '3659cfe6': 'upgradeTo(address)', '4f1ef286': 'upgradeToAndCall(address,bytes)',
};
const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const word = (n) => '0x' + n.toString(16).padStart(64, '0');

function maskImmutables(code, ranges) {
  let out = code.toLowerCase().replace(/^0x/, '');
  for (const { start, length } of ranges) out = out.slice(0, start * 2) + '00'.repeat(length) + out.slice((start + length) * 2);
  return out;
}

/**
 * `target`: { rpcUrl, chainId, block, proxy, proxyAdmin, baselineImplementation, candidateImplementation }.
 * `artifact`, `baseArtifact`: Foundry build artifacts of candidate and baseline.
 * Returns { status: 'supported' | 'violated' | 'unresolved', basis, evidence, problems, violations }.
 * `violated`: a defect observed on chain at the pinned block (wrong slot, code drift, clash, open initializers,
 * leftover constructor state). `unresolved`: a check could not be run. A violation outranks unresolved checks.
 */
async function dischargeDeployment(target, { artifact, baseArtifact, read: injected } = {}) {
  const problems = []; // checks that could not be run
  const violations = []; // defects observed at the pinned block
  const evidence = {};
  const open = (reason) => ({ status: 'unresolved', basis: reason || problems.join(' '), evidence, problems: [...problems, ...(reason ? [reason] : [])], violations: [] });
  const violate = (check, detail) => violations.push({ check, detail });
  // Safe-integer numbers are accepted as the same decimal value; anything else must already be a decimal string.
  const decimal = (v) => (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 ? String(v) : v);
  const { rpcUrl, proxy, proxyAdmin, baselineImplementation, candidateImplementation } = target || {};
  const chainId = decimal(target?.chainId);
  const block = decimal(target?.block);
  if (typeof chainId !== 'string' || !/^[1-9][0-9]*$/.test(chainId)) return open('An exact chain ID is required.');
  if (typeof block !== 'string' || !/^(0|[1-9][0-9]*)$/.test(block)) return open('A pinned block number (decimal string) is required.');
  if (![proxy, proxyAdmin, baselineImplementation, candidateImplementation].every((a) => ADDRESS.test(a || ''))) {
    return open('Proxy, ProxyAdmin, baseline and candidate implementation addresses are required.');
  }
  if (!artifact?.deployedBytecode?.object || !baseArtifact?.deployedBytecode?.object) return open('Build artifacts are required.');
  const read = injected || rpcReader(rpcUrl);
  if (quantity(await read('eth_chainId')).toString() !== chainId) return open('RPC chain differs from the expected chain ID.');
  const anchor = blockRef(await read('eth_getBlockByNumber', [hex(BigInt(block)), false]), BigInt(block));
  const at = { blockHash: anchor.hash, requireCanonical: true };
  Object.assign(evidence, { chainId, block, blockHash: anchor.hash });
  const slot = async (address, n) => BigInt(await read('eth_getStorageAt', [address, word(n), at]));
  const code = async (address) => String(await read('eth_getCode', [address, at])).toLowerCase();

  // admin and implementation slots
  const admin = await slot(proxy, SLOTS.admin);
  evidence.adminSlot = word(admin);
  if (admin !== BigInt(proxyAdmin)) violate('admin-slot', `The proxy admin slot holds ${word(admin)}, not the expected ProxyAdmin ${proxyAdmin}.`);
  const adminCode = await code(proxyAdmin);
  evidence.proxyAdminHasCode = adminCode.length > 2;
  if (adminCode.length <= 2) violate('proxy-admin-code', 'The expected ProxyAdmin has no code.');
  const implementation = await slot(proxy, SLOTS.implementation);
  evidence.implementationSlot = word(implementation);
  if (implementation !== BigInt(baselineImplementation)) violate('implementation-slot', `The proxy implementation slot holds ${word(implementation)}, not the reviewed baseline.`);
  const beacon = await slot(proxy, SLOTS.beacon);
  evidence.beaconSlot = word(beacon);
  if (beacon !== 0n) violate('beacon-slot', 'The proxy beacon slot is set.');

  // code identity
  for (const [label, address, art] of [['baseline', baselineImplementation, baseArtifact], ['candidate', candidateImplementation, artifact]]) {
    const expected = art.deployedBytecode.object;
    if (!/^(0x)?([0-9a-f]{2})+$/i.test(expected)) { problems.push(`The ${label} artifact has unlinked or invalid runtime code.`); continue; }
    const ranges = immutablesOf(art);
    const same = maskImmutables(await code(address), ranges) === maskImmutables(expected, ranges);
    evidence[`${label}CodeMatches`] = same;
    if (!same) violate(`${label}-code`, `The ${label} implementation code on chain differs from its build artifact.`);
  }

  // selector clash with the proxy's admin interface
  const selectors = Object.values(artifact.methodIdentifiers || {});
  if (!selectors.length) problems.push('The candidate artifact lists no method identifiers.');
  const clashes = selectors.filter((s) => PROXY_SELECTORS[s]).map((s) => PROXY_SELECTORS[s]);
  evidence.selectorClashes = clashes;
  if (clashes.length) violate('selector-clash', `Implementation selectors collide with the transparent proxy interface: ${clashes.join(', ')}.`);

  // initializers disabled on the candidate implementation. Only a recognised lock can be observed open or closed:
  // an integer `_initialized` (OpenZeppelin 4.6+) or the OpenZeppelin 5 namespace slot that the runtime code can
  // write. Without one, an unguarded initializer can be neither shown nor excluded, so the check stays open.
  // At 0 the lock is open. At its maximum it is closed. In between, initializer() is shut but a reinitializer
  // above the version may still be callable, which the lock alone does not show, so the check stays open.
  const NO_LOCK = 'The candidate has no recognised initializer lock; that it has no open initializer is not established.';
  const judge = (version, max) => {
    if (version === 0n) violate('initializers', 'Initializers are not disabled on the candidate implementation.');
    else if (version !== max) problems.push(`The initializer lock is at version ${version}: initializer() is shut, but whether a reinitializer above ${version} is callable is not established.`);
  };
  const hasInitializer = artifact.storageLayout?.storage?.some(s => s.label === '_initializing' && artifact.storageLayout.types?.[s.type]?.label === 'bool') ||
    Object.keys(artifact.methodIdentifiers || {}).some(name => /^(?:re)?initialize\w*\(/i.test(name));
  const entry = (artifact.storageLayout?.storage || []).find(s => s.label === '_initialized' ||
    (hasInitializer && s.label === 'initialized' && artifact.storageLayout.types?.[s.type]?.label === 'bool'));
  // A proxy version is evidence about that storage context only. Never use
  // it to waive a candidate lock, a migration, or a future reinitializer.
  async function observeProxy(n, offset, bytes) {
    const raw = await read('eth_getStorageAt', [proxy, word(n), at]);
    if (!/^0x[0-9a-f]{64}$/i.test(raw)) throw new Error('Malformed proxy initializer storage word.');
    const version = BigInt.asUintN(bytes * 8, BigInt(raw) >> BigInt(offset * 8));
    evidence.proxyInitialized = { slot: word(n), offset, bytes, value: String(version), nonzero: version !== 0n };
  }
  let initSlot = SLOTS.initializable;
  let lockMask = 0n;
  if (entry) {
    initSlot = BigInt(entry.slot);
    const value = await slot(candidateImplementation, initSlot);
    const type = artifact.storageLayout.types?.[entry.type] || {};
    const bytes = Number(String(type.numberOfBytes || 0));
    const valid = Number.isInteger(entry.offset) && entry.offset >= 0 && Number.isInteger(bytes) && bytes > 0 &&
      entry.offset + bytes <= 32 && (type.label === 'bool' ? bytes === 1 : type.label === 'uint' + (bytes * 8));
    if (valid && hasInitializer) {
      lockMask = ((1n << BigInt(bytes * 8)) - 1n) << BigInt(entry.offset * 8);
      await observeProxy(initSlot, entry.offset, bytes);
    }
    const field = lockMask ? (value & lockMask) >> BigInt(entry.offset * 8) : 0n;
    if (lockMask) evidence.initialized = { slot: word(initSlot), offset: entry.offset, value: field.toString() };
    if (!valid || !hasInitializer) {
      problems.push(NO_LOCK);
    } else if (type.label === 'bool' && field !== 0n) {
      problems.push('The boolean _initialized flag is set on the candidate implementation; it does not show that every initializer is disabled.');
    } else {
      judge(field, (1n << BigInt(8 * bytes)) - 1n);
    }
  } else if (artifact.deployedBytecode.object.toLowerCase().includes(INITIALIZABLE_PREFIX)) {
    const value = await slot(candidateImplementation, initSlot);
    await observeProxy(initSlot, 0, 8);
    const version = value & ((1n << 64n) - 1n);
    evidence.initialized = { slot: word(initSlot), offset: 0, value: version.toString() };
    const max = (1n << 64n) - 1n;
    // The namespace value can appear as a plain constant. It is a lock only if some runtime path can write that
    // slot; when exploration is incomplete or a store goes to a computed slot, that cannot be excluded.
    const runtime = version === max ? null : explore(artifact.deployedBytecode.object, { immutables: immutablesOf(artifact) });
    if (runtime?.complete && !runtime.unknownStores.length && !runtime.stores.includes(SLOTS.initializable)) problems.push(NO_LOCK);
    else { lockMask = max; judge(version, max); }
  } else {
    problems.push(NO_LOCK);
  }

  // constructor-initialized state the proxy would not see
  const creation = artifact.bytecode?.object;
  const ctor = /^(0x)?([0-9a-f]{2})+$/i.test(creation || '') ? explore(creation) : { complete: false, reason: 'unlinked or invalid creation code' };
  if (!ctor.complete) problems.push(`Constructor storage writes could not be enumerated: ${ctor.reason}.`);
  else if (ctor.hashedStores.length || ctor.unknownStores.length || ctor.delegatedBeforeUpgrade.length) {
    problems.push('The constructor writes computed storage slots or delegates execution.');
  } else {
    const written = [];
    for (const n of ctor.stores) {
      // Only the lock bytes are exempt. Packed siblings remain observable.
      const value = (await slot(candidateImplementation, n)) & ~(n === initSlot ? lockMask : 0n);
      if (n === initSlot && lockMask && !value) continue;
      written.push({ slot: word(n), value: word(value) });
      if (value !== 0n) violate('constructor-state', `The constructor leaves slot ${word(n)} set on the implementation; the proxy does not see it.`);
    }
    evidence.constructorSlots = written;
  }

  if (violations.length) {
    return { status: 'violated', basis: violations.map((v) => v.detail).join(' '), evidence, problems, violations };
  }
  if (problems.length) return open(null);
  return {
    status: 'supported',
    basis: `Pinned block ${block} (${anchor.hash}) on chain ${chainId}: ERC-1967 admin slot holds ProxyAdmin ${proxyAdmin.toLowerCase()}, implementation slot holds the reviewed baseline, no beacon; baseline and candidate code match their artifacts; no selector clash with the proxy admin interface; candidate initializers disabled; no constructor state left on the implementation.`,
    evidence,
    problems: [],
    violations: [],
  };
}

/**
 * A deployment target from command-line flags ({ rpc, chain, block, proxy, 'proxy-admin',
 * 'baseline-impl', 'candidate-impl' }), or null when no deployment flag is given. Without
 * --block, the node's current block is read once and pinned, and every later read uses it.
 */
async function deploymentTarget(flags, read = null) {
  const names = ['proxy', 'proxy-admin', 'baseline-impl', 'candidate-impl'];
  if (![...names, 'chain', 'block'].some((n) => flags[n] !== undefined)) return null;
  const missing = [...names, 'chain', 'rpc'].filter((n) => !flags[n]);
  if (missing.length) throw new Error(`Deployment evidence needs --${missing.join(', --')}.`);
  let block = flags.block;
  if (block === undefined) block = quantity(await (read || rpcReader(flags.rpc))('eth_blockNumber')).toString();
  if (!/^(0|[1-9][0-9]*)$/.test(String(block))) throw new Error('--block must be a decimal block number.');
  return { rpcUrl: flags.rpc, chainId: String(flags.chain), block: String(block), proxy: flags.proxy, proxyAdmin: flags['proxy-admin'],
    baselineImplementation: flags['baseline-impl'], candidateImplementation: flags['candidate-impl'] };
}

module.exports = { dischargeDeployment, deploymentTarget, PROXY_SELECTORS };
