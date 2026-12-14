// GuardeFi Authority Graph: who can upgrade, pause, mint, withdraw, set fees or administer each
// contract of a protocol, at one pinned, confirmed block, through which principals, with which
// delay and signer threshold.
//
// Sources, in order of strength:
//   - storage slots (EIP-1967 admin / beacon / implementation, Safe guard),
//   - view calls at the pinned block hash (owner, pendingOwner, Safe owners/threshold/modules, getMinDelay,
//     hasRole, getRoleAdmin, getRoleMemberCount/getRoleMember),
//   - AccessControl membership replayed from RoleGranted / RoleRevoked / RoleAdminChanged logs and
//     reconciled against hasRole/getRoleAdmin (and enumeration when available) at the pinned block,
//   - differential eth_call simulation (candidate succeeds, a control address reverts) to decide who passes
//     an upgrade gate or an owner-gated function from a supplied ABI,
//   - role names (MINTER_ROLE -> mint): a naming heuristic, labelled `basis: 'role-name'`.
// Anything that cannot be decided is listed in `unresolved` and makes the affected answer incomplete;
// it is never reported as "nobody can".
const { createHash } = require('node:crypto');
const { readSafeModules } = require('../core/safe-preflight');
const { canonical } = require('../core/canonical-json');
const { keccak256 } = require('../core/keccak');
const { HASH, hex, quantity, blockRef } = require('../core/rpc');

const SCHEMA = 'guardefi.authority-graph.v1';
const ZERO = '0x' + '0'.repeat(40);
const ZERO32 = '0x' + '0'.repeat(64);
// Probe caller with no authority. Derived, so it is not a well-known address that may hold roles.
const CONTROL = '0x' + keccak256('guardefi.authority-graph.control-caller').slice(-40);
const SLOTS = {
  implementation: '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc',
  admin: '0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103',
  beacon: '0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50',
  safeGuard: '0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8',
  // Pre-ERC-1967 ZeppelinOS AdminUpgradeabilityProxy (USDC and other 2018-era proxies): keccak256("org.zeppelinos.proxy.*").
  zosImplementation: '0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3',
  zosAdmin: '0x10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11bc4e7a1ff9390b',
};
const TOPIC = {
  granted: keccak256('RoleGranted(bytes32,address,address)'),
  revoked: keccak256('RoleRevoked(bytes32,address,address)'),
  adminChanged: keccak256('RoleAdminChanged(bytes32,bytes32,bytes32)'),
};
const EVENT_NAME = { [TOPIC.granted]: 'RoleGranted', [TOPIC.revoked]: 'RoleRevoked', [TOPIC.adminChanged]: 'RoleAdminChanged' };
const KNOWN_ROLES = ['DEFAULT_ADMIN_ROLE', 'TIMELOCK_ADMIN_ROLE', 'ADMIN_ROLE', 'PROPOSER_ROLE', 'EXECUTOR_ROLE', 'CANCELLER_ROLE',
  'MINTER_ROLE', 'BURNER_ROLE', 'PAUSER_ROLE', 'UNPAUSER_ROLE', 'UPGRADER_ROLE', 'WITHDRAWER_ROLE', 'SWEEPER_ROLE', 'RESCUER_ROLE',
  'TREASURER_ROLE', 'FEE_MANAGER_ROLE', 'FEE_SETTER_ROLE', 'GUARDIAN_ROLE', 'OPERATOR_ROLE', 'MANAGER_ROLE', 'UPGRADER_ADMIN_ROLE',
  'MINTER_ADMIN_ROLE', 'PAUSER_ADMIN_ROLE'];
const roleId = (name) => (name === 'DEFAULT_ADMIN_ROLE' ? ZERO32 : keccak256(name));
const ROLE_NAME = Object.fromEntries(KNOWN_ROLES.map((n) => [roleId(n), n]));
const CAPABILITIES = ['upgrade', 'pause', 'mint', 'withdraw', 'setFee', 'admin', 'grantRole'];
// Owner-gated function names per capability (used only with a supplied ABI and confirmed by simulation).
// Functions that can exercise each capability, by name. Order matters: the first match wins.
const CAP_FUNCTION = {
  grantRole: /^(grantRole|revokeRole)$/,
  admin: /^(transferOwnership|renounceOwnership|acceptOwnership|set\w*(Owner|Admin)|change\w*(Owner|Admin))$/i,
  upgrade: /^(upgrade\w*|setImplementation|changeImplementation|diamondCut|setBeacon)$/i,
  pause: /^(pause|unpause)$/i, mint: /^mint/i, withdraw: /^(withdraw|sweep|rescue|recover|skim)/i, setFee: /^set\w*Fee/i,
};

const sha256 = (text) => createHash('sha256').update(text, 'utf8').digest('hex');
const selector = (sig) => keccak256(sig).slice(0, 10);
const word = (v) => (typeof v === 'string' ? v.toLowerCase().replace(/^0x/, '') : BigInt(v).toString(16)).padStart(64, '0');
const isWord = (out) => typeof out === 'string' && HASH.test(out);
const asAddress = (out) => (isWord(out) && /^0x0{24}/i.test(out) ? '0x' + out.slice(-40).toLowerCase() : null);
const topicAddress = (t) => '0x' + t.slice(-40).toLowerCase();
const sortUnique = (xs) => [...new Set(xs)].sort();

/** Capability a role grants on its own contract, from its name. null when the name says nothing. */
function roleCapability(name, isTimelock) {
  if (!name) return null;
  if (['DEFAULT_ADMIN_ROLE', 'TIMELOCK_ADMIN_ROLE', 'ADMIN_ROLE'].includes(name)) return 'admin';
  if (/_ADMIN_ROLE$/.test(name)) return null; // power is grantRole on the administered role, modelled by role admins
  if (isTimelock && name === 'PROPOSER_ROLE') return 'propose';
  if (isTimelock && name === 'EXECUTOR_ROLE') return 'execute';
  if (isTimelock && name === 'CANCELLER_ROLE') return 'cancel';
  if (/UPGRADE/.test(name)) return 'upgrade';
  if (/PAUSE/.test(name)) return 'pause';
  if (/MINT/.test(name)) return 'mint';
  if (/WITHDRAW|SWEEP|RESCUE|TREASUR/.test(name)) return 'withdraw';
  if (/FEE/.test(name)) return 'setFee';
  return null;
}

function decodeAddressArray(out, at = 0) {
  if (typeof out !== 'string' || !/^0x([0-9a-f]{2})*$/i.test(out) || out.length < 130) return null;
  const buf = Buffer.from(out.slice(2), 'hex');
  const offset = Number(BigInt('0x' + buf.subarray(at, at + 32).toString('hex')));
  if (offset + 32 > buf.length) return null;
  const n = Number(BigInt('0x' + buf.subarray(offset, offset + 32).toString('hex')));
  if (n > 1024 || offset + 32 + n * 32 > buf.length) return null;
  return Array.from({ length: n }, (_, i) => '0x' + buf.subarray(offset + 44 + i * 32, offset + 64 + i * 32).toString('hex'));
}

/** Encode static arguments for a probe call. null when any input is dynamic. */
function encodeProbe(fn, caller) {
  const parts = [];
  for (const input of fn.inputs || []) {
    const t = input.type;
    if (t === 'address') parts.push(word(caller));
    else if (/^u?int\d*$/.test(t) || t === 'bool') parts.push(word(1));
    else if (/^bytes([1-9]|[12]\d|3[0-2])$/.test(t)) parts.push(word(0));
    else return null;
  }
  return selector(`${fn.name}(${(fn.inputs || []).map((i) => i.type).join(',')})`) + parts.join('');
}

/**
 * Selectors a contract's dispatcher compares calldata against: PUSH3/PUSH4 operands followed by EQ
 * (directly or after one DUP/SWAP). Over-approximates, which can only make coverage look incomplete.
 */
function dispatchedSelectors(code) {
  const bytes = Buffer.from(String(code || '0x').slice(2), 'hex');
  const out = new Set();
  for (let i = 0; i < bytes.length; i++) {
    const op = bytes[i];
    if (op >= 0x60 && op <= 0x7f) {
      const n = op - 0x5f;
      if ((n === 3 || n === 4) && i + n + 1 < bytes.length) {
        const next = bytes[i + n + 1];
        const after = bytes[i + n + 2];
        if (next === 0x14 || ((next >= 0x80 && next <= 0x9f) && after === 0x14)) out.add('0x' + bytes.subarray(i + 1, i + 1 + n).toString('hex').padStart(8, '0'));
      }
      i += n;
    }
  }
  return out;
}
// Selectors handled by a recognised proxy gate rather than by the supplied ABI.
const PROXY_SELECTORS = new Set(['upgradeTo(address)', 'upgradeToAndCall(address,bytes)', 'proxiableUUID()', 'implementation()', 'admin()', 'changeAdmin(address)'].map(selector));

function makeContext(read, pinned, options) {
  const tag = { blockHash: pinned.hash, requireCanonical: true };
  const ctx = {
    read, pinned, tag, options, unresolved: [],
    async call(to, data, from) {
      try {
        const out = await read('eth_call', [{ to, data, ...(from ? { from } : {}) }, tag]);
        return typeof out === 'string' && /^0x([0-9a-f]{2})*$/i.test(out) ? out.toLowerCase() : null;
      } catch { return null; }
    },
    /** true: succeeded; false: reverted; null: transport or provider error (undetermined). */
    async probe(to, data, from) {
      try { await read('eth_call', [{ to, data, from, gas: '0x1c9c380' }, tag]); return true; } catch (e) { return e && e.rpcCode !== undefined ? false : null; }
    },
    storage: (address, slot) => read('eth_getStorageAt', [address, slot, tag]),
    code: (address) => read('eth_getCode', [address, tag]),
  };
  return ctx;
}

/** First block at which `address` has code, by binary search over archive state. */
async function deploymentBlock(read, address, upTo) {
  let lo = 0n;
  let hi = upTo;
  while (lo < hi) {
    const mid = (lo + hi) / 2n;
    const code = await read('eth_getCode', [address, hex(mid)]);
    if (code && code !== '0x') hi = mid; else lo = mid + 1n;
  }
  return lo;
}

/**
 * Fetch every RoleGranted / RoleRevoked / RoleAdminChanged log of `address` in [from, to].
 * A range that errors, returns malformed logs or reaches `maxLogs` (a provider result cap) is split in half;
 * a single block that still fails is recorded as a gap. Nothing is silently dropped.
 */
async function fetchRoleLogs(ctx, address, from, to) {
  const { chunk = 5000n, maxLogs = null, maxRequests = 4000 } = ctx.options;
  const logs = [];
  const gaps = [];
  let requests = 0;
  const valid = (l, a, b) => l && l.address?.toLowerCase() === address && l.removed !== true && Array.isArray(l.topics)
    && EVENT_NAME[l.topics[0]] && l.topics.length === 4 && HASH.test(l.blockHash || '') && HASH.test(l.transactionHash || '')
    && (() => { try { const n = quantity(l.blockNumber); quantity(l.logIndex); return n >= a && n <= b; } catch { return false; } })();
  const fetchRange = async (a, b) => {
    if (requests >= maxRequests) { gaps.push({ from: a.toString(), to: b.toString(), reason: 'request budget exhausted' }); return; }
    requests++;
    let out = null;
    let reason;
    try {
      out = await ctx.read('eth_getLogs', [{ address, fromBlock: hex(a), toBlock: hex(b), topics: [[TOPIC.granted, TOPIC.revoked, TOPIC.adminChanged]] }]);
      if (!Array.isArray(out)) reason = 'provider returned a non-array result';
      else if (maxLogs !== null && out.length >= maxLogs) reason = `provider result cap (${maxLogs}) reached; result may be truncated`;
      else if (!out.every((l) => valid(l, a, b))) reason = 'provider returned malformed, removed or out-of-range logs';
    } catch (e) { reason = `provider error${e?.rpcCode !== undefined ? ` ${e.rpcCode}` : ''}`; }
    if (!reason) { logs.push(...out); return; }
    if (a === b) { gaps.push({ from: a.toString(), to: b.toString(), reason }); return; }
    const mid = (a + b) / 2n;
    await fetchRange(a, mid);
    await fetchRange(mid + 1n, b);
  };
  for (let start = from; start <= to; start += BigInt(chunk)) {
    const end = start + BigInt(chunk) - 1n > to ? to : start + BigInt(chunk) - 1n;
    await fetchRange(start, end);
  }
  // Adjacent gaps with the same reason are one gap: a provider that refuses every range must not yield thousands.
  const merged = [];
  for (const g of gaps) {
    const last = merged.at(-1);
    if (last && last.reason === g.reason && BigInt(last.to) + 1n === BigInt(g.from)) last.to = g.to;
    else merged.push({ ...g });
  }
  const parsed = logs.map((l) => ({
    event: EVENT_NAME[l.topics[0]], blockNumber: quantity(l.blockNumber).toString(), blockHash: l.blockHash.toLowerCase(),
    logIndex: quantity(l.logIndex).toString(), transactionHash: l.transactionHash.toLowerCase(), role: l.topics[1].toLowerCase(),
    ...(l.topics[0] === TOPIC.adminChanged
      ? { previousAdminRole: l.topics[2].toLowerCase(), newAdminRole: l.topics[3].toLowerCase() }
      : { account: topicAddress(l.topics[2]), sender: topicAddress(l.topics[3]) }),
  })).sort((x, y) => {
    const d = BigInt(x.blockNumber) - BigInt(y.blockNumber) || BigInt(x.logIndex) - BigInt(y.logIndex);
    return d > 0n ? 1 : d < 0n ? -1 : 0;
  });
  return { logs: parsed, gaps: merged };
}

/** Replay role history and reconcile it with on-chain state at the pinned block. */
async function resolveRoles(ctx, node, abiRoleNames) {
  const address = node.address;
  const pinnedNumber = BigInt(ctx.pinned.number);
  let from;
  let fromNote = null;
  const override = ctx.options.fromBlock?.[address] ?? (typeof ctx.options.fromBlock !== 'object' ? ctx.options.fromBlock : null);
  if (override !== null && override !== undefined) from = BigInt(override);
  else {
    try { from = await deploymentBlock(ctx.read, address, pinnedNumber); } catch { from = 0n; fromNote = 'deployment block unknown (no archive state); indexed from block 0'; }
  }
  const { logs, gaps } = await fetchRoleLogs(ctx, address, from, pinnedNumber);
  const members = new Map();
  const seen = new Map();
  const admins = new Map();
  const touch = (role) => { if (!members.has(role)) { members.set(role, new Set()); seen.set(role, new Set()); } };
  for (const l of logs) {
    touch(l.role);
    if (l.event === 'RoleGranted') { members.get(l.role).add(l.account); seen.get(l.role).add(l.account); }
    else if (l.event === 'RoleRevoked') { members.get(l.role).delete(l.account); seen.get(l.role).add(l.account); }
    else { admins.set(l.role, l.newAdminRole); touch(l.newAdminRole); }
  }
  const enumerable = isWord(await ctx.call(address, selector('getRoleMemberCount(bytes32)') + word(ZERO32)));
  const names = { ...ROLE_NAME, ...abiRoleNames };
  const roles = {};
  for (const role of [...members.keys()].sort()) {
    const reasons = [];
    if (gaps.length) {
      const shown = gaps.slice(0, 5).map((g) => `${g.from}-${g.to} (${g.reason})`).join('; ');
      reasons.push(`role log history has ${gaps.length} gap(s): ${shown}${gaps.length > 5 ? `; and ${gaps.length - 5} more (see history.gaps)` : ''}`);
    }
    const expectedAdmin = admins.get(role) || ZERO32;
    const onchainAdmin = await ctx.call(address, selector('getRoleAdmin(bytes32)') + word(role));
    if (!isWord(onchainAdmin)) reasons.push('getRoleAdmin unreadable at the pinned block');
    else if (onchainAdmin !== expectedAdmin) reasons.push(`replayed admin ${expectedAdmin} but getRoleAdmin returns ${onchainAdmin}`);
    for (const account of [...seen.get(role)].sort()) {
      const out = await ctx.call(address, selector('hasRole(bytes32,address)') + word(role) + word(account));
      if (!isWord(out)) { reasons.push(`hasRole(${account}) unreadable`); continue; }
      const has = BigInt(out) === 1n;
      if (has !== members.get(role).has(account)) reasons.push(`replay says ${account} ${has ? 'lacks' : 'holds'} the role but hasRole returns ${has}`);
    }
    if (enumerable) {
      const count = await ctx.call(address, selector('getRoleMemberCount(bytes32)') + word(role));
      const listed = [];
      const n = isWord(count) ? BigInt(count) : -1n;
      if (n < 0n || n > 256n) reasons.push('getRoleMemberCount unreadable or too large');
      for (let i = 0n; i < n && n <= 256n; i++) {
        const m = asAddress(await ctx.call(address, selector('getRoleMember(bytes32,uint256)') + word(role) + word(i)));
        if (m) listed.push(m); else reasons.push(`getRoleMember(${i}) unreadable`);
      }
      if (canonical(sortUnique(listed)) !== canonical([...members.get(role)].sort())) reasons.push(`enumeration lists ${sortUnique(listed).join(',') || 'none'}, replay gives ${[...members.get(role)].sort().join(',') || 'none'}`);
    }
    roles[role] = {
      name: names[role] || null, admin: expectedAdmin, members: [...members.get(role)].sort(),
      status: reasons.length ? 'unresolved' : 'resolved', ...(reasons.length ? { reasons: sortUnique(reasons) } : {}),
    };
    if (reasons.length) ctx.unresolved.push(`${address}: role ${names[role] || role} unresolved: ${sortUnique(reasons).join('; ')}`);
  }
  if (gaps.length && !logs.length) ctx.unresolved.push(`${address}: AccessControl role history could not be read; no role is known.`);
  if (fromNote) ctx.unresolved.push(`${address}: ${fromNote}.`);
  node.accessControl = { enumerable, roles };
  node.history = { fromBlock: from.toString(), toBlock: ctx.pinned.number, complete: gaps.length === 0, gaps, logs };
}

/** Read one address at the pinned block. Returns the node and the addresses it references. */
async function inspect(ctx, address, abi) {
  if (address === ZERO) return { node: { address, kind: 'anyone' }, refs: [] };
  const code = await ctx.code(address);
  if (code === '0x') return { node: { address, kind: 'eoa' }, refs: [] };
  const node = { address, kind: 'contract', codeHash: keccak256(code) };
  const refs = [];
  // Proxy slots.
  const [impl, admin, beacon] = await Promise.all(['implementation', 'admin', 'beacon'].map((k) => ctx.storage(address, SLOTS[k])));
  let implementation = asAddress(impl) !== ZERO ? asAddress(impl) : null;
  let adminAddr = asAddress(admin) !== ZERO ? asAddress(admin) : null;
  let adminSlot = SLOTS.admin;
  if (!implementation && !adminAddr && !(asAddress(beacon) && asAddress(beacon) !== ZERO)) {
    const [zImpl, zAdmin] = await Promise.all([ctx.storage(address, SLOTS.zosImplementation), ctx.storage(address, SLOTS.zosAdmin)]);
    if (asAddress(zAdmin) && asAddress(zAdmin) !== ZERO) {
      implementation = asAddress(zImpl) !== ZERO ? asAddress(zImpl) : null;
      adminAddr = asAddress(zAdmin);
      adminSlot = SLOTS.zosAdmin;
    }
  }
  const beaconAddr = asAddress(beacon) !== ZERO ? asAddress(beacon) : null;
  if (beaconAddr) {
    node.kind = 'proxy';
    node.proxy = { type: 'beacon', beacon: beaconAddr, implementation: asAddress(await ctx.call(beaconAddr, selector('implementation()'))) };
    refs.push(beaconAddr);
  } else if (adminAddr) {
    node.kind = 'proxy';
    node.proxy = { type: 'transparent', admin: adminAddr, implementation, ...(adminSlot !== SLOTS.admin ? { adminSlot } : {}) };
    refs.push(adminAddr);
  } else if (implementation) {
    node.kind = 'proxy';
    const uuid = await ctx.call(implementation, selector('proxiableUUID()'));
    node.proxy = { type: uuid === SLOTS.implementation ? 'uups' : 'erc1967-unknown', implementation };
    if (node.proxy.type !== 'uups') {
      node.proxy.gate = { status: 'unresolved', reason: 'ERC-1967 implementation slot set, but no admin slot, beacon or proxiableUUID: the upgrade gate is not a recognised pattern (custom guard, signature or attestation gate)' };
      ctx.unresolved.push(`${address}: ${node.proxy.gate.reason}.`);
    }
  }
  // Safe.
  const owners = decodeAddressArray(await ctx.call(address, selector('getOwners()')));
  const threshold = await ctx.call(address, selector('getThreshold()'));
  if (owners && isWord(threshold)) {
    node.kind = 'safe';
    const { modules, complete, reason } = await readSafeModules((data) => ctx.call(address, data));
    if (!complete) ctx.unresolved.push(`${address}: Safe modules could not be fully enumerated. ${reason}`);
    const guard = asAddress(await ctx.storage(address, SLOTS.safeGuard));
    node.safe = { owners: sortUnique(owners.map((o) => o.toLowerCase())), threshold: BigInt(threshold).toString(), modules: sortUnique(modules), modulesComplete: complete, guard: guard && guard !== ZERO ? guard : null };
    refs.push(...node.safe.owners, ...node.safe.modules);
  }
  // Ownable / Ownable2Step.
  const owner = asAddress(await ctx.call(address, selector('owner()')));
  if (owner) {
    node.ownable = { owner: owner === ZERO ? null : owner, renounced: owner === ZERO };
    const pending = asAddress(await ctx.call(address, selector('pendingOwner()')));
    if (pending && pending !== ZERO) node.ownable.pendingOwner = pending;
    refs.push(...[node.ownable.owner, node.ownable.pendingOwner].filter(Boolean));
  }
  // AccessControl.
  const hasRoleOut = await ctx.call(address, selector('hasRole(bytes32,address)') + word(ZERO32) + word(ZERO));
  if (isWord(hasRoleOut)) {
    const abiRoleNames = {};
    for (const fn of (abi || []).filter((f) => f.type === 'function' && /_ROLE$/.test(f.name) && !(f.inputs || []).length)) {
      const id = await ctx.call(address, selector(`${fn.name}()`));
      if (isWord(id)) abiRoleNames[id] = fn.name;
    }
    await resolveRoles(ctx, node, abiRoleNames);
    for (const r of Object.values(node.accessControl.roles)) refs.push(...r.members);
  }
  // TimelockController.
  const minDelay = await ctx.call(address, selector('getMinDelay()'));
  if (isWord(minDelay) && node.accessControl) {
    node.kind = 'timelock';
    const role = (name) => node.accessControl.roles[roleId(name)];
    const adminRole = role('TIMELOCK_ADMIN_ROLE') ? 'TIMELOCK_ADMIN_ROLE' : 'DEFAULT_ADMIN_ROLE';
    for (const name of ['PROPOSER_ROLE', 'EXECUTOR_ROLE', 'CANCELLER_ROLE']) {
      if (!role(name)) node.accessControl.roles[roleId(name)] = { name, admin: roleId(adminRole), members: [], status: node.history.complete ? 'resolved' : 'unresolved' };
    }
    const openOut = await ctx.call(address, selector('hasRole(bytes32,address)') + word(roleId('EXECUTOR_ROLE')) + word(ZERO));
    node.timelock = { minDelay: BigInt(minDelay).toString(), adminRole, openExecutor: isWord(openOut) ? BigInt(openOut) === 1n : null };
    if (node.timelock.openExecutor === null) ctx.unresolved.push(`${address}: could not read whether the timelock executor role is open.`);
  } else if (isWord(minDelay)) {
    ctx.unresolved.push(`${address}: exposes getMinDelay() without AccessControl; proposers and executors not resolved.`);
  }
  return { node, refs };
}

/** Differential simulation: which candidates pass, given that the control caller reverts. */
async function probeCallers(ctx, to, dataFor, candidates) {
  const controlData = dataFor(CONTROL);
  if (!controlData) return { status: 'undetermined', reason: 'arguments cannot be synthesised' };
  const control = await ctx.probe(to, controlData, CONTROL);
  if (control === null) return { status: 'undetermined', reason: 'control simulation failed at the provider' };
  if (control === true) return { status: 'open' };
  const passed = [];
  for (const c of sortUnique(candidates)) {
    const r = await ctx.probe(to, dataFor(c), c);
    if (r === null) return { status: 'undetermined', reason: `simulation from ${c} failed at the provider` };
    if (r) passed.push(c);
  }
  return { status: 'ok', passed };
}

/** Decide upgrade forwarding (ProxyAdmin, beacon), UUPS upgrade gates and owner-gated ABI functions. */
async function runProbes(ctx, nodes, abis) {
  for (const node of Object.values(nodes).filter((n) => n.proxy)) {
    const p = node.proxy;
    if (p.type === 'transparent') {
      const admin = nodes[p.admin];
      if (admin?.kind === 'contract' && admin.ownable?.owner) {
        const calls = [
          (c) => selector('upgradeAndCall(address,address,bytes)') + word(node.address) + word(p.implementation || ZERO) + word(0x60) + word(0),
          (c) => selector('upgrade(address,address)') + word(node.address) + word(p.implementation || ZERO),
        ];
        let verdict = null;
        for (const dataFor of calls) {
          const r = await probeCallers(ctx, admin.address, dataFor, [admin.ownable.owner]);
          if (r.status === 'ok' && r.passed.length) { verdict = r; break; }
          if (r.status === 'open') { verdict = r; break; }
        }
        if (verdict?.status === 'ok') admin.forwards = { capability: 'upgrade', controller: 'owner', basis: 'simulation' };
        else if (verdict?.status === 'open') { admin.forwards = { capability: 'upgrade', controller: 'anyone', basis: 'simulation' }; }
        p.gate = admin.forwards ? { status: 'resolved', basis: 'simulation' }
          : { status: 'unresolved', reason: `proxy admin ${admin.address} has owner() but its owner did not pass an upgrade simulation` };
      } else if (admin?.kind === 'contract') {
        p.gate = { status: 'unresolved', reason: `proxy admin ${admin.address} is a contract of unknown type` };
      } else if (admin) {
        // EOA, Safe or timelock admin calls the proxy directly (OZ4-style); confirm the proxy honours it.
        let r = { status: 'undetermined', reason: 'admin did not pass upgradeToAndCall or upgradeTo in simulation' };
        for (const dataFor of [
          () => selector('upgradeToAndCall(address,bytes)') + word(p.implementation || ZERO) + word(0x40) + word(0),
          () => selector('upgradeTo(address)') + word(p.implementation || ZERO),
        ]) {
          const x = await probeCallers(ctx, node.address, dataFor, [p.admin]);
          if (x.status === 'open' || (x.status === 'ok' && x.passed.length)) { r = x; break; }
          if (x.status === 'undetermined') r = x;
        }
        p.gate = r.status === 'ok' ? { status: 'resolved', basis: 'simulation' }
          : r.status === 'open' ? { status: 'resolved', basis: 'simulation', anyone: true }
            : { status: 'unresolved', reason: `admin ${p.admin} did not pass an upgrade simulation${r.reason ? ` (${r.reason})` : ''}` };
      } else p.gate = { status: 'unresolved', reason: `proxy admin ${p.admin} was not inspected` };
    } else if (p.type === 'beacon') {
      const beacon = nodes[p.beacon];
      if (beacon?.ownable?.owner && beacon.kind === 'contract') {
        const r = await probeCallers(ctx, beacon.address, () => selector('upgradeTo(address)') + word(p.implementation || ZERO), [beacon.ownable.owner]);
        if (r.status === 'ok' && r.passed.length) beacon.forwards = { capability: 'upgrade', controller: 'owner', basis: 'simulation' };
        else if (r.status === 'open') beacon.forwards = { capability: 'upgrade', controller: 'anyone', basis: 'simulation' };
        p.gate = beacon.forwards ? { status: 'resolved', basis: 'simulation' } : { status: 'unresolved', reason: `beacon ${beacon.address} owner did not pass upgradeTo in simulation` };
      } else p.gate = { status: 'unresolved', reason: `beacon ${p.beacon} has no owner() or is not a contract; its upgrade control is not recognised` };
    } else if (p.type === 'uups') {
      const roles = node.accessControl?.roles || {};
      const candidates = sortUnique([node.ownable?.owner, ...Object.values(roles).flatMap((r) => r.members)].filter((a) => a && a !== ZERO));
      let r = { status: 'undetermined', reason: 'no candidate principal' };
      for (const dataFor of [
        () => selector('upgradeToAndCall(address,bytes)') + word(p.implementation) + word(0x40) + word(0),
        () => selector('upgradeTo(address)') + word(p.implementation),
      ]) {
        r = await probeCallers(ctx, node.address, dataFor, candidates);
        if (r.status !== 'ok' || r.passed.length) break;
      }
      const auth = { roles: [], owner: false, anyone: false, basis: 'simulation', status: 'resolved' };
      if (r.status === 'open') auth.anyone = true;
      else if (r.status !== 'ok' || !r.passed.length) {
        auth.status = 'unresolved';
        auth.reason = r.reason || 'no observed principal passes _authorizeUpgrade in simulation';
      } else {
        const passed = new Set(r.passed);
        for (const [id, role] of Object.entries(roles)) {
          const m = role.members.filter((a) => a !== ZERO);
          if (m.length && m.every((a) => passed.has(a))) auth.roles.push(id);
          else if (m.some((a) => passed.has(a)) && roleCapability(role.name) === 'upgrade') { auth.status = 'unresolved'; auth.reason = `only some ${role.name} members pass the upgrade gate`; }
        }
        if (node.ownable?.owner && passed.has(node.ownable.owner)) auth.owner = true;
        const explained = new Set([...(auth.owner ? [node.ownable.owner] : []), ...auth.roles.flatMap((id) => roles[id].members)]);
        const unexplained = r.passed.filter((a) => !explained.has(a));
        if (unexplained.length) { auth.status = 'unresolved'; auth.reason = `${unexplained.join(',')} pass the upgrade gate for an unknown reason`; }
        auth.roles.sort();
        // Several roles share the same passing members: attribution is conservative (all are credited).
        if (auth.roles.length + (auth.owner ? 1 : 0) > 1) auth.ambiguous = true;
      }
      node.proxy.upgradeAuthority = auth;
      p.gate = auth.status === 'resolved' ? { status: 'resolved', basis: 'simulation' } : { status: 'unresolved', reason: `UUPS upgrade gate: ${auth.reason}` };
      if (auth.status === 'unresolved') ctx.unresolved.push(`${node.address}: UUPS upgrade authority unresolved: ${auth.reason}.`);
    }
  }
  // Owner-gated functions from a supplied ABI.
  for (const node of Object.values(nodes)) {
    const abi = abis[node.address];
    if (!abi) continue;
    const roleCaps = new Set(Object.values(node.accessControl?.roles || {}).map((r) => roleCapability(r.name, node.kind === 'timelock')).filter(Boolean));
    node.gated = [];
    node.abiCoverage = { capabilities: [], undetermined: [], unlistedSelectors: [] };
    // The ABI is evidence of absence only if it lists everything the code dispatches (proxy and implementation).
    const listed = new Set(abi.filter((f) => f.type === 'function').map((f) => selector(`${f.name}(${(f.inputs || []).map((i) => i.type).join(',')})`)));
    const codes = [await ctx.code(node.address)];
    if (node.proxy?.implementation) codes.push(await ctx.code(node.proxy.implementation));
    const dispatched = new Set(codes.flatMap((c) => [...dispatchedSelectors(c)]));
    node.abiCoverage.unlistedSelectors = [...dispatched].filter((x) => !listed.has(x) && !(node.proxy && PROXY_SELECTORS.has(x))).sort();
    for (const fn of abi.filter((f) => f.type === 'function' && !['view', 'pure'].includes(f.stateMutability))) {
      const capability = Object.keys(CAP_FUNCTION).find((c) => CAP_FUNCTION[c].test(fn.name));
      if (!capability) continue;
      node.abiCoverage.capabilities.push(capability);
      // Covered by a recognised mechanism: role membership, AccessControl admins, Ownable owner, a recognised proxy gate.
      if (roleCaps.has(capability) || (capability === 'upgrade' && node.proxy) || (capability === 'grantRole' && node.accessControl)
        || (capability === 'admin' && (node.accessControl || node.ownable?.owner))) continue;
      const sig = `${fn.name}(${(fn.inputs || []).map((i) => i.type).join(',')})`;
      const owner = node.ownable?.owner;
      const r = owner ? await probeCallers(ctx, node.address, (c) => encodeProbe(fn, c), [owner]) : { status: 'undetermined', reason: 'no owner() and no role maps to it' };
      if (r.status === 'ok' && r.passed.length) node.gated.push({ capability, function: sig, caller: 'owner', basis: 'simulation' });
      else if (r.status === 'open') node.gated.push({ capability, function: sig, caller: 'anyone', basis: 'simulation' });
      else {
        const reason = `${sig} (${capability}) gate not determined${r.reason ? `: ${r.reason}` : ': owner reverts in simulation'}`;
        node.abiCoverage.undetermined.push({ capability, function: sig, reason });
        ctx.unresolved.push(`${node.address}: ${reason}.`);
      }
    }
    node.abiCoverage.capabilities = sortUnique(node.abiCoverage.capabilities);
    node.abiCoverage.undetermined.sort((a, b) => canonical(a).localeCompare(canonical(b)));
    node.gated.sort((a, b) => canonical(a).localeCompare(canonical(b)));
  }
}

/** Flat edge list derived from the nodes: "from can <capability> on to", with its source. */
function deriveEdges(nodes) {
  const edges = [];
  for (const n of Object.values(nodes)) {
    if (n.safe) {
      for (const o of n.safe.owners) edges.push({ from: o, to: n.address, capability: 'sign', control: true, source: { type: 'safe-owner', function: 'getOwners()', threshold: n.safe.threshold, owners: String(n.safe.owners.length) } });
      for (const m of n.safe.modules) edges.push({ from: m, to: n.address, capability: 'execute', control: true, source: { type: 'safe-module', function: 'getModulesPaginated(address,uint256)' } });
    }
    if (n.ownable?.owner) edges.push({ from: n.ownable.owner, to: n.address, capability: 'admin', control: Boolean(n.forwards), source: { type: 'function', function: 'owner()' }, basis: 'owner()' });
    if (n.ownable?.pendingOwner) edges.push({ from: n.ownable.pendingOwner, to: n.address, capability: 'acceptOwnership', control: Boolean(n.forwards), source: { type: 'function', function: 'pendingOwner()' } });
    for (const [id, r] of Object.entries(n.accessControl?.roles || {})) {
      const capability = roleCapability(r.name, n.kind === 'timelock') || 'role';
      for (const m of r.members) edges.push({ from: m, to: n.address, capability, control: n.kind === 'timelock' && r.name === 'PROPOSER_ROLE', source: { type: 'role', role: id, name: r.name, status: r.status, ...(n.timelock && r.name === 'PROPOSER_ROLE' ? { delay: n.timelock.minDelay } : {}) }, basis: 'role-name' });
      const admin = n.accessControl.roles[r.admin];
      for (const m of admin?.members || []) edges.push({ from: m, to: n.address, capability: 'grantRole', control: false, source: { type: 'role-admin', role: id, name: r.name, adminRole: r.admin, adminName: admin.name } });
    }
    if (n.proxy?.type === 'transparent') edges.push({ from: n.proxy.admin, to: n.address, capability: 'upgrade', control: false, source: { type: 'slot', slot: n.proxy.adminSlot || SLOTS.admin }, basis: 'slot' });
    if (n.proxy?.type === 'beacon') edges.push({ from: n.proxy.beacon, to: n.address, capability: 'upgrade', control: false, source: { type: 'slot', slot: SLOTS.beacon }, basis: 'slot' });
    const ua = n.proxy?.upgradeAuthority;
    if (ua?.owner) edges.push({ from: n.ownable.owner, to: n.address, capability: 'upgrade', control: false, source: { type: 'function', function: '_authorizeUpgrade' }, basis: 'simulation' });
    if (ua?.anyone) edges.push({ from: ZERO, to: n.address, capability: 'upgrade', control: false, source: { type: 'function', function: '_authorizeUpgrade' }, basis: 'simulation' });
    for (const g of n.gated || []) edges.push({ from: g.caller === 'owner' ? n.ownable.owner : ZERO, to: n.address, capability: g.capability, control: false, source: { type: 'function', function: g.function }, basis: 'simulation' });
  }
  return edges.sort((a, b) => canonical(a).localeCompare(canonical(b)));
}

// ---- Path analysis over a (serialised) graph ----

const MAX_DEPTH = 12;
const MAX_PATHS = 512;

function analyzer(graph) {
  const nodes = graph.nodes;
  const ctx = { unresolved: new Set(), truncated: false, count: 0 };
  const push = (paths, p) => { if (++ctx.count > MAX_PATHS) { ctx.truncated = true; return; } paths.push(p); };
  const extend = (p, step) => ({ ...p, steps: [...p.steps, step] });

  /** Ways an actor can make `address` act. */
  function pathsTo(address, seen) {
    const n = nodes[address];
    if (!n) { ctx.unresolved.add(`${address}: not inspected (node limit); control unresolved.`); return [{ actor: address, actorKind: 'unknown', terminal: 'unresolved', steps: [] }]; }
    if (n.kind === 'eoa') return [{ actor: address, actorKind: 'eoa', terminal: 'eoa', steps: [] }];
    if (n.kind === 'anyone') return [{ actor: address, actorKind: 'anyone', terminal: 'anyone', steps: [] }];
    if (seen.has(address)) return []; // a cycle adds no authority beyond the paths that reach it first
    if (seen.size >= MAX_DEPTH) { ctx.unresolved.add(`${address}: authority chain deeper than ${MAX_DEPTH} principals; not expanded.`); return [{ actor: address, actorKind: n.kind, terminal: 'unresolved', steps: [] }]; }
    const next = new Set(seen).add(address);
    const out = [];
    if (n.safe) {
      for (const o of n.safe.owners) for (const p of pathsTo(o, next)) push(out, extend(p, { from: o, to: address, action: 'sign', threshold: n.safe.threshold, owners: String(n.safe.owners.length) }));
      for (const m of n.safe.modules) for (const p of pathsTo(m, next)) push(out, extend(p, { from: m, to: address, action: 'module-execute', threshold: '1', owners: '1' }));
      if (!n.safe.modulesComplete) ctx.unresolved.add(`${address}: Safe modules not fully enumerated.`);
      return out;
    }
    if (n.timelock) {
      const proposer = roleId('PROPOSER_ROLE');
      const executors = n.timelock.openExecutor ? 'open' : (n.accessControl.roles[roleId('EXECUTOR_ROLE')]?.members || []);
      for (const p of rolePaths(address, proposer, next, new Set())) {
        push(out, extend(p, { from: p.steps.at(-1).from, to: address, action: 'schedule-execute', delay: n.timelock.minDelay, executors }));
      }
      return out;
    }
    if (n.forwards && n.ownable) {
      if (n.forwards.controller === 'anyone') return [{ actor: ZERO, actorKind: 'anyone', terminal: 'anyone', steps: [{ from: ZERO, to: address, action: 'call' }] }];
      for (const p of pathsTo(n.ownable.owner, next)) push(out, extend(p, { from: n.ownable.owner, to: address, action: 'owner-call', function: 'owner()' }));
      if (n.ownable.pendingOwner) for (const p of pathsTo(n.ownable.pendingOwner, next)) push(out, extend(p, { from: n.ownable.pendingOwner, to: address, action: 'acceptOwnership-call', function: 'pendingOwner()' }));
      return out;
    }
    ctx.unresolved.add(`${address}: contract principal of unknown type; who makes it act is unresolved.`);
    return [{ actor: address, actorKind: 'contract', terminal: 'unresolved', steps: [] }];
  }

  /** Ways to hold role `role` on contract `c`: as a member, or by being granted it through its admin role chain. */
  function rolePaths(c, role, seen, seenRoles) {
    const r = nodes[c]?.accessControl?.roles?.[role];
    if (!r) {
      if (nodes[c]?.history && !nodes[c].history.complete) ctx.unresolved.add(`${c}: role ${ROLE_NAME[role] || role} unknown; history incomplete.`);
      return [];
    }
    if (r.status !== 'resolved') ctx.unresolved.add(`${c}: role ${r.name || role} membership unresolved${r.reasons ? `: ${r.reasons.join('; ')}` : ''}.`);
    const out = [];
    for (const m of r.members) for (const p of pathsTo(m, seen)) push(out, extend(p, { from: m, to: c, action: 'hold-role', role, name: r.name }));
    const key = `${c}:${role}`;
    if (r.admin !== role && !seenRoles.has(key)) {
      const nextRoles = new Set(seenRoles).add(key);
      for (const p of rolePaths(c, r.admin, seen, nextRoles)) {
        const holder = p.steps.at(-1).from;
        push(out, extend(extend(p, { from: holder, to: c, action: 'grantRole', role, name: r.name, adminRole: r.admin }), { from: holder, to: c, action: 'hold-role', role, name: r.name }));
      }
    }
    return out;
  }

  /** Why the answer for `capability` on node `n` may be a lower bound. Empty only on positive evidence. */
  function coverageGaps(n, capability) {
    if (n.kind === 'eoa' || n.kind === 'anyone') return ['no contract code at the pinned block'];
    const gaps = [];
    const cov = n.abiCoverage;
    if (capability === 'upgrade' && n.proxy) {
      if (n.proxy.gate?.status !== 'resolved') gaps.push(`upgrade gate unresolved: ${n.proxy.gate?.reason || `${n.proxy.type} proxy gate not recognised`}`);
    } else if (!cov) {
      gaps.push(capability === 'upgrade'
        ? 'not a recognised proxy (no EIP-1967 admin, beacon or UUPS gate) and no ABI supplied, so the absence of an upgrade path is not established'
        : `no ABI supplied; ${capability} was mapped only from role names and owner(), so other gated functions are not excluded`);
    }
    else if (cov.unlistedSelectors.length && !(capability === 'upgrade' && n.proxy)) {
      gaps.push(`supplied ABI does not list ${cov.unlistedSelectors.length} selector(s) the code dispatches (${cov.unlistedSelectors.slice(0, 8).join(', ')}${cov.unlistedSelectors.length > 8 ? ', ...' : ''}), so other ${capability} functions are not excluded`);
    }
    for (const u of cov?.undetermined || []) if (u.capability === capability) gaps.push(u.reason);
    return gaps;
  }

  /** All paths by which `capability` is exercised on `target`. */
  function capabilityPaths(capability, target) {
    const n = nodes[target];
    const out = [];
    if (!n) { ctx.unresolved.add(`${target}: not in the graph.`); return out; }
    const roles = n.accessControl?.roles || {};
    const final = (p, from, extra) => push(out, extend(p, { from, to: target, action: capability, ...extra }));
    const byHolder = (p) => p.steps.at(-1)?.from ?? p.actor;
    if (capability === 'grantRole') {
      for (const [id, r] of Object.entries(roles)) for (const p of rolePaths(target, r.admin, new Set(), new Set([`${target}:${id}`]))) final(p, byHolder(p), { role: id, name: r.name, adminRole: r.admin });
    } else {
      for (const [id, r] of Object.entries(roles)) {
        const viaUups = capability === 'upgrade' && n.proxy?.upgradeAuthority?.roles?.includes(id);
        if (roleCapability(r.name, n.kind === 'timelock') !== capability && !viaUups) continue;
        if (capability === 'upgrade' && n.proxy?.type === 'uups' && !viaUups && n.proxy.upgradeAuthority?.status === 'resolved') continue;
        for (const p of rolePaths(target, id, new Set(), new Set())) final(p, byHolder(p), { role: id, name: r.name, basis: viaUups ? 'simulation' : 'role-name' });
      }
    }
    const ownerPaths = (extra) => {
      if (!n.ownable?.owner) return;
      for (const p of pathsTo(n.ownable.owner, new Set([target]))) final(extend(p, { from: n.ownable.owner, to: target, action: 'owner', function: 'owner()' }), n.ownable.owner, extra);
      if (n.ownable.pendingOwner) for (const p of pathsTo(n.ownable.pendingOwner, new Set([target]))) final(extend(p, { from: n.ownable.pendingOwner, to: target, action: 'acceptOwnership', function: 'acceptOwnership()' }), n.ownable.pendingOwner, extra);
    };
    if (capability === 'admin') ownerPaths({ basis: 'owner()' });
    if (capability === 'upgrade' && n.proxy) {
      const via = n.proxy.type === 'transparent' ? n.proxy.admin : n.proxy.type === 'beacon' ? n.proxy.beacon : null;
      if (via) for (const p of pathsTo(via, new Set([target]))) final(p, via, { basis: 'slot', slot: n.proxy.type === 'transparent' ? n.proxy.adminSlot || SLOTS.admin : SLOTS.beacon });
      if (n.proxy.gate?.anyone) final({ actor: ZERO, actorKind: 'anyone', terminal: 'anyone', steps: [] }, ZERO, { basis: 'simulation' });
      const ua = n.proxy.upgradeAuthority;
      if (ua?.owner) ownerPaths({ basis: 'simulation', function: '_authorizeUpgrade' });
      if (ua?.anyone) final({ actor: ZERO, actorKind: 'anyone', terminal: 'anyone', steps: [] }, ZERO, { basis: 'simulation' });
    }
    for (const g of (n.gated || []).filter((x) => x.capability === capability)) {
      if (g.caller === 'anyone') final({ actor: ZERO, actorKind: 'anyone', terminal: 'anyone', steps: [] }, ZERO, { function: g.function, basis: 'simulation' });
      else ownerPaths({ function: g.function, basis: 'simulation' });
    }
    // Completeness is claimed only when every mechanism that could grant the capability was recognised.
    // "Nothing found" is never evidence that nobody can.
    for (const reason of coverageGaps(n, capability)) ctx.unresolved.add(`${target}: ${reason}.`);
    return out;
  }

  function summarize(p) {
    const delay = p.steps.reduce((s, x) => s + BigInt(x.delay || 0), 0n);
    const signers = p.steps.filter((x) => x.action === 'sign').map((x) => ({ safe: x.to, threshold: x.threshold, owners: x.owners }));
    const maxThreshold = signers.reduce((m, s) => (BigInt(s.threshold) > m ? BigInt(s.threshold) : m), 1n);
    return {
      ...p, minDelay: delay.toString(), signers, threshold: maxThreshold.toString(),
      singleKey: (p.terminal === 'eoa' || p.terminal === 'anyone') && delay === 0n && maxThreshold <= 1n,
      key: [p.actor, ...p.steps.map((s) => `${s.from}>${s.to}:${s.action}${s.role ? ':' + s.role : ''}`)].join('|'),
    };
  }

  function answer(paths, extraUnresolved = []) {
    const unique = new Map();
    for (const p of paths.map(summarize)) unique.set(p.key, p);
    const list = [...unique.values()].sort((a, b) => a.key.localeCompare(b.key));
    if (ctx.truncated) ctx.unresolved.add(`path enumeration exceeded ${MAX_PATHS} paths; result truncated.`);
    const unresolved = sortUnique([...ctx.unresolved, ...extraUnresolved, ...list.filter((p) => p.terminal === 'unresolved').map((p) => `${p.actor}: path ends at a contract whose control is unresolved.`)]);
    return { paths: list, complete: unresolved.length === 0, unresolved };
  }

  return { pathsTo, rolePaths, capabilityPaths, answer, ctx, reset() { ctx.unresolved = new Set(); ctx.truncated = false; ctx.count = 0; } };
}

/**
 * Who can exercise `capability` on `target`: every path from a root actor (EOA, `anyone` = address(0),
 * or an unresolved contract) with the minimum delay and the signer thresholds along it.
 * `complete: false` means the answer is a lower bound.
 */
function whoCan(graph, capability, target) {
  if (!CAPABILITIES.includes(capability)) throw new Error(`Unknown capability ${capability}; expected one of ${CAPABILITIES.join(', ')}.`);
  const t = String(target).toLowerCase();
  const a = analyzer(graph);
  const out = a.answer(a.capabilityPaths(capability, t));
  return { capability, target: t, ...out };
}

function strength(paths) {
  if (!paths.length) return null;
  return { minDelay: paths.reduce((m, p) => (BigInt(p.minDelay) < m ? BigInt(p.minDelay) : m), BigInt(paths[0].minDelay)), threshold: paths.reduce((m, p) => (BigInt(p.threshold) < m ? BigInt(p.threshold) : m), BigInt(paths[0].threshold)) };
}

/** Privilege-escalation findings. */
function findEscalations(graph) {
  const findings = [];
  for (const n of Object.values(graph.nodes)) {
    for (const [id, r] of Object.entries(n.accessControl?.roles || {})) {
      if (r.admin === id) continue;
      const a = analyzer(graph);
      const adminPaths = a.answer(a.rolePaths(n.address, r.admin, new Set(), new Set())).paths;
      const b = analyzer(graph);
      const rolePathsList = b.answer(b.rolePaths(n.address, id, new Set(), new Set([`${n.address}:${r.admin}`]))).paths;
      const adminName = n.accessControl.roles[r.admin]?.name || r.admin;
      const sa = strength(adminPaths);
      const sr = strength(rolePathsList.filter((p) => !p.steps.some((s) => s.action === 'grantRole')));
      if (sa && sr && (sa.minDelay < sr.minDelay || sa.threshold < sr.threshold)) {
        findings.push({ type: 'role-admin-weaker-than-role', severity: 'high', target: n.address, role: id, roleName: r.name, adminRole: r.admin, adminRoleName: adminName,
          detail: `${adminName} (min delay ${sa.minDelay}s, threshold ${sa.threshold}) administers ${r.name || id} (min delay ${sr.minDelay}s, threshold ${sr.threshold}).`,
          paths: adminPaths.filter((p) => BigInt(p.minDelay) === sa.minDelay || BigInt(p.threshold) === sa.threshold).map((p) => p.key) });
      }
      const single = adminPaths.filter((p) => p.singleKey && p.terminal === 'eoa');
      if (single.length) {
        findings.push({ type: 'role-admin-single-eoa', severity: 'high', target: n.address, role: id, roleName: r.name, adminRole: r.admin, adminRoleName: adminName,
          detail: `${sortUnique(single.map((p) => p.actor)).join(', ')} can hold or grant ${adminName}, which administers ${r.name || id}, with no timelock and no multisig.`,
          paths: single.map((p) => p.key) });
      }
    }
    if (n.proxy) {
      const ans = whoCan(graph, 'upgrade', n.address);
      const single = ans.paths.filter((p) => p.singleKey);
      if (single.length) {
        findings.push({ type: 'single-key-upgrade', severity: 'critical', target: n.address,
          detail: `${sortUnique(single.map((p) => p.actor)).join(', ')} can upgrade ${n.address} without passing a timelock or a multisig.`,
          paths: single.map((p) => p.key) });
      }
    }
    if (n.timelock?.openExecutor) findings.push({ type: 'timelock-open-executor', severity: 'info', target: n.address, detail: 'EXECUTOR_ROLE is held by address(0): anyone can execute a ready operation after the delay.', paths: [] });
  }
  return findings.sort((a, b) => canonical(a).localeCompare(canonical(b)));
}

/**
 * Build the authority graph at a pinned, confirmed block.
 * @param read  async (method, params) => result, e.g. rpcReader(url) or a quorum reader.
 * @param opts.contracts  [{ name?, address, abi? }]
 * @param opts.atBlock  block number to pin; default head - confirmations.
 * @param opts.confirmations  required depth of the pinned block below head (default 12).
 * @param opts.fromBlock  first block to index role logs from (number, or { [address]: number }); default deployment block.
 * @param opts.chunk  eth_getLogs range size (default 5000).
 * @param opts.maxLogs  provider result cap; a result this large is treated as truncated.
 * @param opts.maxNodes  exploration limit (default 128).
 */
async function buildAuthorityGraph(read, { contracts, atBlock = null, fromBlock = null, chunk = 5000, confirmations = 12, maxLogs = null, maxNodes = 128, maxRequests = 4000 } = {}) {
  if (!Array.isArray(contracts) || !contracts.length) throw new Error('buildAuthorityGraph needs at least one contract.');
  const targets = contracts.map((c) => {
    if (!/^0x[0-9a-fA-F]{40}$/.test(c?.address || '')) throw new Error(`Invalid address ${c?.address}.`);
    return { name: String(c.name || c.address.toLowerCase()), address: c.address.toLowerCase(), abi: Array.isArray(c.abi) ? c.abi : null };
  });
  const head = quantity(await read('eth_blockNumber'));
  const depth = BigInt(confirmations);
  const number = atBlock !== null ? BigInt(atBlock) : head - depth;
  if (number < 0n || head - number < depth) throw new Error(`Block ${number} has ${head - number} confirmations; ${depth} required.`);
  const pinned = blockRef(await read('eth_getBlockByNumber', [hex(number), false]), number);
  const ctx = makeContext(read, { number: pinned.number.toString(), hash: pinned.hash }, {
    fromBlock: fromBlock && typeof fromBlock === 'object' ? Object.fromEntries(Object.entries(fromBlock).map(([k, v]) => [k.toLowerCase(), v])) : fromBlock,
    chunk: BigInt(chunk), maxLogs, maxRequests,
  });
  const abis = Object.fromEntries(targets.filter((t) => t.abi).map((t) => [t.address, t.abi]));
  const nodes = {};
  const queue = targets.map((t) => t.address);
  while (queue.length) {
    const address = queue.shift();
    if (nodes[address]) continue;
    if (Object.keys(nodes).length >= maxNodes) { ctx.unresolved.push(`node limit ${maxNodes} reached; ${address} and further principals were not inspected.`); break; }
    const { node, refs } = await inspect(ctx, address, abis[address]);
    nodes[address] = node;
    for (const r of refs) if (!nodes[r]) queue.push(r);
  }
  await runProbes(ctx, nodes, abis);
  for (const t of targets) {
    if (nodes[t.address]) nodes[t.address].name = t.name;
    if (!t.abi && nodes[t.address]?.kind !== 'eoa') ctx.unresolved.push(`${t.address}: no ABI supplied; owner-gated pause/mint/withdraw/setFee functions are not mapped.`);
    if (nodes[t.address]?.kind === 'eoa') ctx.unresolved.push(`${t.address}: no code at the pinned block.`);
  }
  // Reorg check: the pinned hash must still be canonical after all reads and log indexing.
  const recheck = blockRef(await read('eth_getBlockByNumber', [hex(number), false]), number);
  if (recheck.hash !== pinned.hash) throw new Error(`Block ${number} was reorganised during indexing (${pinned.hash} -> ${recheck.hash}); retry with more confirmations.`);
  const graph = { schema: SCHEMA, pinned: { number: pinned.number.toString(), hash: pinned.hash, confirmations: depth.toString() }, targets: targets.map(({ name, address }) => ({ name, address })).sort((a, b) => a.address.localeCompare(b.address)), nodes: Object.fromEntries(Object.entries(nodes).sort()) };
  graph.edges = deriveEdges(graph.nodes);
  const unresolved = [...ctx.unresolved];
  graph.authority = {};
  for (const t of graph.targets) {
    for (const capability of CAPABILITIES) {
      const ans = whoCan(graph, capability, t.address);
      if (!ans.paths.length && ans.complete) continue;
      (graph.authority[t.address] ||= {})[capability] = { paths: ans.paths, complete: ans.complete, unresolved: ans.unresolved };
      unresolved.push(...ans.unresolved);
    }
  }
  graph.findings = findEscalations(graph);
  graph.unresolved = sortUnique(unresolved);
  graph.digest = sha256(canonical(graph));
  return graph;
}

/** Authority gained, lost and changed between two graphs (e.g. before / after a proposed upgrade). */
function diffAuthority(before, after) {
  const index = (g) => {
    const m = new Map();
    for (const [target, caps] of Object.entries(g.authority || {})) for (const [capability, ans] of Object.entries(caps)) {
      for (const p of ans.paths) m.set(`${target}|${capability}|${p.key}`, { target, capability, actor: p.actor, key: p.key, minDelay: p.minDelay, threshold: p.threshold, singleKey: p.singleKey });
    }
    return m;
  };
  const A = index(before);
  const B = index(after);
  const gained = [...B.keys()].filter((k) => !A.has(k)).sort().map((k) => B.get(k));
  const lost = [...A.keys()].filter((k) => !B.has(k)).sort().map((k) => A.get(k));
  const changed = [...A.keys()].filter((k) => B.has(k) && canonical(A.get(k)) !== canonical(B.get(k))).sort().map((k) => ({ before: A.get(k), after: B.get(k) }));
  // Actor-level summary: who newly can / can no longer do what.
  const actors = (m) => new Set([...m.values()].map((v) => `${v.target}|${v.capability}|${v.actor}`));
  const aa = actors(A);
  const ab = actors(B);
  const split = (s) => [...s].sort().map((k) => { const [target, capability, actor] = k.split('|'); return { target, capability, actor }; });
  const nodeChanges = [];
  for (const address of sortUnique([...Object.keys(before.nodes || {}), ...Object.keys(after.nodes || {})])) {
    const x = before.nodes?.[address];
    const y = after.nodes?.[address];
    for (const field of ['kind', 'ownable', 'safe', 'timelock', 'proxy']) {
      if (canonical(x?.[field] ?? null) !== canonical(y?.[field] ?? null)) nodeChanges.push({ address, field, before: x?.[field] ?? null, after: y?.[field] ?? null });
    }
    const roles = sortUnique([...Object.keys(x?.accessControl?.roles || {}), ...Object.keys(y?.accessControl?.roles || {})]);
    for (const id of roles) {
      const r1 = x?.accessControl?.roles?.[id];
      const r2 = y?.accessControl?.roles?.[id];
      const strip = (r) => (r ? { admin: r.admin, members: r.members, status: r.status } : null);
      if (canonical(strip(r1)) !== canonical(strip(r2))) nodeChanges.push({ address, field: `role:${r2?.name || r1?.name || id}`, before: strip(r1), after: strip(r2) });
    }
  }
  const findingKey = (f) => `${f.type}|${f.target}|${f.role || ''}`;
  const fa = new Set((before.findings || []).map(findingKey));
  const fb = new Set((after.findings || []).map(findingKey));
  return {
    from: before.pinned, to: after.pinned,
    gained, lost, changed,
    actorsGained: split([...ab].filter((k) => !aa.has(k))), actorsLost: split([...aa].filter((k) => !ab.has(k))),
    nodeChanges,
    findingsAdded: (after.findings || []).filter((f) => !fa.has(findingKey(f))),
    findingsRemoved: (before.findings || []).filter((f) => !fb.has(findingKey(f))),
    unresolvedAdded: (after.unresolved || []).filter((u) => !(before.unresolved || []).includes(u)),
    unresolvedRemoved: (before.unresolved || []).filter((u) => !(after.unresolved || []).includes(u)),
  };
}

module.exports = { SCHEMA, CAPABILITIES, CONTROL, TOPIC, roleId, roleCapability, deriveEdges, buildAuthorityGraph, whoCan, diffAuthority, findEscalations, fetchRoleLogs };
