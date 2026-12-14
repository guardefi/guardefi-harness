// Multisig Security Checkpoint: review a proposed Safe (or raw) transaction before anyone signs it.
// Decodes the calldata that will actually execute, classifies privilege and asset effects,
// simulates against a pinned block when an RPC is supplied, and binds the review to the exact
// transaction hash. No keys are requested or handled here.
const { keccak256 } = require('../core/keccak');
const selector = (signature) => keccak256(signature).slice(0, 10);
const { HASH, blockRef, hex, quantity } = require('../core/rpc');
const fork = require('./fork');
const { readerFor } = require('./consensus');

const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const ZERO = '0x0000000000000000000000000000000000000000';
const UINT_MAX = (1n << 256n) - 1n;
const SAFE_TX_TYPEHASH = keccak256('SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)');
const DOMAIN_TYPEHASH = keccak256('EIP712Domain(uint256 chainId,address verifyingContract)');
const RAW_DOMAIN = 'GuardeFi.RawTransaction.v1';

// kind: upgrade | privilege | asset | timelock | batch | pause. Arguments are named for display.
const FUNCTIONS = [
  ['upgradeTo(address)', 'upgrade', ['implementation']],
  ['upgradeToAndCall(address,bytes)', 'upgrade', ['implementation', 'initCall']],
  ['upgrade(address,address)', 'upgrade', ['proxy', 'implementation']],
  ['upgradeAndCall(address,address,bytes)', 'upgrade', ['proxy', 'implementation', 'initCall']],
  ['upgradeTo(address,bytes32,bytes,bytes[])', 'upgrade', ['implementation', 'policyHash', 'initCall', 'signatures']],
  ['changeAdmin(address)', 'privilege', ['newAdmin']],
  ['changeProxyAdmin(address,address)', 'privilege', ['proxy', 'newAdmin']],
  ['transferOwnership(address)', 'privilege', ['newOwner']],
  ['renounceOwnership()', 'privilege', []],
  ['acceptOwnership()', 'privilege', []],
  ['grantRole(bytes32,address)', 'privilege', ['role', 'account']],
  ['revokeRole(bytes32,address)', 'privilege', ['role', 'account']],
  ['renounceRole(bytes32,address)', 'privilege', ['role', 'account']],
  ['addOwnerWithThreshold(address,uint256)', 'privilege', ['owner', 'threshold']],
  ['removeOwner(address,address,uint256)', 'privilege', ['prevOwner', 'owner', 'threshold']],
  ['swapOwner(address,address,address)', 'privilege', ['prevOwner', 'oldOwner', 'newOwner']],
  ['changeThreshold(uint256)', 'privilege', ['threshold']],
  ['enableModule(address)', 'privilege', ['module']],
  ['disableModule(address,address)', 'privilege', ['prevModule', 'module']],
  ['setGuard(address)', 'privilege', ['guard']],
  ['setFallbackHandler(address)', 'privilege', ['handler']],
  ['updateDelay(uint256)', 'timelock', ['newDelay']],
  ['schedule(address,uint256,bytes,bytes32,bytes32,uint256)', 'timelock', ['target', 'value', 'data', 'predecessor', 'salt', 'delay']],
  ['execute(address,uint256,bytes,bytes32,bytes32)', 'timelock', ['target', 'value', 'data', 'predecessor', 'salt']],
  ['cancel(bytes32)', 'timelock', ['id']],
  ['pause()', 'pause', []],
  ['unpause()', 'pause', []],
  ['transfer(address,uint256)', 'asset', ['to', 'amount']],
  ['transferFrom(address,address,uint256)', 'asset', ['from', 'to', 'amount']],
  ['approve(address,uint256)', 'asset', ['spender', 'amount']],
  ['mint(address,uint256)', 'asset', ['to', 'amount']],
  ['burn(uint256)', 'asset', ['amount']],
  ['multiSend(bytes)', 'batch', ['transactions']],
].map(([signature, kind, names]) => ({ signature, kind, names, selector: selector(signature), types: signature.slice(signature.indexOf('(') + 1, -1).split(',').filter(Boolean) }));
const BY_SELECTOR = new Map(FUNCTIONS.map((f) => [f.selector, f]));

function bytes(hexString) {
  if (typeof hexString !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(hexString)) throw new Error('Calldata must be 0x-prefixed hex.');
  return Buffer.from(hexString.slice(2), 'hex');
}
const word = (buf, at) => {
  if (at + 32 > buf.length) throw new Error('Calldata is shorter than its arguments.');
  return BigInt('0x' + buf.subarray(at, at + 32).toString('hex'));
};
const pad = (value) => BigInt(value).toString(16).padStart(64, '0');

function decodeArgs(types, buf) {
  return types.map((type, i) => {
    const head = word(buf, i * 32);
    if (type === 'address') {
      if (head >> 160n) throw new Error('Address argument has dirty upper bits.');
      return '0x' + head.toString(16).padStart(40, '0');
    }
    if (type === 'bytes32') return '0x' + pad(head);
    if (type.startsWith('uint')) return head.toString();
    if (type === 'bytes') {
      const offset = Number(head);
      const length = Number(word(buf, offset));
      if (offset + 32 + length > buf.length) throw new Error('Dynamic bytes run past the calldata.');
      return '0x' + buf.subarray(offset + 32, offset + 32 + length).toString('hex');
    }
    if (type === 'bytes[]') {
      const offset = Number(head);
      const count = Number(word(buf, offset));
      if (count > 64) throw new Error('Too many signature entries.');
      return Array.from({ length: count }, (_, j) => {
        const inner = offset + 32 + Number(word(buf, offset + 32 + j * 32));
        const length = Number(word(buf, inner));
        return '0x' + buf.subarray(inner + 32, inner + 32 + length).toString('hex');
      });
    }
    throw new Error(`Unsupported argument type ${type}.`);
  });
}

function unpackMultiSend(packed) {
  const buf = bytes(packed);
  const calls = [];
  for (let at = 0; at < buf.length;) {
    if (at + 85 > buf.length) throw new Error('multiSend payload is truncated.');
    const operation = buf[at];
    const to = '0x' + buf.subarray(at + 1, at + 21).toString('hex');
    const value = word(buf, at + 21).toString();
    const length = Number(word(buf, at + 53));
    const data = '0x' + buf.subarray(at + 85, at + 85 + length).toString('hex');
    if (at + 85 + length > buf.length) throw new Error('multiSend entry runs past the payload.');
    calls.push({ operation, to, value, data });
    at += 85 + length;
  }
  if (calls.length > 100) throw new Error('multiSend batch has more than 100 calls.');
  return calls;
}

/** Decode one call into a tree. Unknown selectors are reported, never guessed. */
function decodeCall({ to, value = '0', data = '0x', operation = 0 }, depth = 0) {
  const call = { to: to.toLowerCase(), value: BigInt(value).toString(), operation: Number(operation), data, selector: null, function: null, kind: null, args: null, calls: [], error: null };
  if (data === '0x') { call.kind = BigInt(value) > 0n ? 'asset' : 'empty'; call.function = BigInt(value) > 0n ? 'native transfer' : '(no calldata)'; return call; }
  const buf = bytes(data);
  if (buf.length < 4) { call.error = 'Calldata is shorter than a function selector.'; return call; }
  call.selector = '0x' + buf.subarray(0, 4).toString('hex');
  const fn = BY_SELECTOR.get(call.selector);
  if (!fn) { call.error = 'Unknown function selector: not decoded.'; return call; }
  call.function = fn.signature;
  call.kind = fn.kind;
  try {
    const values = decodeArgs(fn.types, buf.subarray(4));
    call.args = Object.fromEntries(fn.names.map((name, i) => [name, values[i]]));
  } catch (error) { call.error = error.message; return call; }
  if (depth < 3) {
    if (fn.kind === 'batch') {
      try { call.calls = unpackMultiSend(call.args.transactions).map((inner) => decodeCall(inner, depth + 1)); }
      catch (error) { call.error = error.message; }
    } else if (fn.signature.startsWith('schedule(') || fn.signature.startsWith('execute(')) {
      call.calls = [decodeCall({ to: call.args.target, value: call.args.value, data: call.args.data, operation: 0 }, depth + 1)];
    } else if (call.args.initCall && call.args.initCall !== '0x') {
      call.calls = [{ ...decodeCall({ to: call.args.implementation, value: '0', data: call.args.initCall }, depth + 1), via: 'initializer delegatecall' }];
    }
  }
  return call;
}

function normalize(input) {
  if (!input || typeof input !== 'object') throw new Error('Transaction must be a JSON object.');
  const chainId = String(input.chainId ?? '');
  if (!/^\d+$/.test(chainId)) throw new Error('Transaction needs a decimal chainId.');
  if (!ADDRESS.test(input.to || '')) throw new Error('Transaction "to" must be an address.');
  const num = (v, name) => { const s = String(v ?? '0'); if (!/^\d+$/.test(s)) throw new Error(`${name} must be a decimal integer.`); return BigInt(s).toString(); };
  const data = input.data ?? '0x';
  bytes(data);
  if (input.safe !== undefined) {
    if (!ADDRESS.test(input.safe)) throw new Error('"safe" must be an address.');
    const operation = Number(input.operation ?? 0);
    if (![0, 1].includes(operation)) throw new Error('operation must be 0 (call) or 1 (delegatecall).');
    for (const k of ['gasToken', 'refundReceiver']) if (input[k] !== undefined && input[k] !== null && !ADDRESS.test(input[k])) throw new Error(`${k} must be an address.`);
    return { type: 'safe', chainId, safe: input.safe.toLowerCase(), to: input.to.toLowerCase(), value: num(input.value, 'value'), data: data.toLowerCase(), operation,
      safeTxGas: num(input.safeTxGas, 'safeTxGas'), baseGas: num(input.baseGas, 'baseGas'), gasPrice: num(input.gasPrice, 'gasPrice'),
      gasToken: (input.gasToken || ZERO).toLowerCase(), refundReceiver: (input.refundReceiver || ZERO).toLowerCase(), nonce: num(input.nonce, 'nonce') };
  }
  if (input.from !== undefined && !ADDRESS.test(input.from)) throw new Error('"from" must be an address.');
  return { type: 'raw', chainId, from: input.from ? input.from.toLowerCase() : null, to: input.to.toLowerCase(), value: num(input.value, 'value'), data: data.toLowerCase(), operation: 0 };
}

/** EIP-712 Safe transaction hash (Safe 1.3+ domain), the value owners actually sign. Raw transactions get a domain-separated digest. */
function transactionHash(tx) {
  if (tx.type === 'safe') {
    const domain = keccak256('0x' + DOMAIN_TYPEHASH.slice(2) + pad(tx.chainId) + pad(BigInt(tx.safe)));
    const struct = keccak256('0x' + SAFE_TX_TYPEHASH.slice(2) + pad(BigInt(tx.to)) + pad(tx.value) + keccak256(tx.data).slice(2) +
      pad(tx.operation) + pad(tx.safeTxGas) + pad(tx.baseGas) + pad(tx.gasPrice) + pad(BigInt(tx.gasToken)) + pad(BigInt(tx.refundReceiver)) + pad(tx.nonce));
    return keccak256('0x1901' + domain.slice(2) + struct.slice(2));
  }
  return keccak256(Buffer.from(`${RAW_DOMAIN}\0${tx.chainId}\0${tx.from || ''}\0${tx.to}\0${tx.value}\0${tx.data}`, 'utf8'));
}

function flatten(call) {
  return [call, ...call.calls.flatMap(flatten)];
}

/** Field-level differences between the transaction that was reviewed and the one now proposed. */
function compareTransactions(reviewed, proposed) {
  const a = normalize(reviewed);
  const b = normalize(proposed);
  const fields = [...new Set([...Object.keys(a), ...Object.keys(b)])].sort();
  const differences = fields.filter((f) => a[f] !== b[f]).map((field) => ({ field, reviewed: a[field] ?? null, proposed: b[field] ?? null }));
  return { identical: differences.length === 0, reviewedHash: transactionHash(a), proposedHash: transactionHash(b), differences };
}

const ZERO_ADDRESS = /^0x0{40}$/;
// Permission effects that do not hand authority to a new party.
const NON_EXPANDING = new Set(['RoleRevoked', 'RemovedOwner', 'DisabledModule', 'ChangedThreshold', 'safe.threshold', 'safe.ownerCount']);

/**
 * Compare what the executed transaction did with what was decoded and what the policy permits.
 * Returns violations; each one fails tx:simulation. permittedEffects: { storageWriters: [address], events: [name],
 * roleChanges: [{ kind, contract?, role?, account? }] }. A list that is given is authoritative; an absent list is not checked
 * (storage writers then default to the addresses the decoded calls name).
 */
async function checkEffects(sim, { tx, all, principals, approvedImplementation, delegateTargets, permitted, read, block }) {
  const violations = [];
  const v = (kind, detail) => violations.push({ kind, detail });
  const lower = (list) => new Set((list || []).map((x) => String(x).toLowerCase()));
  const context = tx.type === 'safe' ? tx.safe : null;

  // Delegatecalls executed with the multisig's storage and authority, found in the real call tree (the Safe's own proxy hop excluded).
  const walk = (frame, parentIsSafeCode) => {
    for (const c of frame.calls) {
      const isSafeCode = c.to === fork.HOLDER;
      if (context && ['DELEGATECALL', 'CALLCODE'].includes(c.type) && c.from === context && !isSafeCode && !parentIsSafeCode && !delegateTargets.has(c.to)) {
        v('untrusted-delegatecall', `The multisig delegatecalled ${c.to}, which the policy does not trust.`);
      }
      walk(c, isSafeCode);
    }
  };
  walk(sim.effects.calls, false);

  const named = new Set(all.filter((c) => c.operation === 0).map((c) => c.to));
  if (context && all.some((c) => c.operation === 1 && c.kind !== 'batch')) named.add(context);
  if (tx.type === 'raw') named.add(tx.to);
  const writers = Array.isArray(permitted?.storageWriters) ? lower(permitted.storageWriters) : named;
  for (const s of sim.effects.storage) {
    if (!writers.has(s.address)) {
      v('unexpected-storage-write', `${s.writes.length} slot(s) written at ${s.address}${s.writtenVia.length ? ` (code that ran there: ${s.writtenVia.join(', ')})` : ''}, ` +
        (permitted?.storageWriters ? 'outside the permitted storage writers.' : 'which no decoded call names.'));
    }
  }

  if (Array.isArray(permitted?.events)) {
    const events = new Set(permitted.events);
    for (const l of sim.effects.logs) {
      if (!l.decoded) v('event-not-permitted', `Unrecognized event ${l.topics[0] || '(anonymous)'} from ${l.address}.`);
      else if (!events.has(l.decoded.name)) v('event-not-permitted', `${l.decoded.name} from ${l.address} is not a permitted event.`);
    }
  }

  const codeHash = async (address) => {
    const created = sim.effects.code.find((c) => c.address === address);
    if (created) return created.codeHash;
    const code = await read('eth_getCode', [address, block]);
    return code && code !== '0x' ? keccak256(code) : null;
  };
  const roleRules = Array.isArray(permitted?.roleChanges) ? permitted.roleChanges : null;
  for (const p of sim.permissionChanges) {
    const grantee = p.grantee && !ZERO_ADDRESS.test(p.grantee) ? p.grantee.toLowerCase() : null;
    if (p.implementation && !ZERO_ADDRESS.test(p.implementation)) {
      const hash = await codeHash(p.implementation).catch(() => null);
      if (!hash || !approvedImplementation(p.contract, p.implementation, hash)) v('unapproved-implementation', `${p.kind} on ${p.contract} points at ${p.implementation}${hash ? ` (${hash})` : ' (no code)'}, which no approved release names.`);
    }
    if (grantee && !NON_EXPANDING.has(p.kind) && !principals.has(grantee)) v('unauthorized-grant', `${p.kind} on ${p.contract} gives authority to ${grantee}, which the policy does not authorize.`);
    if (p.kind === 'RoleAdminChanged' && !roleRules) v('role-admin-changed', `RoleAdminChanged on ${p.contract} for role ${p.args.role}; list it in permittedEffects.roleChanges to allow it.`);
    if (roleRules) {
      const account = p.args?.account ?? grantee;
      const ok = roleRules.some((r) => r.kind === p.kind && (!r.contract || r.contract.toLowerCase() === p.contract) &&
        (!r.role || r.role.toLowerCase() === p.args?.role) && (!r.account || r.account.toLowerCase() === account));
      if (!ok) v('permission-change-not-permitted', `${p.kind} on ${p.contract}${account ? ` for ${account}` : ''} is not a permitted permission change.`);
    }
  }
  return violations;
}

/**
 * Review a proposed transaction. policy: { authorizedPrincipals: [address],
 * allowedRecipients: [address], trustedDelegatecallTargets: [address], permittedEffects: see checkEffects }. With an RPC the transaction
 * is executed once (fork.executeTwin); without one, or if neither tracing nor a local fork works, tx:simulation is unknown.
 * Returns evidence items for release-policy.decide().
 */
async function reviewTransaction(input, { rpcUrl = null, atBlock = null, policy = {}, releaseApprovals = [], fork: forkOptions = {} } = {}) {
  const tx = normalize(input);
  const hash = transactionHash(tx);
  const root = decodeCall(tx);
  const all = flatten(root);
  const lower = (list) => new Set((list || []).map((x) => String(x).toLowerCase()));
  const { matchesDeployment } = require('./release-coverage');
  const principals = lower(policy.authorizedPrincipals);
  const recipients = lower(policy.allowedRecipients);
  const delegateTargets = lower(policy.trustedDelegatecallTargets);
  const findings = [];
  const evidence = [];
  const add = (source, status, assurance, detail) => evidence.push({ source, status, assurance, detail });

  const undecoded = all.filter((c) => c.error);
  for (const c of undecoded) findings.push({ severity: 'high', title: 'Call not decoded', detail: `${c.to} ${c.selector || ''}: ${c.error}` });
  add('tx:decoded', undecoded.length ? 'unknown' : 'pass', 'static', undecoded.length ? `${undecoded.length} call(s) could not be decoded.` : `All ${all.length} call(s) decoded.`);

  // Fail closed: a delegatecall is acceptable only to a target the policy lists (for example Safe's MultiSendCallOnly).
  const badDelegate = all.filter((c) => c.operation === 1 && !delegateTargets.has(c.to));
  for (const c of badDelegate) findings.push({ severity: 'critical', title: 'Delegatecall from the multisig', detail: `${c.to} runs with the multisig's storage and authority (${c.function || c.selector || 'unknown'}).` });
  add('tx:delegatecall', badDelegate.length ? 'fail' : 'pass', 'static', badDelegate.length ? 'Delegatecall to an untrusted target.' : 'No untrusted delegatecall.');

  // Upgrades: resolve the new implementation's runtime bytecode and require an approved release.
  const upgrades = all.filter((c) => c.kind === 'upgrade' && c.args?.implementation);
  let read = null;
  let block = null;
  let pinned = null;
  if (rpcUrl) {
    read = readerFor(rpcUrl);
    const chain = quantity(await read('eth_chainId')).toString();
    if (chain !== tx.chainId) throw new Error(`RPC is chain ${chain}, the transaction targets chain ${tx.chainId}.`);
    const head = atBlock === null ? quantity(await read('eth_blockNumber')) : BigInt(atBlock);
    block = hex(head);
    pinned = blockRef(await read('eth_getBlockByNumber', [block, false]), head);
  }
  const approvedImplementation = (proxy, implementation, runtimeHash) => pinned && releaseApprovals.find(c =>
    c.block === String(pinned.number) && c.blockHash === pinned.hash && matchesDeployment(c, tx.chainId, proxy, implementation, runtimeHash));
  const implementations = [];
  for (const c of upgrades) {
    const entry = { implementation: c.args.implementation, bytecodeHash: null, approved: false };
    if (read) {
      const code = await read('eth_getCode', [c.args.implementation, block]);
      entry.bytecodeHash = code && code !== '0x' ? keccak256(code) : null;
      const approval = entry.bytecodeHash && approvedImplementation(c.args.proxy || c.to, entry.implementation, entry.bytecodeHash);
      entry.approved = Boolean(approval);
      entry.releaseDigest = approval?.digest ?? null;
    }
    implementations.push(entry);
    if (!entry.bytecodeHash) findings.push({ severity: 'critical', title: 'Upgrade target has no code', detail: `${entry.implementation} has no runtime bytecode${read ? '' : ' (not checked: no RPC)'}.` });
    else if (!entry.approved) findings.push({ severity: 'critical', title: 'Upgrade to an unreviewed implementation', detail: `${entry.implementation} runs ${entry.bytecodeHash}, which no approved release names.` });
  }
  if (upgrades.length) {
    const ok = implementations.every((i) => i.approved);
    add('tx:upgrade-reviewed', !read ? 'unknown' : ok ? 'pass' : 'fail', 'runtime',
      !read ? 'Implementation bytecode was not read (no RPC).' : ok ? 'Every new implementation matches an approved release.' : 'An upgrade targets bytecode with no approved release.');
  } else add('tx:upgrade-reviewed', 'pass', 'static', 'No upgrade call among the decoded calls.');

  // Privilege changes: who gains authority, and whether policy authorizes them.
  const privilege = all.filter((c) => c.kind === 'privilege' || c.function === 'updateDelay(uint256)');
  const changes = privilege.map((c) => {
    const grantee = c.args?.newOwner || c.args?.newAdmin || c.args?.owner || c.args?.module || c.args?.guard || c.args?.handler ||
      (c.function?.startsWith('grantRole') ? c.args.account : null);
    const expands = Boolean(grantee) && !/^(revokeRole|renounceRole|removeOwner|disableModule)/.test(c.function);
    return { target: c.to, function: c.function, args: c.args, grantee, expands, authorized: !expands || principals.has(String(grantee).toLowerCase()) };
  });
  for (const ch of changes.filter((x) => !x.authorized)) findings.push({ severity: 'critical', title: 'Unauthorized privilege expansion', detail: `${ch.function} on ${ch.target} gives authority to ${ch.grantee}, which the policy does not list.` });
  const thresholdDrops = privilege.filter((c) => c.function === 'changeThreshold(uint256)' || c.function?.startsWith('removeOwner'));
  for (const c of thresholdDrops) findings.push({ severity: 'high', title: 'Multisig threshold or signer set changes', detail: `${c.function} sets threshold ${c.args?.threshold}.` });
  for (const c of privilege.filter((p) => /renounceOwnership|setGuard|enableModule/.test(p.function || ''))) {
    findings.push({ severity: 'high', title: 'High-impact administrative call', detail: `${c.function} on ${c.to}.` });
  }
  if (changes.length) {
    add('tx:privilege-authorized', changes.every((c) => c.authorized) ? 'pass' : 'fail', 'static',
      changes.every((c) => c.authorized) ? 'Every privilege grant goes to an authorized principal.' : 'A privilege grant goes to an address the policy does not authorize.');
  } else add('tx:privilege-authorized', 'pass', 'static', 'No privilege change among the decoded calls.');

  // Asset movements.
  const movements = all.filter((c) => c.kind === 'asset').map((c) => ({
    token: c.function === 'native transfer' ? 'native' : c.to, function: c.function,
    recipient: (c.args?.to || c.args?.spender || (c.function === 'native transfer' ? c.to : null) || '').toLowerCase() || null,
    amount: c.args?.amount ?? c.value, unlimited: c.args?.amount === UINT_MAX.toString(),
  }));
  for (const m of movements.filter((x) => x.unlimited)) findings.push({ severity: 'high', title: 'Unlimited token approval', detail: `${m.recipient} may spend every ${m.token} token the multisig holds.` });
  if (movements.length) {
    const unknown = movements.filter((m) => m.recipient && !recipients.has(m.recipient));
    for (const m of unknown) if (recipients.size) findings.push({ severity: 'critical', title: 'Funds to an unapproved recipient', detail: `${m.function} sends to ${m.recipient}.` });
    add('tx:recipients-approved', !recipients.size ? 'unknown' : unknown.length ? 'fail' : 'pass', 'static',
      !recipients.size ? 'No recipient allowlist is configured.' : unknown.length ? 'A recipient is not on the allowlist.' : 'Every recipient is on the allowlist.');
  } else add('tx:recipients-approved', 'pass', 'static', 'No asset movement among the decoded calls.');

  // Simulation: the whole transaction once, as the multisig would execute it (node trace, else a local fork), then its effects checked.
  let simulation = null;
  if (read) {
    const forkUrl = typeof rpcUrl === 'string' ? rpcUrl : rpcUrl?.providers?.[0] ?? null;
    simulation = await fork.executeTwin({ read, rpcUrl: forkUrl, tx, pinned: { number: pinned.number.toString(), hash: pinned.hash }, fork: forkOptions });
    const where = `${simulation.method || 'no method'} at block ${pinned.number} (${pinned.hash})`;
    if (simulation.status === 'unresolved') {
      simulation.violations = [];
      add('tx:simulation', 'unknown', 'none', `Unresolved: ${simulation.reason} ${simulation.attempts.map((a) => `${a.method}: ${a.error}`).join('; ')}`.trim());
      findings.push({ severity: 'high', title: 'Transaction not simulated', detail: simulation.reason });
    } else {
      simulation.violations = simulation.status === 'success' ? await checkEffects(simulation, { tx, all, principals, approvedImplementation, delegateTargets, permitted: policy.permittedEffects, read, block }) : [];
      simulation.stateDiff = simulation.effects.storage;
      if (simulation.status === 'reverted') {
        add('tx:simulation', 'fail', 'simulation', `Reverted as one transaction via ${where}; no effect of the batch applies.`);
        findings.push({ severity: 'high', title: 'Simulation reverted', detail: `The whole transaction reverted (${where}); revert data ${simulation.effects.revertData || '0x'}.` });
      } else if (simulation.violations.length) {
        add('tx:simulation', 'fail', 'simulation', `Executed via ${where}, but ${simulation.violations.length} effect(s) fall outside what was decoded or permitted.`);
        for (const x of simulation.violations) findings.push({ severity: 'critical', title: 'Simulated effect not permitted', detail: x.detail });
      } else add('tx:simulation', 'pass', 'simulation', `Executed as one transaction via ${where}; effects sha256 ${simulation.effectsSha256}.`);
    }
    if (tx.type === 'safe') {
      try {
        const word32 = await read('eth_call', [{ to: tx.safe, data: selector('nonce()') }, block]);
        const current = HASH.test(word32) ? BigInt(word32).toString() : null;
        if (current === null) add('tx:nonce-current', 'unknown', 'runtime', 'The multisig did not return a nonce.');
        else add('tx:nonce-current', current === tx.nonce ? 'pass' : 'fail', 'runtime', `Multisig nonce is ${current}; transaction nonce is ${tx.nonce}.`);
      } catch { add('tx:nonce-current', 'unknown', 'runtime', 'Could not read the multisig nonce at the pinned block.'); }
    } else add('tx:nonce-current', 'pass', 'static', 'Raw transaction: no multisig nonce to check.');
  } else {
    simulation = { status: 'unresolved', method: null, block: null, reason: 'No RPC endpoint was supplied.', attempts: [], violations: [] };
    add('tx:simulation', 'unknown', 'none', 'Not simulated: no RPC endpoint was supplied.');
    add('tx:nonce-current', 'unknown', 'none', 'Nonce not checked: no RPC endpoint was supplied.');
  }

  const intent = [];
  for (const c of all.filter((x) => x.kind !== 'batch')) {
    if (c.error) intent.push(`Call ${c.to} with undecoded data ${c.selector || ''}`.trim());
    else if (c.kind === 'empty') intent.push(`Call ${c.to} with no data`);
    else intent.push(`${c.operation === 1 ? 'DELEGATECALL' : 'Call'} ${c.function}${c.args && Object.keys(c.args).length ? ' ' + JSON.stringify(c.args) : ''} on ${c.to}${c.value !== '0' ? ` sending ${c.value} wei` : ''}`);
  }
  return {
    transaction: tx, transactionHash: hash, block: pinned ? { number: pinned.number.toString(), hash: pinned.hash } : null,
    intent, calls: root, implementations, privilegeChanges: changes, assetMovements: movements, simulation,
    findings: findings.sort((a, b) => ['critical', 'high', 'medium'].indexOf(a.severity) - ['critical', 'high', 'medium'].indexOf(b.severity)),
    evidence,
  };
}

module.exports = { FUNCTIONS, SAFE_TX_TYPEHASH, DOMAIN_TYPEHASH, normalize, transactionHash, decodeCall, unpackMultiSend, compareTransactions, reviewTransaction };
