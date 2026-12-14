// Execution Twin: run one proposed transaction exactly once, as one transaction, at a pinned block, and capture its effects.
// Two methods produce the same evidence shape:
//   node-trace  debug_traceCall (prestateTracer diffMode + callTracer withLog) on the reviewer's RPC, with state overrides.
//   local-fork  a disposable `anvil --fork-url <rpc> --fork-block-number N`, the transaction mined there, then debug_traceTransaction.
// A Safe transaction runs from the Safe's address with its real operation: the Safe's code is swapped for a small executor that
// performs CALL or DELEGATECALL(to, value, data) when the driver calls it and forwards every other call to the Safe's original code,
// so inner calls keep the Safe's storage context and msg.sender, and calls back into the Safe still run the Safe's own logic.
const { spawn } = require('node:child_process');
const { createHash } = require('node:crypto');
const { keccak256 } = require('../core/keccak');
const { canonical } = require('../core/canonical-json');
const { hex, quantity, rpcReader, blockRef } = require('../core/rpc');

const label = (text) => '0x' + keccak256(text).slice(-40);
const DRIVER = label('guardefi.twin.driver');
const HOLDER = label('guardefi.twin.safe-code');
const ZERO32 = '0x' + '0'.repeat(64);

/** Runtime code installed at the Safe. Driver calldata: operation (1 byte) | to (20) | value (32) | data. */
function executorCode(driver = DRIVER, holder = HOLDER) {
  const a = (x) => x.slice(2).toLowerCase();
  return '0x' + [
    '33', '73' + a(driver), '14', '610052', '57', //                  0x00 if caller == driver goto drive
    '36', '6000', '6000', '37', '6000', '6000', '36', '6000', //      0x1b forward: delegatecall the original code
    '73' + a(holder), '5a', 'f4', '3d', '6000', '6000', '3e', '61004d', '57',
    '3d', '6000', 'fd', //                                            0x49 revert(returndata)
    '5b', '3d', '6000', 'f3', //                                      0x4d ok: return(returndata)
    '5b', '6035', '36', '03', '80', '6035', '6000', '37', //          0x52 drive: copy data to memory 0
    '6000', '35', '60f8', '1c', '61007d', '57', //                    operation != 0 goto dcall
    '6000', '6000', '82', '6000', '6015', '35', '6001', '35', '6060', '1c', '5a', 'f1', '61008d', '56', // call(to, value, data)
    '5b', '6000', '6000', '82', '6000', '6001', '35', '6060', '1c', '5a', 'f4', //                         0x7d dcall: delegatecall(to, data)
    '5b', '3d', '6000', '6000', '3e', '61004d', '57', '3d', '6000', 'fd', //                               0x8d finish
  ].join('');
}

/** The single transaction the twin executes, plus the state overrides it needs. */
async function executionPlan(read, tx, blockTag, gas) {
  if (tx.type !== 'safe') {
    const request = { from: tx.from || DRIVER, to: tx.to, value: hex(BigInt(tx.value)), data: tx.data, gas: hex(gas) };
    return { request, overrides: null, context: null, sender: request.from };
  }
  const safeCode = await read('eth_getCode', [tx.safe, blockTag]);
  const data = '0x' + tx.operation.toString(16).padStart(2, '0') + tx.to.slice(2) + BigInt(tx.value).toString(16).padStart(64, '0') + tx.data.slice(2);
  return {
    request: { from: DRIVER, to: tx.safe, value: '0x0', data, gas: hex(gas) },
    overrides: { [tx.safe]: { code: executorCode() }, [HOLDER]: { code: safeCode || '0x' } },
    context: tx.safe, sender: tx.safe,
    expect: { type: tx.operation === 1 ? 'DELEGATECALL' : 'CALL', from: tx.safe, to: tx.to, input: tx.data.toLowerCase(), value: BigInt(tx.value) },
  };
}

// ---- disposable anvil fork ----

const live = new Set();
let exitHook = false;
function track(child) {
  live.add(child);
  child.once('exit', () => live.delete(child));
  if (!exitHook) {
    exitHook = true;
    process.once('exit', () => { for (const c of live) c.kill('SIGKILL'); });
  }
}

/**
 * Spawn anvil on a port it binds itself (--port 0) and resolve with the port it reports. Picking a "free" port first and
 * passing it in races with other processes: a second anvil can fail to bind and the caller would then talk to someone else's node.
 */
function spawnAnvil(args, { anvil = process.env.GUARDEFI_ANVIL || 'anvil', timeoutMs = 30_000 } = {}) {
  const child = spawn(anvil, [...args, '--port', '0', '--host', '127.0.0.1'], { stdio: ['ignore', 'pipe', 'pipe'] });
  track(child);
  let out = '';
  let stderr = '';
  child.stderr.on('data', (d) => { stderr = (stderr + d).slice(-2000); });
  const stop = () => { if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL'); };
  return new Promise((resolve, reject) => {
    const fail = (error) => { clearTimeout(timer); stop(); reject(error); };
    const timer = setTimeout(() => fail(new Error('anvil did not report a listening port in time.')), timeoutMs);
    child.once('error', (e) => fail(new Error(`Could not start anvil: ${e.message}`)));
    child.once('exit', (code, signal) => fail(new Error(`anvil exited before it was ready (${code ?? signal}). ${stderr.trim()}`.trim())));
    child.stdout.on('data', function onData(d) {
      out += d;
      const m = /Listening on 127\.0\.0\.1:(\d+)/.exec(out);
      if (!m) { out = out.slice(-4000); return; }
      clearTimeout(timer);
      child.removeAllListeners('exit');
      child.stdout.off('data', onData);
      child.stdout.resume(); // keep draining so a full pipe never blocks anvil
      const port = Number(m[1]);
      resolve({ url: `http://127.0.0.1:${port}`, port, child, stop });
    });
  });
}

/** Start `anvil` forked from rpcUrl at blockNumber. Resolves once it answers RPC; stop() always kills it. */
async function startFork({ rpcUrl, blockNumber, anvil = process.env.GUARDEFI_ANVIL || 'anvil', timeoutMs = 30_000 }) {
  const { url, port, stop } = await spawnAnvil(['--fork-url', rpcUrl, '--fork-block-number', BigInt(blockNumber).toString(), '--no-storage-caching'], { anvil, timeoutMs });
  const read = rpcReader(url);
  const deadline = Date.now() + timeoutMs;
  try {
    for (;;) {
      try { await read('eth_chainId'); break; } catch { /* still starting */ }
      if (Date.now() > deadline) throw new Error('anvil did not become ready in time.');
      await new Promise((r) => setTimeout(r, 150));
    }
  } catch (error) { stop(); throw error; }
  return { url, read, port, stop };
}

// ---- tracing ----

const tracers = (overrides) => [['prestateTracer', { diffMode: true }], ['callTracer', { withLog: true }]]
  .map(([tracer, tracerConfig]) => ({ tracer, tracerConfig, ...(overrides ? { stateOverrides: overrides } : {}) }));

class OverrideNotHonored extends Error {}

/**
 * Structural proof that the executor ran: the root call is driver -> Safe running the executor code, and its first child is
 * exactly the Safe's operation (type, target, input, value). A client that ignores stateOverrides fails this, never passes it.
 */
function assertExecuted(plan, { diff, calls }) {
  if (!plan.expect) return;
  const fail = (why) => { throw new OverrideNotHonored(`override-not-honored: ${why}`); };
  if (lc(calls.from) !== DRIVER || lc(calls.to) !== plan.context) fail('the root call is not driver -> Safe.');
  const preCode = Object.entries(diff.pre || {}).find(([a]) => lc(a) === plan.context)?.[1]?.code;
  if (preCode !== undefined && lc(preCode) !== executorCode()) fail('the Safe did not run the executor code.');
  const first = (calls.calls || [])[0];
  const e = plan.expect;
  if (!first) fail('the Safe made no call.');
  if (String(first.type).toUpperCase() !== e.type || lc(first.from) !== e.from || lc(first.to) !== e.to || lc(first.input || '0x') !== e.input) {
    fail(`expected ${e.type} ${e.to}, saw ${first.type} ${lc(first.to)}.`);
  }
  if (e.type === 'CALL' && BigInt(first.value || '0x0') !== e.value) fail('the call value differs.');
}

async function traceOnNode(read, plan, blockTag) {
  const [diff, calls] = await Promise.all(tracers(plan.overrides).map((opts) => read('debug_traceCall', [plan.request, blockTag, opts])));
  if (!diff || typeof diff !== 'object' || !calls || typeof calls !== 'object') throw new Error('The node returned an empty trace.');
  assertExecuted(plan, { diff, calls });
  return { diff, calls };
}

async function traceOnFork(rpcUrl, plan, pinned, options) {
  const fork = await startFork({ rpcUrl, blockNumber: pinned.number, ...options });
  try {
    const header = await fork.read('eth_getBlockByNumber', [hex(BigInt(pinned.number)), false]);
    const at = blockRef(header, BigInt(pinned.number));
    if (at.hash !== pinned.hash) throw new Error(`The fork's block ${pinned.number} hash ${at.hash} differs from the pinned ${pinned.hash}.`);
    // Mine in the slot after the pinned block, not at wall-clock time: time-dependent effects (interest, vesting, deadlines)
    // then match the chain and the evidence digest is reproducible.
    await fork.read('evm_setNextBlockTimestamp', [hex(quantity(header.timestamp) + 12n)]);
    for (const [address, { code }] of Object.entries(plan.overrides || {})) await fork.read('anvil_setCode', [address, code]);
    await fork.read('anvil_impersonateAccount', [plan.request.from]);
    await fork.read('anvil_setNextBlockBaseFeePerGas', ['0x0']);
    const hash = await fork.read('eth_sendTransaction', [{ ...plan.request, gasPrice: '0x0' }]);
    let receipt = null;
    for (let i = 0; i < 100 && !receipt; i++) {
      receipt = await fork.read('eth_getTransactionReceipt', [hash]);
      if (!receipt) await new Promise((r) => setTimeout(r, 50));
    }
    if (!receipt) throw new Error('The fork did not mine the simulated transaction.');
    const [diff, calls] = await Promise.all(tracers(null).map((opts) => fork.read('debug_traceTransaction', [hash, opts])));
    assertExecuted(plan, { diff, calls });
    return { diff, calls, forkTransaction: hash };
  } finally { fork.stop(); }
}

// ---- effects ----

const word = (v) => '0x' + BigInt(v || '0x0').toString(16).padStart(64, '0');
const lc = (a) => String(a || '').toLowerCase();

function callTree(f) {
  return {
    type: String(f.type || 'CALL').toUpperCase(), from: lc(f.from), to: lc(f.to), value: BigInt(f.value || '0x0').toString(),
    input: lc(f.input || '0x'), output: f.output ? lc(f.output) : null, reverted: Boolean(f.error),
    calls: (f.calls || []).map(callTree),
  };
}

/** Logs that survive execution, in order: logs of a reverted frame (or any of its ancestors) are dropped. */
function survivingLogs(f, out = []) {
  if (f.error) return out;
  const logs = (f.logs || []).map((l, i) => ({ ...l, at: l.position !== undefined ? Number(l.position) : 0, i }));
  const children = f.calls || [];
  for (let k = 0; k <= children.length; k++) {
    for (const l of logs.filter((x) => x.at === k)) out.push({ address: lc(l.address), topics: (l.topics || []).map(lc), data: lc(l.data || '0x') });
    if (k < children.length) survivingLogs(children[k], out);
  }
  return out;
}

/** For each address, the code (other than its own) that ran in its storage context: delegatecall targets from that context. */
function delegateContexts(tree, out = {}) {
  for (const c of tree.calls) {
    if ((c.type === 'DELEGATECALL' || c.type === 'CALLCODE') && c.to !== HOLDER) (out[c.from] ||= new Set()).add(c.to);
    delegateContexts(c, out);
  }
  return out;
}

function effectsFrom({ diff, calls }) {
  const hidden = new Set([DRIVER, HOLDER]);
  const pre = Object.fromEntries(Object.entries(diff.pre || {}).map(([a, v]) => [lc(a), v]));
  const post = Object.fromEntries(Object.entries(diff.post || {}).map(([a, v]) => [lc(a), v]));
  const tree = callTree(calls);
  const via = delegateContexts(tree);
  const storage = [];
  const balances = [];
  const code = [];
  for (const address of [...new Set([...Object.keys(pre), ...Object.keys(post)])].sort()) {
    if (hidden.has(address)) continue;
    const before = pre[address] || {};
    const after = post[address] || {};
    const slots = [...new Set([...Object.keys(before.storage || {}), ...Object.keys(after.storage || {})].map((s) => word(s)))].sort();
    const find = (st, slot) => Object.entries(st || {}).find(([k]) => word(k) === slot)?.[1];
    // diffMode lists only modified slots and omits zero values: a slot missing from pre was zero, one missing from post is now zero.
    const writes = slots.map((slot) => ({ slot, before: word(find(before.storage, slot)), after: word(find(after.storage, slot)) }))
      .filter((w) => w.before !== w.after);
    if (writes.length) storage.push({ address, writes, writtenVia: [...(via[address] || [])].sort() });
    if (after.balance !== undefined && BigInt(after.balance) !== BigInt(before.balance ?? '0x0')) {
      balances.push({ address, before: BigInt(before.balance ?? '0x0').toString(), after: BigInt(after.balance).toString() });
    }
    if (after.code !== undefined && lc(after.code) !== lc(before.code || '0x')) code.push({ address, codeHash: keccak256(after.code) });
  }
  const logs = survivingLogs(calls).filter((l) => !hidden.has(l.address)).map((l) => ({ ...l, decoded: decodeLog(l) }));
  return { status: tree.reverted ? 'reverted' : 'success', revertData: tree.reverted ? tree.output : null, calls: tree, storage, balances, code, logs };
}

// ---- known events and permission slots ----

const EVENTS = [
  ['Upgraded(address)', ['implementation'], 'permission'], ['AdminChanged(address,address)', ['previousAdmin', 'newAdmin'], 'permission'],
  ['BeaconUpgraded(address)', ['beacon'], 'permission'], ['RoleGranted(bytes32,address,address)', ['role', 'account', 'sender'], 'permission'],
  ['RoleRevoked(bytes32,address,address)', ['role', 'account', 'sender'], 'permission'], ['RoleAdminChanged(bytes32,bytes32,bytes32)', ['role', 'previousAdminRole', 'newAdminRole'], 'permission'],
  ['OwnershipTransferred(address,address)', ['previousOwner', 'newOwner'], 'permission'], ['OwnershipTransferStarted(address,address)', ['previousOwner', 'newOwner'], 'permission'],
  ['AddedOwner(address)', ['owner'], 'permission'], ['RemovedOwner(address)', ['owner'], 'permission'], ['ChangedThreshold(uint256)', ['threshold'], 'permission'],
  ['EnabledModule(address)', ['module'], 'permission'], ['DisabledModule(address)', ['module'], 'permission'], ['ChangedGuard(address)', ['guard'], 'permission'],
  ['ChangedModuleGuard(address)', ['moduleGuard'], 'permission'], ['ChangedFallbackHandler(address)', ['handler'], 'permission'],
  ['Paused(address)', ['account'], 'pause'], ['Unpaused(address)', ['account'], 'pause'],
  ['Transfer(address,address,uint256)', ['from', 'to', 'value'], 'asset'], ['Approval(address,address,uint256)', ['owner', 'spender', 'value'], 'asset'],
  ['ApprovalForAll(address,address,bool)', ['owner', 'operator', 'approved'], 'asset'],
].map(([signature, names, kind]) => ({ signature, name: signature.slice(0, signature.indexOf('(')), names, kind, types: signature.slice(signature.indexOf('(') + 1, -1).split(','), topic: keccak256(signature) }));
const BY_TOPIC = new Map(EVENTS.map((e) => [e.topic, e]));
// Which argument of a permission event gains authority.
const GRANTEE = { RoleGranted: 'account', OwnershipTransferred: 'newOwner', OwnershipTransferStarted: 'newOwner', AdminChanged: 'newAdmin', AddedOwner: 'owner', EnabledModule: 'module', ChangedGuard: 'guard', ChangedModuleGuard: 'moduleGuard', ChangedFallbackHandler: 'handler' };

/** Decode a known event. Indexed-ness is taken from the log itself (topics first, then data), so both indexed variants decode. */
function decodeLog(log) {
  const ev = BY_TOPIC.get(log.topics[0]);
  if (!ev) return null;
  const words = [...log.topics.slice(1), ...((log.data || '0x').slice(2).match(/.{64}/g) || []).map((w) => '0x' + w)];
  if (words.length !== ev.types.length) return null;
  const args = Object.fromEntries(ev.names.map((n, i) => {
    const t = ev.types[i];
    const v = BigInt(words[i]);
    return [n, t === 'address' ? '0x' + (v & ((1n << 160n) - 1n)).toString(16).padStart(40, '0') : t === 'bytes32' ? word(words[i]) : t === 'bool' ? v !== 0n : v.toString()];
  }));
  return { name: ev.name, kind: ev.kind, args };
}

const SLOTS = {
  '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc': 'eip1967.implementation',
  '0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103': 'eip1967.admin',
  '0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50': 'eip1967.beacon',
  '0x9016d09d72d40fdae2fd8ceac6b6234c7706214fd39c1cd1e609a0528c199300': 'oz5.ownable.owner',
};
const SAFE_SLOTS = {
  [word(0)]: 'safe.singleton', [word(3)]: 'safe.ownerCount', [word(4)]: 'safe.threshold',
  '0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8': 'safe.guard',
  '0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5': 'safe.fallbackHandler',
};
const asAddress = (w) => '0x' + w.slice(-40);

/** Authority changes seen in the executed transaction: permission events and writes to well-known authority slots. */
function permissionChanges(effects, context = null) {
  const out = [];
  for (const l of effects.logs) {
    if (l.decoded?.kind !== 'permission') continue;
    const g = GRANTEE[l.decoded.name];
    out.push({ source: 'event', contract: l.address, kind: l.decoded.name, args: l.decoded.args, grantee: g ? l.decoded.args[g] : null,
      implementation: l.decoded.args.implementation ?? l.decoded.args.beacon ?? null });
  }
  for (const s of effects.storage) {
    for (const w of s.writes) {
      const kind = SLOTS[w.slot] || (s.address === context ? SAFE_SLOTS[w.slot] : undefined);
      if (!kind) continue;
      const addressValued = !/threshold|ownerCount/.test(kind);
      out.push({ source: 'slot', contract: s.address, kind, slot: w.slot, before: w.before, after: w.after,
        grantee: addressValued && /admin|owner$|guard|fallbackHandler/.test(kind) ? asAddress(w.after) : null,
        implementation: /implementation|beacon|singleton/.test(kind) ? asAddress(w.after) : null });
    }
  }
  return out;
}

const sha256 = (value) => createHash('sha256').update(canonical(value), 'utf8').digest('hex');

/**
 * Execute tx (normalized by multisig.normalize) at the pinned block. read: reader for the reviewer's RPC; rpcUrl: its URL (for the fork).
 * Prefers the node's trace; falls back to a local anvil fork; otherwise the result is 'unresolved'. Never throws for an RPC that cannot trace.
 */
async function executeTwin({ read, rpcUrl, tx, pinned, fork = {} }) {
  const blockTag = hex(BigInt(pinned.number));
  const attempts = [];
  let plan;
  try {
    const header = await read('eth_getBlockByNumber', [blockTag, false]);
    const gasLimit = quantity(header?.gasLimit);
    plan = await executionPlan(read, tx, blockTag, gasLimit > 30_000_000n ? 30_000_000n : gasLimit);
  } catch (error) {
    return { status: 'unresolved', method: null, block: { number: String(pinned.number), hash: pinned.hash }, reason: `Could not prepare the simulation: ${error.message}`, attempts };
  }
  let trace = null;
  let method = null;
  try { trace = await traceOnNode(read, plan, blockTag); method = 'node-trace'; } catch (error) {
    attempts.push({ method: 'node-trace', ...(error instanceof OverrideNotHonored ? { reason: 'override-not-honored' } : {}), error: error.message });
  }
  if (!trace && rpcUrl) {
    try { trace = await traceOnFork(rpcUrl, plan, pinned, fork); method = 'local-fork'; } catch (error) {
      attempts.push({ method: 'local-fork', ...(error instanceof OverrideNotHonored ? { reason: 'override-not-honored' } : {}), error: error.message });
    }
  }
  const input = { chainId: tx.chainId, block: { number: String(pinned.number), hash: pinned.hash }, sender: plan.sender, executor: plan.request.from,
    to: plan.request.to, value: BigInt(plan.request.value).toString(), data: plan.request.data, gas: BigInt(plan.request.gas).toString(),
    operation: tx.operation, stateOverrides: plan.overrides };
  if (!trace) return { status: 'unresolved', method: null, block: input.block, input, reason: 'Neither the node trace nor a local fork could execute the transaction.', attempts };
  const effects = effectsFrom(trace);
  return {
    status: effects.status, method, block: input.block, input, inputSha256: sha256(input), effects, effectsSha256: sha256(effects),
    permissionChanges: permissionChanges(effects, plan.context), attempts, ...(trace.forkTransaction ? { forkTransaction: trace.forkTransaction } : {}),
  };
}

module.exports = { DRIVER, HOLDER, executorCode, spawnAnvil, startFork, executeTwin, effectsFrom, decodeLog, permissionChanges, EVENTS };
