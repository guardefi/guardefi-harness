// Exact one-cell governance updates for directly called contracts.
const { keccak256 } = require('../core/keccak');
const { canonical } = require('../core/canonical-json');
const { cborTail } = require('./artifacts');

const definitions = {
  'grant-role': {
    setter: 'grantRole(bytes32,address)',
    getter: 'hasRole(bytes32,address)',
    event: 'RoleGranted(bytes32,address,address)',
    type: 'role',
    before: 'false',
    after: 'true',
  },
  'revoke-role': {
    setter: 'revokeRole(bytes32,address)',
    getter: 'hasRole(bytes32,address)',
    event: 'RoleRevoked(bytes32,address,address)',
    type: 'role',
    before: 'true',
    after: 'false',
  },
  'transfer-ownership': {
    setter: 'transferOwnership(address)',
    getter: 'owner()',
    event: 'OwnershipTransferred(address,address)',
    type: 'address',
  },
  pause: {
    setter: 'pause()',
    getter: 'paused()',
    event: 'Paused(address)',
    type: 'bool',
    before: 'false',
    after: 'true',
  },
  unpause: {
    setter: 'unpause()',
    getter: 'paused()',
    event: 'Unpaused(address)',
    type: 'bool',
    before: 'true',
    after: 'false',
  },
  'set-fee': { setter: 'setFee(uint256)', getter: 'feeBps()', event: 'FeeChanged(uint256,uint256)', type: 'uint' },
  'update-delay': {
    setter: 'updateDelay(uint256)',
    getter: 'getMinDelay()',
    event: 'MinDelayChange(uint256,uint256)',
    type: 'uint',
  },
};
const supported = (k) => Object.hasOwn(definitions, k);
const MAX = (1n << 256n) - 1n;
const HASH = /^0x[0-9a-f]{64}$/;
const uint = (s) => typeof s === 'string' && /^(?:0|[1-9][0-9]{0,77})$/.test(s) && BigInt(s) <= MAX;
const address = (s) => typeof s === 'string' && /^0x[0-9a-f]{40}$/.test(s) && BigInt(s) > 255n;
const word = (n) => BigInt(n).toString(16).padStart(64, '0');
const selector = (s) => keccak256(s).slice(0, 10);
const numeric = (s) => (s === 'true' ? 1n : s === 'false' ? 0n : BigInt(s));
const names = [
  'kind',
  'safe',
  'chainId',
  'target',
  'targetRuntimeHash',
  'storageSlot',
  'byteOffset',
  'before',
  'after',
];
const zeroWord = '0x' + word(0);
const { DRIVER, HOLDER } = require('./fork');

class GovernanceMismatch extends Error {}

function plan(e) {
  const profile = definitions[e.kind];
  const role = profile.type === 'role';
  const fields = role ? [...names, 'role', 'account'] : names;
  if (
    canonical(Object.keys(e).sort()) !== canonical([...fields].sort()) ||
    !uint(e.chainId) ||
    e.chainId === '0' ||
    !address(e.safe) ||
    !address(e.target) ||
    e.safe === e.target ||
    [e.target, e.safe].some((a) => [DRIVER, HOLDER].includes(a)) ||
    !HASH.test(e.targetRuntimeHash) ||
    !uint(e.storageSlot) ||
    !uint(e.byteOffset) ||
    (role && (!HASH.test(e.role) || !address(e.account) || [DRIVER, HOLDER].includes(e.account))) ||
    (profile.before
      ? profile.before !== e.before || profile.after !== e.after
      : profile.type === 'address'
        ? !address(e.before) || !address(e.after) || [DRIVER, HOLDER].includes(e.after)
        : !uint(e.before) || !uint(e.after)) ||
    e.before === e.after ||
    (e.kind === 'set-fee' && (BigInt(e.before) > 10000n || BigInt(e.after) > 10000n))
  ) {
    throw new Error('Invalid governance operation, identities, exact previous or proposed value, or storage binding.');
  }
  const width = profile.type === 'uint' ? 32 : profile.type === 'address' ? 20 : 1;
  if (BigInt(e.byteOffset) > BigInt(32 - width) || (role && e.byteOffset !== '0'))
    throw new Error('Invalid governance field width or storage offset.');
  const args = role ? word(e.role) + word(e.account) : profile.type === 'bool' ? '' : word(e.after);
  const slot = role
    ? keccak256('0x' + word(e.account) + keccak256('0x' + word(e.role) + word(e.storageSlot)).slice(2))
    : '0x' + word(e.storageSlot);
  const topics = [keccak256(profile.event)];
  let data = '0x';
  if (role) topics.push(e.role, '0x' + word(e.account), '0x' + word(e.safe));
  else if (profile.type === 'address') topics.push('0x' + word(e.before), '0x' + word(e.after));
  else if (profile.type === 'bool') data += '' + word(e.safe);
  else data += word(e.before) + word(e.after);
  return {
    width,
    slot,
    calldata: selector(profile.setter) + args,
    getter: selector(profile.getter) + (role ? args : ''),
    log: { address: e.target, topics, data },
  };
}

function validate(tx, e) {
  const p = plan(e);
  if (tx.to !== e.target || tx.value !== '0' || tx.data !== p.calldata)
    throw new Error('Safe calldata differs from the exact reviewed governance operation.');
}

function includesDelegation(code) {
  const buf = Buffer.from(code.slice(2), 'hex');
  const tail = cborTail(code);
  const end = buf.length - (tail ? tail.length : 0);
  for (let pc = 0; pc < end; pc++) {
    const opcode = buf[pc];
    if (opcode === 0xf4 || opcode === 0xf2) return true;
    if (opcode >= 0x60 && opcode <= 0x7f) pc += opcode - 0x5f;
  }
  return false;
}

async function directIdentity(read, tag, e) {
  const code = await read('eth_getCode', [e.target, tag]);
  if (typeof code !== 'string' || !/^0x([0-9a-f]{2})+$/.test(code))
    throw new Error('Governance target runtime unavailable.');
  if (keccak256(code) !== e.targetRuntimeHash)
    throw new GovernanceMismatch('Governance runtime differs from signed code hash.');
  if (includesDelegation(code))
    throw new Error('Governance runtime contains delegated execution outside the direct operation profile.');
  const slots = ['implementation', 'beacon', 'admin'].map(
    (k) => '0x' + word(BigInt(keccak256('eip1967.proxy.' + k)) - 1n)
  );
  const words = await Promise.all(slots.map((slot) => read('eth_getStorageAt', [e.target, slot, tag])));
  if (!words.every((v) => v === zeroWord))
    throw new Error('Governance target has unknown or nonempty EIP-1967 identity slots.');
}

function traceWrite(e, storage, logs, call) {
  const p = plan(e);
  if (call.calls.length || storage[0]?.writtenVia?.length)
    throw new Error('Nested or delegated governance execution is outside this profile.');
  const log = logs[0];
  if (
    !['0x', null].includes(call.output) ||
    storage.length !== 1 ||
    storage[0].address !== e.target ||
    storage[0].writes?.length !== 1 ||
    storage[0].writes[0].slot !== p.slot ||
    logs.length !== 1 ||
    canonical({ address: log.address, topics: log.topics, data: log.data }) !== canonical(p.log)
  ) {
    throw new GovernanceMismatch(
      'Governance event, return or exact single storage write differs from approved effects.'
    );
  }
  return storage[0].writes[0];
}

function checkObserved(e, obs, write) {
  const p = plan(e);
  if (
    !obs ||
    obs.target !== e.target ||
    obs.slot !== p.slot ||
    canonical(obs.log) !== canonical(p.log) ||
    ![obs.rawBefore, obs.rawAfter, obs.getterBefore, obs.getterAfter].every(
      (w) => typeof w === 'string' && HASH.test(w)
    )
  ) {
    throw new Error('Noncanonical governance state observation.');
  }
  const before = numeric(e.before),
    after = numeric(e.after),
    shift = 8n * BigInt(e.byteOffset);
  const mask = (1n << (8n * BigInt(p.width))) - 1n;
  const packed = BigInt(obs.rawBefore);
  const proposed = (packed & ~(mask << shift)) | (after << shift);
  if (
    obs.rawBefore !== write.before ||
    obs.rawAfter !== write.after ||
    ((packed >> shift) & mask) !== before ||
    BigInt(write.after) !== proposed ||
    BigInt(obs.getterBefore) !== before ||
    BigInt(obs.getterAfter) !== after
  )
    throw new GovernanceMismatch('Governance getters or packed before/after state differ from the signed transition.');
}

async function verifyEffects(e, { storage, logs, call, read, tag, mined }) {
  const p = plan(e),
    write = traceWrite(e, storage, logs, call);
  const getter = { from: e.safe, to: e.target, data: p.getter };
  const stateOverride = { [e.target]: { stateDiff: { [p.slot]: write.after } } };
  const [beforeWord, beforeGetter, afterGetter] = await Promise.all([
    read('eth_getStorageAt', [e.target, p.slot, tag]),
    read('eth_call', [getter, tag]),
    read('eth_call', mined ? [getter, mined.tag] : [getter, tag, stateOverride]),
  ]);
  const observation = {
    target: e.target,
    slot: p.slot,
    rawBefore: beforeWord,
    rawAfter: write.after,
    getterBefore: beforeGetter,
    getterAfter: afterGetter,
    log: p.log,
  };
  checkObserved(e, observation, write);
  if (mined) {
    const minedWord = await read('eth_getStorageAt', [e.target, p.slot, mined.tag]);
    if (minedWord !== write.after)
      throw new Error('Other changes in the mined block leave the final governance slot uncertain.');
  }
  return observation;
}

module.exports = { supported, validate, directIdentity, verifyEffects, traceWrite, checkObserved, GovernanceMismatch };
