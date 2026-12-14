// Where DELEGATECALL and CALL instructions in linked runtime code send their
// calls.
//
// An abstract interpreter runs the code from its entry with a stack of
// constants, linked-library addresses (a PUSH20 whose operand is a link
// reference) and unknowns, following both sides of every branch and every
// jump whose target is a constant. A DELEGATECALL is a library call only if
// its target is a library address on every path that reaches it. Any jump to
// an unknown target, stack underflow or budget overrun makes the answer
// incomplete, and an incomplete answer proves nothing. A path that overflows
// the EVM stack ends there, as it does on chain; without that limit a
// recursive function grows the abstract stack forever.
//
// Constants computed by arithmetic (loop counters, offsets) are forgotten
// once a program point repeats; pushed constants, which carry jump targets
// and return addresses, are kept.

const MAX_STATES = 300000;
const MAX_STATE_CHARS = 1 << 28; // a state's key grows with its stack, so a count of states does not bound memory
const STACK_LIMIT = 1024;
const WIDEN_AFTER = 4; // visits of one program point before computed constants become unknown
const WORD = (1n << 256n) - 1n;
const ADDRESS_MASK = (1n << 160n) - 1n;
const TOP = { top: true };

// opcode -> [pops, pushes]; terminators handled separately.
const EFFECT = {};
const set = (ops, pops, pushes) => ops.forEach((op) => { EFFECT[op] = [pops, pushes]; });
set([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x0a, 0x0b, 0x10, 0x11, 0x12, 0x13, 0x14, 0x16, 0x17, 0x18, 0x1a, 0x1b, 0x1c, 0x1d, 0x20], 2, 1);
set([0x08, 0x09], 3, 1);
set([0x15, 0x19, 0x31, 0x35, 0x3b, 0x3f, 0x40, 0x49, 0x51, 0x54, 0x5c], 1, 1);
set([0x30, 0x32, 0x33, 0x34, 0x36, 0x38, 0x3a, 0x3d, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x4a, 0x58, 0x59, 0x5a, 0x5f], 0, 1);
set([0x37, 0x39, 0x3e, 0x5e], 3, 0);
set([0x3c], 4, 0);
set([0x50], 1, 0);
set([0x52, 0x53, 0x55, 0x5d], 2, 0);
set([0x5b], 0, 0);
for (let n = 0; n <= 4; n++) EFFECT[0xa0 + n] = [2 + n, 0];
set([0xf0], 3, 1);
set([0xf1, 0xf2], 7, 1);
set([0xf4, 0xfa], 6, 1);
set([0xf5], 4, 1);
const TERMINAL = new Set([0x00, 0xf3, 0xfd, 0xfe, 0xff]);
const BLOCK = { 0x40: 'BLOCKHASH', 0x41: 'COINBASE', 0x42: 'TIMESTAMP', 0x43: 'NUMBER', 0x44: 'PREVRANDAO', 0x45: 'GASLIMIT', 0x46: 'CHAINID', 0x48: 'BASEFEE', 0x49: 'BLOBHASH', 0x4a: 'BLOBBASEFEE' };
const SENSITIVE = {
  ...BLOCK, 0x30: 'ADDRESS', 0x31: 'BALANCE', 0x32: 'ORIGIN', 0x33: 'CALLER',
  0x34: 'CALLVALUE', 0x38: 'CODESIZE', 0x39: 'CODECOPY', 0x3a: 'GASPRICE',
  0x3b: 'EXTCODESIZE', 0x3c: 'EXTCODECOPY', 0x3f: 'EXTCODEHASH',
  0x47: 'SELFBALANCE', 0x54: 'SLOAD', 0x55: 'SSTORE', 0x5a: 'GAS',
  0x5c: 'TLOAD', 0x5d: 'TSTORE', 0xf0: 'CREATE', 0xf1: 'CALL', 0xf2: 'CALLCODE',
  0xf4: 'DELEGATECALL', 0xf5: 'CREATE2', 0xfa: 'STATICCALL', 0xff: 'SELFDESTRUCT',
};

// Checks-effects-interactions at the instruction level. Once a frame makes a
// call that can run foreign code (CALL, CREATE, CREATE2, DELEGATECALL), any
// later instruction that reads or writes this account's state can observe what
// a callback did. A frame with none of them after its first such call leaves
// every callback the same committed state a later transaction would see.
const INTERACTS = new Set([0xf0, 0xf1, 0xf4, 0xf5]);
const LATE_STATE = new Set([0x31, 0x47, 0x54, 0x55, 0x5c, 0x5d, 0xf2, 0xf4, 0xff]);

const konst = (v) => (v.c !== undefined ? v.c : null);
function fold(op, a, b) {
  // a is the top of the stack, b the next item.
  const x = konst(a);
  const y = konst(b);
  const isMask = (v) => v !== null && (v & ADDRESS_MASK) === ADDRESS_MASK;
  if (op === 0x16 && a.lib !== undefined && isMask(y)) return a; // AND(lib, mask)
  if (op === 0x16 && b.lib !== undefined && isMask(x)) return b;
  if (x === null || (y === null && ![0x15, 0x19].includes(op))) return TOP;
  const k = Math.max(a.k || 0, [0x15, 0x19].includes(op) ? 0 : (b.k || 0)) + 1;
  switch (op) {
    case 0x01: return { c: (x + y) & WORD, k };
    case 0x02: return { c: (x * y) & WORD, k };
    case 0x03: return { c: (x - y) & WORD, k };
    case 0x04: return { c: y === 0n ? 0n : x / y, k };
    case 0x0a: { // EXP: x ** y mod 2**256
      let base = x;
      let exponent = y;
      let out = 1n;
      while (exponent > 0n) {
        if (exponent & 1n) out = (out * base) & WORD;
        base = (base * base) & WORD;
        exponent >>= 1n;
      }
      return { c: out, k };
    }
    case 0x10: return { c: x < y ? 1n : 0n, k };
    case 0x11: return { c: x > y ? 1n : 0n, k };
    case 0x14: return { c: x === y ? 1n : 0n, k };
    case 0x15: return { c: x === 0n ? 1n : 0n, k };
    case 0x16: return { c: x & y, k };
    case 0x17: return { c: x | y, k };
    case 0x18: return { c: x ^ y, k };
    case 0x19: return { c: ~x & WORD, k };
    case 0x1b: return { c: x >= 256n ? 0n : (y << x) & WORD, k };
    case 0x1c: return { c: x >= 256n ? 0n : y >> x, k };
    default: return TOP;
  }
}

// Unknown values carry an identity shared by their DUP copies, a learned
// non-zero flag, and for ISZERO results the identity they negate. A state key
// numbers identities by stack position, so two states share a key only when
// constants, aliasing, facts and negations on the stack all agree: everything
// a later branch decision can depend on.
function keyOf(stack) {
  const names = new Map();
  for (const v of stack) if (v.id !== undefined && !names.has(v.id)) names.set(v.id, names.size);
  return stack.map((v) => {
    if (v.c !== undefined) return v.c.toString(16);
    if (v.lib !== undefined) return `L${v.lib}`;
    const sliceTag = v.slice ? `@${v.slice.offset}:${v.slice.value.toString(16)}` : '';
    return `?${names.get(v.id)}${v.nz ? 'n' : ''}${v.hashed ? 'h' : ''}${sliceTag}${names.has(v.notOf) ? `!${names.get(v.notOf)}` : ''}`;
  }).join(',');
}
const ZERO = { c: 0n, k: 2 };

// What a JUMPI teaches about the stack it leaves: its condition is zero on
// the fall-through side and non-zero on the jump side, and so are the opposite
// of any value it negates or that negates it.
function learn(stack, cond, nonzero) {
  if (cond.id === undefined) return stack;
  const is = (v, value) => (value ? (v.nz ? v : { ...v, nz: true }) : ZERO);
  return stack.map((v) => {
    if (v.id === undefined) return v;
    if (v.id === cond.id) return is(v, nonzero);
    if (v.id === cond.notOf || v.notOf === cond.id) return is(v, !nonzero);
    return v;
  });
}

/**
 * `hex`: runtime code with link placeholders already filled; `links`:
 * [{ start, library }] byte offsets of 20-byte library addresses.
 * Returns { complete, reason, delegatecalls: [{ pc, library }], calls: [{ pc, fixed }], lateState }:
 * a DELEGATECALL is `library` when it always targets a linked library; a CALL
 * or CALLCODE is `fixed` when it always targets a compile-time address.
 * `lateState` lists reachable state instructions that follow a call that can
 * run foreign code on the same path (see LATE_STATE). A DELEGATECALL that
 * always targets a library in `quietLibraries` (indices of linked libraries
 * whose own code cannot invoke foreign code) is not such a call.
 *
 * `storage` (a Map from slot to value, possibly empty) pins the pre-state of
 * the account the code runs in. A path's SLOAD of a constant slot answers the
 * pinned value until the same path may have changed that slot: by an SSTORE
 * to it, an SSTORE to a key that is neither constant nor derived from a hash,
 * or any CALL, CALLCODE, DELEGATECALL, CREATE or CREATE2 (except a CALL whose
 * target is already verified in `silentCallees` to be incapable of foreign
 * invocation). Writes to hashed keys (mappings, dynamic arrays) are assumed
 * never to alias a constant slot. With `storage`, the answer adds `constLoads`,
 * `callTargets`, and `staticCallTargets`.
 */
function analyze(hex, links = [], { features = false, quietLibraries = new Set(), storage = null, silentCallees = null } = {}) {
  if (!/^(?:0x)?(?:[0-9a-f]{2})+$/i.test(hex)) {
    return { complete: false, reason: 'invalid runtime', delegatecalls: [], calls: [], blockReads: [], features: [], lateState: [] };
  }
  const code = Buffer.from(hex.replace(/^0x/, ''), 'hex');
  const linkAt = new Map(links.map((l) => [l.start, l.library]));
  const jumpdests = new Set();
  const sites = new Map(); // DELEGATECALL pc -> true while every visit saw a library address
  const calls = new Map(); // CALL/CALLCODE pc -> true while every visit saw a fixed address
  const callTargets = new Map(); // CALL pc -> Set of target values, or null once one is unknown
  const staticCallTargets = new Map(); // STATICCALL pc -> Set of target refs, or null once one is unknown
  const constLoads = new Set();
  for (let pc = 0; pc < code.length; pc++) {
    const op = code[pc];
    if (op === 0x5b) jumpdests.add(pc);
    if (op === 0xf4) sites.set(pc, true);
    if (op === 0xf1 || op === 0xf2) calls.set(pc, true);
    if (op >= 0x60 && op <= 0x7f) pc += op - 0x5f;
  }
  // Block-reading opcodes: those reached when the exploration completes,
  // otherwise every one in the code.
  const reached = new Set();
  const linear = new Set();
  const reachedFeatures = new Set();
  const late = new Map(); // pc -> opcode name of a state instruction reached after an interaction
  const linearFeatures = new Set();
  for (let pc = 0; pc < code.length; pc++) {
    const op = code[pc];
    if (BLOCK[op]) linear.add(BLOCK[op]);
    if (SENSITIVE[op]) linearFeatures.add(SENSITIVE[op]);
    if (op >= 0x60 && op <= 0x7f) pc += op - 0x5f;
  }
  const answer = (complete, reason) => ({
    complete, ...(reason ? { reason } : {}),
    delegatecalls: [...sites].map(([pc, library]) => ({ pc, library })),
    calls: [...calls].map(([pc, fixed]) => ({ pc, fixed })),
    blockReads: [...(complete ? reached : linear)].sort(),
    features: [...(complete ? reachedFeatures : linearFeatures)].sort(),
    lateState: [...late].sort((a, b) => a[0] - b[0]).map(([pc, op]) => ({ pc, op })),
    ...(storage ? {
      constLoads: [...constLoads].sort((a, b) => (a < b ? -1 : 1)).map((n) => n.toString(16)),
      callTargets: [...callTargets].sort((a, b) => a[0] - b[0]).map(([pc, set]) => ({ pc, targets: set && [...set].map((n) => n.toString(16)) })),
      staticCallTargets: [...staticCallTargets].sort((a, b) => a[0] - b[0]).map(([pc, set]) => ({ pc, targets: set && [...set] })),
    } : {}),
  });
  if (!features && !linear.size && !sites.size && !calls.size) return answer(true);

  // A computed constant that names a JUMPDEST or is a single-step constant
  // expression of pushed literals (such as ERC-7201 base + field offset or
  // 0x100 ** byteOffset) belongs to a strictly finite set and is kept; chained
  // arithmetic (k >= 2, such as loop counters) widens after WIDEN_AFTER visits.
  const widened = (v) => (v.k || 0) >= 2 && !jumpdests.has(Number(v.c));
  let nextId = 0;
  const fresh = () => ({ top: true, id: nextId++ });
  const seen = new Set();
  let seenChars = 0;
  const visits = new Map();
  const work = [{ pc: 0, stack: [], called: false, dirty: '' }];
  const fail = (reason) => answer(false, reason);
  while (work.length) {
    let { pc, stack, called, dirty } = work.pop();
    for (;;) {
      if (stack.length > STACK_LIMIT) break; // stack overflow: exceptional halt
      const count = (visits.get(pc) || 0) + 1;
      visits.set(pc, count);
      if (count > WIDEN_AFTER && stack.some(widened)) stack = stack.map((v) => (widened(v) ? fresh() : v));
      const id = `${called ? 'c' : ''}${storage ? `[${dirty}]` : ''}${pc}:${keyOf(stack)}`;
      if (seen.has(id)) break;
      seen.add(id);
      seenChars += id.length;
      if (seen.size > MAX_STATES || seenChars > MAX_STATE_CHARS) return fail('state budget exceeded');
      if (pc >= code.length) break; // implicit STOP
      const op = code[pc];
      if (SENSITIVE[op]) reachedFeatures.add(SENSITIVE[op]);
      if (called && LATE_STATE.has(op)) late.set(pc, SENSITIVE[op]);
      if (INTERACTS.has(op) && !(op === 0xf4 && quietLibraries.has(stack[stack.length - 2]?.lib)) &&
          !(op === 0xf1 && silentCallees && konst(stack[stack.length - 2]) !== null && silentCallees.has(konst(stack[stack.length - 2]) & ADDRESS_MASK))) {
        called = true;
      }
      if (TERMINAL.has(op)) break;
      if (BLOCK[op]) reached.add(BLOCK[op]);
      if (op === 0x5f) { // PUSH0
        stack = [...stack, { c: 0n }];
        pc++;
        continue;
      }
      if (op >= 0x60 && op <= 0x7f) {
        const n = op - 0x5f;
        const value = n === 20 && linkAt.has(pc + 1) ? { lib: linkAt.get(pc + 1) } : { c: BigInt('0x' + (code.subarray(pc + 1, pc + 1 + n).toString('hex') || '0')) };
        stack = [...stack, value];
        pc += n + 1;
        continue;
      }
      if (op >= 0x80 && op <= 0x8f) {
        const n = op - 0x7f;
        if (stack.length < n) return fail(`stack underflow at ${pc}`);
        stack = [...stack, stack[stack.length - n]];
        pc++;
        continue;
      }
      if (op >= 0x90 && op <= 0x9f) {
        const n = op - 0x8f;
        if (stack.length < n + 1) return fail(`stack underflow at ${pc}`);
        stack = [...stack];
        const top = stack.length - 1;
        [stack[top], stack[top - n]] = [stack[top - n], stack[top]];
        pc++;
        continue;
      }
      if (op === 0x56 || op === 0x57) {
        if (stack.length < (op === 0x56 ? 1 : 2)) return fail(`stack underflow at ${pc}`);
        const target = konst(stack[stack.length - 1]);
        const rest = stack.slice(0, op === 0x56 ? -1 : -2);
        // A JUMPI whose condition is known, or known non-zero, takes one side
        // only; one that never jumps never checks its target.
        const cond = op === 0x57 ? stack[stack.length - 2] : null;
        const condition = cond && (cond.nz ? 1n : konst(cond));
        if (condition === 0n) { stack = rest; pc++; continue; }
        if (target === null || !jumpdests.has(Number(target))) return fail(`jump to an unknown target at ${pc}`);
        if (op === 0x57 && condition === null) {
          work.push({ pc: pc + 1, stack: learn(rest, cond, false), called, dirty });
          stack = learn(rest, cond, true);
        } else stack = rest;
        pc = Number(target);
        continue;
      }
      const effect = EFFECT[op];
      if (!effect) return fail(`opcode 0x${op.toString(16)} is outside the analyzed instruction set at ${pc}`);
      const [pops, pushes] = effect;
      if (stack.length < pops) return fail(`stack underflow at ${pc}`);
      if (op === 0xf4 && stack[stack.length - 2].lib === undefined) sites.set(pc, false);
      if ((op === 0xf1 || op === 0xf2) && konst(stack[stack.length - 2]) === null && stack[stack.length - 2].lib === undefined) calls.set(pc, false);
      const callTarget = op === 0xf1 ? konst(stack[stack.length - 2]) : null;
      if (op === 0xf1 && callTargets.get(pc) !== null) {
        callTargets.set(pc, callTarget === null ? null : new Set([...(callTargets.get(pc) || []), callTarget & ADDRESS_MASK]));
      }
      if (op === 0xfa && staticCallTargets.get(pc) !== null) {
        const elem = stack[stack.length - 2];
        const stTarget = konst(elem);
        const ref = stTarget !== null ? (stTarget & ADDRESS_MASK).toString(16) : elem.lib !== undefined ? `lib:${elem.lib}` : null;
        staticCallTargets.set(pc, ref === null ? null : new Set([...(staticCallTargets.get(pc) || []), ref]));
      }
      const args = stack.slice(stack.length - pops).reverse();
      let pinned = null;
      if (op === 0x54 && konst(args[0]) !== null) {
        const slot = konst(args[0]);
        constLoads.add(slot);
        if (storage?.has(slot) && dirty !== '*' && !dirty.split(',').includes(slot.toString(16))) {
          const entry = storage.get(slot);
          pinned = typeof entry === 'bigint'
            ? { c: entry }
            : { top: true, id: nextId++, slice: { offset: entry.offset, value: entry.value & ADDRESS_MASK } };
        }
      }
      if (storage) {
        if (op === 0x55) {
          const slot = konst(args[0]);
          if (slot !== null) dirty = dirty === '*' ? '*' : [...new Set([...dirty.split(',').filter(Boolean), slot.toString(16)])].sort().join(',');
          else if (!args[0].hashed) dirty = '*';
        }
        const silentCall = op === 0xf1 && silentCallees && callTarget !== null && silentCallees.has(callTarget & ADDRESS_MASK);
        if ([0xf0, 0xf1, 0xf2, 0xf4, 0xf5].includes(op) && !silentCall) dirty = '*';
      }
      stack = stack.slice(0, stack.length - pops);
      if (pushes) {
        let v = pinned || (pops === 2 || [0x15, 0x19].includes(op) ? fold(op, args[0], args[1] ?? TOP) : TOP);
        if (v === TOP && op === 0x16) {
          if (args[0].slice?.offset === 0 && konst(args[1]) === ADDRESS_MASK) v = { c: args[0].slice.value };
          else if (args[1]?.slice?.offset === 0 && konst(args[0]) === ADDRESS_MASK) v = { c: args[1].slice.value };
        } else if (v === TOP && op === 0x1c && args[1]?.slice && konst(args[0]) === BigInt(8 * args[1].slice.offset)) {
          v = { top: true, id: nextId++, slice: { offset: 0, value: args[1].slice.value } };
        } else if (v === TOP && op === 0x04 && args[0]?.slice && args[0].slice.offset < 32 && konst(args[1]) === (1n << BigInt(8 * args[0].slice.offset))) {
          v = { top: true, id: nextId++, slice: { offset: 0, value: args[0].slice.value } };
        }
        // AND, DIV and SHR cannot grow the value they reduce, so the result is
        // computed only if that value was (for AND, either operand bounds it).
        // The state budget still bounds exploration.
        if (v.c !== undefined && v.k && ((op === 0x16 && !(args[0].k && args[1].k)) || (op === 0x04 && !args[0].k) || (op === 0x1c && !args[1].k))) v = { c: v.c };
        if (v === TOP && storage && (op === 0x20 || (op === 0x01 && args.some((a) => a.hashed)))) v = { ...fresh(), hashed: true };
        if (v === TOP) {
          v = op === 0x15 && args[0].id !== undefined
            ? (args[0].nz ? { c: 0n, k: 2 } : { top: true, id: nextId++, notOf: args[0].id })
            : fresh();
        }
        stack = [...stack, v];
      }
      pc++;
    }
  }
  return answer(true);
}

const delegatecallProvenance = analyze;

// Indices of linked libraries whose own reachable code cannot invoke foreign
// code or destroy the caller: a DELEGATECALL into one is not an interaction.
const FOREIGN = ['CALL', 'CALLCODE', 'CREATE', 'CREATE2', 'DELEGATECALL', 'SELFDESTRUCT'];
const quietLibraryIndices = (analyses) => new Set(analyses.flatMap((unit, index) =>
  (unit.complete && !unit.features.some((op) => FOREIGN.includes(op)) ? [index] : [])));

module.exports = { analyze, delegatecallProvenance, quietLibraryIndices, EFFECT, TERMINAL };
