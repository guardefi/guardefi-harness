// Who can write the ERC-1967 implementation slot, read from runtime bytecode.
//
// An abstract interpreter runs the code from its entry and tracks, for every
// stack value, where it came from: constants, the caller, calldata, call
// value, return data, a storage slot, allowed environment (own address, code
// sizes, gas) or other environment (block values, origin, balances,
// transient storage). Memory words at constant offsets are kept; other memory
// reads carry everything written to memory on that path.
//
// Every branch a path takes on its way to an SSTORE of the implementation
// slot is classified:
//   G:<slot>  the caller equals the address stored at <slot> (an owner check)
//   B         anything else that reads the caller, storage (other than the
//             proxy-reserved implementation and rollback slots) or other
//             environment
// Branches on calldata, call value, return data and own-address checks are
// not state-dependent and are not recorded.
//
// `guarded` holds only when exploration completes, no store goes to a slot
// that is neither constant nor a hash (plus a constant), no delegated call
// can run before the implementation write on its path, and every path that
// writes the implementation slot carries exactly one owner check and nothing
// else. Then whether a caller can upgrade depends on proxy state only through
// the caller being the address stored at that owner slot. Anything less is
// `unresolved`; `none` means no reachable instruction can write the slot.
//
// A second run fixes calldata to proxiableUUID() and checks that every
// reachable RETURN returns the implementation slot.

const { keccak256 } = require('../keccak');
const { EFFECT, TERMINAL } = require('./provenance');

const MAX_STATES = 300000;
const WIDEN_AFTER = 4;
const WORD = (1n << 256n) - 1n;
const IMPLEMENTATION = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbcn;
const ROLLBACK = 0x4910fdfa16fed3260ed0e7147f7cc6da11a60208b5b9406d12a635614ffd9143n;
const PROXIABLE = 0x52d1902dn;
const ALLOWED_SLOTS = new Set([IMPLEMENTATION, ROLLBACK].map((s) => `S:${s.toString(16)}`));
// Environment that is the same on both sides and does not depend on proxy state.
const ENV = new Set([0x30, 0x38, 0x3b, 0x3f, 0x46, 0x58, 0x59, 0x5a]);
// Environment a guard must not depend on.
const OTHER = new Set([0x31, 0x32, 0x3a, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x47, 0x48, 0x49, 0x4a, 0x5c]);

const hexOf = (n) => n.toString(16);
const tagsOf = (...vs) => [...new Set(vs.flatMap((v) => v.t || []))].sort();
const konst = (c, k = false) => ({ c, t: [], ...(k ? { k: true } : {}) });
const key = (v) => (v.pattern || '') + (v.c !== undefined ? hexOf(v.c) : `${v.t.join('+')}${v.sel ? 's' : ''}${v.cd0 ? 'z' : ''}${v.kh ? 'h' : ''}${v.selEq !== undefined ? `e${hexOf(v.selEq)}` : ''}${v.f ? `f${v.f}` : ''}${v.g ? `g${v.g}` : ''}${v.pol !== undefined ? `p${v.pol}` : ''}`);
const only = (v, tag) => v.c === undefined && v.t.length === 1 && v.t[0] === tag && !v.g;
// A storage field: a constant slot, optionally shifted and masked by constants.
const storageTag = (v) => (v.c === undefined && v.f && !v.g ? v.f : null);

function fold(op, x, y) {
  switch (op) {
    case 0x01: return (x + y) & WORD;
    case 0x02: return (x * y) & WORD;
    case 0x03: return (x - y) & WORD;
    case 0x04: return y === 0n ? 0n : x / y;
    case 0x06: return y === 0n ? 0n : x % y;
    case 0x0a: { let r = 1n; let base = x; let e = y; while (e > 0n) { if (e & 1n) r = (r * base) & WORD; base = (base * base) & WORD; e >>= 1n; } return r; }
    case 0x10: return x < y ? 1n : 0n;
    case 0x11: return x > y ? 1n : 0n;
    case 0x14: return x === y ? 1n : 0n;
    case 0x16: return x & y;
    case 0x17: return x | y;
    case 0x18: return x ^ y;
    case 0x1b: return x >= 256n ? 0n : (y << x) & WORD;
    case 0x1c: return x >= 256n ? 0n : y >> x;
    default: return null;
  }
}

function binary(op, a, b) {
  // a is the top of the stack.
  if (a.c !== undefined && b.c !== undefined) {
    const c = fold(op, a.c, b.c);
    // An identity (shift by zero, add zero, full mask) keeps a pushed constant.
    if (c !== null) return konst(c, !((c === a.c && !a.k) || (c === b.c && !b.k)));
  }
  if (op === 0x1c && a.c === 224n && b.cd0) return { t: ['D'], sel: true };
  if (op === 0x14) {
    if (a.sel && b.c !== undefined) return { t: ['D'], selEq: b.c, pol: 1 };
    if (b.sel && a.c !== undefined) return { t: ['D'], selEq: a.c, pol: 1 };
  }
  if (op === 0x14 || op === 0x03 || op === 0x18) {
    const pol = op === 0x14 ? 1 : 0; // EQ is nonzero when equal; SUB and XOR when different
    const slot = only(a, 'C') ? storageTag(b) : only(b, 'C') ? storageTag(a) : null;
    if (slot) return { t: ['G'], g: slot.slice(2), pol };
  }
  if (op === 0x1c && a.c !== undefined && b.f) return { t: b.t, f: a.c ? `${b.f}>>${hexOf(a.c)}` : b.f };
  if (op === 0x04 && b.c !== undefined && a.f) return { t: a.t, f: b.c === 1n ? a.f : `${a.f}/${hexOf(b.c)}` };
  if (op === 0x16 && (a.c !== undefined || b.c !== undefined)) {
    // A mask keeps the masked value's origin.
    const [mask, other] = a.c !== undefined ? [a.c, b] : [b.c, a];
    if (other.c !== undefined) return konst(other.c & mask, true);
    const out = { ...other };
    // Masking a hash destroys collision resistance. A truncated hash
    // cannot inherit the full-width mapping-slot exemption.
    if (mask !== WORD) { delete out.kh; delete out.pattern; }
    delete out.k;
    if (out.f && !out.f.endsWith(`&${hexOf(mask)}`)) out.f = `${out.f}&${hexOf(mask)}`;
    if (!(mask & 1n)) { delete out.g; delete out.pol; delete out.selEq; }
    return out;
  }
  if (op === 0x01 && ((a.kh && b.c !== undefined) || (b.kh && a.c !== undefined))) return { t: tagsOf(a, b), kh: true };
  return { t: tagsOf(a, b) };
}

function unary(op, a) {
  if (op === 0x15) {
    if (a.c !== undefined) return konst(a.c === 0n ? 1n : 0n, true);
    if (a.g || a.selEq !== undefined) return { ...a, pol: 1 - a.pol };
    return { t: a.t };
  }
  if (op === 0x19 && a.c !== undefined) return konst(~a.c & WORD, true);
  return { t: a.t };
}

/**
 * `hex`: runtime code. `immutables`: [{ start, length }] byte ranges filled at
 * deployment, read as unknown. `calldata`: a Buffer to run one concrete call.
 */
function explore(hex, { immutables = [], calldata = null } = {}) {
  const out = { complete: false, sites: [], stores: [], hashedStores: [], unknownStores: [], delegatedBeforeUpgrade: [], rollbackWrites: [], returns: [] };
  const stores = new Set();
  const patterns = new Map();
  if (typeof hex !== 'string' || !/^(?:0x)?(?:[0-9a-f]{2})+$/i.test(hex)) return { ...out, reason: 'invalid runtime' };
  const code = Buffer.from(hex.replace(/^0x/, ''), 'hex');
  const immutableAt = new Set(immutables.map((r) => r.start));
  const jumpdests = new Set();
  for (let pc = 0; pc < code.length; pc++) {
    if (code[pc] === 0x5b) jumpdests.add(pc);
    if (code[pc] >= 0x60 && code[pc] <= 0x7f) pc += code[pc] - 0x5f;
  }
  const word = (offset) => {
    const bytes = Buffer.alloc(32);
    if (offset < BigInt(calldata.length)) calldata.copy(bytes, 0, Number(offset), Math.min(calldata.length, Number(offset) + 32));
    return BigInt('0x' + bytes.toString('hex'));
  };
  const sites = new Map();
  const fail = (reason) => ({ ...out, complete: false, reason });
  const seen = new Set();
  const visits = new Map();
  const start = { pc: 0, stack: [], facts: [], sel: '', upgraded: false, mem: new Map(), mt: [] };
  const work = [start];
  while (work.length) {
    let s = work.pop();
    for (;;) {
      const count = (visits.get(s.pc) || 0) + 1;
      visits.set(s.pc, count);
      if (count > WIDEN_AFTER) {
        const widen = (v) => (v.k ? { t: [] } : v);
        if (s.stack.some((v) => v.k)) s.stack = s.stack.map(widen);
        if ([...s.mem.values()].some((v) => v.k)) s.mem = new Map([...s.mem].map(([o, v]) => [o, widen(v)]));
      }
      const id = `${s.seed}|${s.pc}|${s.stack.map(key).join(',')}|${s.facts.join(',')}|${s.sel}|${s.upgraded}|${[...s.mem].map(([o, v]) => `${o}=${key(v)}`).join(',')}|${s.mt.join('+')}`;
      if (seen.has(id)) break;
      seen.add(id);
      if (seen.size > MAX_STATES) return fail('state budget exceeded');
      if (s.pc >= code.length) break;
      const op = code[s.pc];
      const { stack } = s;
      const need = (n) => stack.length >= n;
      if (op === 0xf3 && calldata) {
        if (!need(2)) return fail(`stack underflow at ${s.pc}`);
        const [offset, size] = [stack[stack.length - 1], stack[stack.length - 2]];
        const value = offset.c !== undefined ? s.mem.get(offset.c) : undefined;
        out.returns.push({ pc: s.pc, size: size.c, value: value?.c });
      }
      if (TERMINAL.has(op)) break;
      if (op >= 0x60 && op <= 0x7f) {
        const n = op - 0x5f;
        const value = immutableAt.has(s.pc + 1) ? { t: ['E'] } : konst(BigInt('0x' + (code.subarray(s.pc + 1, s.pc + 1 + n).toString('hex') || '0')));
        s = { ...s, stack: [...stack, value], pc: s.pc + n + 1 };
        continue;
      }
      if (op >= 0x80 && op <= 0x8f) {
        const n = op - 0x7f;
        if (!need(n)) return fail(`stack underflow at ${s.pc}`);
        s = { ...s, stack: [...stack, stack[stack.length - n]], pc: s.pc + 1 };
        continue;
      }
      if (op >= 0x90 && op <= 0x9f) {
        const n = op - 0x8f;
        if (!need(n + 1)) return fail(`stack underflow at ${s.pc}`);
        const next = [...stack];
        const top = next.length - 1;
        [next[top], next[top - n]] = [next[top - n], next[top]];
        s = { ...s, stack: next, pc: s.pc + 1 };
        continue;
      }
      if (op === 0x56 || op === 0x57) {
        if (!need(op === 0x56 ? 1 : 2)) return fail(`stack underflow at ${s.pc}`);
        const target = stack[stack.length - 1].c;
        if (target === undefined || !jumpdests.has(Number(target))) return fail(`jump to an unknown target at ${s.pc}`);
        const rest = stack.slice(0, op === 0x56 ? -1 : -2);
        if (op === 0x56) { s = { ...s, stack: rest, pc: Number(target) }; continue; }
        const cond = stack[stack.length - 2];
        const branch = (taken) => {
          if (cond.c !== undefined) return (cond.c !== 0n) === taken ? { facts: s.facts, sel: s.sel } : null;
          if (cond.selEq !== undefined) return { facts: s.facts, sel: taken === (cond.pol === 1) ? hexOf(cond.selEq) : s.sel };
          let fact = null;
          if (cond.g) fact = taken === (cond.pol === 1) ? `G:${cond.g}` : 'B';
          else if (cond.t.some((t) => t === 'C' || t === 'X' || t === 'S?' || (t.startsWith('S:') && !ALLOWED_SLOTS.has(t)))) fact = 'B';
          const facts = fact && !s.facts.includes(fact) ? [...s.facts, fact].sort() : s.facts;
          return { facts, sel: s.sel };
        };
        const fall = branch(false);
        const jump = branch(true);
        if (fall) work.push({ ...s, ...fall, stack: rest, pc: s.pc + 1 });
        if (!jump) break;
        s = { ...s, ...jump, stack: rest, pc: Number(target) };
        continue;
      }
      const effect = EFFECT[op];
      if (!effect) return fail(`opcode 0x${op.toString(16)} is outside the analyzed instruction set at ${s.pc}`);
      const [pops, pushes] = effect;
      if (!need(pops)) return fail(`stack underflow at ${s.pc}`);
      const args = stack.slice(stack.length - pops).reverse();
      let next = stack.slice(0, stack.length - pops);
      let { mem, mt, upgraded, seed } = s;
      const clobber = (offset, size, taint) => {
        seed = undefined;
        mt = [...new Set([...mt, ...taint, 'W'])].sort();
        if (offset?.c === undefined || size?.c === undefined) { mem = new Map(); return; }
        const lo = offset.c;
        const hi = offset.c + size.c;
        mem = new Map([...mem].filter(([o]) => o + 32n <= lo || o >= hi));
      };
      let result = null;
      if (pushes && pops === 2) result = binary(op, args[0], args[1]);
      else if (pushes && pops === 1 && (op === 0x15 || op === 0x19)) result = unary(op, args[0]);
      switch (op) {
        case 0x33: result = { t: ['C'] }; break;
        case 0x34: result = { t: ['V'] }; break;
        case 0x35:
          if (calldata && args[0].c !== undefined) result = konst(word(args[0].c));
          else result = args[0].c === 0n ? { t: ['D'], cd0: true } : { t: ['D'] };
          break;
        case 0x36: result = calldata ? konst(BigInt(calldata.length)) : { t: ['D'] }; break;
        case 0x3d: result = { t: ['R'] }; break;
        case 0x20: {
          const [offset, size] = args.map(v => v.c);
          const first = mem.get(0n);
          const second = mem.get(32n);
          result = { t: [...new Set([...tagsOf(...args), 'K'])].sort(), kh: true };
          if (offset === 0n && size === 64n && first && second?.c !== undefined) {
            if (first.c !== undefined) {
              const encode = v => hexOf(v).padStart(64, '0');
              result = konst(BigInt(keccak256('0x' + encode(first.c) + encode(second.c))), true);
            } else result.pattern = 'mapping:' + hexOf(second.c);
          } else if (offset === 12n && size === 32n && first && seed !== undefined) {
            result.pattern = 'address-seed:' + hexOf(seed);
          }
          break;
        }
        case 0x54: result = args[0].c !== undefined ? { t: [`S:${hexOf(args[0].c)}`], f: `S:${hexOf(args[0].c)}` } : { t: ['S?'] }; break;
        case 0x5f: result = konst(0n); break;
        case 0x51:
          result = args[0].c !== undefined && s.mem.has(args[0].c) ? s.mem.get(args[0].c)
            : args[0].c !== undefined && !s.mt.length && ![...s.mem.keys()].some((o) => o + 32n > args[0].c && o < args[0].c + 32n) ? konst(0n)
              : { t: [...s.mt] };
          break;
        case 0x52:
          // Solady-style 20-byte address followed by 12 bytes of seed.
          const prior = mem.get(12n)?.c;
          clobber(args[0], konst(32n), args[1].t);
          if (args[0].c === 0n && prior !== undefined) seed = BigInt.asUintN(96, prior);
          if (args[0].c !== undefined) mem = new Map([...mem, [args[0].c, args[1]]]);
          break;
        case 0x53: clobber(args[0], konst(1n), args[1].t); break;
        case 0x37: clobber(args[0], args[2], ['D']); break;
        case 0x39: clobber(args[0], args[2], []); break;
        case 0x3c: clobber(args[1], args[3], ['E']); break;
        case 0x3e: clobber(args[0], args[2], ['R']); break;
        case 0x5e: clobber(args[0], args[2], [...s.mt]); break;
        case 0x55: {
          const slot = args[0];
          const pattern = slot.pattern || (slot.c !== undefined ? 'constant:' + hexOf(slot.c) : null);
          if (pattern) patterns.set(s.pc + ':' + pattern, { pc: s.pc, pattern });
          if (slot.c === IMPLEMENTATION) {
            const id = `${s.pc}|${s.facts.join(',')}|${s.sel}`;
            sites.set(id, { pc: s.pc, selector: s.sel || null, facts: s.facts });
            upgraded = true;
          } else if (slot.c === ROLLBACK) out.rollbackWrites.push(s.pc);
          else if (slot.c !== undefined) stores.add(slot.c);
          else if (slot.kh) out.hashedStores.push(s.pc);
          else out.unknownStores.push(s.pc);
          break;
        }
        case 0xf1: case 0xf2: case 0xf4: case 0xfa:
          if ((op === 0xf4 || op === 0xf2) && !upgraded) out.delegatedBeforeUpgrade.push(s.pc);
          clobber(args[op === 0xf1 || op === 0xf2 ? 5 : 4], args[op === 0xf1 || op === 0xf2 ? 6 : 5], ['R']);
          result = { t: ['R'] };
          break;
        case 0xf0: case 0xf5: result = { t: ['X'] }; break;
        default:
          if (pushes && result === null) {
            if (ENV.has(op)) result = { t: ['E'] };
            else if (OTHER.has(op)) result = { t: ['X'] };
            else result = { t: tagsOf(...args) };
          }
      }
      if (pushes) next = [...next, result || { t: tagsOf(...args) }];
      s = { ...s, stack: next, mem, mt, upgraded, seed, pc: s.pc + 1 };
    }
  }
  return { ...out, complete: true, slotPatterns: [...patterns.values()], sites: [...sites.values()], stores: [...stores] };
}

/**
 * Classify one implementation runtime:
 *   { status: 'guarded', owner, selectors }  every write of the
 *       implementation slot needs caller == the storage field `owner`
 *       (hex slot, then any constant >>shift, /divisor or &mask applied)
 *   { status: 'none' }  no reachable instruction writes the implementation slot
 *   { status: 'unresolved', reason }
 * plus `proxiable`: 'ok' | 'wrong' | 'unknown' for proxiableUUID().
 */
function upgradeAuthority(hex, { immutables = [] } = {}) {
  const proxiable = proxiableUUID(hex, { immutables });
  const a = explore(hex, { immutables });
  const unresolved = (reason) => ({ status: 'unresolved', reason, proxiable });
  if (!a.complete) return unresolved(`bytecode exploration incomplete: ${a.reason}`);
  if (a.unknownStores.length) return unresolved(`storage writes to computed slots at ${a.unknownStores.slice(0, 3).join(', ')}`);
  if (a.delegatedBeforeUpgrade.length) return unresolved('a delegated call can run before an implementation write');
  if (a.rollbackWrites.length) return unresolved('the code writes the ERC-1967 rollback slot');
  if (!a.sites.length) return { status: 'none', proxiable };
  const owners = new Set();
  for (const site of a.sites) {
    const guards = site.facts.filter((f) => f.startsWith('G:'));
    if (site.facts.length !== 1 || guards.length !== 1) {
      return unresolved(`implementation write at ${site.pc} is reachable ${site.facts.length ? 'under conditions other than one owner check' : 'without an owner check'}`);
    }
    owners.add(guards[0].slice(2));
  }
  if (owners.size !== 1) return unresolved('implementation writes are guarded by different owner slots');
  return { status: 'guarded', owner: [...owners][0], selectors: [...new Set(a.sites.map((s) => s.selector))].map((s) => (s ? `0x${s.padStart(8, '0')}` : null)), proxiable };
}

function proxiableUUID(hex, { immutables = [] } = {}) {
  const r = explore(hex, { immutables, calldata: Buffer.from(PROXIABLE.toString(16), 'hex') });
  if (!r.complete) return 'unknown';
  if (r.returns.length && r.returns.every((x) => x.size === 32n && x.value === IMPLEMENTATION)) return 'ok';
  if (r.returns.every((x) => x.size !== undefined && (x.size !== 32n || (x.value !== undefined && x.value !== IMPLEMENTATION)))) return 'wrong';
  return 'unknown';
}

/** Immutable byte ranges from a Foundry artifact's deployed bytecode. */
const immutablesOf = (artifact) => Object.values(artifact?.deployedBytecode?.immutableReferences || {}).flat();

module.exports = { upgradeAuthority, explore, immutablesOf, IMPLEMENTATION };
