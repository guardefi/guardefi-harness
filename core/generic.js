// Upgrade checks that need no hand-written spec. They compare a new
// implementation with the one it replaces (the baseline):
//
//   layout   every baseline storage variable keeps its slot, offset and type
//   opcodes  no SELFDESTRUCT, DELEGATECALL or CALLCODE the baseline lacks
//   roles    nobody without a role can change a role in a way the baseline
//            did not already allow (Halmos, old and new run side by side)
//   guards   a call that the baseline rejects from a caller without a role
//            is still rejected (Halmos, same setup)
//
// A role is a storage variable of type address or contract, either top-level
// or a member of an ERC-7201 namespaced storage struct (OpenZeppelin 5).
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { cast, runHalmos, halmosSolver, artifactFiles } = require('./tools');

/** How many storage slots get an arbitrary starting value in the Halmos checks. */
const MAX_SLOTS = 24;
/** Words of arbitrary calldata after the selector. */
const ARG_WORDS = 4;

const DANGEROUS = { 0xf2: 'CALLCODE', 0xf4: 'DELEGATECALL', 0xff: 'SELFDESTRUCT' };

/** A type as text that is equal exactly when two types are stored the same way. */
function describeType(types, id) {
  const t = types?.[id];
  if (!t) return String(id);
  let s = `${t.label}:${t.encoding}:${t.numberOfBytes}`;
  if (t.key) s += `[${describeType(types, t.key)}=>${describeType(types, t.value)}]`;
  if (t.base) s += `<${describeType(types, t.base)}>`;
  if (t.members) s += `{${t.members.map((m) => `${m.slot}.${m.offset}.${describeType(types, m.type)}`).join(',')}}`;
  return s;
}

/** Problems that make the new layout unsafe for storage written by the old one. */
function compareLayouts(oldLayout, newLayout, migrationReview = null) {
  const problems = [];
  const at = new Map(newLayout.storage.map((v) => [`${v.slot}.${v.offset}`, v]));
  for (const v of oldLayout.storage) {
    const n = at.get(`${v.slot}.${v.offset}`);
    const where = `slot ${v.slot}${v.offset ? ` offset ${v.offset}` : ''}`;
    if (!n) problems.push(`${v.label} (${where}) is gone`);
    // A new name in an old place is how an inserted variable of the same type shows up.
    else if (migrationReview && ['_initialized', '_initializing'].includes(v.label) && n.label !== v.label &&
      describeType(oldLayout.types, v.type) === describeType(newLayout.types, n.type)) {
      migrationReview.push(`${where} renamed ${v.label} to ${n.label}. Verify migration to namespaced initializer storage.`);
    }
    else if (n.label !== v.label) problems.push(`${where} held ${v.label}, now holds ${n.label}`);
    else if (describeType(oldLayout.types, v.type) !== describeType(newLayout.types, n.type)) {
      problems.push(`${v.label} (${where}) changed type: ${oldLayout.types[v.type].label} became ${newLayout.types[n.type].label}`);
    }
  }
  return problems;
}

/** Dangerous opcodes present in runtime bytecode, skipping PUSH data. */
/** Runtime code without Solidity's CBOR metadata trailer (map + 2-byte length), which is data. */
function withoutMetadata(code) {
  if (code.length < 2) return code;
  const start = code.length - 2 - code.readUInt16BE(code.length - 2);
  return start >= 0 && start < code.length - 2 && (code[start] & 0xe0) === 0xa0 ? code.subarray(0, start) : code;
}

function dangerousOpcodes(hex) {
  const code = withoutMetadata(Buffer.from(hex.replace(/^0x/, ''), 'hex'));
  const found = new Set();
  for (let i = 0; i < code.length; i++) {
    const op = code[i];
    if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
    else if (DANGEROUS[op]) found.add(DANGEROUS[op]);
  }
  return found;
}

const ROLE_TYPE = /^(address( payable)?$|contract )/;
const isRole = (types, v) => ROLE_TYPE.test(types[v.type].label);
const slotHex = (n) => '0x' + n.toString(16).padStart(64, '0');

/**
 * Slots of the ordinary variables that hold a plain value. Mappings, strings
 * and dynamic arrays start empty in the checks, and reserved `__gap` arrays
 * are left out.
 */
function variableSlots(layout) {
  const slots = [];
  for (const v of layout.storage) {
    if (v.label === '__gap' || layout.types[v.type].encoding !== 'inplace') continue;
    const words = Math.ceil(Number(layout.types[v.type].numberOfBytes) / 32);
    for (let i = 0; i < words; i++) slots.push(BigInt(v.slot) + BigInt(i));
  }
  return slots;
}

/** Bytes a struct member takes when packed, 32 for one that owns its slot, null if unknown. */
function memberSize(type) {
  if (ROLE_TYPE.test(type)) return 20;
  if (type === 'bool' || type.startsWith('enum ')) return 1;
  let m = type.match(/^u?int(\d*)$/);
  if (m) return m[1] ? Number(m[1]) / 8 : 32;
  m = type.match(/^bytes(\d+)$/);
  if (m) return Number(m[1]);
  if (isDynamic(type)) return 32;
  return null;
}
const isDynamic = (type) => type.startsWith('mapping(') || type.endsWith('[]') || type === 'string' || type === 'bytes';

/**
 * ERC-7201 namespaced storage structs declared anywhere in the build, as
 * { id, base, members: [{ label, slot, offset, role, plain }], complete }.
 */
async function namespaces(dir) {
  const out = path.join(dir, 'out');
  const structs = new Map();
  const walk = (node) => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) return node.forEach(walk);
    const doc = node.nodeType === 'StructDefinition' && (node.documentation?.text ?? node.documentation);
    const id = typeof doc === 'string' && doc.match(/@custom:storage-location\s+erc7201:(\S+)/)?.[1];
    if (id) structs.set(id, node);
    Object.values(node).forEach(walk);
  };
  for (const file of artifactFiles(out)) walk(JSON.parse(fs.readFileSync(file, 'utf8')).ast);
  const found = [];
  for (const [id, node] of structs) {
    // keccak256(abi.encode(uint256(keccak256(id)) - 1)) & ~0xff
    const inner = BigInt(await cast(['keccak', id])) - 1n;
    const base = BigInt(await cast(['keccak', slotHex(inner)])) & ~0xffn;
    const members = [];
    let [slot, offset, complete] = [base, 0, true];
    for (const m of node.members) {
      const type = m.typeDescriptions?.typeString || '';
      const size = memberSize(type);
      if (size === null) {
        complete = false;
        break;
      }
      if (offset + size > 32) [slot, offset] = [slot + 1n, 0];
      members.push({ label: `${node.name}.${m.name}`, slot, offset, role: size === 20, plain: !isDynamic(type) });
      offset += size;
    }
    found.push({ id, base, members, complete });
  }
  return found;
}
const mutating = (artifact) =>
  artifact.abi.filter((f) => f.type === 'function' && f.stateMutability !== 'view' && f.stateMutability !== 'pure');
const signature = (f) => `${f.name}(${f.inputs.map((i) => i.type).join(',')})`;

/** Solidity source of the Halmos harness that runs old and new side by side. */
function harnessSource({ oldCode, newCode, slots, roles, oldSelectors }) {
  // `slots` are the storage slots that start with an arbitrary value; a role's
  // `index` says which of them holds it.
  const at = (i) => `bytes32(uint256(${slotHex(slots[i])}))`;
  const stores = [];
  for (let i = 0; i < slots.length; i++) {
    stores.push(`        vm.store(OLD, ${at(i)}, s[${i}]);`, `        vm.store(NEW, ${at(i)}, s[${i}]);`);
  }
  const mask = (r) => `(uint256(type(uint160).max) << ${8 * r.offset})`;
  const notRole = roles.map((r) => `        vm.assume(caller != address(uint160(uint256(s[${r.index}]) >> ${8 * r.offset})));`);
  const roleAsserts = roles.map(
    (r) => `        {
            uint256 was = uint256(s[${r.index}]) & ${mask(r)};
            uint256 now_ = uint256(vm.load(NEW, ${at(r.index)})) & ${mask(r)};
            if (now_ != was) assert(uint256(vm.load(OLD, ${at(r.index)})) & ${mask(r)} == now_);
        }`,
  );
  const selectorSet = oldSelectors.map((x) => `sel == 0x${x}`).join(' || ');
  const guards = oldSelectors.length
    ? `
    /// A call the baseline rejects from a caller without a role stays rejected.
    function check_guards(address caller, bytes4 sel, bytes32[${ARG_WORDS}] memory a, bytes32[${slots.length}] memory s) public {
        vm.assume(${selectorSet});
        (bool okOld, bool okNew) = _call(caller, sel, a, s);
        assert(okOld || !okNew);
    }
`
    : '';
  return `// SPDX-License-Identifier: MIT
// Generated by GuardeFi. Do not edit.
pragma solidity ^0.8.0;

interface Vm {
    function store(address target, bytes32 slot, bytes32 value) external;
    function load(address target, bytes32 slot) external view returns (bytes32);
    function prank(address sender) external;
    function assume(bool condition) external;
    function etch(address target, bytes calldata code) external;
}

contract Generic {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    address internal constant OLD = address(uint160(0xA11CE));
    address internal constant NEW = address(uint160(0xB0B));

    function setUp() public {
        vm.etch(OLD, hex"${oldCode}");
        vm.etch(NEW, hex"${newCode}");
    }

    /// Same arbitrary storage in both, same call from a caller who holds no role.
    function _call(address caller, bytes4 sel, bytes32[${ARG_WORDS}] memory a, bytes32[${slots.length}] memory s)
        internal
        returns (bool okOld, bool okNew)
    {
${stores.join('\n')}
${notRole.join('\n')}
        bytes memory data = abi.encodePacked(sel, a[0], a[1], a[2], a[3]);
        vm.prank(caller);
        (okNew,) = NEW.call(data);
        vm.prank(caller);
        (okOld,) = OLD.call(data);
    }

    /// A role changes under the new code only the way it would under the old.
    function check_roles(address caller, bytes4 sel, bytes32[${ARG_WORDS}] memory a, bytes32[${slots.length}] memory s) public {
        _call(caller, sel, a, s);
${roleAsserts.join('\n')}
    }
${guards}}
`;
}

/** The counterexample as the caller and the call, not the raw storage words. */
function explain(counterexample, names) {
  const out = {};
  const get = (re) => Object.entries(counterexample).find(([k]) => re.test(k))?.[1];
  const caller = get(/caller/);
  if (caller) out.caller = caller;
  const sel = get(/(^|[^a-z])sel/);
  if (sel !== undefined) {
    const hex = BigInt(sel).toString(16).padStart(8, '0').slice(0, 8);
    out.call = names[hex] || `0x${hex}`;
  }
  for (const [k, v] of Object.entries(counterexample)) {
    const m = k.match(/(^|[^a-z])a\[(\d)\]/);
    if (m) out[`arg${m[2]}`] = v;
  }
  return out;
}

/**
 * Run the generic checks. Both artifacts are forge build outputs that include
 * the storage layout.
 * Returns [{ name, proven, detail, counterexample }] in a fixed order.
 */
async function upgradeChecks({ dir, contract, baseline, artifact, baseArtifact, strict = false }) {
  const [oldLayout, newLayout] = [baseArtifact.storageLayout, artifact.storageLayout];
  if (!oldLayout?.storage || !newLayout?.storage) throw new Error('build artifacts carry no storage layout');
  const checks = [];

  const layoutProblems = compareLayouts(oldLayout, newLayout);
  checks.push({ name: 'layout', proven: layoutProblems.length === 0, detail: layoutProblems.join('; '), counterexample: null });

  const had = dangerousOpcodes(baseArtifact.deployedBytecode.object);
  const added = [...dangerousOpcodes(artifact.deployedBytecode.object)].filter((op) => !had.has(op));
  checks.push({ name: 'opcodes', proven: added.length === 0, detail: added.length ? `new in this code: ${added.join(', ')}` : '', counterexample: null });

  // Namespaced structs count when the code mentions their base slot.
  const [oldHex, newHex] = [baseArtifact, artifact].map((a) => a.deployedBytecode.object.toLowerCase());
  const mentions = (hex, ns) => hex.includes(slotHex(ns.base).slice(2));
  const spaces = (await namespaces(dir)).filter((ns) => mentions(oldHex, ns) || mentions(newHex, ns));

  const slotSet = new Set([...variableSlots(oldLayout), ...variableSlots(newLayout)]);
  for (const ns of spaces) for (const m of ns.members) if (m.plain) slotSet.add(m.slot);
  const slots = [...slotSet].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  if (slots.length === 0) slots.push(0n);

  const roles = [
    ...oldLayout.storage.filter((v) => isRole(oldLayout.types, v)).map((v) => ({ label: v.label, slot: BigInt(v.slot), offset: v.offset })),
    ...spaces.filter((ns) => mentions(oldHex, ns)).flatMap((ns) => ns.members.filter((m) => m.role)),
  ].map((r) => ({ ...r, index: slots.indexOf(r.slot) }));

  // Fail closed on what the checks cannot see.
  const unread = spaces.filter((ns) => !ns.complete).map((ns) => ns.id);
  const blind = unread.length
    ? `could not read the namespaced storage of ${unread.join(', ')}`
    : slots.length > MAX_SLOTS
      ? `storage uses ${slots.length} slots, more than the ${MAX_SLOTS} these checks cover`
      : '';
  if (blind) {
    checks.push({ name: 'roles', proven: false, status: 'unknown', detail: blind, counterexample: null }, { name: 'guards', proven: false, status: 'unknown', detail: blind, counterexample: null });
    return checks;
  }

  const oldSelectors = mutating(baseArtifact).map((f) => baseArtifact.methodIdentifiers[signature(f)]);
  const names = {};
  for (const a of [baseArtifact, artifact]) for (const [sig, sel] of Object.entries(a.methodIdentifiers || {})) names[sel] = sig;

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-generic-'));
  let results;
  try {
    const solc = String(artifact.metadata?.compiler?.version || '').split('+')[0];
    fs.writeFileSync(path.join(tmp, 'foundry.toml'), `[profile.default]\nsrc = "src"\ntest = "test"\nout = "out"\n${solc ? `solc = "${solc}"\n` : ''}`);
    fs.mkdirSync(path.join(tmp, 'test'));
    fs.writeFileSync(
      path.join(tmp, 'test', 'Generic.t.sol'),
      harnessSource({
        oldCode: baseArtifact.deployedBytecode.object.replace(/^0x/, ''),
        newCode: artifact.deployedBytecode.object.replace(/^0x/, ''),
        slots,
        roles,
        oldSelectors,
      }),
    );
    results = await runHalmos(tmp, 'Generic', ['--solver', halmosSolver(), '--solver-timeout-assertion', '10s', '--loop', '2']);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  const roleNames = roles.map((r) => r.label).join(', ');
  const fromHalmos = (name, check, failed) => {
    const r = results[check];
    const proven = Boolean(r?.proven && (!strict || r.boundedLoops === 0));
    const validFailure = Boolean(r && r.exitcode === 1 && r.validModel);
    const explained = validFailure ? explain(r.counterexample, names) : null;
    const counterexample = explained && Object.keys(explained).length ? explained : null;
    // A failure without a valid counterexample model is Halmos giving up, not a finding.
    const detail = proven ? '' : !r ? 'Halmos gave no result' : validFailure ? failed : 'Halmos could not finish this check';
    const status = proven ? 'proven' : validFailure ? 'failed' : (r?.exitcode === 0 && r.boundedLoops > 0) ? 'bounded' : 'unknown';
    return { name, proven, status, detail, counterexample };
  };
  checks.push(
    roles.length
      ? fromHalmos('roles', 'check_roles', `a caller without a role can change ${roleNames}`)
      : { name: 'roles', proven: true, detail: 'the baseline has no role variables', counterexample: null },
    oldSelectors.length
      ? fromHalmos('guards', 'check_guards', 'a call the baseline rejects now goes through')
      : { name: 'guards', proven: true, detail: 'the baseline has no state-changing functions', counterexample: null },
  );
  return checks;
}

module.exports = {
  withoutMetadata, upgradeChecks, compareLayouts, dangerousOpcodes, namespaces, variableSlots };
