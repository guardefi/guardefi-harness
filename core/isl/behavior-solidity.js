// Solidity for each verification stage. Halmos ignores arithmetic panics, so
// generated arithmetic is asserted or guarded, never left to checked operators.
const { candidates } = require('./behavior-storage');

const HEADER = ['// SPDX-License-Identifier: MIT', 'pragma solidity ^0.8.20;', ''];
const MAX = 'type(uint256).max';
const bound = type => ({ address: 'type(uint160).max', bool: '1' })[type] || `type(${type}).max`;
const literal = text => `uint256(${text})`;

/** A Solidity value as a 256-bit word. */
function asWord(type, text) {
  if (type === 'address') return `uint256(uint160(${text}))`;
  return type === 'bool' ? `(${text} ? uint256(1) : 0)` : `uint256(${text})`;
}

const encode = (signature, args) => `abi.encodeWithSelector(${[`bytes4(keccak256("${signature}"))`, ...args].join(', ')})`;
const input = ({ index }) => index === 0 ? 's.caller' : `s.arg${index}`;
const read = (getter, target) => `_guardefiRead(${target}, s.caller, ${encode(getter.signature, getter.params.map(input))}, ${bound(getter.type)})`;

function word(value, target) {
  switch (value.kind) {
    case 'input': return asWord(value.type, input(value));
    case 'literal': return literal(value.word);
    case 'getter': return read(value, target);
    case 'snapshot': return `beforeCall[${value.index}]`;
    default: return `_guardefi${value.kind === 'add' ? 'Add' : 'Sub'}(${word(value.left, target)}, ${word(value.right, target)})`;
  }
}

const compare = ({ left, op, right }, target) => `${word(left, target)} ${op} ${word(right, target)}`;

/** An assumption: overflow makes it false instead of failing the check. */
function assumption({ when, left, op, right }) {
  const fits = [left, right].filter(side => side.kind === 'add' || side.kind === 'sub')
    .map(({ kind, left: a, right: b }) => kind === 'add' ? `${word(a, 'target')} <= ${MAX} - ${word(b, 'target')}` : `${word(b, 'target')} <= ${word(a, 'target')}`);
  const holds = [...fits, compare({ left, op, right }, 'target')].join(' && ');
  return when ? `(!(${compare(when)}) || (${holds}))` : `(${holds})`;
}

function emitBehavior(behavior, n) {
  const args = behavior.inputs.map((_, i) => `s.arg${i + 1}`);
  const input = `Behavior${n}Input`;
  const count = behavior.snapshots.length;
  return [
    '', `    // ${behavior.id}`,
    `    struct ${input} { ${['address caller', ...behavior.inputs.map(({ type }, i) => `${type} arg${i + 1}`)].join('; ')}; }`,
    `    function _guardefiExample${n}() internal view virtual returns (${input} memory);`,
    '', `    function _guardefiAllowed${n}(${input} memory s, address target) internal returns (bool allowed) {`,
    '        allowed = true;',
    ...behavior.pre.map(predicate => `        if (!(${compare(predicate, 'target')})) allowed = false;`),
    '    }',
    '', `    function _guardefiAssumed${n}(${input} memory s, address target) internal returns (bool assumed) {`,
    '        assumed = true;',
    ...behavior.assumptions.map(predicate => `        if (!${assumption(predicate)}) assumed = false;`),
    '    }',
    '', `    function _guardefiCall${n}(${input} memory s, address target) internal returns (bool ok, bytes memory returned) {`,
    `        bytes memory data = ${encode(behavior.signature, args)};`,
    '        vm.prank(s.caller);',
    '        (ok, returned) = target.call(data);',
    '    }',
    '', `    function _guardefiSafety${n}(${input} memory s, address target, bool mustSucceed) internal {`,
    `        bool allowed = _guardefiAllowed${n}(s, target);`,
    ...(count ? [`        uint256[${count}] memory beforeCall;`,
      ...behavior.snapshots.map((getter, i) => `        beforeCall[${i}] = ${read(getter, 'target')};`)] : []),
    `        (bool ok, bytes memory returned) = _guardefiCall${n}(s, target);`,
    '        if (!ok) { assert(!mustSucceed); return; }',
    '        assert(allowed);',
    behavior.returns === 'bool'
      ? '        assert(returned.length == 32 && abi.decode(returned, (uint256)) == 1);'
      : '        assert(returned.length == 0);',
    ...behavior.post.map(predicate => `        ${predicate.when ? `if (${compare(predicate.when)}) ` : ''}assert(${compare(predicate, 'target')});`),
    '    }',
    '', `    function _guardefiAvailable${n}(${input} memory s, address target) internal {`,
    `        bool allowed = _guardefiAllowed${n}(s, target);`,
    `        (bool ok,) = _guardefiCall${n}(s, target);`,
    '        assert(!allowed || ok);',
    '    }',
    '', `    function _guardefiExampleCheck${n}() internal {`,
    `        ${input} memory s = _guardefiExample${n}();`,
    '        address target = _guardefiTarget();',
    `        assert(_guardefiAssumed${n}(s, target));`,
    `        assert(_guardefiAllowed${n}(s, target));`,
    `        _guardefiSafety${n}(s, target, true);`,
    '    }',
  ];
}

function emitBase(properties) {
  return { file: 'GuardefiBehaviorBase.sol', checks: [], source: [...HEADER,
    'interface GuardefiVm {',
    '    function prank(address sender) external;',
    '    function assume(bool condition) external;',
    '    function etch(address target, bytes calldata code) external;',
    '    function setArbitraryStorage(address target) external;',
    '    function load(address target, bytes32 slot) external view returns (bytes32);',
    '}', '',
    'abstract contract GuardefiBehaviorBase {',
    '    GuardefiVm internal constant vm = GuardefiVm(address(uint160(uint256(keccak256("hevm cheat code")))));',
    '    function _guardefiTarget() internal view virtual returns (address);',
    '', '    function _guardefiRead(address target, address caller, bytes memory data, uint256 max) internal returns (uint256 value) {',
    '        vm.prank(caller);',
    '        (bool ok, bytes memory returned) = target.staticcall(data);',
    '        assert(ok && returned.length == 32);',
    '        value = abi.decode(returned, (uint256));',
    '        assert(value <= max);',
    '    }',
    '', '    function _guardefiAdd(uint256 a, uint256 b) internal pure returns (uint256) {',
    `        assert(b <= ${MAX} - a);`, '        return a + b;', '    }',
    '', '    function _guardefiSub(uint256 a, uint256 b) internal pure returns (uint256) {',
    '        assert(b <= a);', '        return a - b;', '    }',
    ...properties.flatMap((behavior, i) => emitBehavior(behavior, i + 1)),
    '}', ''].join('\n') };
}

// Slots are computed unchecked: hash plus offset wraps like the EVM does.
const SLOTS = [
  '', '    function _guardefiAt(bytes32 base, uint256 offset) internal pure returns (bytes32) {',
  '        unchecked { return bytes32(uint256(base) + offset); }', '    }',
  '', '    function _guardefiLoad(address target, bytes32 slot) internal view returns (uint256) {',
  '        return uint256(vm.load(target, slot));', '    }',
];
// The deployed target keeps the values its constructor wrote even after its
// storage is made arbitrary, so any-state checks run on an untouched copy.
const FRESH = [
  '', '    function _guardefiFresh() internal returns (address fresh) {',
  '        address target = _guardefiTarget();',
  '        assert(target.code.length != 0);',
  '        fresh = address(uint160(0x00F12E5F12E5F12E5));',
  '        assert(fresh != target && fresh.code.length == 0);',
  '        vm.etch(fresh, target.code);',
  '        vm.setArbitraryStorage(fresh);',
  '    }',
];

/** Storage slot of a word, given expressions for its mapping keys and data index. */
function slotOf({ slot, steps }, keys, index) {
  let key = 0;
  return steps.reduce((base, step) => {
    if (step.kind === 'key') return `keccak256(abi.encode(${keys[key++]}, ${base}))`;
    return step.kind === 'add' ? `_guardefiAt(${base}, ${step.n})` : `_guardefiAt(keccak256(abi.encode(${base})), ${index})`;
  }, `bytes32(${literal(slot)})`);
}

const mask = size => `(${MAX} >> ${256 - 8 * size})`;

function decode({ offset, size, kind }, text) {
  const value = `((${text} >> ${8 * offset}) & ${mask(size)})`;
  return kind === 'bool' ? `(${value} != 0 ? uint256(1) : 0)` : value;
}

function emitMaps(properties, words, runtime) {
  if (runtime.immutables.some(({ start, length }) => length !== 32 || !Number.isSafeInteger(start) || start < 0 || 2 * (start + 32) > runtime.hex.length - 2)) {
    throw new Error('Unexpected immutable reference in the build artifact.');
  }
  const getters = new Map(properties.flatMap(property => property.grants.map(({ getter }) => [getter.signature, getter])));
  const checks = [{ name: 'check_target', kind: 'target', startState: 'deployed' }];
  const lines = [];
  for (const [g, getter] of [...getters.values()].entries()) {
    for (const [c, { word: location, field }] of candidates(getter, words).entries()) {
      const name = `check_map_${g + 1}_${c + 1}`;
      const params = getter.params.map(({ type }, i) => ({ type, name: `key${i}` }));
      checks.push({ name, kind: 'map', startState: 'any', getter: getter.signature, word: location, field });
      lines.push('', `    // ${getter.signature} reads ${field.label}`,
        `    function ${name}(${['address caller', ...params.map(p => `${p.type} ${p.name}`)].join(', ')}) public {`,
        '        address target = _guardefiFresh();',
        `        uint256 value = _guardefiRead(target, caller, ${encode(getter.signature, params.map(p => p.name))}, ${bound(getter.type)});`,
        `        uint256 stored = _guardefiLoad(target, ${slotOf(location, params.map(p => asWord(p.type, p.name)))});`,
        `        assert(value == ${decode(field, 'stored')});`, '    }');
    }
  }
  const clear = name => runtime.immutables.map(({ start }) => `            mstore(add(add(${name}, 0x20), ${start}), 0)`);
  return { file: 'GuardefiMaps.sol', checks, source: [...HEADER,
    'import "./GuardefiBehaviorBase.sol";', 'import "./GuardefiAdapter.sol";', '',
    'contract GuardefiMaps is GuardefiAdapter {', ...SLOTS.slice(1), ...FRESH,
    '', '    function check_target() public view {',
    '        bytes memory actual = _guardefiTarget().code;',
    `        bytes memory expected = hex"${runtime.hex.replace(/^0x/, '')}";`,
    '        assert(actual.length == expected.length);',
    ...(runtime.immutables.length ? ['        assembly ("memory-safe") {', ...clear('actual'), ...clear('expected'), '        }'] : []),
    '        assert(keccak256(actual) == keccak256(expected));', '    }',
    ...lines, '}', ''].join('\n') };
}

function emitFrame(behavior, n, root, words, maps) {
  const params = behavior.inputs.map(({ type }, i) => `${type} arg${i + 1}`);
  // Words of one variable share symbolic keys by position and type.
  const keys = [];
  const located = words.filter(item => item.root === root).map((item) => {
    const used = item.steps.filter(step => step.kind === 'key').map(({ type }, i) => {
      let at = keys.findIndex(key => key.type === type && key.position === i);
      if (at < 0) at = keys.push({ type, position: i }) - 1;
      return `keys[${at}]`;
    });
    return { item, used, slot: slotOf(item, used, 'index') };
  });
  const indexed = located.some(({ item }) => item.steps.some(step => step.kind === 'data'));
  const names = ['caller', ...behavior.inputs.map((_, i) => `arg${i + 1}`)];
  const body = located.flatMap(({ item, used, slot }, w) => {
    const granted = behavior.grants.flatMap(({ getter, when }) => {
      const map = maps.get(getter.signature);
      if (map?.word !== item) return [];
      const matches = [...(when ? [compare(when)] : []), ...getter.params.map((param, i) => `${used[i]} == ${asWord(param.type, input(param))}`)];
      const change = `changeable |= ${mask(map.field.size)} << ${8 * map.field.offset};`;
      return [`            ${matches.length ? `if (${matches.join(' && ')}) ` : ''}${change}`];
    });
    return ['        {', '            uint256 changeable = 0;', ...granted,
      `            assert((stored[${w}] | changeable) == (_guardefiLoad(target, ${slot}) | changeable));`, '        }'];
  });
  return ['', `    // ${behavior.id} changes nothing else in ${located[0].item.label}`,
    `    function check_frame_${n}_${root}(${['address caller', ...params, ...keys.map(({ type }, i) => `${type} key${i}`), ...(indexed ? ['uint256 index'] : [])].join(', ')}) public {`,
    `        uint256[] memory keys = new uint256[](${keys.length});`,
    ...keys.map(({ type }, i) => `        keys[${i}] = ${asWord(type, `key${i}`)};`),
    `        _guardefiFrame${n}_${root}(Behavior${n}Input(${names.join(', ')}), keys${indexed ? ', index' : ''});`, '    }',
    '', `    function _guardefiFrame${n}_${root}(Behavior${n}Input memory s, uint256[] memory keys${indexed ? ', uint256 index' : ''}) private {`,
    ...(keys.length ? [] : ['        keys;']),
    '        address target = _guardefiFresh();',
    `        vm.assume(_guardefiAssumed${n}(s, target));`,
    ...(indexed ? ['        vm.assume(index < 2 ** 64);'] : []),
    `        uint256[${located.length}] memory stored;`,
    ...located.map(({ slot }, w) => `        stored[${w}] = _guardefiLoad(target, ${slot});`),
    `        (bool ok,) = _guardefiCall${n}(s, target);`,
    '        if (!ok) return;', ...body, '    }'];
}

function emitChecks(properties, words, maps) {
  const roots = [...new Set(words.map(item => item.root))];
  const checks = [];
  const lines = properties.flatMap((behavior, i) => {
    const n = i + 1;
    const add = (name, kind, startState) => checks.push({ name, behavior: behavior.id, kind, startState });
    const params = ['address caller', ...behavior.inputs.map(({ type }, j) => `${type} arg${j + 1}`)].join(', ');
    const value = `Behavior${n}Input(${['caller', ...behavior.inputs.map((_, j) => `arg${j + 1}`)].join(', ')})`;
    add(`check_safety_${n}`, 'safety', 'any');
    for (const root of roots) add(`check_frame_${n}_${root}`, 'frame', 'any');
    add(`check_available_${n}`, 'available', 'deployed');
    add(`check_example_${n}`, 'example', 'deployed');
    return ['', `    function check_safety_${n}(${params}) public {`,
      `        Behavior${n}Input memory s = ${value};`,
      '        address target = _guardefiFresh();',
      `        vm.assume(_guardefiAssumed${n}(s, target));`,
      `        _guardefiSafety${n}(s, target, false);`, '    }',
      ...roots.flatMap(root => emitFrame(behavior, n, root, words, maps)),
      '', `    function check_available_${n}(${params}) public { _guardefiAvailable${n}(${value}, _guardefiTarget()); }`,
      '', `    function check_example_${n}() public { _guardefiExampleCheck${n}(); }`];
  });
  return { file: 'GuardefiChecks.sol', checks, source: [...HEADER,
    'import "./GuardefiBehaviorBase.sol";', 'import "./GuardefiAdapter.sol";', '',
    'contract GuardefiChecks is GuardefiAdapter {', ...SLOTS.slice(1), ...FRESH, ...lines, '}', ''].join('\n') };
}

function emitFoundry(properties) {
  const checks = [];
  const lines = properties.flatMap((behavior, i) => {
    const n = i + 1;
    const params = ['address caller', ...behavior.inputs.map(({ type }, j) => `${type} arg${j + 1}`)].join(', ');
    const value = `Behavior${n}Input(${['caller', ...behavior.inputs.map((_, j) => `arg${j + 1}`)].join(', ')})`;
    for (const kind of ['safety', 'available', 'example']) checks.push({ name: `test_${kind}_${n}`, behavior: behavior.id, kind, startState: 'deployed' });
    return ['', `    function test_safety_${n}(${params}) public { _guardefiSafety${n}(${value}, _guardefiTarget(), false); }`,
      '', `    function test_available_${n}(${params}) public { _guardefiAvailable${n}(${value}, _guardefiTarget()); }`,
      '', `    function test_example_${n}() public { _guardefiExampleCheck${n}(); }`];
  });
  return { file: 'GuardefiFoundry.sol', checks, source: [...HEADER,
    'import "./GuardefiBehaviorBase.sol";', 'import "./GuardefiAdapter.sol";', '',
    'contract GuardefiFoundry is GuardefiAdapter {', ...lines.slice(1), '}', ''].join('\n') };
}

module.exports = { emitBase, emitMaps, emitChecks, emitFoundry };
