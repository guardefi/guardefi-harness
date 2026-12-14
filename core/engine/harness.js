// Solidity source of the Halmos harness for one upgrade. Old and new code run
// behind two small proxies that start from the same arbitrary storage.
const { ERC1967, hex32 } = require('./model');

const VICTIM = 'address(uint160(0x71C7104))';
const comment = (value) => String(value).replace(/[\r\n\u2028\u2029]/g, ' ');
const mask = (f) => (f.size === 32 ? 'type(uint256).max' : `((uint256(1) << ${8 * f.size}) - 1)`);
const CONTEXT = {
  TIMESTAMP: ['warp', 'uint256'],
  NUMBER: ['roll', 'uint256'],
  CHAINID: ['chainId', 'uint256'],
  BASEFEE: ['fee', 'uint256'],
  COINBASE: ['coinbase', 'address'],
  PREVRANDAO: ['difficulty', 'uint256'],
};

/**
 * `plan.checks` is a list of checks to emit:
 *   { name, kind, ... } with kind one of
 *   guard      { shape, klass|null, notIn: [klass] }       new accepts => old accepts
 *   mutation   { target, shapes, skip: [shape] }           new changes target => old changes it
 *   value      { observable, shapes, skip }                same call => same observable
 *   reach      { side, target, klass|null, shapes, skip, fix?, zero? }  target unchanged (a counterexample means "can change")
 *   lock       { side }                                    calls to the bare implementation change nothing
 *   initRuns   {}                                          the initializer call can succeed
 *   equiv      { shape }                                   same outcome, same tracked state after the call
 */
function harnessSource(model, plan) {
  const { words, fields, classes, observables, shapes } = model;
  const context = (plan.context || []).map((op) => CONTEXT[op]);
  const sym = words.map((w, i) => (w.symbolic ? i : -1)).filter((i) => i >= 0);
  const symIndex = new Map(sym.map((w, j) => [w, j]));
  const extra = model.vault ? 5 : 0; // asset token balances and allowances
  const S = Math.max(sym.length + extra, 1);
  const A = Math.max(1, ...shapes.map((s) => s.words.filter((w) => w === 'sym').length));

  const keyExpr = (k) => (k === 'caller' ? 'x.caller' : k === 'victim' ? 'VICTIM' : k === 'self' ? 'p' : k === 'tid' ? 'x.tid' : `bytes32(${hex32(k.const)})`);
  const slotExpr = (w) => {
    let e = `uint256(${hex32(w.root)})`;
    for (const s of w.steps) e = s.key ? `uint256(keccak256(abi.encode(${keyExpr(s.key)}, ${e})))` : s.add ? `(${e} + ${s.add})` : e;
    return `bytes32(${e})`;
  };
  // A field's starting value, straight from the arbitrary words.
  const start = (i) => {
    const f = fields[i];
    return f.dynamic ? 'uint256(0)' : `((uint256(x.s[${symIndex.get(f.word)}]) >> ${8 * f.offset}) & ${mask(f)})`;
  };
  const startAddr = (i) => `address(uint160(${start(i)}))`;

  const roleFields = fields.map((f, i) => ({ f, i })).filter(({ f, i }) => classes.some((c) => c.kind === 'is' && c.field === i));
  const heldFields = fields.map((f, i) => ({ f, i })).filter(({ i }) => classes.some((c) => c.kind === 'holds' && c.field === i));
  const classExpr = (c) => {
    const parts = [];
    for (const { i } of roleFields) parts.push(c.kind === 'is' && c.field === i ? `x.caller == ${startAddr(i)}` : `x.caller != ${startAddr(i)}`);
    for (const { i } of heldFields) parts.push(c.kind === 'holds' && c.field === i ? `${start(i)} != 0` : `${start(i)} == 0`);
    return parts.length ? parts.join(' && ') : 'true';
  };

  const dataExpr = (s) => {
    let a = 0;
    const parts = s.selector ? [`bytes4(0x${s.selector})`] : [];
    for (const word of s.words) {
      if (word !== 'sym') parts.push(`bytes32(uint256(${word}))`);
      else {
        const bytes = s.partial?.[a];
        const source = `x.a[${a++}]`;
        parts.push(bytes ? `bytes32(bytes${bytes}(${source}))` : source);
      }
    }
    if (!parts.length) return 'bytes("")';
    // Large dynamic-argument heads exceed Solc's stack limit in one encode.
    // Concatenating bounded chunks preserves the exact calldata bytes.
    const chunks = [];
    for (let i = 0; i < parts.length; i += 8) chunks.push(`abi.encodePacked(${parts.slice(i, i + 8).join(', ')})`);
    return chunks.length === 1 ? chunks[0] : `bytes.concat(${chunks.join(', ')})`;
  };

  const targetExpr = (t) => {
    if (t.kind === 'slot') return `uint256(vm.load(p, bytes32(${hex32(t.slot)})))`;
    if (t.kind === 'observable') return `_obs(${t.observable}, p, x)`;
    const f = fields[t.field];
    return f.dynamic ? `uint256(vm.load(p, _w(${f.word}, p, x)))` : `((uint256(vm.load(p, _w(${f.word}, p, x))) >> ${8 * f.offset}) & ${mask(f)})`;
  };
  const obsExpr = (o) => {
    if (o.kind === 'eth') return 'p.balance';
    if (o.kind === 'asset') return `ASSET.balanceIn(p == PN ? 1 : 0, ${o.who === 'self' ? 'address(1)' : 'VICTIM'})`;
    const arg = o.arg === 'victim' ? 'uint256(uint160(VICTIM))' : o.arg === 'caller' ? 'uint256(uint160(x.caller))' : o.arg === 'tid' ? 'x.tid' : null;
    return `_view(p, ${arg === null ? `abi.encodePacked(bytes4(0x${o.selector}))` : `abi.encodePacked(bytes4(0x${o.selector}), ${arg})`})`;
  };

  const pick = (list, skip = []) => {
    const ok = list.filter((i) => !skip.includes(i));
    return ok.length ? `vm.assume(${ok.map((i) => `x.which == ${i}`).join(' || ')});` : 'vm.assume(false);';
  };
  const SIG = `address caller, address admin, uint256 tid, uint256 which, uint256 eth, bytes32[${A}] memory a, bytes32[${S}] memory s${context.length ? `, uint256[${context.length}] memory blockContext` : ''}`;
  const input = `In memory x = In(caller, admin, tid, which, eth, a, s${context.length ? ', blockContext' : ''});`;
  // One assertion per path: `bad` collects without branching whether any
  // compared value differs.
  const flag = (cond) => `assembly { bad := or(bad, ${cond}) }`;
  // A reach check may start from one given state (`fix`: values from another
  // check's counterexample) or from a default one (`zero`: every tracked word
  // zero except the live flags and what makes the caller kind `zero`).
  const num = (v) => BigInt(v).toString();
  const fixed = (f) => [
    ...['caller', 'admin'].filter((k) => f[k] !== undefined).map((k) => `vm.assume(x.${k} == address(uint160(${num(f[k])})));`),
    ...['tid', 'eth'].filter((k) => f[k] !== undefined).map((k) => `vm.assume(x.${k} == ${num(f[k])});`),
    ...Object.entries(f.s || {}).map(([j, v]) => `vm.assume(x.s[${j}] == bytes32(uint256(${num(v)})));`),
  ];
  const defaults = (k) => {
    const keep = new Set([...model.live.nonzero, ...model.live.zero, ...(classes[k]?.field !== undefined ? [classes[k].field] : [])].map((i) => fields[i].word));
    return sym.filter((w) => !keep.has(w)).map((w) => `vm.assume(x.s[${symIndex.get(w)}] == 0);`);
  };
  const open = (c = {}) => [
    input,
    ...(c.fix ? fixed(c.fix) : []),
    ...(c.zero !== undefined ? defaults(c.zero) : []),
    ...(plan.screen ? ['_screenDomain(x);'] : []),
    '_state(x);',
  ].join('\n        ');
  const OPEN = open();

  const checks = plan.checks.map((c) => {
    if (c.kind === 'contextCompare') {
      return `
    function check_${c.name}(${SIG}) public {
        ${input}
        ${pick(c.shapes)}
        _state(x);
        bytes memory data = _data(x);
        vm.prank(x.caller);
        (bool oldOk, bytes memory oldData) = PO.call(data);
        vm.prank(x.caller);
        (bool newOk, bytes memory newData) = PN.call(data);
        assert(oldOk == newOk && oldData.length == newData.length && keccak256(oldData) == keccak256(newData));
    }`;
    }
    const klass = c.klass !== null && c.klass !== undefined ? `\n        vm.assume(_in(${c.klass}, x));` : '';
    if (c.kind === 'guard') {
      const notIn = (c.notIn || []).map((k) => `\n        vm.assume(!_in(${k}, x));`).join('');
      return `
    function check_${c.name}(${SIG}) public {
        ${OPEN}${klass}${notIn}
        vm.assume(x.which == ${c.shape});
        bool okNew = _call(PN, x);
        bool okOld = _call(PO, x);
        assert(okOld || !okNew);
    }`;
    }
    if (c.kind === 'initOpen') {
      const reads = words.map((_, i) => `vm.load(PN, _w(${i}, PN, x))`);
      return `
    function check_${c.name}(${SIG}) public {
        ${OPEN}${klass}
        vm.assume(x.which == ${c.shape});
        bytes32[] memory was = new bytes32[](${reads.length});
        ${reads.map((r, k) => `was[${k}] = ${r};`).join('\n        ')}
        bool ok = _call(PN, x);
        if (!ok) return;
        uint256 bad;
        ${reads.map((r, k) => `{ bytes32 n = ${r}; bytes32 w = was[${k}]; ${flag('iszero(eq(n, w))')} }`).join('\n        ')}
        assert(bad == 0);
    }`;
    }
    if (c.kind === 'mutation') {
      const t = model.targets[c.target];
      return `
    function check_${c.name}(${SIG}) public {
        ${OPEN}
        ${pick(c.shapes, c.skip)}
        uint256 wasNew = _t${c.target}(PN, x);
        uint256 wasOld = _t${c.target}(PO, x);
        _call(PN, x);
        _call(PO, x);
        if (_t${c.target}(PN, x) != wasNew) assert(_t${c.target}(PO, x) != wasOld); // ${comment(t.label)}
    }`;
    }
    if (c.kind === 'value') {
      return `
    function check_${c.name}(${SIG}) public {
        ${OPEN}
        ${pick(c.shapes, c.skip)}
        bool okNew = _call(PN, x);
        bool okOld = _call(PO, x);
        if (okNew && okOld) assert(_obs(${c.observable}, PN, x) == _obs(${c.observable}, PO, x));
    }`;
    }
    if (c.kind === 'reach') {
      const p = c.side === 'new' ? 'PN' : 'PO';
      return `
    function check_${c.name}(${SIG}) public {
        ${open(c)}${klass}
        ${pick(c.shapes, c.skip)}
        uint256 was = _t${c.target}(${p}, x);
        _call(${p}, x);
        assert(_t${c.target}(${p}, x) == was);
    }`;
    }
    if (c.kind === 'equiv') {
      // Same outcome, and every tracked word, proxy slot and the ETH balance
      // either ends identical from an identical start or is left alone in
      // both worlds. That settles the guard and every mutation check of this
      // call. The implementation slot differs by construction.
      const reads = [
        ...words.map((_, i) => [`vm.load(PN, _w(${i}, PN, x))`, `vm.load(PO, _w(${i}, PO, x))`]),
        ...Object.entries(ERC1967).filter(([k]) => k !== 'implementation').map(([, slot]) => [`vm.load(PN, bytes32(${hex32(slot)}))`, `vm.load(PO, bytes32(${hex32(slot)}))`]),
        ['bytes32(PN.balance)', 'bytes32(PO.balance)'],
      ];
      const before = reads.map(([n, o], k) => `bn[${k}] = ${n}; bo[${k}] = ${o};`).join('\n        ');
      const test = reads.map(([n, o], k) => `{ bytes32 na = ${n}; bytes32 oa = ${o}; bytes32 nb = bn[${k}]; bytes32 ob = bo[${k}]; ${flag('and(iszero(and(eq(na, oa), eq(nb, ob))), iszero(and(eq(na, nb), eq(oa, ob))))')} }`).join('\n        ');
      return `
    function check_${c.name}(${SIG}) public {
        ${OPEN}
        vm.assume(x.which == ${c.shape});
        bytes32[] memory bn = new bytes32[](${reads.length});
        bytes32[] memory bo = new bytes32[](${reads.length});
        ${before}
        bool okNew = _call(PN, x);
        bool okOld = _call(PO, x);
        uint256 bad;
        ${flag('xor(okNew, okOld)')}
        ${test}
        assert(bad == 0);
    }`;
    }
    if (c.kind === 'lock') {
      const impl = c.side === 'new' ? 'NEW_IMPL' : 'OLD_IMPL';
      const list = shapes.map((s, i) => ({ s, i })).filter(({ s }) => (c.side === 'new' ? s.inNew : s.inOld)).map(({ i }) => i);
      const reads = [...words.map((_, i) => `vm.load(${impl}, _w(${i}, ${impl}, x))`), ...Object.values(ERC1967).map((slot) => `vm.load(${impl}, bytes32(${hex32(slot)}))`)];
      return `
    function check_${c.name}(${SIG}) public {
        ${input}
        _who(x);
        ${pick(list)}
        bytes32[] memory was = new bytes32[](${reads.length});
        ${reads.map((r, k) => `was[${k}] = ${r};`).join('\n        ')}
        vm.prank(x.caller);
        (bool ok,) = ${impl}.call(_data(x));
        ok;
        uint256 bad;
        ${reads.map((r, k) => `{ bytes32 n = ${r}; bytes32 w = was[${k}]; ${flag('iszero(eq(n, w))')} }`).join('\n        ')}
        assert(bad == 0);
    }`;
    }
    if (c.kind === 'initRuns') {
      return `
    function check_${c.name}(${SIG}) public {
        ${input}
        _prepare(x);
        vm.prank(x.admin);
        (bool ok,) = PN.call(INIT);
        assert(!ok);
    }`;
    }
    throw new Error(`unknown check kind ${c.kind}`);
  });

  const usedTargets = [...new Set(plan.checks.filter((c) => c.target !== undefined).map((c) => c.target))];
  const linked = (hex, links = []) => links.reduce((code, ref) => `_link(${code}, ${ref.start}, LIBRARIES[${ref.library}])`, `hex"${hex}"`);
  const deploy = (code, runtime, name, side) =>
    code
      ? `${name} = _deploy(${linked(code, model.creationLinks?.[side])});`
      : `${name} = address(uint160(0x${name === 'OLD_IMPL' ? '01D' : '4E3'}C0DE)); vm.etch(${name}, ${linked(runtime, model.runtimeLinks?.[side])});`;

  const stores = sym.map((w, j) => `        vm.store(PO, _w(${w}, PO, x), x.s[${j}]);\n        vm.store(PN, _w(${w}, PN, x), x.s[${j}]);`);
  const live = [
    ...model.live.nonzero.map((i) => `        vm.assume(${start(i)} != 0);`),
    ...model.live.zero.map((i) => `        vm.assume(${start(i)} == 0);`),
  ];
  const assetSetup = model.vault
    ? `
        ASSET.set(0, address(1), uint256(x.s[${sym.length}]));
        ASSET.set(1, address(1), uint256(x.s[${sym.length}]));
        ASSET.set(0, x.caller, uint256(x.s[${sym.length + 1}]));
        ASSET.set(1, x.caller, uint256(x.s[${sym.length + 1}]));
        ASSET.set(0, VICTIM, uint256(x.s[${sym.length + 2}]));
        ASSET.set(1, VICTIM, uint256(x.s[${sym.length + 2}]));
        ASSET.allow(0, x.caller, uint256(x.s[${sym.length + 3}]));
        ASSET.allow(1, x.caller, uint256(x.s[${sym.length + 3}]));
        ASSET.allow(0, VICTIM, uint256(x.s[${sym.length + 4}]));
        ASSET.allow(1, VICTIM, uint256(x.s[${sym.length + 4}]));
        vm.assume(_view(PO, abi.encodePacked(bytes4(0x38d52e0f))) == uint256(uint160(address(ASSET))));`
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
    function deal(address who, uint256 amount) external;
${context.map(([name, type]) => `    function ${name}(${type}) external;`).join('\n')}
}

/// Forwards every call to the implementation in the ERC-1967 slot.
contract Prox {
    fallback() external payable {
        assembly {
            let impl := sload(${hex32(ERC1967.implementation)})
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), impl, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}

/// The vault's asset. Old and new proxy each see their own balances, with the
/// proxy itself under the key address(1).
contract Asset {
    address public po;
    address public pn;
    mapping(uint256 => mapping(address => uint256)) public balanceIn;
    mapping(uint256 => mapping(address => uint256)) public allowedToVault;

    function bind(address po_, address pn_) external {
        po = po_;
        pn = pn_;
    }

    function set(uint256 world, address who, uint256 amount) external {
        balanceIn[world][who] = amount;
    }

    function allow(uint256 world, address who, uint256 amount) external {
        allowedToVault[world][who] = amount;
    }

    function _world() internal view returns (uint256) {
        return msg.sender == pn ? 1 : 0;
    }

    function _key(address who) internal view returns (address) {
        return (who == po || who == pn) ? address(1) : who;
    }

    function decimals() external pure returns (uint8) {
        return 18;
    }

    function balanceOf(address who) external view returns (uint256) {
        return balanceIn[_world()][_key(who)];
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        uint256 w = _world();
        balanceIn[w][address(1)] -= amount;
        balanceIn[w][_key(to)] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 w = _world();
        allowedToVault[w][from] -= amount;
        balanceIn[w][_key(from)] -= amount;
        balanceIn[w][_key(to)] += amount;
        return true;
    }
}

contract Engine {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    address internal constant VICTIM = ${VICTIM};
    bytes internal constant INIT = hex"${plan.init || ''}";
    address internal OLD_IMPL;
    address internal NEW_IMPL;
    address internal PO;
    address internal PN;
    Asset internal ASSET;
    address[${Math.max(1, model.libraries?.length || 0)}] internal LIBRARIES;

    struct In {
        address caller;
        address admin;
        uint256 tid;
        uint256 which;
        uint256 eth;
        bytes32[${A}] a;
        bytes32[${S}] s;
${context.length ? `        uint256[${context.length}] blockContext;` : ''}
    }

    function setUp() public {
        ${(model.libraries || []).map((lib, i) => `LIBRARIES[${i}] = _deploy(${linked(lib.creation.hex, lib.creation.links)});`).join('\n        ')}
        ${deploy(model.creation[0], plan.runtime[0], 'OLD_IMPL', 0)}
        ${deploy(model.creation[1], plan.runtime[1], 'NEW_IMPL', 1)}
        PO = address(new Prox());
        PN = address(new Prox());
        vm.store(PO, bytes32(${hex32(ERC1967.implementation)}), bytes32(uint256(uint160(OLD_IMPL))));
        vm.store(PN, bytes32(${hex32(ERC1967.implementation)}), bytes32(uint256(uint160(NEW_IMPL))));
        ASSET = new Asset();
        ASSET.bind(PO, PN);
    }

    function _deploy(bytes memory code) internal returns (address a) {
        assembly {
            a := create(0, add(code, 0x20), mload(code))
        }
        require(a != address(0), "implementation constructor reverted");
    }

    function _link(bytes memory code, uint256 offset, address libraryAddress) internal pure returns (bytes memory) {
        bytes20 value = bytes20(libraryAddress);
        for (uint256 i = 0; i < 20; i++) code[offset + i] = value[i];
        return code;
    }

    /// Storage slot of tracked word i in proxy p.
    function _w(uint256 i, address p, In memory x) internal pure returns (bytes32) {
${words.map((w, i) => `        if (i == ${i}) return ${slotExpr(w)};`).join('\n')}
        x; p;
        revert("word");
    }

    function _who(In memory x) internal {
${context.map(([name, type], i) => `        vm.${name}(${type === 'address' ? `address(uint160(x.blockContext[${i}]))` : `x.blockContext[${i}]`});`).join('\n')}
        vm.assume(x.caller != address(0) && x.caller != VICTIM && x.caller != address(this) && x.caller != address(vm));
        vm.assume(x.caller != PO && x.caller != PN && x.caller != OLD_IMPL && x.caller != NEW_IMPL && x.caller != address(ASSET));
        vm.assume(x.admin != x.caller && x.admin != VICTIM && x.admin != address(0) && x.admin != PO && x.admin != PN);
        ${(model.libraries || []).map((_, i) => `vm.assume(x.caller != LIBRARIES[${i}]);`).join('\n        ')}
        // An address argument never names one of the two proxies: on chain
        // there is one, so here the same address would be the contract itself
        // in one world and a stranger in the other. Implementations are shared.
        ${[...new Set(shapes.flatMap((sh) => sh.addr || []))].map((k) => `_notHarness(address(uint160(uint256(x.a[${k}]))));`).join('\n        ')}
    }

    function _notHarness(address a) internal {
        vm.assume(a != PO && a != PN);
    }

    /// These restrictions apply only to rejection probes. A successful probe
    /// is never used to prove any mandatory property or to grant SHIP.
    function _screenDomain(In memory x) internal {
        ${Array.from({ length: A }, (_, i) => `vm.assume(uint256(x.a[${i}]) != uint160(PO) && uint256(x.a[${i}]) != uint160(PN));`).join('\n        ')}
        ${fields.map((f, i) => f.address && !f.dynamic ? `vm.assume(${startAddr(i)} != PO && ${startAddr(i)} != PN);` : '').filter(Boolean).join('\n        ')}
    }


    /// Same arbitrary, live storage in both proxies.
    function _prepare(In memory x) internal {
        _who(x);
${stores.join('\n')}
${live.join('\n')}
${fields.map((f, i) => (f.address && !f.dynamic ? `        _notHarness(${startAddr(i)});` : '')).filter(Boolean).join('\n')}
        vm.deal(PO, x.eth);
        vm.deal(PN, x.eth);${assetSetup}
    }

    /// ...and the new code initialized the way the upgrade transaction does it.
    function _state(In memory x) internal {
        _prepare(x);
        if (INIT.length != 0) {
            vm.prank(x.admin);
            (bool ok,) = PN.call(INIT);
            vm.assume(ok);
        }
    }

    function _data(In memory x) internal pure returns (bytes memory) {
${shapes.map((s, i) => `        if (x.which == ${i}) return ${dataExpr(s)}; // ${comment(s.sig)}`).join('\n')}
        revert("shape");
    }

    function _call(address p, In memory x) internal returns (bool ok) {
        bytes memory data = _data(x);
        vm.prank(x.caller);
        (ok,) = p.call(data);
    }

    /// Is the caller exactly this kind of caller?
    function _in(uint256 k, In memory x) internal pure returns (bool) {
${classes.map((c, k) => `        if (k == ${k}) return ${classExpr(c)}; // ${comment(c.label)}`).join('\n')}
        x;
        revert("class");
    }

    /// A view's first return word, or all ones when it reverts.
    function _view(address p, bytes memory data) internal view returns (uint256 r) {
        (bool ok, bytes memory out) = p.staticcall(data);
        if (!ok || out.length < 32) return type(uint256).max;
        assembly {
            r := mload(add(out, 0x20))
        }
    }

    function _obs(uint256 o, address p, In memory x) internal view returns (uint256) {
${observables.map((o, i) => `        if (o == ${i}) return ${obsExpr(o)}; // ${comment(o.label)}`).join('\n')}
        x; p;
        revert("observable");
    }

${usedTargets.map((t) => `    function _t${t}(address p, In memory x) internal view returns (uint256) {\n        x;\n        return ${targetExpr(model.targets[t])}; // ${comment(model.targets[t].label)}\n    }`).join('\n\n')}
${checks.join('\n')}
}
`;
}

module.exports = { harnessSource, CONTEXT };
