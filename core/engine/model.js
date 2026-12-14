// What the differential checks look at, discovered from two build artifacts:
// storage words and the fields in them, mapping entries worth probing, the
// kinds of caller, and the calls to try. Nothing here is written per contract.
const fs = require('node:fs');
const path = require('node:path');
const { cast } = require('../tools');
const { resolveBytecode } = require('./bytecode');
const { callPlans, signature, canonicalType } = require('./abi');

const LIMITS = { words: 56, consts: 6, mapDepth: 2, arrayWords: 8 };
const ERC1967 = {
  implementation: 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbcn,
  admin: 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103n,
  beacon: 0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50n,
  gateNonce: 0xe6215bbbb3f78f438b4a3bb1a8e6e86c639a2f190b31584c5008ec4646b4dd03n,
};
const ADDRESS_TYPE = /^(address( payable)?$|contract )/;
const hex32 = (n) => '0x' + n.toString(16).padStart(64, '0');

// ---------------------------------------------------------------- type model
// value | struct | mapping | blob (fixed array) | dynamic (string, bytes, T[]) | unknown

function valueSize(label) {
  if (ADDRESS_TYPE.test(label)) return 20;
  if (label === 'bool' || label.startsWith('enum ')) return 1;
  let m = label.match(/^u?int(\d*)$/);
  if (m) return m[1] ? Number(m[1]) / 8 : 32;
  m = label.match(/^bytes(\d+)$/);
  if (m) return Number(m[1]);
  return null;
}
const keyKind = (label) => (ADDRESS_TYPE.test(label) ? 'address' : label === 'bytes32' ? 'bytes32' : /^u?int\d*$/.test(label) ? 'uint' : 'other');
const value = (label) => ({ kind: 'value', size: valueSize(label), address: ADDRESS_TYPE.test(label), label });

/** A type from forge's storageLayout output. */
function fromLayout(types, id) {
  const t = types[id];
  if (!t) return { kind: 'unknown', label: String(id) };
  if (t.encoding === 'mapping') return { kind: 'mapping', key: keyKind(types[t.key]?.label || ''), value: fromLayout(types, t.value) };
  if (t.encoding !== 'inplace') return { kind: 'dynamic' };
  if (t.members) {
    return { kind: 'struct', members: t.members.map((m) => ({ label: m.label, slot: Number(m.slot), offset: m.offset, type: fromLayout(types, m.type) })) };
  }
  if (t.base) return { kind: 'blob', words: Math.ceil(Number(t.numberOfBytes) / 32) };
  return valueSize(t.label) === null ? { kind: 'unknown', label: t.label } : value(t.label);
}

/** A type from a typeName node of the AST; `structs` maps canonical names to definitions. */
function fromAst(node, structs) {
  if (!node) return { kind: 'unknown', label: '?' };
  const text = node.typeDescriptions?.typeString || '';
  if (node.nodeType === 'Mapping') return { kind: 'mapping', key: keyKind(node.keyType?.typeDescriptions?.typeString || ''), value: fromAst(node.valueType, structs) };
  if (node.nodeType === 'ArrayTypeName') return node.length ? { kind: 'unknown', label: text } : { kind: 'dynamic' };
  if (text === 'string' || text === 'bytes') return { kind: 'dynamic' };
  if (text.startsWith('struct ')) {
    const def = structs.get(text.slice(7).replace(/ storage.*$/, ''));
    return def ? packStruct(def, structs) : { kind: 'unknown', label: text };
  }
  return valueSize(text) === null ? { kind: 'unknown', label: text } : value(text);
}

/** Lay a struct definition out the way the compiler does. */
function packStruct(def, structs) {
  const members = [];
  let [slot, offset] = [0, 0];
  for (const m of def.members) {
    const type = fromAst(m.typeName, structs);
    if (type.kind === 'value') {
      if (offset + type.size > 32) [slot, offset] = [slot + 1, 0];
      members.push({ label: m.name, slot, offset, type });
      offset += type.size;
      continue;
    }
    if (offset > 0) [slot, offset] = [slot + 1, 0];
    members.push({ label: m.name, slot, offset: 0, type });
    if (type.kind === 'unknown' || type.kind === 'blob') return { kind: 'struct', members, incomplete: true };
    slot += type.kind === 'struct' ? structWords(type) : 1;
  }
  return { kind: 'struct', members };
}
const structWords = (t) => Math.max(0, ...t.members.map((m) => m.slot + (m.type.kind === 'struct' ? structWords(m.type) : 1)));

/** ERC-7201 namespaced structs declared anywhere in the build: [{ id, name, base, type }]. */
async function namespaces(dir, cast) {
  const out = path.join(dir, 'out');
  const [tagged, structs] = [new Map(), new Map()];
  const walk = (node) => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) return node.forEach(walk);
    if (node.nodeType === 'StructDefinition') {
      structs.set(node.canonicalName, node);
      const doc = node.documentation?.text ?? node.documentation;
      const id = typeof doc === 'string' && doc.match(/@custom:storage-location\s+erc7201:(\S+)/)?.[1];
      if (id) tagged.set(id, node);
    }
    Object.values(node).forEach(walk);
  };
  for (const d of fs.readdirSync(out).sort()) {
    if (d === 'build-info') continue;
    for (const f of fs.readdirSync(path.join(out, d)).sort()) {
      if (!f.endsWith('.json')) continue;
      walk(JSON.parse(fs.readFileSync(path.join(out, d, f), 'utf8')).ast);
    }
  }
  const found = [];
  for (const [id, node] of tagged) {
    // keccak256(abi.encode(uint256(keccak256(id)) - 1)) & ~0xff
    const inner = BigInt(await cast(['keccak', id])) - 1n;
    const base = BigInt(await cast(['keccak', hex32(inner)])) & ~0xffn;
    found.push({ id, name: node.name, base, type: packStruct(node, structs) });
  }
  return found;
}

// ------------------------------------------------------------------- storage

/**
 * Flatten one implementation's storage into words and fields.
 * A word is one storage slot: fixed, or a mapping entry with its keys left
 * open ({ root, steps }). A field is a value inside a word.
 */
function flatten(layout, spaces, notes) {
  const fields = [];
  const visit = (type, label, root, steps, add, offset) => {
    const word = { root, steps: add ? [...steps, { add }] : steps };
    if (type.kind === 'value') return fields.push({ label, word, offset, size: type.size, address: type.address, dynamic: false });
    if (type.kind === 'dynamic') {
      // Strings and arrays start empty; only "was written" is tracked, and only outside mappings.
      if (steps.length === 0) fields.push({ label, word, offset: 0, size: 32, address: false, dynamic: true });
      return;
    }
    if (type.kind === 'blob') {
      if (label.endsWith('__gap')) return;
      if (steps.length || type.words > LIMITS.arrayWords) return notes.bounded.add(`fixed array ${label} is not tracked`);
      for (let i = 0; i < type.words; i++) fields.push({ label: `${label}[${i}]`, word: { root: root + BigInt(add + i), steps: [] }, offset: 0, size: 32, address: false, dynamic: false });
      return;
    }
    if (type.kind === 'struct') {
      if (type.incomplete) notes.unsupported.add(`storage struct behind ${label} has a member that cannot be read`);
      for (const m of type.members) visit(m.type, `${label}.${m.label}`, root, steps, add + m.slot, m.offset);
      return;
    }
    if (type.kind === 'mapping') {
      const keys = steps.filter((s) => s.key).length;
      if (type.key === 'other') return notes.bounded.add(`mapping ${label} has a key type that is not probed`);
      if (keys >= LIMITS.mapDepth) return notes.bounded.add(`mapping ${label} is nested deeper than ${LIMITS.mapDepth} keys`);
      return visit(type.value, label, root, [...word.steps, { key: type.key }], 0, 0);
    }
    notes.unsupported.add(`storage variable ${label} has a type that cannot be read (${type.label})`);
  };
  for (const v of layout.storage) visit(fromLayout(layout.types, v.type), v.label, BigInt(v.slot), [], 0, v.offset);
  for (const ns of spaces) for (const m of ns.type.members) visit(m.type, `${ns.name}.${m.label}`, ns.base, [], m.slot, m.offset);
  if (spaces.some((ns) => ns.type.incomplete)) notes.unsupported.add('a namespaced storage struct has a member that cannot be read');
  return fields;
}

const wordKey = (w) => `${w.root}:${w.steps.map((s) => (s.key ? `k${s.key}` : `+${s.add}`)).join('')}`;
const fieldKey = (f) => `${wordKey(f.word)}@${f.offset}/${f.size}`;

/** PUSH32 operands of runtime bytecode, in order of first appearance. */
function push32(hex) {
  const code = Buffer.from(hex.replace(/^0x/, ''), 'hex');
  const seen = new Set();
  for (let i = 0; i < code.length; i++) {
    const op = code[i];
    if (op === 0x7f && i + 32 < code.length) seen.add(BigInt('0x' + code.subarray(i + 1, i + 33).toString('hex')));
    if (op >= 0x60 && op <= 0x7f) i += op - 0x5f;
  }
  return [...seen];
}

// --------------------------------------------------------------------- calls

const mutating = (artifact) => artifact.abi.filter((f) => f.type === 'function' && f.stateMutability !== 'view' && f.stateMutability !== 'pure');

/** Every call shape of either ABI, plus two raw ones for fallback and receive. */
function shapes(oldArtifact, newArtifact, notes, includeViews) {
  const out = [];
  const add = (artifact, side) => {
    const functions = includeViews ? artifact.abi.filter((f) => f.type === 'function') : mutating(artifact);
    for (const f of functions) {
      const contextOnly = f.stateMutability === 'view' || f.stateMutability === 'pure';
      const sig = signature(f);
      const selector = artifact.methodIdentifiers?.[sig];
      if (!/^[a-f0-9]{8}$/i.test(selector || '')) {
        notes.unsupported.add(`${sig} has no valid method identifier`);
        continue;
      }
      const known = out.filter((shape) => shape.selector === selector);
      if (known.some((shape) => shape.sig !== sig)) {
        notes.unsupported.add(`selector ${selector} maps to different signatures in the two implementations`);
        continue;
      }
      if (known.length) {
        for (const shape of known) {
          shape[side] = true;
          shape.contextOnly &&= contextOnly;
        }
        continue;
      }
      const plans = callPlans(f.inputs);
      if (!plans) {
        notes.unsupported.add(`${sig} exceeds the ABI shape limits or contains an unsupported type`);
        continue;
      }
      if (plans.length > 1) notes.bounded.add(`${sig}: dynamic array lengths 0 and 1; byte lengths 0, 1 and 32`);
      for (const plan of plans) out.push({ sig, selector, ...plan, inOld: side === 'inOld', inNew: side === 'inNew', contextOnly });
    }
  };
  add(oldArtifact, 'inOld');
  add(newArtifact, 'inNew');
  // No calldata (receive or fallback) and an unknown selector (fallback).
  out.push({ sig: '(empty calldata)', selector: null, words: [], addr: [], variant: 0, inOld: true, inNew: true, raw: true });
  const selectors = new Set([oldArtifact, newArtifact].flatMap((artifact) => Object.values(artifact.methodIdentifiers || {})));
  let unknown = 0xffffffff;
  while (selectors.has(unknown.toString(16).padStart(8, '0'))) unknown--;
  out.push({ sig: '(unknown selector)', selector: unknown.toString(16).padStart(8, '0'), words: ['sym', 'sym'], addr: [], variant: 0, inOld: true, inNew: true, raw: true });
  return out;
}

// --------------------------------------------------------------------- model

/**
 * Build the model for one upgrade.
 * Returns { words, fields, classes, targets, observables, shapes, live, notes, vault, creation }.
 */
async function buildModel({ dir, artifact, baseArtifact, includeViews = false, castTool = cast, execution = resolveBytecode(dir, [baseArtifact, artifact]) }) {
  const notes = { bounded: new Set(), unsupported: new Set() };
  for (const error of execution.errors) notes.unsupported.add(error);
  const [oldHex, newHex] = [baseArtifact, artifact].map((a, i) => (execution.implementations[i]?.runtime.hex || a.deployedBytecode.object).toLowerCase());
  const mentions = (hex, ns) => hex.includes(hex32(ns.base).slice(2));
  const all = await namespaces(dir, castTool);
  const oldFields = flatten(baseArtifact.storageLayout, all.filter((ns) => mentions(oldHex, ns)), notes);
  const newFields = flatten(artifact.storageLayout, all.filter((ns) => mentions(newHex, ns)), notes);

  // Merge by place and shape. `existing` marks state the old code already had.
  const merged = new Map();
  for (const f of oldFields) merged.set(fieldKey(f), { ...f, existing: true });
  for (const f of newFields) if (!merged.has(fieldKey(f))) merged.set(fieldKey(f), { ...f, existing: false });

  // bytes32 mapping keys worth trying: zero plus hash-looking constants in the code.
  const known = new Set([...Object.values(ERC1967), ...all.map((ns) => ns.base)]);
  const needConsts = [...merged.values()].some((f) => f.word.steps.some((s) => s.key === 'bytes32'));
  let consts = [0n];
  if (needConsts) {
    // Event topics are hashes but never storage keys. Left-aligned words
    // (strings, selectors, interface ids) end in zero bytes and revert-string
    // chunks are all printable text; hashes are neither.
    const topics = await eventTopics([baseArtifact, artifact], castTool);
    const found = [...new Set([...push32(oldHex), ...push32(newHex)])].filter((c) => !known.has(c) && !known.has(c & ~0xffn) && !topics.has(c) &&
      (c & 0xffffffffn) !== 0n && !/^[\x20-\x7e]{4,}\x00*$/.test(Buffer.from(hex32(c).slice(2), 'hex').toString('latin1')) &&
      c > 1n << 200n && c < (1n << 256n) - (1n << 200n));
    if (found.length > LIMITS.consts) notes.bounded.add(`only the first ${LIMITS.consts} of ${found.length} constants are tried as bytes32 mapping keys`);
    consts = consts.concat(found.slice(0, LIMITS.consts));
  }
  const constNames = await roleNames([baseArtifact, artifact], castTool);
  const constLabel = (c) => (c === 0n ? '0x00' : constNames.get(c) || hex32(c).slice(0, 10) + '…');

  // Instantiate mapping entries with concrete kinds of key.
  const domain = { address: ['caller', 'victim', 'self'], uint: ['tid'], bytes32: consts.map((c) => ({ const: c })) };
  const words = [];
  const wordIndex = new Map();
  const fields = [];
  const instantiate = (f) => {
    const keySteps = f.word.steps.filter((s) => s.key);
    const combos = keySteps.reduce((acc, s) => acc.flatMap((c) => domain[s.key].map((k) => [...c, k])), [[]]);
    for (const combo of combos) {
      let i = 0;
      const steps = f.word.steps.map((s) => (s.key ? { key: combo[i++] } : s));
      const id = `${f.word.root}:${steps.map((s) => (s.key ? `[${s.key.const ?? s.key}]` : `+${s.add}`)).join('')}`;
      if (!wordIndex.has(id)) {
        wordIndex.set(id, words.length);
        words.push({ root: f.word.root, steps, symbolic: !f.dynamic });
      }
      const keysText = combo.map((k) => `[${k.const !== undefined ? constLabel(k.const) : k}]`).join('');
      const [head, ...rest] = f.label.split('.');
      // `a.b` of a mapping reads better as `a[key].b`; namespaced `Struct.member` keeps its prefix.
      const label = keySteps.length === 0 ? f.label : labelWithKeys(f.label, keysText, head, rest);
      // An entry is the caller's privilege when the caller is its last
      // address key: allowed[owner][caller], roles[r][caller], balances[caller].
      const addressKeys = combo.filter((k) => typeof k === 'string' && k !== 'tid');
      fields.push({ label, word: wordIndex.get(id), offset: f.offset, size: f.size, address: f.address, dynamic: f.dynamic, existing: f.existing, callerKeyed: combo.includes('caller'), privilege: addressKeys.at(-1) === 'caller' });
    }
  };
  [...merged.values()].forEach(instantiate);
  if (words.filter((w) => w.symbolic).length > LIMITS.words) {
    notes.unsupported.add(`storage needs ${words.filter((w) => w.symbolic).length} tracked words, more than the ${LIMITS.words} these checks cover`);
  }

  // Kinds of caller: a stranger, the holder of one address-typed value, the
  // holder of one mapping entry keyed by the caller.
  const classes = [{ label: 'anyone', kind: 'stranger' }];
  fields.forEach((f, i) => {
    if (f.dynamic) return;
    if (f.address && !f.callerKeyed && words[f.word].steps.every((s) => !s.key)) classes.push({ label: `the address in ${f.label}`, kind: 'is', field: i });
    if (f.privilege) classes.push({ label: `a caller with ${f.label} set`, kind: 'holds', field: i });
  });

  // What a call can change. Storage of the old code, the proxy slots, and
  // balances seen from outside.
  const targets = [];
  fields.forEach((f, i) => f.existing && targets.push({ label: f.label, kind: 'field', field: i }));
  for (const [name, slot] of Object.entries(ERC1967)) targets.push({ label: `proxy ${name} slot`, kind: 'slot', slot, proxy: name });

  const has = (a, sig) => Boolean(a.methodIdentifiers?.[sig]);
  const both = (sig) => has(baseArtifact, sig) && has(artifact, sig);
  const vault = both('asset()') && both('totalAssets()');
  const observables = [{ label: 'ETH held by the contract', kind: 'eth' }];
  if (both('totalSupply()')) observables.push({ label: 'totalSupply()', kind: 'view', selector: '18160ddd', arg: null });
  if (both('balanceOf(address)')) {
    observables.push({ label: 'balanceOf(victim)', kind: 'view', selector: '70a08231', arg: 'victim' }, { label: 'balanceOf(caller)', kind: 'view', selector: '70a08231', arg: 'caller' });
  }
  if (both('ownerOf(uint256)')) observables.push({ label: 'ownerOf(tokenId)', kind: 'view', selector: '6352211e', arg: 'tid' });
  if (vault) observables.push({ label: 'asset tokens held by the contract', kind: 'asset', who: 'self' }, { label: 'asset tokens of victim', kind: 'asset', who: 'victim' });
  observables.forEach((o, i) => targets.push({ label: o.label, kind: 'observable', observable: i }));

  // The state the checks start from is one an initialized proxy could be in.
  const flag = (re) => fields.map((f, i) => ({ f, i })).filter(({ f }) => f.existing && !f.callerKeyed && re.test(f.label));
  const live = { nonzero: flag(/(^|\.)_?initiali[sz]ed$/).map((x) => x.i), zero: flag(/(^|\.)_?initiali[sz]ing$/).map((x) => x.i), recognized: true };
  if (live.nonzero.length === 0) {
    live.recognized = false;
    live.nonzero = fields.map((f, i) => ({ f, i })).filter(({ f }) => f.existing && f.address && !f.dynamic && words[f.word].steps.every((s) => !s.key)).map((x) => x.i);
    notes.bounded.add('no initialized flag recognized: a live state is taken to be one where every address variable is set');
  }

  const creation = [baseArtifact, artifact].map((a, i) => {
    const code = execution.implementations[i]?.creation.hex || '';
    const args = a.abi.find((x) => x.type === 'constructor')?.inputs?.length || 0;
    if (args) notes.bounded.add('constructor takes arguments: the implementation is modelled from its runtime code, immutables read as zero');
    return args || !code ? null : code;
  });

  notes.bounded.add('calls carry no ETH');
  notes.bounded.add('address arguments and stored addresses never name the contract itself');
  notes.bounded.add('mapping entries are tried for the caller, one other account, the contract itself and one token id; strings and arrays start empty');
  notes.bounded.add('a caller holds at most one privilege at a time when kinds of caller are compared');
  if (execution.libraries.length) notes.bounded.add('external libraries execute build-artifact code; live library runtime identities are not checked by this artifact proof');
  return { words, fields, classes, targets, observables, shapes: shapes(baseArtifact, artifact, notes, includeViews), live, notes, vault, creation, consts,
    libraries: execution.libraries, creationLinks: execution.implementations.map((a) => a?.creation.links || []), runtimeLinks: execution.implementations.map((a) => a?.runtime.links || []) };
}

function labelWithKeys(full, keysText, head, rest) {
  // Namespaced fields are `Struct.member[...]`; ordinary ones `variable[...]` then members.
  if (/Storage$/.test(head) && rest.length) return `${head}.${rest[0]}${keysText}${rest.slice(1).map((r) => '.' + r).join('')}`;
  return `${head}${keysText}${rest.map((r) => '.' + r).join('')}`;
}

/** keccak256 of every event signature in the ABIs. */
async function eventTopics(artifacts, cast) {
  const sigs = new Set(artifacts.flatMap((a) => a.abi.filter((e) => e.type === 'event').map((e) => `${e.name}(${e.inputs.map(canonicalType).join(',')})`)));
  const out = new Set();
  for (const sig of sigs) out.add(BigInt(await cast(['keccak', sig])));
  return out;
}

/** bytes32 constants exposed as no-argument views, by the convention NAME = keccak256("NAME"). */
async function roleNames(artifacts, cast) {
  const names = new Map();
  for (const a of artifacts) {
    for (const f of a.abi) {
      if (f.type !== 'function' || f.inputs.length || f.outputs?.length !== 1 || f.outputs[0].type !== 'bytes32') continue;
      if (!/^[A-Z][A-Z0-9_]*$/.test(f.name)) continue;
      names.set(BigInt(await cast(['keccak', f.name])), f.name);
    }
  }
  return names;
}

module.exports = { buildModel, namespaces, ERC1967, hex32, LIMITS };
