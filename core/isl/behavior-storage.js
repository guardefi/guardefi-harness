// Which declared storage the behavior checks must watch, and which contracts
// they cannot model. Anything unrecognized is a reason, never a silent omission.
const fs = require('node:fs');
const path = require('node:path');
const { analyze } = require('../engine/provenance');

const MAX_WORDS = 64;
const MODELED_FEATURES = new Set(['CALLER', 'CALLVALUE', 'CODESIZE', 'CODECOPY', 'SLOAD', 'SSTORE']);
const UNMODELED_YUL = new Set(['sstore', 'tstore', 'delegatecall', 'callcode']);

function keyType(label) {
  if (label === 'address' || label === 'address payable' || /^contract /.test(label)) return 'address';
  if (/^enum /.test(label)) return 'uint8';
  return label === 'bool' || label === 'bytes32' || /^uint[0-9]+$/.test(label) ? label : null;
}

function fieldKind(label) {
  if (label === 'address' || label === 'address payable' || /^contract /.test(label)) return 'address';
  if (label === 'bool') return 'bool';
  return /^uint[0-9]+$/.test(label) ? 'uint' : 'other';
}

/**
 * Every storage word of a layout, keyed by its declared variable (`root`).
 * `steps` lead from `slot` to the word: a mapping key, an added offset, or the
 * data area of a string or dynamic array at a symbolic index.
 */
function storageWords(layout) {
  const words = new Map();
  const reasons = new Set();
  const types = layout.types || {};
  const add = (root, label, slot, steps, field) => {
    const id = JSON.stringify([root, String(slot), steps]);
    // Packed neighbors declared as separate variables share a word.
    const shared = steps.length ? id : `slot ${slot}`;
    const word = words.get(shared) || { root, label, slot: String(slot), steps, fields: [] };
    word.fields.push(field);
    words.set(shared, word);
  };
  const visit = (root, label, id, slot, offset, steps) => {
    const type = types[id];
    const keyed = steps.length > 0;
    const size = Number(type?.numberOfBytes);
    const value = (item) => item?.encoding === 'inplace' && !item.members && !item.base;
    if (!type) reasons.add(`storage variable ${label} has an unknown type`);
    else if (type.encoding === 'mapping') {
      const key = keyType(types[type.key]?.label || '');
      if (!key) reasons.add(`mapping ${label} has an unsupported key type`);
      else visit(root, label, type.value, slot, 0, [...steps, { kind: 'key', type: key }]);
    } else if (type.encoding === 'bytes' || type.encoding === 'dynamic_array') {
      if (keyed) reasons.add(`${label} holds dynamic data inside a mapping`);
      else if (type.encoding === 'dynamic_array' && !value(types[type.base])) reasons.add(`array ${label} has unsupported elements`);
      else {
        add(root, label, slot, [], { label: `${label} length`, offset: 0, size: 32, kind: 'other' });
        add(root, label, slot, [{ kind: 'data' }], { label: `${label} data`, offset: 0, size: 32, kind: 'other' });
      }
    } else if (type.encoding !== 'inplace' || !Number.isSafeInteger(size) || size < 1) reasons.add(`storage variable ${label} has an unknown encoding`);
    else if (type.members) {
      for (const member of type.members) place(root, `${label}.${member.label}`, member.type, slot, Number(member.slot), member.offset, steps);
    } else if (type.base) {
      if (!value(types[type.base]) || size > MAX_WORDS * 32) reasons.add(`fixed array ${label} is outside the modeled storage shapes`);
      else for (let i = 0; i < Math.ceil(size / 32); i++) place(root, `${label}[word ${i}]`, null, slot, i, 0, steps);
    } else add(root, label, slot, steps, { label, offset, size, kind: fieldKind(type.label) });
  };
  // A member `extra` words past `slot`: folded into the slot, or a step after a mapping key.
  function place(root, label, id, slot, extra, offset, steps) {
    const last = steps.at(-1);
    const at = !steps.length ? slot + BigInt(extra) : slot;
    const path = !steps.length || !extra ? steps
      : last.kind === 'add' ? [...steps.slice(0, -1), { kind: 'add', n: last.n + extra }] : [...steps, { kind: 'add', n: extra }];
    if (id === null) add(root, label, at, path, { label, offset: 0, size: 32, kind: 'other' });
    else visit(root, label, id, at, offset, path);
  }
  for (const [root, item] of (layout.storage || []).entries()) visit(root, item.label, item.type, BigInt(item.slot), item.offset, []);
  if (words.size > MAX_WORDS) reasons.add(`storage needs ${words.size} watched words, more than the limit of ${MAX_WORDS}`);
  return { words: [...words.values()], reasons: [...reasons].sort() };
}

/** Declared fields a getter could be reading: same keys in the same order, same kind and width. */
function candidates(getter, words) {
  const params = getter.params.map(param => param.type);
  const kind = getter.type.startsWith('uint') ? 'uint' : getter.type;
  const size = { address: 20, bool: 1 }[kind] || Number(getter.type.slice(4)) / 8;
  return words.filter(word => !word.steps.some(step => step.kind === 'data') &&
    JSON.stringify(word.steps.filter(step => step.kind === 'key').map(step => step.type)) === JSON.stringify(params))
    .flatMap(word => word.fields.filter(field => field.kind === kind && field.size === size).map(field => ({ word, field })));
}

/** Contracts and source trees of a Foundry build. */
function readBuild(root) {
  const out = path.join(root, 'out');
  const artifacts = [];
  const asts = new Map();
  for (const dir of fs.readdirSync(out, { withFileTypes: true })) {
    if (!dir.isDirectory() || dir.name === 'build-info') continue;
    for (const file of fs.readdirSync(path.join(out, dir.name)).filter(name => name.endsWith('.json'))) {
      const artifact = JSON.parse(fs.readFileSync(path.join(out, dir.name, file), 'utf8'));
      artifacts.push({ name: file.slice(0, -5), source: dir.name, artifact });
      if (artifact.ast?.absolutePath) asts.set(artifact.ast.absolutePath, artifact.ast);
    }
  }
  return { artifacts, asts };
}

function assemblyReasons(source, ast) {
  const reasons = [];
  const walk = (node, inAssembly) => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) return node.forEach(child => walk(child, inAssembly));
    const here = inAssembly || node.nodeType === 'InlineAssembly';
    if (node.nodeType === 'InlineAssembly' && !node.AST) reasons.push(`${source} has inline assembly without a syntax tree`);
    if (here && node.nodeType === 'YulFunctionCall' && UNMODELED_YUL.has(node.functionName?.name)) {
      reasons.push(`${source} has inline assembly using ${node.functionName.name}`);
    }
    if (here && node.nodeType === 'YulAssignment' && node.variableNames?.some(({ name }) => /\.slot$/.test(name))) {
      reasons.push(`${source} has inline assembly assigning .slot`);
    }
    for (const child of Object.values(node)) walk(child, here);
  };
  walk(ast, false);
  return reasons;
}

/** Why this contract is outside the model. Empty means every check applies. */
function unsupportedReasons(artifact, asts) {
  const reasons = [];
  const raw = artifact.metadata ?? artifact.rawMetadata;
  const metadata = typeof raw === 'string' ? JSON.parse(raw) : raw;
  const [, major, minor] = /^(\d+)\.(\d+)\./.exec(metadata?.compiler?.version || '') || [];
  if (metadata?.language !== 'Solidity' || !(Number(major) > 0 || Number(minor) >= 8)) reasons.push('needs Solidity 0.8 or later compiler metadata');
  const sources = Object.keys(metadata?.sources || {});
  if (!sources.length) reasons.push('compiler metadata lists no sources');
  for (const source of sources) {
    if (!asts.has(source)) reasons.push(`no AST for ${source}`);
    else reasons.push(...assemblyReasons(source, asts.get(source)));
  }
  if (Object.keys(artifact.deployedBytecode?.linkReferences || {}).length ||
      Object.keys(metadata?.settings?.libraries || {}).length) reasons.push('uses linked libraries');
  if (!Array.isArray(artifact.storageLayout?.storage)) reasons.push('has no storage layout');
  else reasons.push(...storageWords(artifact.storageLayout).reasons);
  const hex = artifact.deployedBytecode?.object;
  if (typeof hex !== 'string' || !/^0x([0-9a-f]{2})+$/i.test(hex)) reasons.push('has no complete runtime bytecode');
  else {
    const { complete, reason, features, blockReads } = analyze(hex, [], { features: true });
    if (!complete) reasons.push(`runtime reachability is incomplete: ${reason}`);
    for (const opcode of new Set([...features, ...blockReads])) if (!MODELED_FEATURES.has(opcode)) reasons.push(`runtime reaches ${opcode}`);
  }
  return [...new Set(reasons)].sort();
}

module.exports = { storageWords, candidates, readBuild, unsupportedReasons };
