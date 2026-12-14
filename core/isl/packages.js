const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { parseISL } = require('../isl-compiler');

const prefix = '// guardefi-package ';
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const pins = [
  ['erc20-decimals-1.0.0.json', 'c74e36615843035b3355ccdb7db6997816c31af0c74ccefd26154e2858d6b42a'],
  ['erc20-supply-ceiling-1.0.0.json', '4ed2cb637500d4d1699c6bf908831d33f522a8f425c200fb4e916cfb6bab2fa2'],
  ['governance-threshold-1.0.0.json', 'a23f7c7e54f55dd3f9ffe690aa7b2187d888019091dc83fc78739db83fe89830'],
];
let packages;

function entries() {
  if (packages) return packages;
  packages = pins.map(([file, digest]) => {
    const bytes = fs.readFileSync(path.join(__dirname, '../../policies/packages', file));
    if (sha256(bytes) !== digest) throw new Error('Package integrity check failed for ' + file + '.');
    const item = JSON.parse(bytes.toString('utf8'));
    if (item.schema !== 'guardefi.isl-package.v1') throw new Error('Unsupported package format.');
    return { ...item, sha256: digest };
  });
  return packages;
}

function catalog() {
  return entries().map(({ source, schema, ...information }) => structuredClone(information));
}

function argument(def, value) {
  if (def.type === 'identifier' && typeof value === 'string' && /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(value)) return value;
  if (def.type === 'uint') {
    const literal = typeof value === 'number' && Number.isSafeInteger(value) ? String(value) : value;
    if (typeof literal === 'string' && /^(0|[1-9][0-9]{0,15})$/.test(literal) &&
        BigInt(literal) >= BigInt(def.minimum) && BigInt(literal) <= BigInt(def.maximum)) return literal;
    throw new Error(def.label + ' must be an unsigned integer between ' + def.minimum + ' and ' + def.maximum + '.');
  }
  throw new Error(def.label + ' must be an ISL identifier of 1–64 characters.');
}

function renderPackage({ name, version, parameters }) {
  const item = entries().find(entry => entry.name === name && entry.version === version);
  if (!item) throw new Error('Choose an exact package name and version from the local catalog.');
  const keys = item.parameters.map(def => def.key);
  if (!parameters || typeof parameters !== 'object' || Array.isArray(parameters) ||
      Object.keys(parameters).length !== keys.length || !keys.every(key => Object.hasOwn(parameters, key))) {
    throw new Error('Supply exactly these package parameters: ' + keys.join(', ') + '.');
  }
  const args = Object.fromEntries(item.parameters.map(def => [def.key, argument(def, parameters[def.key])]));
  const descriptor = { name: item.name, version: item.version, sha256: item.sha256, parameters: args };
  const body = item.source.join('\n').replace(/\{\{([A-Za-z][A-Za-z0-9]*)\}\}/g, (_, key) => {
    if (!Object.hasOwn(args, key)) throw new Error('Package contains an undeclared parameter.');
    return args[key];
  });
  const source = prefix + JSON.stringify(descriptor) + '\n' + body + '\n';
  parseISL(source);
  return { source, sourceSha256: sha256(source), package: descriptor };
}

function recognizePackage(source) {
  if (typeof source !== 'string' || Buffer.byteLength(source) > 24 * 1024) throw new Error('Invalid package source.');
  if (!/\/\/[^\S\r\n]*guardefi-package\b/.test(source)) return null;
  if (!source.startsWith(prefix)) throw new Error('Package provenance must occupy the first line of the exact installed source.');
  let claim;
  try { claim = JSON.parse(source.slice(prefix.length, source.indexOf('\n'))); }
  catch { throw new Error('Invalid package provenance header.'); }
  if (!claim || typeof claim !== 'object') throw new Error('Invalid package provenance header.');
  const result = renderPackage(claim);
  if (result.source !== source) throw new Error('Package metadata or source changed after installation.');
  return result.package;
}

module.exports = { catalog, renderPackage, recognizePackage };
