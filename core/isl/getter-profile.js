// Deterministic, read-only backend for a bounded subset of @isl-lang/parser's entity invariants.
const { parse } = require('./vendor/isl-parser.cjs');

const COMPILER = 'guardefi.isl-evm-getters.v1';
const ops = new Map(Object.entries({ '==': 'eq', '!=': 'ne', '<': 'lt', '<=': 'le', '>': 'gt', '>=': 'ge' }));
const identifier = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

// Bound parser cost and reject every out-of-profile token or clause, including
// declaration metadata that a general-purpose parser might normalize away.
function profileTokens(source) {
  if (typeof source !== 'string' || !source.length || source.length > 24 * 1024 || new TextEncoder().encode(source).length > 24 * 1024) {
    throw new Error('Choose an ISL source file of 1–24576 bytes.');
  }
  const scan = /\s+|\/\/[^\r\n]*|"[0-9]+\.[0-9]+\.[0-9]+"|[A-Za-z_][A-Za-z0-9_]*|[0-9]+|==|!=|<=|>=|[{}:<>-]/gy;
  const tokens = [];
  while (scan.lastIndex < source.length) {
    const i = scan.lastIndex;
    const token = scan.exec(source)?.[0];
    if (!token) throw new Error('Unsupported ISL syntax at character ' + (i + 1) + '.');
    if (!/^\s|^\/\//.test(token)) tokens.push(token);
    if (tokens.length > 768) throw new Error('ISL source exceeds this profile’s token limit.');
  }
  return tokens;
}

function parseISL(source) {
  const tokens = profileTokens(source);
  let cursor = 0;
  function take(value) {
    if (tokens[cursor++] !== value) throw new Error('Expected ' + value + ' in the ISL getter profile.');
  }
  function name() {
    const value = tokens[cursor++];
    if (typeof value !== 'string' || !identifier.test(value)) throw new Error('Expected an ISL identifier up to 64 characters.');
    return value;
  }
  take('domain');
  const domain = name();
  take('{');
  take('version');
  take(':');
  const version = tokens[cursor++]?.match(/^"((?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8}))"$/)?.[1];
  if (!version) throw new Error('Use an explicit quoted major.minor.patch version.');
  take('entity');
  const entity = name();
  take('{');
  const fields = new Map();
  while (tokens[cursor] !== 'invariants') {
    const key = name();
    take(':');
    const type = tokens[cursor++];
    if (!['Int', 'Boolean'].includes(type)) throw new Error('Getter fields support Int and Boolean.');
    if (fields.has(key) || fields.size >= 32) throw new Error('Declare up to 32 distinct getter fields.');
    fields.set(key, type);
  }
  take('invariants');
  take('{');
  const properties = [];
  const ids = new Set();
  const constrained = new Set();
  while (tokens[cursor] !== '}') {
    take('-');
    const field = name();
    const op = tokens[cursor++];
    const literal = tokens[cursor++];
    if (!fields.has(field) || !ops.has(op)) throw new Error('Use a declared getter and a supported comparison operator.');
    const kind = fields.get(field) === 'Int' ? 'uint' : 'bool';
    if (kind === 'uint' && (!/^(0|[1-9][0-9]{0,15})$/.test(literal) || !Number.isSafeInteger(Number(literal)))) {
      throw new Error('Int predicates require an exact nonnegative decimal literal up to 9007199254740991.');
    }
    if (kind === 'bool' && (!['true', 'false'].includes(literal) || !['==', '!='].includes(op))) {
      throw new Error('Boolean predicates compare true or false using == or !=.');
    }
    const id = [domain, entity, field, ops.get(op)].join('.');
    if (ids.has(id) || properties.length >= 64) throw new Error('Use up to 64 distinct getter/operator predicates.');
    constrained.add(field);
    ids.add(id);
    properties.push({ id, field, signature: field + '()', op, literal, kind });
  }
  take('}'); take('}'); take('}');
  if (cursor !== tokens.length) throw new Error('Additional ISL declarations are outside the supported profile.');
  if (!properties.length || constrained.size !== fields.size) throw new Error('Every declared getter needs a supported invariant.');

  const parsed = parse(source, 'constitution.isl');
  if (!parsed.success) throw new Error('ISL parser rejected the source: ' + (parsed.errors[0]?.message || 'invalid domain'));
  const ast = parsed.domain;
  const actual = ast.entities[0];
  if (ast.name.name !== domain || ast.version.value !== version || actual?.name.name !== entity ||
      actual.fields.length !== fields.size || actual.fields.some(item => fields.get(item.name.name) !== item.type?.name) ||
      actual.invariants.length !== properties.length || !actual.invariants.every((item, index) => {
        const property = properties[index];
        return item.kind === 'BinaryExpr' && item.operator === property.op && item.left.kind === 'Identifier' &&
          item.left.name === property.field && item.right.kind === (property.kind === 'uint' ? 'NumberLiteral' : 'BooleanLiteral') &&
          String(item.right.value) === property.literal;
      })) throw new Error('Unsupported ISL expression. Place each getter invariant on its own line.');
  return { domain, version, entity, properties };
}

function bind(property, abi) {
  const rows = abi.filter(item => item?.type === 'function' && item.name === property.field && Array.isArray(item.inputs) && !item.inputs.length);
  const fn = rows[0];
  if (rows.length !== 1 || !['view', 'pure'].includes(fn?.stateMutability) || !Array.isArray(fn.outputs) || fn.outputs.length !== 1) {
    throw new Error('Expected one read-only, single-output ABI binding for ' + property.signature + '.');
  }
  const abiType = fn.outputs[0]?.type;
  if (property.kind === 'bool') {
    if (abiType !== 'bool') throw new Error(property.signature + ' requires a bool ABI output.');
  } else {
    const bits = Number(typeof abiType === 'string' && /^uint([1-9][0-9]{0,2})$/.exec(abiType)?.[1]);
    if (!(bits >= 8 && bits <= 256 && bits % 8 === 0)) throw new Error(property.signature + ' requires a canonical uintN ABI output.');
    if (BigInt(property.literal) >= 2n ** BigInt(bits)) throw new Error('Literal exceeds the range of ' + abiType + ' for ' + property.signature + '.');
  }
  return { ...property, abiType };
}

function emit(target, properties) {
  const foundry = target === 'foundry';
  const contract = foundry ? 'GuardefiFoundry' : 'GuardefiHalmos';
  const prefix = foundry ? 'test' : 'check';
  const lines = [
    '// SPDX-License-Identifier: MIT', 'pragma solidity ^0.8.20;', '',
    '// Extend this harness in an isolated project and bind the target to a concrete fixture.',
    'abstract contract ' + contract + ' {',
    '    function _guardefiTarget() internal view virtual returns (address);', '',
    '    function _guardefiRead(bytes4 selector) private view returns (uint256 word) {',
    '        (bool ok, bytes memory result) = _guardefiTarget().staticcall(abi.encodeWithSelector(selector));',
    '        assert(ok && result.length == 32);',
    '        assembly { word := mload(add(result, 32)) }', '    }',
  ];
  properties.forEach((p, index) => {
    const bound = p.kind === 'bool' ? '1' : 'type(' + p.abiType + ').max';
    const value = p.kind === 'bool' ? (p.literal === 'true' ? '1' : '0') : p.literal;
    lines.push('', '    // ' + p.id, '    function ' + prefix + '_isl_' + (index + 1) + '() public view {',
      '        uint256 word = _guardefiRead(bytes4(keccak256("' + p.signature + '")));',
      '        assert(word <= ' + bound + ');', '        assert(word ' + p.op + ' ' + value + ');', '    }');
  });
  const source = [...lines, '}', ''].join('\n');
  return { target, file: contract + '.sol', source };
}

function generateISL(source, abi) {
  const ir = parseISL(source);
  if (!Array.isArray(abi) || abi.length > 4096) throw new Error('Supply a contract ABI with at most 4096 entries.');
  const properties = ir.properties.map(property => bind(property, abi));
  return { ...ir, properties, compiler: COMPILER,
    artifacts: ['foundry', 'halmos'].map(target => emit(target, properties)) };
}

module.exports = { COMPILER, parseISL, generateISL };
