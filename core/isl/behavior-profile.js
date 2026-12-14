const { parse } = require('./vendor/isl-parser.cjs');

const COMPILER = 'guardefi.isl-evm-behaviors.v2';
const namePattern = '[A-Za-z_][A-Za-z0-9_]{0,63}';
const identifier = new RegExp(`^${namePattern}$`);
const domainPattern = new RegExp(`^\\s*domain\\s+${namePattern}\\s*\\{\\s*version\\s*:\\s*"(?:0|[1-9][0-9]{0,8})(?:\\.(?:0|[1-9][0-9]{0,8})){2}"([\\s\\S]*)\\}\\s*$`);
const inputType = { Address: 'address', Boolean: 'bool', Int: 'uint' };
const comparisons = ['==', '!=', '<', '<=', '>', '>='];

function parseBehaviors(source) {
  if (typeof source !== 'string' || !source.length || Buffer.byteLength(source) > 24 * 1024) {
    throw new Error('Choose an ISL source file of 1–24576 bytes.');
  }
  const clean = source.replace(/\/\/[^\r\n]*/g, '');
  const body = domainPattern.exec(clean)?.[1].trim();
  if (!body) throw new Error('Expected one explicitly versioned ISL domain with behavior declarations.');
  // The upstream parser normalizes some clauses and overwrites duplicates. Check
  // the declaration shape before trusting its AST to represent every obligation.
  const declaration = new RegExp(`behavior\\s+(${namePattern})\\s*\\{\\s*input\\s*\\{([^{}]*)\\}\\s*pre\\s*\\{([^{}]*)\\}\\s*post\\s+success\\s*\\{([^{}]*)\\}\\s*(?:invariants\\s*\\{([^{}]*)\\}\\s*)?\\}\\s*`, 'gy');
  const fields = new RegExp(`^(?:\\s*${namePattern}\\s*:\\s*(?:Address|Boolean|Int)){0,4}\\s*$`);
  const shapes = [];
  while (declaration.lastIndex < body.length) {
    const block = declaration.exec(body);
    if (!block || !fields.test(block[2]) || shapes.length === 8) {
      throw new Error('Use up to eight distinct behaviors with input, pre, post success and optional invariants blocks in order.');
    }
    const counts = block.slice(3).map((section) => {
      if (section === undefined) return 0;
      const lines = section.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
      if (!lines.length || lines.length > 8 || lines.some(line => line.length > 240 ||
        !/^-\s+[A-Za-z0-9_(),<>=!+\- \t]+$/.test(line) || (line.match(/\(/g) || []).length > 10)) {
        throw new Error('Write one to eight supported predicates on separate bulleted lines per pre, post or invariants block.');
      }
      return lines.length;
    });
    shapes.push({ name: block[1], counts });
  }
  if (!shapes.length || new Set(shapes.map(shape => shape.name)).size !== shapes.length) {
    throw new Error('Declare at least one behavior and give each a unique name.');
  }
  const parsed = parse(clean, 'behavior.isl');
  if (!parsed.success) throw new Error('ISL parser rejected the source: ' + (parsed.errors[0]?.message || 'invalid domain'));
  const { domain } = parsed;
  if (domain.behaviors.length !== shapes.length || !domain.behaviors.every((behavior, index) =>
    behavior.name.name === shapes[index].name && behavior.preconditions.length === shapes[index].counts[0] &&
    behavior.postconditions.length === 1 && behavior.postconditions[0].condition === 'success' &&
    behavior.postconditions[0].predicates.length === shapes[index].counts[1] &&
    behavior.invariants.length === shapes[index].counts[2])) {
    throw new Error('ISL parser did not preserve every behavior predicate.');
  }
  return domain;
}

function scalarKind(type) {
  if (type === 'address' || type === 'bool') return type;
  const width = Number(typeof type === 'string' && /^uint([1-9][0-9]{0,2})$/.exec(type)?.[1]);
  if (width >= 8 && width <= 256 && width % 8 === 0) return 'uint';
  return null;
}

function bindBehavior(domain, behavior, abi) {
  const name = behavior.name.name;
  const candidates = abi.filter(row => row?.type === 'function' && row.name === name);
  const [fn] = candidates;
  const fields = behavior.input.fields;
  if (candidates.length !== 1 || fn.stateMutability !== 'nonpayable' || !Array.isArray(fn.inputs) ||
      !Array.isArray(fn.outputs) || fn.outputs.length > 1 || (fn.outputs.length === 1 && fn.outputs[0]?.type !== 'bool') ||
      fn.inputs.length !== fields.length) {
    throw new Error(`${name} needs one unambiguous nonpayable ABI function returning nothing or bool.`);
  }
  const inputs = new Map([['caller', { kind: 'input', type: 'address', index: 0 }]]);
  const args = fields.map((field, index) => {
    const key = field.name.name;
    const declared = field.type.kind === 'ReferenceType' && field.type.name.parts.length === 1
      ? field.type.name.parts[0].name : field.type.name;
    const type = fn.inputs[index]?.type;
    if (inputs.has(key) || !Object.hasOwn(inputType, declared) || scalarKind(type) !== inputType[declared]) {
      throw new Error(`${name} input ${key} needs a unique name and a matching scalar ABI type.`);
    }
    inputs.set(key, { kind: 'input', type, index: index + 1 });
    return { name: key, type };
  });
  const snapshots = [];
  const arithmetic = new Set();

  function getter(node) {
    if (node.kind !== 'CallExpr' || node.callee.kind !== 'Identifier' || !identifier.test(node.callee.name) || node.arguments.length > 4) {
      throw new Error(`${name} expects a scalar getter call.`);
    }
    const params = node.arguments.map((arg) => {
      if (arg.kind !== 'Identifier' || !inputs.has(arg.name)) throw new Error(`${name} getter arguments must be caller or declared inputs.`);
      return inputs.get(arg.name);
    });
    const argTypes = params.map(param => param.type);
    const signature = `${node.callee.name}(${argTypes.join(',')})`;
    const rows = abi.filter(row => row?.type === 'function' && row.name === node.callee.name &&
      Array.isArray(row.inputs) && row.inputs.length === params.length && row.inputs.every((item, i) => item?.type === argTypes[i]));
    const [row] = rows;
    const type = row?.outputs?.[0]?.type;
    if (rows.length !== 1 || !['view', 'pure'].includes(row.stateMutability) || !Array.isArray(row.outputs) ||
      row.outputs.length !== 1 || !scalarKind(type)) {
      throw new Error(`${name} needs one read-only single-scalar ABI getter for ${signature}.`);
    }
    return { kind: 'getter', type, signature, params };
  }

  // What an operand may use: live state, pre-call snapshots, one addition or subtraction.
  function value(node, allow) {
    if (node.kind === 'Identifier' && inputs.has(node.name)) return inputs.get(node.name);
    if (node.kind === 'CallExpr' && allow.state) return getter(node);
    if (node.kind === 'BooleanLiteral') return { kind: 'literal', type: 'bool', word: node.value ? '1' : '0' };
    if (node.kind === 'NumberLiteral' && Number.isSafeInteger(node.value) && node.value >= 0) {
      return { kind: 'literal', type: 'uint256', word: String(node.value) };
    }
    if (allow.old && node.kind === 'OldExpr') {
      const read = getter(node.expression);
      const index = snapshots.length;
      snapshots.push(read);
      return { kind: 'snapshot', type: read.type, index };
    }
    if (allow.arithmetic && node.kind === 'BinaryExpr' && ['+', '-'].includes(node.operator)) {
      const left = value(node.left, { ...allow, arithmetic: false });
      const right = value(node.right, { ...allow, arithmetic: false });
      if (scalarKind(left.type) === 'uint' && scalarKind(right.type) === 'uint') {
        const op = node.operator === '+' ? 'add' : 'sub';
        if (allow.old) arithmetic.add(op);
        return { kind: op, type: 'uint256', left, right };
      }
    }
    throw new Error(`${name} has an unsupported behavior operand.`);
  }

  function predicate(node, allow) {
    if (allow.implies && node.kind === 'BinaryExpr' && node.operator === 'implies') {
      const when = predicate(node.left, {});
      return { ...predicate(node.right, { ...allow, implies: false }), when };
    }
    if (node.kind !== 'BinaryExpr' || !comparisons.includes(node.operator)) throw new Error(`${name} predicates must be scalar comparisons.`);
    let left = value(node.left, allow);
    let right = value(node.right, allow);
    const zero = (literal, other) => literal.kind === 'literal' && literal.type === 'uint256' && literal.word === '0' && other.type === 'address'
      ? { ...literal, type: 'address' } : literal;
    [left, right] = [zero(left, right), zero(right, left)];
    const kind = scalarKind(left.type);
    if (kind !== scalarKind(right.type) || (kind !== 'uint' && !['==', '!='].includes(node.operator))) {
      throw new Error(`${name} predicate operands and comparison operator must agree in type.`);
    }
    return { left, op: node.operator, right };
  }

  const readsLive = (item) => item.kind === 'getter' || ['left', 'right'].some(side => item[side] && readsLive(item[side]));
  const pre = behavior.preconditions.map(node => predicate(node, { state: true }));
  const post = behavior.postconditions[0].predicates.map(node => predicate(node, { state: true, old: true, arithmetic: true, implies: true }));
  const assumptions = behavior.invariants.map(node => predicate(node, { state: true, arithmetic: true, implies: true }));
  // A post equality that fixes one getter is the only thing that lets storage change.
  const grants = post.filter(({ left, op, right }) => op === '==' && left.kind === 'getter' && !readsLive(right))
    .map(({ left, when }) => ({ getter: left, when: when || null }));
  return { id: `${domain}.${name}`, name, signature: `${name}(${args.map(arg => arg.type).join(',')})`,
    inputs: args, returns: fn.outputs.length ? 'bool' : 'void', pre, post, assumptions, grants, snapshots, arithmetic: [...arithmetic] };
}

function generateBehaviors(source, abi) {
  const domain = parseBehaviors(source);
  if (!Array.isArray(abi) || abi.length > 4096) throw new Error('Supply a contract ABI with at most 4096 entries.');
  const { name } = domain.name;
  return domain.behaviors.map(behavior => bindBehavior(name, behavior, abi));
}

module.exports = { COMPILER, parseBehaviors, generateBehaviors };
