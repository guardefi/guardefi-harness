const HASH = /^0x[0-9a-f]{64}$/i;
const compare = {
  '==': (a, b) => a === b, '!=': (a, b) => a !== b, '<': (a, b) => a < b,
  '<=': (a, b) => a <= b, '>': (a, b) => a > b, '>=': (a, b) => a >= b,
};

function decodeGetter(abiType, word) {
  if (typeof word !== 'string' || !HASH.test(word)) throw new Error('Expected exactly one ABI word.');
  const value = BigInt(word);
  if (abiType === 'bool' && value <= 1n) return value === 1n ? 'true' : 'false';
  const bits = /^uint([0-9]+)$/.exec(abiType)?.[1];
  if (bits && Number(bits) <= 256 && Number(bits) >= 8 && Number(bits) % 8 === 0 && value < 2n ** BigInt(bits)) return value.toString();
  throw new Error('Getter returned a noncanonical ABI value.');
}

function evaluateGetter({ id, signature, abiType, op, literal }, word) {
  let value;
  try { value = decodeGetter(abiType, word); }
  catch { return { id, signature, value: null, status: 'inconclusive' }; }
  const left = abiType === 'bool' ? value : BigInt(value);
  const right = abiType === 'bool' ? literal : BigInt(literal);
  if (!Object.hasOwn(compare, op)) throw new Error('Unsupported comparison.');
  return { id, signature, value, status: compare[op](left, right) ? 'satisfied' : 'violated' };
}

module.exports = { decodeGetter, evaluateGetter };
