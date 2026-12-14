// Canonical ABI head/tail encoding for finite, independently chosen lengths.
const ABI_BOUNDS = Object.freeze({
  arrayLengths: Object.freeze([0, 1]),
  byteLengths: Object.freeze([0, 1, 32]),
  maxDepth: 12,
  maxWords: 48,
  maxSymbolicWords: 12,
  maxVariants: 128,
});

function canonicalType(input) {
  if (!input.type.startsWith('tuple')) return input.type;
  return `(${input.components.map(canonicalType).join(',')})${input.type.slice(5)}`;
}

const signature = (entry) => `${entry.name}(${entry.inputs.map(canonicalType).join(',')})`;
const scalar = /^(address|bool|function|u?int(?:[0-9]+)?|bytes[0-9]+)$/;
const limit = Symbol('ABI shape limit');

function tuple(fields) {
  const headWords = fields.reduce((total, field) => total + (field.dynamic ? 1 : field.words.length), 0);
  const head = [];
  const tail = [];
  for (const field of fields) {
    if (field.dynamic) {
      head.push((headWords + tail.length) * 32);
      tail.push(...field.words);
    } else {
      head.push(...field.words);
    }
    if (head.length + tail.length > ABI_BOUNDS.maxWords) throw limit;
  }
  return { words: [...head, ...tail], dynamic: fields.some((field) => field.dynamic) };
}

function product(choices) {
  let variants = [[]];
  for (const next of choices) {
    if (variants.length * next.length > ABI_BOUNDS.maxVariants) throw limit;
    variants = variants.flatMap((prefix) => next.map((value) => [...prefix, value]));
  }
  return variants.map(tuple);
}

function plans(input, depth) {
  if (depth > ABI_BOUNDS.maxDepth) throw limit;
  const { type } = input;
  const array = /^(.*)\[([0-9]*)\]$/.exec(type);
  if (array) {
    const dynamic = array[2] === '';
    const lengths = dynamic ? ABI_BOUNDS.arrayLengths : [Number(array[2])];
    if (lengths.some((n) => n > ABI_BOUNDS.maxWords || (!dynamic && n === 0))) throw limit;
    const element = plans({ ...input, type: array[1] }, depth + 1);
    const variants = lengths.flatMap((n) => product(Array(n).fill(element)).map((encoding) => ({
      dynamic: dynamic || encoding.dynamic,
      words: dynamic ? [n, ...encoding.words] : encoding.words,
    })));
    if (variants.length > ABI_BOUNDS.maxVariants) throw limit;
    return variants;
  }
  if (type === 'tuple') {
    if (!Array.isArray(input.components)) throw limit;
    return product(input.components.map((component) => plans(component, depth + 1)));
  }
  if (type === 'bytes' || type === 'string') {
    return ABI_BOUNDS.byteLengths.map((length) => ({
      dynamic: true,
      words: length ? [length, { bytes: length }] : [0],
    }));
  }
  if (!scalar.test(type)) throw limit;
  return [{ words: [{ address: type === 'address' }] }];
}

function callPlans(inputs) {
  try {
    if (inputs.length > ABI_BOUNDS.maxWords) throw limit;
    return product(inputs.map((input) => plans(input, 0))).map(({ words }, variant) => {
      if (words.length > ABI_BOUNDS.maxWords) throw limit;
      let symbols = 0;
      const addr = [];
      const partial = {};
      const encoded = words.map((word) => {
        if (typeof word === 'number') return word;
        if (word.address) addr.push(symbols);
        if (word.bytes && word.bytes < 32) partial[symbols] = word.bytes;
        symbols++;
        return 'sym';
      });
      if (symbols > ABI_BOUNDS.maxSymbolicWords) throw limit;
      return { words: encoded, addr, partial, variant };
    });
  } catch (error) {
    if (error !== limit) throw error;
    return null;
  }
}

module.exports = { ABI_BOUNDS, callPlans, signature, canonicalType };
