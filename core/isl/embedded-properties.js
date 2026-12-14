const { COMPILER } = require('../isl-compiler');

const operators = new Map(Object.entries({ '==':'eq', '!=':'ne', '<':'lt', '<=':'le', '>':'gt', '>=':'ge' }));
const isName = text => typeof text === 'string' && /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(text);

function embeddedProperties(compiled) {
  if (compiled?.compiler !== COMPILER || typeof compiled.sourceSha256 !== 'string' || !/^[0-9a-f]{64}$/.test(compiled.sourceSha256) ||
      !isName(compiled.domain) || !isName(compiled.entity) || !Array.isArray(compiled.properties) ||
      !compiled.properties.length || compiled.properties.length > 64) throw new Error('Supply an ABI-bound ISL compilation.');
  const ids = new Set();
  return compiled.properties.map(p => {
    if (!p || !isName(p.field) || p.signature !== p.field + '()' || !operators.has(p.op) ||
        p.id !== [compiled.domain, compiled.entity, p.field, operators.get(p.op)].join('.') || ids.has(p.id)) {
      throw new Error('Invalid or duplicate getter property.');
    }
    ids.add(p.id);
    const bool = p.kind === 'bool';
    let bits, literal;
    if (bool) {
      if (p.abiType !== 'bool' || !['==', '!='].includes(p.op) || !['true', 'false'].includes(p.literal)) {
        throw new Error('Invalid Boolean getter binding.');
      }
      bits = 1;
      literal = p.literal === 'true' ? '1' : '0';
    } else {
      bits = Number(typeof p.abiType === 'string' && /^uint([1-9][0-9]{0,2})$/.exec(p.abiType)?.[1]);
      if (p.kind !== 'uint' || !bits || bits > 256 || bits % 8 !== 0 || typeof p.literal !== 'string' ||
          !/^(0|[1-9][0-9]{0,15})$/.test(p.literal) || !Number.isSafeInteger(Number(p.literal)) ||
          BigInt(p.literal) >= (1n << BigInt(bits))) throw new Error('Invalid unsigned getter binding.');
      literal = p.literal;
    }
    return { id:p.id, signature:p.signature, op:p.op, bool, bits, literal };
  });
}

module.exports = { embeddedProperties };
