const { createHash } = require('node:crypto');
const { embeddedProperties } = require('./embedded-properties');

// All interpolated values are validated data serialized through JSON.stringify.
function generateTypescript(compiled) {
  const properties = embeddedProperties(compiled);
  const signatures = [...new Set(properties.map(p => p.signature))];
  return `// Generated from Guardefi ISL. Supply raw eth_call return words keyed by getter signature.
// Evidence about caller, chain, address, block and transport belongs to the caller.
export const sourceSha256 = ${JSON.stringify(compiled.sourceSha256)};
export type GetterSignature = ${signatures.map(value => JSON.stringify(value)).join(' | ')};
export type GetterResponses = Readonly<Partial<Record<GetterSignature, unknown>>>;

type Operator = '==' | '!=' | '<' | '<=' | '>' | '>=';
type Property = { id: string; signature: GetterSignature; op: Operator; bool: boolean; bits: number; literal: string };
type ResultBase = { id: string; signature: GetterSignature };
export type GetterResult = ResultBase & (
  | { status: 'satisfied' | 'violated'; value: string; reason: null }
  | { status: 'inconclusive'; value: null; reason: 'missing-response' | 'invalid-abi-word' | 'noncanonical-value' }
);

const properties: ReadonlyArray<Property> = ${JSON.stringify(properties, null, 2)};

function compare(left: bigint, right: bigint, op: Operator): boolean {
  switch (op) {
    case '==': return left === right;
    case '!=': return left !== right;
    case '<': return left < right;
    case '<=': return left <= right;
    case '>': return left > right;
    case '>=': return left >= right;
  }
}

export function verifyGetterResponses(words: GetterResponses | null | undefined): GetterResult[] {
  return properties.map((property): GetterResult => {
    const base = { id: property.id, signature: property.signature };
    const slot = words && typeof words === 'object' ? Object.getOwnPropertyDescriptor(words, property.signature) : undefined;
    if (!slot || !('value' in slot) || slot.value === undefined) {
      return { ...base, status: 'inconclusive', value: null, reason: 'missing-response' };
    }
    const word: unknown = slot.value;
    if (typeof word !== 'string' || word.length !== 66 || !/^0x[0-9a-f]{64}$/i.test(word)) {
      return { ...base, status: 'inconclusive', value: null, reason: 'invalid-abi-word' };
    }
    const value = BigInt(word);
    if (value >= (1n << BigInt(property.bits))) {
      return { ...base, status: 'inconclusive', value: null, reason: 'noncanonical-value' };
    }
    const text = property.bool ? (value === 1n ? 'true' : 'false') : value.toString();
    return { ...base, status: compare(value, BigInt(property.literal), property.op) ? 'satisfied' : 'violated', value: text, reason: null };
  });
}
`;
}

function compileTypescript(compiled) {
  const source = generateTypescript(compiled);
  return { target:'typescript', file:'GuardefiGetters.ts', source, sha256:createHash('sha256').update(source).digest('hex') };
}

module.exports = { compileTypescript, generateTypescript };
