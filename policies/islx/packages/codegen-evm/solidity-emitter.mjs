// Deterministic ISLX -> Solidity ^0.8.24 Smart-Contract Compiler (Frontier 4A — GuardeFi)
// Zero external dependencies. Computes exact Ethereum Keccak-256 ERC-7201 storage base slots,
// deterministic struct & sequential storage layout tables, custom errors, nonReentrant lock,
// msg.sender role/owner authority guards, behavior/effect events, post-execution runtime invariant
// verification, and standard Ethereum JSON ABI.

import { createHash } from 'node:crypto';
import { canonicalJson } from '../core/index.mjs';

// ==================== Pure-JS Ethereum Keccak-256 (padding 0x01) ====================

const MASK64 = (1n << 64n) - 1n;

const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];

const KECCAK_ROTC = [
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PILN = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

function rotl64(x, n) {
  const s = BigInt(n);
  return ((x << s) | (x >> (64n - s))) & MASK64;
}

function keccakF1600(st) {
  const bc = new Array(5);
  for (let round = 0; round < 24; round++) {
    for (let i = 0; i < 5; i++) {
      bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    }
    for (let i = 0; i < 5; i++) {
      const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
      for (let j = 0; j < 25; j += 5) {
        st[j + i] = (st[j + i] ^ t) & MASK64;
      }
    }
    let t = st[1];
    for (let i = 0; i < 24; i++) {
      const j = KECCAK_PILN[i];
      bc[0] = st[j];
      st[j] = rotl64(t, KECCAK_ROTC[i]);
      t = bc[0];
    }
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i++) bc[i] = st[j + i];
      for (let i = 0; i < 5; i++) {
        st[j + i] = (bc[i] ^ ((~bc[(i + 1) % 5] & MASK64) & bc[(i + 2) % 5])) & MASK64;
      }
    }
    st[0] = (st[0] ^ KECCAK_RC[round]) & MASK64;
  }
}

export function keccak256Hex(input) {
  const bytes =
    typeof input === 'string'
      ? new TextEncoder().encode(input)
      : input instanceof Uint8Array
        ? input
        : new Uint8Array(input);

  const rate = 136; // 1088 bits for Keccak-256
  const st = new Array(25).fill(0n);

  const paddedLen = Math.ceil((bytes.length + 1) / rate) * rate;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x01;
  padded[paddedLen - 1] |= 0x80;

  for (let offset = 0; offset < paddedLen; offset += rate) {
    for (let lane = 0; lane < rate / 8; lane++) {
      let v = 0n;
      const base = offset + lane * 8;
      for (let b = 0; b < 8; b++) {
        v |= BigInt(padded[base + b]) << BigInt(b * 8);
      }
      st[lane] = (st[lane] ^ v) & MASK64;
    }
    keccakF1600(st);
  }

  let hex = '0x';
  for (let lane = 0; lane < 4; lane++) {
    let v = st[lane];
    for (let b = 0; b < 8; b++) {
      hex += Number((v >> BigInt(b * 8)) & 0xffn)
        .toString(16)
        .padStart(2, '0');
    }
  }
  return hex;
}

/**
 * Exact ERC-7201 namespaced storage slot formula:
 * keccak256(abi.encode(uint256(keccak256(bytes(namespace))) - 1)) & ~bytes32(uint256(0xff))
 */
export function computeErc7201Slot(namespace) {
  const nsHashHex = keccak256Hex(String(namespace));
  const nsBig = BigInt(nsHashHex);
  const minusOne = (nsBig - 1n) & ((1n << 256n) - 1n);
  const encoded = new Uint8Array(32);
  let tmp = minusOne;
  for (let i = 31; i >= 0; i--) {
    encoded[i] = Number(tmp & 0xffn);
    tmp >>= 8n;
  }
  const slotBig = BigInt(keccak256Hex(encoded)) & ~0xffn;
  return '0x' + slotBig.toString(16).padStart(64, '0');
}

// ==================== Identifier & Type Mapping Helpers ====================

const SOLIDITY_RESERVED = new Set([
  'abstract', 'after', 'alias', 'anonymous', 'apply', 'as', 'assembly', 'auto',
  'bool', 'break', 'bytes', 'calldata', 'case', 'catch', 'constant', 'constructor',
  'continue', 'contract', 'copyof', 'days', 'default', 'define', 'delete', 'do',
  'else', 'emit', 'enum', 'error', 'ether', 'event', 'external', 'fallback',
  'false', 'final', 'fixed', 'for', 'from', 'function', 'gwei', 'hex', 'hours',
  'if', 'immutable', 'implements', 'import', 'in', 'indexed', 'inline', 'int',
  'interface', 'internal', 'is', 'let', 'library', 'macro', 'mapping', 'match',
  'memory', 'minutes', 'modifier', 'mutable', 'new', 'null', 'of', 'override',
  'partial', 'payable', 'pragma', 'private', 'promise', 'public', 'pure',
  'receive', 'reference', 'relocatable', 'return', 'returns', 'revert', 'sealed',
  'seconds', 'sizeof', 'static', 'storage', 'string', 'struct', 'super', 'supports',
  'switch', 'this', 'throw', 'true', 'try', 'type', 'typedef', 'typeof', 'ufixed',
  'uint', 'unchecked', 'unicode', 'using', 'var', 'view', 'virtual', 'weeks',
  'wei', 'while', 'years',
]);

function sanitizeIdent(raw, fallback = 'item') {
  let clean = String(raw || fallback).replace(/[^A-Za-z0-9_]/g, '_');
  if (!clean || /^[0-9]/.test(clean)) clean = `_${clean || fallback}`;
  if (SOLIDITY_RESERVED.has(clean)) clean = `${clean}_`;
  return clean;
}

function toPascalCase(raw, fallback = 'Item') {
  const parts = String(raw || fallback)
    .replace(/[^A-Za-z0-9]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (parts.length === 0) return fallback;
  const joined = parts.map((p) => p[0].toUpperCase() + p.slice(1)).join('');
  return sanitizeIdent(joined, fallback);
}

function toCamelCase(raw, fallback = 'item') {
  const pascal = toPascalCase(raw, fallback);
  const camel = pascal[0].toLowerCase() + pascal.slice(1);
  return sanitizeIdent(camel, fallback);
}

function toUpperSnake(raw, fallback = 'ROLE') {
  const snake = String(raw || fallback)
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toUpperCase();
  return sanitizeIdent(snake || fallback, fallback);
}

function escapeSolString(str) {
  return JSON.stringify(String(str ?? ''));
}

export function mapIslxTypeToSolidity(islxType) {
  const raw = String(islxType || 'String').trim();
  const base = raw.replace(/\?$/, '').trim();
  const lower = base.toLowerCase();

  if (lower === 'address' || lower === 'evmaddress' || lower === 'ethaddress') {
    return { solidityType: 'address', abiType: 'address', sizeBytes: 20, isDynamic: false, isValueType: true };
  }
  if (lower === 'bool' || lower === 'boolean') {
    return { solidityType: 'bool', abiType: 'bool', sizeBytes: 1, isDynamic: false, isValueType: true };
  }
  if (lower === 'uint8') {
    return { solidityType: 'uint8', abiType: 'uint8', sizeBytes: 1, isDynamic: false, isValueType: true };
  }
  if (lower === 'uint32') {
    return { solidityType: 'uint32', abiType: 'uint32', sizeBytes: 4, isDynamic: false, isValueType: true };
  }
  if (lower === 'uint64') {
    return { solidityType: 'uint64', abiType: 'uint64', sizeBytes: 8, isDynamic: false, isValueType: true };
  }
  if (lower === 'uint128') {
    return { solidityType: 'uint128', abiType: 'uint128', sizeBytes: 16, isDynamic: false, isValueType: true };
  }
  if (lower === 'uint' || lower === 'uint256' || lower === 'u256') {
    return { solidityType: 'uint256', abiType: 'uint256', sizeBytes: 32, isDynamic: false, isValueType: true };
  }
  if (
    lower === 'int' ||
    lower === 'integer' ||
    lower === 'int256' ||
    lower === 'i64' ||
    lower === 'int64' ||
    lower === 'decimal' ||
    lower === 'timestamp'
  ) {
    return { solidityType: 'int256', abiType: 'int256', sizeBytes: 32, isDynamic: false, isValueType: true };
  }
  if (lower === 'bytes32' || lower === 'hash' || lower === 'uuid') {
    return { solidityType: 'bytes32', abiType: 'bytes32', sizeBytes: 32, isDynamic: false, isValueType: true };
  }
  if (lower === 'bytes') {
    return { solidityType: 'bytes', abiType: 'bytes', sizeBytes: 32, isDynamic: true, isValueType: false };
  }
  if (lower === 'string' || lower === 'text') {
    return { solidityType: 'string', abiType: 'string', sizeBytes: 32, isDynamic: true, isValueType: false };
  }
  return { solidityType: 'bytes32', abiType: 'bytes32', sizeBytes: 32, isDynamic: false, isValueType: true };
}

function paramLocation(solType) {
  return solType === 'string' || solType === 'bytes' ? `${solType} calldata` : solType;
}

function memoryLocation(solType) {
  return solType === 'string' || solType === 'bytes' ? `${solType} memory` : solType;
}

// ==================== Deterministic Sequential + ERC-7201 Storage Layout ====================

export function computeStorageLayout(canonicalGraph, contractNameOverride = null) {
  const semantic = canonicalGraph?.semantic || {};
  const contractName = toPascalCase(contractNameOverride || semantic.domain || 'IslxContract', 'IslxContract');
  const erc7201Namespace = `islx.storage.${contractName}`;
  const erc7201BaseSlot = computeErc7201Slot(erc7201Namespace);

  const storageLayout = [];

  // 1. Root MainStorage sequential slots (ERC-7201 anchored)
  const rootFields = [
    { field: '_reentrancyLock', solidityType: 'uint256', islxType: 'UInt256', sizeBytes: 32 },
    { field: 'owner', solidityType: 'address', islxType: 'Address', sizeBytes: 20 },
    { field: 'totalConservedSupply', solidityType: 'int256', islxType: 'Int', sizeBytes: 32 },
    { field: 'roles', solidityType: 'mapping(bytes32 => mapping(address => bool))', islxType: 'Map<Bytes32, Map<Address, Boolean>>', sizeBytes: 32 },
    { field: 'principalAddresses', solidityType: 'mapping(bytes32 => address)', islxType: 'Map<Bytes32, Address>', sizeBytes: 32 },
  ];

  let rootSlot = 0;
  let rootFieldIdx = 0;
  for (const rf of rootFields) {
    storageLayout.push({
      scope: 'root',
      slot: rootSlot,
      offset: 0,
      sizeBytes: rf.sizeBytes,
      entity: null,
      field: rf.field,
      fieldIndex: rootFieldIdx,
      name: rf.field,
      solidityType: rf.solidityType,
      islxType: rf.islxType,
      erc7201Namespace,
      erc7201BaseSlot,
    });
    rootSlot += 1;
    rootFieldIdx += 1;
  }

  // Per-entity root mapping slots + per-entity struct field slots in exact declaration order
  const entities = Array.isArray(semantic.entities) ? semantic.entities : [];
  for (const entity of entities) {
    const entityName = toPascalCase(entity.name, 'Entity');
    const entityCamel = toCamelCase(entity.name, 'entity');
    const mappingField = `${entityCamel}ByKey`;
    const keysField = `${entityCamel}Keys`;
    const existsField = `${entityCamel}Exists`;

    const entityRootEntries = [
      { field: mappingField, solidityType: `mapping(bytes32 => ${entityName})`, islxType: `Map<Bytes32, ${entity.name}>` },
      { field: keysField, solidityType: 'bytes32[]', islxType: 'List<Bytes32>' },
      { field: existsField, solidityType: 'mapping(bytes32 => bool)', islxType: 'Map<Bytes32, Boolean>' },
    ];

    for (const re of entityRootEntries) {
      storageLayout.push({
        scope: 'root',
        slot: rootSlot,
        offset: 0,
        sizeBytes: 32,
        entity: entity.name,
        field: re.field,
        fieldIndex: rootFieldIdx,
        name: `MainStorage.${re.field}`,
        solidityType: re.solidityType,
        islxType: re.islxType,
        erc7201Namespace,
        erc7201BaseSlot,
      });
      rootSlot += 1;
      rootFieldIdx += 1;
    }

    // Struct-internal EVM sequential/packed slots for each entity field
    let structSlot = 0;
    let structOffset = 0;
    const fields = Array.isArray(entity.fields) ? entity.fields : [];
    fields.forEach((f, idx) => {
      const mapped = mapIslxTypeToSolidity(f.type);
      // Standard EVM struct packing: pack value types < 32 bytes into current slot if they fit;
      // dynamic types and 32-byte types always start at offset 0 of a fresh slot.
      if (mapped.sizeBytes === 32 || mapped.isDynamic) {
        if (structOffset > 0) {
          structSlot += 1;
          structOffset = 0;
        }
        storageLayout.push({
          scope: 'entity-struct',
          slot: structSlot,
          offset: 0,
          sizeBytes: mapped.sizeBytes,
          entity: entity.name,
          field: f.name,
          fieldIndex: idx,
          name: `${entity.name}.${f.name}`,
          solidityType: mapped.solidityType,
          islxType: f.type,
          erc7201Namespace,
          erc7201BaseSlot,
        });
        structSlot += 1;
        structOffset = 0;
      } else {
        if (structOffset + mapped.sizeBytes > 32) {
          structSlot += 1;
          structOffset = 0;
        }
        storageLayout.push({
          scope: 'entity-struct',
          slot: structSlot,
          offset: structOffset,
          sizeBytes: mapped.sizeBytes,
          entity: entity.name,
          field: f.name,
          fieldIndex: idx,
          name: `${entity.name}.${f.name}`,
          solidityType: mapped.solidityType,
          islxType: f.type,
          erc7201Namespace,
          erc7201BaseSlot,
        });
        structOffset += mapped.sizeBytes;
        if (structOffset === 32) {
          structSlot += 1;
          structOffset = 0;
        }
      }
    });
  }

  return {
    contractName,
    erc7201Namespace,
    erc7201BaseSlot,
    storageLayout,
  };
}

// ==================== AST -> Solidity Expression Lowerer ====================

function inferEntityLookup(canonicalGraph) {
  const byName = new Map();
  for (const ent of canonicalGraph?.semantic?.entities || []) {
    const fieldsByName = new Map();
    for (const f of ent.fields || []) {
      fieldsByName.set(f.name, {
        ...f,
        sol: mapIslxTypeToSolidity(f.type),
        solName: sanitizeIdent(f.name, 'field'),
      });
    }
    byName.set(ent.name, {
      ...ent,
      solName: toPascalCase(ent.name, 'Entity'),
      camelName: toCamelCase(ent.name, 'entity'),
      fieldsByName,
    });
  }
  return byName;
}

function keyExprForTypedVar(varExpr, solType) {
  if (solType === 'address') return `keccak256(abi.encodePacked(${varExpr}))`;
  if (solType === 'string') return `keccak256(bytes(${varExpr}))`;
  if (solType === 'bytes') return `keccak256(${varExpr})`;
  if (solType === 'bytes32') return varExpr;
  return `keccak256(abi.encode(${varExpr}))`;
}

function compareTypedSol(left, right, op) {
  const lType = left.type;
  const rType = right.type;
  const eqOp = op === '!=' ? '!=' : '==';

  if (lType === 'null' || rType === 'null') {
    const target = lType === 'null' ? right : left;
    if (target.type === 'string' || target.type === 'bytes') {
      return { code: `(bytes(${target.code}).length ${eqOp} 0)`, type: 'bool' };
    }
    if (target.type === 'address') {
      return { code: `(${target.code} ${eqOp} address(0))`, type: 'bool' };
    }
    if (target.type === 'bytes32') {
      return { code: `(${target.code} ${eqOp} bytes32(0))`, type: 'bool' };
    }
    return { code: `(${target.code} ${eqOp} 0)`, type: 'bool' };
  }

  if (lType === 'string' && rType === 'string') {
    return {
      code: `(keccak256(bytes(${left.code})) ${eqOp} keccak256(bytes(${right.code})))`,
      type: 'bool',
    };
  }
  if (lType === 'bytes' && rType === 'bytes') {
    return {
      code: `(keccak256(${left.code}) ${eqOp} keccak256(${right.code}))`,
      type: 'bool',
    };
  }
  if (lType !== rType && (lType === 'string' || rType === 'string')) {
    const lk = keyExprForTypedVar(left.code, lType);
    const rk = keyExprForTypedVar(right.code, rType);
    return { code: `(${lk} ${eqOp} ${rk})`, type: 'bool' };
  }
  if ((lType === 'int256' && rType === 'uint256') || (lType === 'uint256' && rType === 'int256')) {
    const lc = lType === 'uint256' ? `int256(${left.code})` : left.code;
    const rc = rType === 'uint256' ? `int256(${right.code})` : right.code;
    return { code: `(${lc} ${op} ${rc})`, type: 'bool' };
  }
  return { code: `(${left.code} ${op} ${right.code})`, type: 'bool' };
}

function lowerExprToSol(node, ctx) {
  if (!node || typeof node !== 'object') return null;

  switch (node.kind) {
    case 'NumberLiteral': {
      const n = Number(node.value);
      if (!Number.isFinite(n)) return null;
      return { code: String(Math.trunc(n)), type: 'int256' };
    }
    case 'StringLiteral':
      return { code: escapeSolString(node.value), type: 'string' };
    case 'BooleanLiteral':
      return { code: node.value ? 'true' : 'false', type: 'bool' };
    case 'NullLiteral':
      return { code: 'null', type: 'null' };

    case 'Identifier': {
      const name = node.name;
      if (name === 'true' || name === 'false') return { code: name, type: 'bool' };
      if (name === 'null') return { code: 'null', type: 'null' };
      if (ctx.locals.has(name)) return ctx.locals.get(name);
      if (ctx.currentEntity && ctx.currentEntity.fieldsByName.has(name)) {
        const f = ctx.currentEntity.fieldsByName.get(name);
        return { code: `${ctx.currentEntityVar}.${f.solName}`, type: f.sol.solidityType };
      }
      return null;
    }

    case 'MemberExpr': {
      const prop = typeof node.property === 'string' ? node.property : node.property?.name;
      if (!prop) return null;

      // input.<field>
      if (node.object?.kind === 'Identifier' && node.object.name === 'input') {
        if (ctx.inputs.has(prop)) {
          return ctx.inputs.get(prop);
        }
        return null;
      }

      // Quantifier bound variable: e.g. a.available
      if (node.object?.kind === 'Identifier' && ctx.quantBindings.has(node.object.name)) {
        const bound = ctx.quantBindings.get(node.object.name);
        const f = bound.entityInfo.fieldsByName.get(prop);
        if (!f) return null;
        return { code: `${bound.varName}.${f.solName}`, type: f.sol.solidityType };
      }

      // Named storage record reference: e.g. sender.available, account.owner, reviewedRecipient.available
      if (node.object?.kind === 'Identifier' && ctx.recordRefs.has(node.object.name)) {
        const ref = ctx.recordRefs.get(node.object.name);
        const f = ref.entityInfo.fieldsByName.get(prop);
        if (!f) return null;
        return { code: `${ref.varName}.${f.solName}`, type: f.sol.solidityType };
      }

      return null;
    }

    case 'UnaryExpr': {
      const inner = lowerExprToSol(node.operand, ctx);
      if (!inner) return null;
      if (node.operator === 'not' || node.operator === '!') {
        return { code: `(!(${inner.code}))`, type: 'bool' };
      }
      if (node.operator === '-') {
        return { code: `(-(${inner.code}))`, type: 'int256' };
      }
      return inner;
    }

    case 'LogicalExpr':
    case 'BinaryExpr': {
      const op = node.operator;
      const left = lowerExprToSol(node.left, ctx);
      const right = lowerExprToSol(node.right, ctx);
      if (!left || !right) return null;

      if (op === 'implies' || op === '=>') {
        return { code: `(!(${left.code}) || (${right.code}))`, type: 'bool' };
      }
      if (op === 'and' || op === '&&') {
        return { code: `((${left.code}) && (${right.code}))`, type: 'bool' };
      }
      if (op === 'or' || op === '||') {
        return { code: `((${left.code}) || (${right.code}))`, type: 'bool' };
      }
      if (op === '==' || op === '!=') {
        return compareTypedSol(left, right, op);
      }
      if (['>', '>=', '<', '<='].includes(op)) {
        const lc = left.type === 'uint256' ? `int256(${left.code})` : left.code;
        const rc = right.type === 'uint256' ? `int256(${right.code})` : right.code;
        return { code: `(${lc} ${op} ${rc})`, type: 'bool' };
      }
      if (['+', '-', '*', '/'].includes(op)) {
        const lc = left.type === 'uint256' ? `int256(${left.code})` : left.code;
        const rc = right.type === 'uint256' ? `int256(${right.code})` : right.code;
        return { code: `(${lc} ${op} ${rc})`, type: 'int256' };
      }
      return null;
    }

    case 'OldExpr': {
      // Handle old(sum(Entity, x => expr)) via pre-captured oldTotalSupply when matching conservation
      if (node.expression?.kind === 'QuantifierExpr' && node.expression.quantifier === 'sum') {
        if (ctx.oldSumVar) {
          return { code: ctx.oldSumVar, type: 'int256' };
        }
      }
      return null;
    }

    case 'QuantifierExpr': {
      const collName = node.collection?.name;
      const entityInfo = ctx.entityMap.get(collName);
      if (!entityInfo) return null;

      const helperId = ctx.registerQuantifierHelper(node, entityInfo, ctx);
      if (!helperId) return null;
      return helperId;
    }

    default:
      return null;
  }
}

// ==================== Main Solidity Contract Emitter ====================

export function emitSolidityContract(canonicalGraph, { contractName = null } = {}) {
  if (!canonicalGraph || typeof canonicalGraph !== 'object' || !canonicalGraph.semantic || !canonicalGraph.normative) {
    return {
      ok: false,
      contractName: null,
      soliditySource: null,
      storageLayout: [],
      erc7201Namespace: null,
      erc7201BaseSlot: null,
      abiJson: [],
      invariantChecksCount: 0,
      errors: [{ code: 'INVALID_CANONICAL_GRAPH', message: 'emitSolidityContract requires a compiled ISLX canonicalGraph.' }],
    };
  }

  const layoutInfo = computeStorageLayout(canonicalGraph, contractName);
  const { contractName: finalName, erc7201Namespace, erc7201BaseSlot, storageLayout } = layoutInfo;
  const entityMap = inferEntityLookup(canonicalGraph);
  const entities = Array.isArray(canonicalGraph.semantic.entities) ? canonicalGraph.semantic.entities : [];
  const behaviors = Array.isArray(canonicalGraph.semantic.behaviors) ? canonicalGraph.semantic.behaviors : [];
  const effects = Array.isArray(canonicalGraph.semantic.effects) ? canonicalGraph.semantic.effects : [];
  const allContracts = Array.isArray(canonicalGraph.normative.contracts) ? canonicalGraph.normative.contracts : [];

  // Collect all declared role identifiers from behavior actors & entity permissions
  const roleNames = new Set(['OWNER']);
  for (const beh of behaviors) {
    for (const actor of beh.actors || []) {
      if (actor?.name) roleNames.add(toUpperSnake(actor.name));
    }
  }
  for (const ent of entities) {
    if (ent.permissions && typeof ent.permissions === 'object') {
      for (const principals of Object.values(ent.permissions)) {
        const list = Array.isArray(principals) ? principals : [principals];
        for (const p of list) {
          if (p && typeof p === 'string') {
            roleNames.add(toUpperSnake(p));
          }
        }
      }
    }
  }

  // Detect conservation sum entity (e.g. Account with available + reserved)
  const balanceEntity = entities.find((e) => {
    const fNames = new Set((e.fields || []).map((f) => f.name));
    return fNames.has('available') && fNames.has('reserved');
  }) || null;
  const balanceEntityInfo = balanceEntity ? entityMap.get(balanceEntity.name) : null;

  // Track helper functions emitted for quantifier expressions (all, any, count, sum)
  const quantifierHelpers = [];
  let helperCounter = 0;

  function makeQuantifierRegistrar(extraParams = []) {
    return function registerQuantifierHelper(qNode, entityInfo, parentCtx) {
      const qKind = qNode.quantifier;
      if (!['all', 'any', 'none', 'count', 'sum'].includes(qKind)) return null;

      helperCounter += 1;
      const fnName = `_q_${qKind}_${entityInfo.solName}_${helperCounter}`;
      const varName = sanitizeIdent(
        typeof qNode.variable === 'string' ? qNode.variable : qNode.variable?.name || 'item',
        'item',
      );
      const itemLocal = `_rec`;

      // Collect any input variables referenced in the predicate so we can pass them cleanly
      const referencedInputs = new Map();
      function scanInputs(n) {
        if (!n || typeof n !== 'object') return;
        if (n.kind === 'MemberExpr' && n.object?.kind === 'Identifier' && n.object.name === 'input') {
          const prop = typeof n.property === 'string' ? n.property : n.property?.name;
          if (prop && parentCtx.inputs.has(prop)) {
            referencedInputs.set(prop, parentCtx.inputs.get(prop));
          }
        }
        for (const val of Object.values(n)) {
          if (Array.isArray(val)) val.forEach(scanInputs);
          else if (val && typeof val === 'object') scanInputs(val);
        }
      }
      scanInputs(qNode.predicate);

      const helperInputs = new Map();
      const paramDecls = ['MainStorage storage $'];
      const callArgs = ['$'];
      for (const [prop, info] of referencedInputs.entries()) {
        const pName = `_in_${sanitizeIdent(prop, 'p')}`;
        paramDecls.push(`${memoryLocation(info.type)} ${pName}`);
        callArgs.push(info.code);
        helperInputs.set(prop, { code: pName, type: info.type });
      }
      for (const ep of extraParams) {
        paramDecls.push(ep.decl);
        callArgs.push(ep.arg);
      }

      const subCtx = {
        entityMap,
        inputs: helperInputs,
        locals: new Map(),
        recordRefs: new Map(),
        quantBindings: new Map([[varName, { varName: itemLocal, entityInfo }]]),
        currentEntity: null,
        currentEntityVar: null,
        oldSumVar: null,
        registerQuantifierHelper: () => null,
      };

      const predSol = lowerExprToSol(qNode.predicate, subCtx);
      if (!predSol) return null;

      const keysField = `${entityInfo.camelName}Keys`;
      const mapField = `${entityInfo.camelName}ByKey`;

      let returnType = 'bool';
      const bodyLines = [];
      if (qKind === 'all') {
        returnType = 'bool';
        bodyLines.push(`        uint256 n = $.${keysField}.length;`);
        bodyLines.push(`        for (uint256 i = 0; i < n; i++) {`);
        bodyLines.push(`            ${entityInfo.solName} storage ${itemLocal} = $.${mapField}[$.${keysField}[i]];`);
        bodyLines.push(`            if (!(${predSol.code})) return false;`);
        bodyLines.push(`        }`);
        bodyLines.push(`        return true;`);
      } else if (qKind === 'none') {
        returnType = 'bool';
        bodyLines.push(`        uint256 n = $.${keysField}.length;`);
        bodyLines.push(`        for (uint256 i = 0; i < n; i++) {`);
        bodyLines.push(`            ${entityInfo.solName} storage ${itemLocal} = $.${mapField}[$.${keysField}[i]];`);
        bodyLines.push(`            if (${predSol.code}) return false;`);
        bodyLines.push(`        }`);
        bodyLines.push(`        return true;`);
      } else if (qKind === 'any') {
        returnType = 'bool';
        bodyLines.push(`        uint256 n = $.${keysField}.length;`);
        bodyLines.push(`        for (uint256 i = 0; i < n; i++) {`);
        bodyLines.push(`            ${entityInfo.solName} storage ${itemLocal} = $.${mapField}[$.${keysField}[i]];`);
        bodyLines.push(`            if (${predSol.code}) return true;`);
        bodyLines.push(`        }`);
        bodyLines.push(`        return false;`);
      } else if (qKind === 'count') {
        returnType = 'int256';
        bodyLines.push(`        int256 matched = 0;`);
        bodyLines.push(`        uint256 n = $.${keysField}.length;`);
        bodyLines.push(`        for (uint256 i = 0; i < n; i++) {`);
        bodyLines.push(`            ${entityInfo.solName} storage ${itemLocal} = $.${mapField}[$.${keysField}[i]];`);
        bodyLines.push(`            if (${predSol.code}) matched += 1;`);
        bodyLines.push(`        }`);
        bodyLines.push(`        return matched;`);
      } else if (qKind === 'sum') {
        returnType = 'int256';
        bodyLines.push(`        int256 total = 0;`);
        bodyLines.push(`        uint256 n = $.${keysField}.length;`);
        bodyLines.push(`        for (uint256 i = 0; i < n; i++) {`);
        bodyLines.push(`            ${entityInfo.solName} storage ${itemLocal} = $.${mapField}[$.${keysField}[i]];`);
        bodyLines.push(`            total += (${predSol.code});`);
        bodyLines.push(`        }`);
        bodyLines.push(`        return total;`);
      }

      quantifierHelpers.push(
        [
          `    function ${fnName}(${paramDecls.join(', ')}) internal view returns (${returnType}) {`,
          ...bodyLines,
          `    }`,
        ].join('\n'),
      );

      return { code: `${fnName}(${callArgs.join(', ')})`, type: returnType };
    };
  }

  // ==================== Build ABI + Code Sections ====================

  const abiJson = [
    {
      type: 'constructor',
      inputs: [{ name: 'initialOwner', type: 'address', internalType: 'address' }],
      stateMutability: 'nonpayable',
    },
    {
      type: 'error',
      name: 'UnauthorizedActor',
      inputs: [
        { name: 'caller', type: 'address', internalType: 'address' },
        { name: 'expected', type: 'address', internalType: 'address' },
      ],
    },
    {
      type: 'error',
      name: 'PreconditionFailed',
      inputs: [{ name: 'clauseId', type: 'string', internalType: 'string' }],
    },
    {
      type: 'error',
      name: 'InvariantViolated',
      inputs: [{ name: 'clauseId', type: 'string', internalType: 'string' }],
    },
    {
      type: 'error',
      name: 'ReentrancyGuardLocked',
      inputs: [],
    },
    {
      type: 'event',
      name: 'RoleGranted',
      anonymous: false,
      inputs: [
        { name: 'role', type: 'bytes32', indexed: true, internalType: 'bytes32' },
        { name: 'account', type: 'address', indexed: true, internalType: 'address' },
      ],
    },
    {
      type: 'event',
      name: 'PrincipalBound',
      anonymous: false,
      inputs: [
        { name: 'principalId', type: 'bytes32', indexed: true, internalType: 'bytes32' },
        { name: 'account', type: 'address', indexed: true, internalType: 'address' },
      ],
    },
    {
      type: 'event',
      name: 'InvariantsChecked',
      anonymous: false,
      inputs: [
        { name: 'behavior', type: 'string', indexed: false, internalType: 'string' },
        { name: 'checksExecuted', type: 'uint256', indexed: false, internalType: 'uint256' },
      ],
    },
  ];

  // Events for every declared effect & behavior
  const effectEventDecls = [];
  const effectEventNameByEffect = new Map();
  for (const eff of effects) {
    const evName = `Effect_${toPascalCase(eff, 'Effect')}`;
    effectEventNameByEffect.set(eff, evName);
    effectEventDecls.push(
      `    event ${evName}(address indexed caller, string behavior, bytes32 indexed correlationKey);`,
    );
    abiJson.push({
      type: 'event',
      name: evName,
      anonymous: false,
      inputs: [
        { name: 'caller', type: 'address', indexed: true, internalType: 'address' },
        { name: 'behavior', type: 'string', indexed: false, internalType: 'string' },
        { name: 'correlationKey', type: 'bytes32', indexed: true, internalType: 'bytes32' },
      ],
    });
  }

  const behaviorEventDecls = [];
  for (const beh of behaviors) {
    const evName = `Behavior_${toPascalCase(beh.name, 'Behavior')}`;
    behaviorEventDecls.push(
      `    event ${evName}(address indexed caller, bytes32 indexed recordKey, string status);`,
    );
    abiJson.push({
      type: 'event',
      name: evName,
      anonymous: false,
      inputs: [
        { name: 'caller', type: 'address', indexed: true, internalType: 'address' },
        { name: 'recordKey', type: 'bytes32', indexed: true, internalType: 'bytes32' },
        { name: 'status', type: 'string', indexed: false, internalType: 'string' },
      ],
    });
  }

  // ==================== Global Post-Execution Invariant Enforcer ====================

  let invariantChecksCount = 0;
  const invariantBodyLines = [];
  invariantBodyLines.push('        uint256 checksExecuted = 0;');

  // A. Entity invariants (iterated over all stored records for each entity)
  for (const ent of entities) {
    const eInfo = entityMap.get(ent.name);
    const invs = ent.invariants || [];
    if (invs.length === 0) continue;

    invariantBodyLines.push(`        {`);
    invariantBodyLines.push(`            uint256 len_${eInfo.solName} = $.${eInfo.camelName}Keys.length;`);
    invariantBodyLines.push(`            for (uint256 i = 0; i < len_${eInfo.solName}; i++) {`);
    invariantBodyLines.push(
      `                ${eInfo.solName} storage _ent = $.${eInfo.camelName}ByKey[$.${eInfo.camelName}Keys[i]];`,
    );

    invs.forEach((inv, idx) => {
      const clauseId = `entity.${ent.name}.invariant.${idx + 1}`;
      const exprCtx = {
        entityMap,
        inputs: new Map(),
        locals: new Map(),
        recordRefs: new Map(),
        quantBindings: new Map(),
        currentEntity: eInfo,
        currentEntityVar: '_ent',
        oldSumVar: 'oldTotalSupply',
        registerQuantifierHelper: makeQuantifierRegistrar(),
      };
      const lowered = lowerExprToSol(inv.ast, exprCtx);
      if (lowered && lowered.type === 'bool') {
        invariantChecksCount += 1;
        invariantBodyLines.push(`                if (!(${lowered.code})) revert InvariantViolated(${escapeSolString(clauseId)});`);
        invariantBodyLines.push(`                checksExecuted += 1;`);
      }
    });

    invariantBodyLines.push(`            }`);
    invariantBodyLines.push(`        }`);
  }

  // B. Domain-level invariants (e.g., all(...) non-negativity and sum(...) == old(sum(...)) conservation)
  const domainInvContracts = allContracts.filter((c) => c.kind === 'domain-invariant');
  for (const c of domainInvContracts) {
    const exprCtx = {
      entityMap,
      inputs: new Map(),
      locals: new Map(),
      recordRefs: new Map(),
      quantBindings: new Map(),
      currentEntity: null,
      currentEntityVar: null,
      oldSumVar: 'oldTotalSupply',
      registerQuantifierHelper: makeQuantifierRegistrar(),
    };
    const lowered = lowerExprToSol(c.ast, exprCtx);
    if (lowered && lowered.type === 'bool') {
      invariantChecksCount += 1;
      invariantBodyLines.push(`        if (!(${lowered.code})) revert InvariantViolated(${escapeSolString(c.id)});`);
      invariantBodyLines.push(`        checksExecuted += 1;`);
    }
  }

  // C. Behavior-level invariants that are domain-scoped (no input refs)
  const behInvContracts = allContracts.filter((c) => c.kind === 'behavior-invariant');
  const seenDomainExprs = new Set(domainInvContracts.map((c) => c.expression));
  for (const c of behInvContracts) {
    if (seenDomainExprs.has(c.expression)) continue;
    const exprCtx = {
      entityMap,
      inputs: new Map(),
      locals: new Map(),
      recordRefs: new Map(),
      quantBindings: new Map(),
      currentEntity: null,
      currentEntityVar: null,
      oldSumVar: 'oldTotalSupply',
      registerQuantifierHelper: makeQuantifierRegistrar(),
    };
    const lowered = lowerExprToSol(c.ast, exprCtx);
    if (lowered && lowered.type === 'bool') {
      invariantChecksCount += 1;
      invariantBodyLines.push(`        if (!(${lowered.code})) revert InvariantViolated(${escapeSolString(c.id)});`);
      invariantBodyLines.push(`        checksExecuted += 1;`);
      seenDomainExprs.add(c.expression);
    }
  }

  // Update tracked conserved supply if balance entity exists
  if (balanceEntityInfo) {
    invariantBodyLines.push(`        $.totalConservedSupply = _computeConservedSupply($);`);
  }
  const usesOldTotalSupply = invariantBodyLines.some((l) => l.includes('oldTotalSupply'));
  if (!usesOldTotalSupply) {
    invariantBodyLines.unshift(`        oldTotalSupply;`);
  }
  invariantBodyLines.push(`        emit InvariantsChecked(behaviorName, checksExecuted);`);

  // ==================== Emit Behavior Functions ====================

  const behaviorFnBlocks = [];

  for (const beh of behaviors) {
    const fnName = toCamelCase(beh.name, 'execute');
    const behEvName = `Behavior_${toPascalCase(beh.name, 'Behavior')}`;
    const inputList = Array.isArray(beh.inputs) ? beh.inputs : [];

    const solParams = [];
    const abiInputs = [];
    const inputMap = new Map();
    for (const inp of inputList) {
      const mapped = mapIslxTypeToSolidity(inp.type);
      const pName = sanitizeIdent(inp.name, 'arg');
      solParams.push(`${paramLocation(mapped.solidityType)} ${pName}`);
      abiInputs.push({ name: pName, type: mapped.abiType, internalType: mapped.solidityType });
      inputMap.set(inp.name, { code: pName, type: mapped.solidityType, islxType: inp.type });
    }

    const body = [];
    body.push(`        MainStorage storage $ = _getMainStorage();`);

    // 1. Explicit msg.sender authority / role guards derived from permissions, actors, and actor == sender
    const actorInput = inputMap.get('actor');
    const senderInput = inputMap.get('sender');
    const hasOwnerActor = (beh.actors || []).some((a) => /^owner$/i.test(a.name));
    const nonOwnerActors = (beh.actors || []).filter((a) => !/^owner$/i.test(a.name));
    const hasOwnerPermission = entities.some(
      (e) =>
        e.permissions &&
        Object.values(e.permissions).some((v) =>
          (Array.isArray(v) ? v : [v]).some((r) => /^owner$/i.test(String(r))),
        ),
    );

    if (actorInput && actorInput.type === 'address') {
      body.push(`        if (msg.sender != ${actorInput.code}) revert UnauthorizedActor(msg.sender, ${actorInput.code});`);
      if (senderInput && senderInput.type === 'address') {
        body.push(
          `        if (${actorInput.code} != ${senderInput.code}) revert UnauthorizedActor(${actorInput.code}, ${senderInput.code});`,
        );
      }
    } else if (actorInput && actorInput.type === 'string') {
      body.push(`        {`);
      body.push(`            address _expectedActor = $.principalAddresses[keccak256(bytes(${actorInput.code}))];`);
      body.push(`            if (_expectedActor == address(0)) _expectedActor = $.owner;`);
      body.push(
        `            if (msg.sender != _expectedActor && !$.roles[ROLE_OWNER][msg.sender]) revert UnauthorizedActor(msg.sender, _expectedActor);`,
      );
      body.push(`        }`);
    }

    for (const act of nonOwnerActors) {
      const roleConst = `ROLE_${toUpperSnake(act.name)}`;
      body.push(
        `        if (msg.sender != $.owner && !$.roles[${roleConst}][msg.sender]) revert UnauthorizedActor(msg.sender, $.owner);`,
      );
    }

    if (!actorInput && (hasOwnerActor || (nonOwnerActors.length === 0 && hasOwnerPermission))) {
      body.push(
        `        if (msg.sender != $.owner && !$.roles[ROLE_OWNER][msg.sender]) revert UnauthorizedActor(msg.sender, $.owner);`,
      );
    }

    // 2. Snapshot pre-state conservation total
    if (balanceEntityInfo) {
      body.push(`        int256 oldTotalSupply = _computeConservedSupply($);`);
    } else {
      body.push(`        int256 oldTotalSupply = $.totalConservedSupply;`);
    }

    // 3. Determine which storage record refs are actually needed by preconditions or transitions
    const recordRefs = new Map();
    const recipInput = inputMap.get('reviewedRecipient') || inputMap.get('recipient');
    const acctIdInput = inputMap.get('accountId');
    const amountInput = inputMap.get('amount');
    const isBalanceTransfer = Boolean(
      balanceEntityInfo && senderInput && recipInput && amountInput && amountInput.type === 'int256',
    );
    const isAccountFreeze = Boolean(balanceEntityInfo && acctIdInput && /freeze/i.test(beh.name));

    const preText = (beh.preconditions || []).map((p) => String(p.expression || '')).join(' ');
    const needsSenderRef = Boolean(balanceEntityInfo && senderInput && (isBalanceTransfer || /\bsender\./.test(preText)));
    const needsRecipRef = Boolean(
      balanceEntityInfo && recipInput && (isBalanceTransfer || /\b(reviewedRecipient|recipient)\./.test(preText)),
    );
    const needsAccountRef = Boolean(balanceEntityInfo && acctIdInput && (isAccountFreeze || /\baccount\./.test(preText)));

    if (needsSenderRef) {
      const senderKeyExpr = keyExprForTypedVar(senderInput.code, senderInput.type);
      recordRefs.set('sender', {
        varName: `$.${balanceEntityInfo.camelName}ByKey[${senderKeyExpr}]`,
        entityInfo: balanceEntityInfo,
        keyExpr: senderKeyExpr,
      });
    }
    if (needsRecipRef) {
      const recipKeyExpr = keyExprForTypedVar(recipInput.code, recipInput.type);
      recordRefs.set('reviewedRecipient', {
        varName: `$.${balanceEntityInfo.camelName}ByKey[${recipKeyExpr}]`,
        entityInfo: balanceEntityInfo,
        keyExpr: recipKeyExpr,
      });
      recordRefs.set('recipient', {
        varName: `$.${balanceEntityInfo.camelName}ByKey[${recipKeyExpr}]`,
        entityInfo: balanceEntityInfo,
        keyExpr: recipKeyExpr,
      });
    }
    if (needsAccountRef) {
      const acctKeyExpr = keyExprForTypedVar(acctIdInput.code, acctIdInput.type);
      recordRefs.set('account', {
        varName: `$.${balanceEntityInfo.camelName}ByKey[${acctKeyExpr}]`,
        entityInfo: balanceEntityInfo,
        keyExpr: acctKeyExpr,
      });
    }

    // 4. Lower every declared precondition to explicit revert PreconditionFailed(clauseId)
    const preExprCtx = {
      entityMap,
      inputs: inputMap,
      locals: new Map(),
      recordRefs,
      quantBindings: new Map(),
      currentEntity: null,
      currentEntityVar: null,
      oldSumVar: 'oldTotalSupply',
      registerQuantifierHelper: makeQuantifierRegistrar(),
    };

    (beh.preconditions || []).forEach((pre, idx) => {
      const clauseId = `behavior.${beh.name}.pre.${idx + 1}`;
      const lowered = lowerExprToSol(pre.ast, preExprCtx);
      if (lowered && lowered.type === 'bool') {
        body.push(`        if (!(${lowered.code})) revert PreconditionFailed(${escapeSolString(clauseId)});`);
      }
    });

    // 5. Compute deterministic recordKey
    const keyInput =
      inputMap.get('key') ||
      inputMap.get('id') ||
      inputMap.get('accountId') ||
      inputMap.get('deliveryId') ||
      null;
    if (keyInput) {
      body.push(`        recordKey = ${keyExprForTypedVar(keyInput.code, keyInput.type)};`);
    } else if (inputList.length > 0) {
      const firstIn = inputMap.get(inputList[0].name);
      body.push(`        recordKey = ${keyExprForTypedVar(firstIn.code, firstIn.type)};`);
    } else {
      body.push(`        recordKey = keccak256(abi.encodePacked(${escapeSolString(beh.name)}, msg.sender));`);
    }

    // 6. Deterministic state transition matching behavior semantics
    if (isBalanceTransfer) {
      const sRef = recordRefs.get('sender');
      const rRef = recordRefs.get('reviewedRecipient');
      body.push(`        {`);
      body.push(`            bytes32 _sk = ${sRef.keyExpr};`);
      body.push(`            bytes32 _rk = ${rRef.keyExpr};`);
      body.push(`            $.${balanceEntityInfo.camelName}ByKey[_sk].available -= ${amountInput.code};`);
      body.push(`            $.${balanceEntityInfo.camelName}ByKey[_rk].available += ${amountInput.code};`);
      body.push(`            if (!$.${balanceEntityInfo.camelName}Exists[_sk]) {`);
      body.push(`                $.${balanceEntityInfo.camelName}Exists[_sk] = true;`);
      body.push(`                $.${balanceEntityInfo.camelName}Keys.push(_sk);`);
      body.push(`            }`);
      body.push(`            if (!$.${balanceEntityInfo.camelName}Exists[_rk]) {`);
      body.push(`                $.${balanceEntityInfo.camelName}Exists[_rk] = true;`);
      body.push(`                $.${balanceEntityInfo.camelName}Keys.push(_rk);`);
      body.push(`            }`);
      body.push(`        }`);
    } else if (isAccountFreeze) {
      const aRef = recordRefs.get('account');
      if (balanceEntityInfo.fieldsByName.has('status')) {
        body.push(`        ${aRef.varName}.status = "frozen";`);
      }
    }

    // If behavior outputs a declared entity (e.g. Transfer), record it in storage
    const outEntityName = beh.outputs?.success;
    const outEntityInfo = outEntityName ? entityMap.get(outEntityName) : null;
    if (outEntityInfo && !(balanceEntityInfo && outEntityInfo.name === balanceEntityInfo.name && /freeze/i.test(beh.name))) {
      const assignLines = [];
      for (const f of outEntityInfo.fields || []) {
        const fInfo = outEntityInfo.fieldsByName.get(f.name);
        if (inputMap.has(f.name)) {
          const inp = inputMap.get(f.name);
          if (inp.type === fInfo.sol.solidityType) {
            assignLines.push(`            _outRec.${fInfo.solName} = ${inp.code};`);
          }
        } else if (f.name === 'status' && fInfo.sol.solidityType === 'string') {
          assignLines.push(`            _outRec.${fInfo.solName} = "completed";`);
        }
      }
      body.push(`        {`);
      if (assignLines.length > 0) {
        body.push(`            ${outEntityInfo.solName} storage _outRec = $.${outEntityInfo.camelName}ByKey[recordKey];`);
        body.push(...assignLines);
      }
      body.push(`            if (!$.${outEntityInfo.camelName}Exists[recordKey]) {`);
      body.push(`                $.${outEntityInfo.camelName}Exists[recordKey] = true;`);
      body.push(`                $.${outEntityInfo.camelName}Keys.push(recordKey);`);
      body.push(`            }`);
      body.push(`        }`);
    }

    // 7. Emit events for every declared effect on this behavior + behavior event
    for (const eff of beh.effects || []) {
      const effEv = effectEventNameByEffect.get(eff);
      if (effEv) {
        body.push(`        emit ${effEv}(msg.sender, ${escapeSolString(beh.name)}, recordKey);`);
      }
    }
    body.push(`        emit ${behEvName}(msg.sender, recordKey, "completed");`);

    // 8. Post-execution runtime invariant enforcement (conservation + non-negativity + entity invariants)
    body.push(`        _enforceInvariants($, oldTotalSupply, ${escapeSolString(beh.name)});`);

    behaviorFnBlocks.push(
      [
        `    /// @notice Behavior: ${beh.name}${beh.description ? ` — ${beh.description}` : ''}`,
        `    function ${fnName}(${solParams.join(', ')}) external nonReentrant returns (bytes32 recordKey) {`,
        ...body,
        `    }`,
      ].join('\n'),
    );

    abiJson.push({
      type: 'function',
      name: fnName,
      inputs: abiInputs,
      outputs: [{ name: 'recordKey', type: 'bytes32', internalType: 'bytes32' }],
      stateMutability: 'nonpayable',
    });
  }

  // ==================== Entity Structs, Storage Fields, and View Getters ====================

  const structBlocks = [];
  const mainStorageEntityDecls = [];
  const viewGetters = [];

  for (const ent of entities) {
    const eInfo = entityMap.get(ent.name);
    const fieldLines = (ent.fields || []).map((f) => {
      const mapped = mapIslxTypeToSolidity(f.type);
      return `        ${mapped.solidityType} ${sanitizeIdent(f.name, 'field')}; // islx: ${f.type}`;
    });
    if (fieldLines.length === 0) {
      fieldLines.push('        uint256 _placeholder;');
    }
    structBlocks.push(`    struct ${eInfo.solName} {\n${fieldLines.join('\n')}\n    }`);

    mainStorageEntityDecls.push(`        mapping(bytes32 => ${eInfo.solName}) ${eInfo.camelName}ByKey;`);
    mainStorageEntityDecls.push(`        bytes32[] ${eInfo.camelName}Keys;`);
    mainStorageEntityDecls.push(`        mapping(bytes32 => bool) ${eInfo.camelName}Exists;`);

    const getterName = `get${eInfo.solName}`;
    viewGetters.push(
      [
        `    function ${getterName}(bytes32 recordKey) external view returns (${eInfo.solName} memory) {`,
        `        return _getMainStorage().${eInfo.camelName}ByKey[recordKey];`,
        `    }`,
      ].join('\n'),
    );

    const abiComponents = (ent.fields || []).map((f) => {
      const mapped = mapIslxTypeToSolidity(f.type);
      return {
        name: sanitizeIdent(f.name, 'field'),
        type: mapped.abiType,
        internalType: mapped.solidityType,
      };
    });
    abiJson.push({
      type: 'function',
      name: getterName,
      inputs: [{ name: 'recordKey', type: 'bytes32', internalType: 'bytes32' }],
      outputs: [
        {
          name: '',
          type: 'tuple',
          internalType: `struct ${finalName}.${eInfo.solName}`,
          components: abiComponents,
        },
      ],
      stateMutability: 'view',
    });
  }

  // Standard governance & introspection ABI entries
  abiJson.push(
    {
      type: 'function',
      name: 'grantRole',
      inputs: [
        { name: 'role', type: 'bytes32', internalType: 'bytes32' },
        { name: 'account', type: 'address', internalType: 'address' },
      ],
      outputs: [],
      stateMutability: 'nonpayable',
    },
    {
      type: 'function',
      name: 'bindPrincipal',
      inputs: [
        { name: 'principalId', type: 'string', internalType: 'string' },
        { name: 'account', type: 'address', internalType: 'address' },
      ],
      outputs: [],
      stateMutability: 'nonpayable',
    },
    {
      type: 'function',
      name: 'getOwner',
      inputs: [],
      outputs: [{ name: '', type: 'address', internalType: 'address' }],
      stateMutability: 'view',
    },
    {
      type: 'function',
      name: 'getStorageLocation',
      inputs: [],
      outputs: [{ name: '', type: 'bytes32', internalType: 'bytes32' }],
      stateMutability: 'pure',
    },
  );

  // Storage layout comment table
  const layoutCommentLines = storageLayout.map(
    (entry) =>
      `    // [${entry.scope}] slot=${entry.slot} offset=${entry.offset} size=${entry.sizeBytes}B | ${entry.name} : ${entry.solidityType} (islx: ${entry.islxType})`,
  );

  // Role constant lines
  const roleConstLines = [...roleNames]
    .sort()
    .map((r) => `    bytes32 public constant ROLE_${r} = keccak256(${escapeSolString(r)});`);

  // Conserved supply helper
  const conservedSupplyHelper = balanceEntityInfo
    ? [
        `    function _computeConservedSupply(MainStorage storage $) internal view returns (int256 total) {`,
        `        uint256 n = $.${balanceEntityInfo.camelName}Keys.length;`,
        `        for (uint256 i = 0; i < n; i++) {`,
        `            ${balanceEntityInfo.solName} storage a = $.${balanceEntityInfo.camelName}ByKey[$.${balanceEntityInfo.camelName}Keys[i]];`,
        `            total += a.available + a.reserved;`,
        `        }`,
        `    }`,
      ].join('\n')
    : [
        `    function _computeConservedSupply(MainStorage storage $) internal view returns (int256) {`,
        `        return $.totalConservedSupply;`,
        `    }`,
      ].join('\n');

  const solidityLines = [
    `// SPDX-License-Identifier: MIT`,
    `pragma solidity ^0.8.24;`,
    ``,
    `/// @title ${finalName}`,
    `/// @notice Deterministically compiled from ISLX canonical graph by @islx/codegen-evm (GuardeFi Frontier 4A).`,
    `/// @dev Domain: ${canonicalGraph.semantic.domain || finalName}@${canonicalGraph.semantic.version || '1.0.0'} | graphHash: ${canonicalGraph.graphHash || 'none'}`,
    `/// @dev ERC-7201 Namespace: ${erc7201Namespace} | Base Slot: ${erc7201BaseSlot}`,
    `contract ${finalName} {`,
    `    // ==================== Custom Errors ====================`,
    `    error UnauthorizedActor(address caller, address expected);`,
    `    error PreconditionFailed(string clauseId);`,
    `    error InvariantViolated(string clauseId);`,
    `    error ReentrancyGuardLocked();`,
    ``,
    `    // ==================== Role Constants ====================`,
    ...roleConstLines,
    ``,
    `    // ==================== Events ====================`,
    `    event RoleGranted(bytes32 indexed role, address indexed account);`,
    `    event PrincipalBound(bytes32 indexed principalId, address indexed account);`,
    `    event InvariantsChecked(string behavior, uint256 checksExecuted);`,
    ...effectEventDecls,
    ...behaviorEventDecls,
    ``,
    `    // ==================== Entity Structs ====================`,
    ...structBlocks,
    ``,
    `    // ==================== Deterministic ERC-7201 Storage Layout ====================`,
    ...layoutCommentLines,
    `    bytes32 private constant _MAIN_STORAGE_LOCATION = ${erc7201BaseSlot};`,
    ``,
    `    /// @custom:storage-location erc7201:${erc7201Namespace}`,
    `    struct MainStorage {`,
    `        uint256 _reentrancyLock;`,
    `        address owner;`,
    `        int256 totalConservedSupply;`,
    `        mapping(bytes32 => mapping(address => bool)) roles;`,
    `        mapping(bytes32 => address) principalAddresses;`,
    ...mainStorageEntityDecls,
    `    }`,
    ``,
    `    function _getMainStorage() private pure returns (MainStorage storage $) {`,
    `        assembly {`,
    `            $.slot := _MAIN_STORAGE_LOCATION`,
    `        }`,
    `    }`,
    ``,
    `    // ==================== Modifiers ====================`,
    `    modifier nonReentrant() {`,
    `        MainStorage storage $ = _getMainStorage();`,
    `        if ($._reentrancyLock == 2) revert ReentrancyGuardLocked();`,
    `        $._reentrancyLock = 2;`,
    `        _;`,
    `        $._reentrancyLock = 1;`,
    `    }`,
    ``,
    `    modifier onlyOwner() {`,
    `        MainStorage storage $ = _getMainStorage();`,
    `        if (msg.sender != $.owner) revert UnauthorizedActor(msg.sender, $.owner);`,
    `        _;`,
    `    }`,
    ``,
    `    // ==================== Constructor & Authority Management ====================`,
    `    constructor(address initialOwner) {`,
    `        if (initialOwner == address(0)) revert UnauthorizedActor(msg.sender, initialOwner);`,
    `        MainStorage storage $ = _getMainStorage();`,
    `        $._reentrancyLock = 1;`,
    `        $.owner = initialOwner;`,
    `        $.roles[ROLE_OWNER][initialOwner] = true;`,
    `    }`,
    ``,
    `    function grantRole(bytes32 role, address account) external onlyOwner nonReentrant {`,
    `        if (account == address(0)) revert UnauthorizedActor(msg.sender, account);`,
    `        MainStorage storage $ = _getMainStorage();`,
    `        $.roles[role][account] = true;`,
    `        emit RoleGranted(role, account);`,
    `    }`,
    ``,
    `    function bindPrincipal(string calldata principalId, address account) external onlyOwner nonReentrant {`,
    `        if (account == address(0)) revert UnauthorizedActor(msg.sender, account);`,
    `        MainStorage storage $ = _getMainStorage();`,
    `        bytes32 pid = keccak256(bytes(principalId));`,
    `        $.principalAddresses[pid] = account;`,
    `        emit PrincipalBound(pid, account);`,
    `    }`,
    ``,
    `    function getOwner() external view returns (address) {`,
    `        return _getMainStorage().owner;`,
    `    }`,
    ``,
    `    function getStorageLocation() external pure returns (bytes32) {`,
    `        return _MAIN_STORAGE_LOCATION;`,
    `    }`,
    ``,
    `    // ==================== Entity View Getters ====================`,
    ...viewGetters,
    ``,
    `    // ==================== Behaviors ====================`,
    ...behaviorFnBlocks,
    ``,
    `    // ==================== Runtime Invariant Verification ====================`,
    conservedSupplyHelper,
    ``,
    ...quantifierHelpers,
    ``,
    `    function _enforceInvariants(MainStorage storage $, int256 oldTotalSupply, string memory behaviorName) internal {`,
    ...invariantBodyLines,
    `    }`,
    `}`,
    ``,
  ];

  const soliditySource = solidityLines.join('\n');
  const contractSha256 = createHash('sha256').update(soliditySource).digest('hex');

  return {
    ok: true,
    contractName: finalName,
    soliditySource,
    storageLayout,
    erc7201Namespace,
    erc7201BaseSlot,
    abiJson,
    invariantChecksCount,
    graphHash: canonicalGraph.graphHash ?? null,
    contractSha256,
    storageLayoutSha256: createHash('sha256').update(canonicalJson(storageLayout)).digest('hex'),
    errors: [],
  };
}
