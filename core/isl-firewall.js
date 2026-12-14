// Intent Firewall: ISL Invariant & Transaction Behavior Regression Verification (P0).
// Compiles protocol ISL specifications (entity invariants and transaction behaviors)
// against candidate and baseline ABIs, executes symbolic Halmos regression harnesses
// over shared arbitrary storage (plain + ERC-7201 namespaced + struct/2D mappings),
// linked Solidity libraries, and linked multi-contract partner runtimes, and emits
// epistemically classified claims and a verifiable Protocol Release Receipt.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { compileISL } = require('./isl-compiler');
const { verifyBehaviors } = require('./isl/behavior-verify');
const { variableSlots } = require('./generic');
const { callPlans, signature } = require('./engine/abi');
const { resolveBytecode, hasLibraryDependencies } = require('./engine/bytecode');
const { namespaces, hex32 } = require('./engine/model');
const { analyze, quietLibraryIndices } = require('./engine/provenance');
const { keccak256 } = require('./keccak');
const { cast, runHalmos, halmosSolver, checkerStatus } = require('./tools');
const { createReleaseReceipt } = require('./release-receipt');

const MAX_SLOTS = 56;
const MAX_MAP_ENTRIES = 12;
const MAX_NESTED_MAPS = 4;
const MAX_STRUCT_WORDS = 6;
const ARG_WORDS = 4;
const ROLE_TYPE = /^(address( payable)?$|contract )/;
const FOREIGN_OPS = ['CALL', 'CALLCODE', 'DELEGATECALL', 'CREATE', 'CREATE2', 'SELFDESTRUCT'];
const USER_EXIT_RE = /^(?:withdraw|redeem|exit|emergencyWithdraw|claim|unstake)$/i;

function detectISLProfile(source) {
  if (typeof source !== 'string' || !source.trim()) {
    throw new Error('ISL source cannot be empty.');
  }
  const stripped = source.replace(/\/\/[^\r\n]*/g, '');
  if (/\bbehavior\s+[A-Za-z_]/.test(stripped)) return 'behavior';
  if (/\bentity\s+[A-Za-z_]/.test(stripped)) return 'getter';
  throw new Error('ISL source must declare either an entity invariant block or a behavior block.');
}

function inplaceWordSpan(types, typeId) {
  const t = types?.[typeId];
  if (!t || t.encoding !== 'inplace') return null;
  if (!t.members && !t.base) {
    const bytes = Number(t.numberOfBytes);
    return Number.isFinite(bytes) && bytes > 0 && bytes <= 32 ? 1 : null;
  }
  if (t.members) {
    let maxWord = 0;
    for (const m of t.members) {
      const sub = inplaceWordSpan(types, m.type);
      if (sub === null) return null;
      maxWord = Math.max(maxWord, Number(m.slot) + sub);
    }
    return maxWord > 0 && maxWord <= MAX_STRUCT_WORDS ? maxWord : null;
  }
  return null;
}

function namespaceStructSpan(nsType) {
  if (!nsType || nsType.kind !== 'struct' || nsType.incomplete) return null;
  let maxWord = 0;
  for (const m of nsType.members || []) {
    if (m.type.kind === 'value') {
      maxWord = Math.max(maxWord, Number(m.slot) + 1);
    } else if (m.type.kind === 'struct') {
      const sub = namespaceStructSpan(m.type);
      if (sub === null) return null;
      maxWord = Math.max(maxWord, Number(m.slot) + sub);
    } else {
      return null;
    }
  }
  return maxWord > 0 && maxWord <= MAX_STRUCT_WORDS ? maxWord : null;
}

function collectNamespaceEntries(spaces, plainSet, addressMappingEntries, nestedAddressMappingSlots, state) {
  const visitStruct = (members, baseSlot) => {
    for (const m of members || []) {
      const slot = baseSlot + BigInt(m.slot);
      if (m.type.kind === 'value') {
        plainSet.add(slot);
      } else if (m.type.kind === 'struct') {
        if (m.type.incomplete) state.hasUnmodeledDynamic = true;
        visitStruct(m.type.members, slot);
      } else if (m.type.kind === 'mapping') {
        if (m.type.key === 'address') {
          if (m.type.value.kind === 'value') {
            addressMappingEntries.push({ slot, words: 1 });
          } else if (m.type.value.kind === 'struct') {
            const span = namespaceStructSpan(m.type.value);
            if (span !== null) addressMappingEntries.push({ slot, words: span });
            else state.hasUnmodeledDynamic = true;
          } else if (m.type.value.kind === 'mapping' && m.type.value.key === 'address' && m.type.value.value.kind === 'value') {
            nestedAddressMappingSlots.push(slot);
          } else {
            state.hasUnmodeledDynamic = true;
          }
        } else {
          state.hasUnmodeledDynamic = true;
        }
      } else {
        state.hasUnmodeledDynamic = true;
      }
    }
  };
  for (const ns of spaces) {
    if (ns.type?.incomplete) state.hasUnmodeledDynamic = true;
    visitStruct(ns.type?.members || [], ns.base);
  }
}

function collectStorageModel(artifact, spaces = []) {
  const layout = artifact?.storageLayout;
  if (!Array.isArray(layout?.storage) || !layout?.types) {
    return {
      supported: false,
      plainSlots: [0n],
      addressMappingSlots: [],
      addressMappingEntries: [],
      nestedAddressMappingSlots: [],
      hasUnmodeledDynamic: true,
    };
  }
  const plainSet = new Set(variableSlots(layout));
  const addressMappingEntries = [];
  const nestedAddressMappingSlots = [];
  const state = { hasUnmodeledDynamic: false };

  for (const entry of layout.storage) {
    if (entry.label === '__gap' || entry.label.endsWith('_gap')) continue;
    const t = layout.types[entry.type];
    if (!t) continue;
    if (t.encoding === 'mapping') {
      const keyType = layout.types[t.key];
      const valType = layout.types[t.value];
      if (keyType && ROLE_TYPE.test(keyType.label || '')) {
        const span = inplaceWordSpan(layout.types, t.value);
        if (span !== null) {
          addressMappingEntries.push({ slot: BigInt(entry.slot), words: span });
        } else if (valType?.encoding === 'mapping') {
          const k2 = layout.types[valType.key];
          const v2Span = inplaceWordSpan(layout.types, valType.value);
          if (k2 && ROLE_TYPE.test(k2.label || '') && v2Span === 1) {
            nestedAddressMappingSlots.push(BigInt(entry.slot));
          } else {
            state.hasUnmodeledDynamic = true;
          }
        } else {
          state.hasUnmodeledDynamic = true;
        }
      } else {
        state.hasUnmodeledDynamic = true;
      }
    } else if (t.encoding !== 'inplace') {
      state.hasUnmodeledDynamic = true;
    }
  }

  if (spaces.length > 0) {
    collectNamespaceEntries(spaces, plainSet, addressMappingEntries, nestedAddressMappingSlots, state);
  }

  let plainSlots = [...plainSet];
  if (plainSlots.length === 0) plainSlots = [0n];

  const dedupMap = new Map();
  for (const item of addressMappingEntries) {
    const prev = dedupMap.get(item.slot) || 0;
    dedupMap.set(item.slot, Math.max(prev, item.words));
  }
  const allEntries = [...dedupMap.entries()].map(([slot, words]) => ({ slot, words }));
  if (allEntries.length > MAX_MAP_ENTRIES) state.hasUnmodeledDynamic = true;
  const boundedEntries = allEntries.slice(0, MAX_MAP_ENTRIES);

  const uniqueNested = [...new Set(nestedAddressMappingSlots)];
  if (uniqueNested.length > MAX_NESTED_MAPS) state.hasUnmodeledDynamic = true;
  const boundedNested = uniqueNested.slice(0, MAX_NESTED_MAPS);

  return {
    supported: plainSlots.length <= MAX_SLOTS,
    plainSlots: plainSlots.slice(0, MAX_SLOTS),
    addressMappingSlots: boundedEntries.filter((e) => e.words === 1).map((e) => e.slot),
    addressMappingEntries: boundedEntries,
    nestedAddressMappingSlots: boundedNested,
    hasUnmodeledDynamic: state.hasUnmodeledDynamic,
  };
}

function enumerateAddressFields(artifact, spaces = []) {
  const found = [];
  const slotCounts = new Map();
  const bump = (slot) => slotCounts.set(slot, (slotCounts.get(slot) || 0) + 1);

  const layout = artifact?.storageLayout;
  if (Array.isArray(layout?.storage) && layout?.types) {
    const walkLayout = (typeId, prefix, baseSlot, offset) => {
      const t = layout.types[typeId];
      if (!t || t.encoding !== 'inplace') return;
      if (t.members) {
        for (const m of t.members) {
          walkLayout(m.type, `${prefix}.${m.label}`, baseSlot + BigInt(m.slot), Number(m.offset || 0));
        }
        return;
      }
      if (t.base) return;
      bump(baseSlot);
      if (ROLE_TYPE.test(t.label || '')) {
        found.push({ kind: 'storage', label: prefix, short: prefix.split('.').at(-1), slot: baseSlot, offset: Number(offset || 0) });
      }
    };
    for (const entry of layout.storage) {
      if (entry.label === '__gap' || entry.label.endsWith('_gap')) continue;
      walkLayout(entry.type, entry.label, BigInt(entry.slot), Number(entry.offset || 0));
    }
  }

  for (const ns of spaces) {
    const walkNs = (members, prefix, baseSlot) => {
      for (const m of members || []) {
        const slot = baseSlot + BigInt(m.slot);
        const label = `${prefix}.${m.label}`;
        if (m.type.kind === 'value') {
          bump(slot);
          if (m.type.address) {
            found.push({ kind: 'storage', label, short: m.label, slot, offset: Number(m.offset || 0) });
          }
        } else if (m.type.kind === 'struct') {
          walkNs(m.type.members, label, slot);
        }
      }
    };
    walkNs(ns.type?.members || [], ns.name, ns.base);
  }

  for (const item of found) {
    item.fullSlot = item.offset === 0 && slotCounts.get(item.slot) === 1;
  }

  const immRefs = artifact?.deployedBytecode?.immutableReferences || {};
  const walkAst = (node) => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) return node.forEach(walkAst);
    if (node.nodeType === 'VariableDeclaration' && node.mutability === 'immutable') {
      const typeStr = node.typeDescriptions?.typeString || '';
      const refs = immRefs[String(node.id)];
      if (ROLE_TYPE.test(typeStr) && Array.isArray(refs) && refs.length > 0 && refs.every((r) => r.length === 32)) {
        found.push({ kind: 'immutable', label: node.name, short: node.name, astId: String(node.id), refs });
      }
    }
    for (const v of Object.values(node)) walkAst(v);
  };
  if (artifact?.ast) walkAst(artifact.ast);

  return found;
}

function resolveFieldBinding(artifact, spaces, fieldName) {
  const fields = enumerateAddressFields(artifact, spaces);
  const exact = fields.filter((f) => f.label === fieldName);
  if (exact.length === 1) return exact[0];
  const byShort = fields.filter((f) => f.short === fieldName);
  if (byShort.length === 1) return byShort[0];
  if (byShort.length > 1) {
    throw new Error(`Ambiguous link field "${fieldName}" matches multiple fields (${byShort.map((f) => f.label).join(', ')}); qualify the struct name.`);
  }
  return null;
}

function spliceImmutableAddress(hex, refs, addressHex) {
  let out = hex;
  const wordHex = addressHex.replace(/^0x/, '').toLowerCase().padStart(64, '0');
  for (const { start, length } of refs) {
    if (!Number.isInteger(start) || start < 0 || length !== 32 || (start + 32) * 2 > out.length) {
      throw new Error('Invalid immutable reference range in deployedBytecode.');
    }
    out = out.slice(0, start * 2) + wordHex + out.slice((start + 32) * 2);
  }
  return out;
}

function findProjectArtifact(dir, contractName) {
  if (!dir) throw new Error(`Cannot load linked contract ${contractName} without a project directory.`);
  const outDir = path.join(dir, 'out');
  if (!fs.existsSync(outDir)) throw new Error(`Missing Foundry out/ directory in ${dir}.`);
  const matches = [];
  for (const folder of fs.readdirSync(outDir).sort()) {
    if (folder === 'build-info') continue;
    const fullFolder = path.join(outDir, folder);
    if (!fs.statSync(fullFolder).isDirectory()) continue;
    const candidatePath = path.join(fullFolder, `${contractName}.json`);
    if (fs.existsSync(candidatePath)) {
      matches.push(JSON.parse(fs.readFileSync(candidatePath, 'utf8')));
    }
  }
  if (matches.length === 0) throw new Error(`Linked contract artifact not found for ${contractName}.`);
  if (matches.length > 1) throw new Error(`Multiple artifacts named ${contractName} found in ${outDir}.`);
  return matches[0];
}

function buildMutatingCallModel(abi = []) {
  const shapes = [];
  let shapeLimitExceeded = false;
  let dynamicBounded = false;
  let needsAbiPlans = false;

  for (const item of abi) {
    if (item?.type !== 'function') continue;
    if (['view', 'pure'].includes(item.stateMutability)) continue;
    const inputs = item.inputs || [];
    const sig = signature(item);
    const selector = keccak256(sig).slice(2, 10);
    const plans = callPlans(inputs);
    if (!plans) {
      shapeLimitExceeded = true;
      continue;
    }
    if (plans.length > 1) dynamicBounded = true;
    for (const plan of plans) {
      const symCount = plan.words.filter((w) => w === 'sym').length;
      const hasStaticOffsets = plan.words.some((w) => w !== 'sym');
      const hasPartials = Object.keys(plan.partial || {}).length > 0;
      if (plans.length > 1 || plan.words.length > ARG_WORDS || symCount > ARG_WORDS || hasStaticOffsets || hasPartials) {
        needsAbiPlans = true;
      }
      shapes.push({ name: item.name, sig, selector, ...plan });
    }
  }

  const symWords = needsAbiPlans && shapes.length
    ? Math.max(ARG_WORDS, ...shapes.map((s) => s.words.filter((w) => w === 'sym').length))
    : ARG_WORDS;

  return {
    shapes,
    symWords,
    needsAbiPlans,
    dynamicBounded,
    shapeLimitExceeded,
  };
}

function collectSharedExitShapes(baseAbi = [], candAbi = []) {
  const candMap = new Map();
  for (const item of candAbi) {
    if (item?.type !== 'function' || ['view', 'pure'].includes(item.stateMutability)) continue;
    candMap.set(signature(item), item);
  }
  const exits = [];
  let idx = 0;
  for (const baseItem of baseAbi) {
    if (baseItem?.type !== 'function' || ['view', 'pure'].includes(baseItem.stateMutability)) continue;
    if (!USER_EXIT_RE.test(baseItem.name || '')) continue;
    const sig = signature(baseItem);
    if (!candMap.has(sig)) continue;
    idx += 1;
    const selector = keccak256(sig).slice(2, 10);
    const plans = callPlans(baseItem.inputs || []);
    if (!plans) {
      exits.push({ index: idx, name: baseItem.name, sig, selector, supported: false, plans: [], symWords: 0, dynamicBounded: false });
      continue;
    }
    const symWords = Math.max(0, ...plans.map((p) => p.words.filter((w) => w === 'sym').length));
    exits.push({
      index: idx,
      name: baseItem.name,
      sig,
      selector,
      supported: true,
      plans,
      symWords,
      dynamicBounded: plans.length > 1,
    });
  }
  return exits;
}

function encodePlanExpr(selector, plan, arrayVar = 'a') {
  let symIdx = 0;
  const parts = [`bytes4(0x${selector})`];
  for (const word of plan.words) {
    if (word !== 'sym') {
      parts.push(`bytes32(uint256(${word}))`);
    } else {
      const bytes = plan.partial?.[symIdx];
      const src = `${arrayVar}[${symIdx++}]`;
      parts.push(bytes ? `bytes32(bytes${bytes}(${src}))` : src);
    }
  }
  const chunks = [];
  for (let i = 0; i < parts.length; i += 8) {
    chunks.push(`abi.encodePacked(${parts.slice(i, i + 8).join(', ')})`);
  }
  return chunks.length === 1 ? chunks[0] : `bytes.concat(${chunks.join(', ')})`;
}

function computeExtraWordsLayout(storage, resolvedLinks) {
  let cursor = 0;
  const subjectMapLayout = storage.addressMappingEntries.map((entry) => {
    const start = cursor;
    cursor += entry.words * 2; // caller + peer per word
    return { ...entry, start };
  });
  const subjectNestedLayout = storage.nestedAddressMappingSlots.map((slot) => {
    const start = cursor;
    cursor += 2; // (caller, peer) + (peer, caller)
    return { slot, start };
  });
  const partnerLayouts = resolvedLinks.map((lnk, idx) => {
    const plainStart = cursor;
    cursor += lnk.storage.plainSlots.length;
    const maps = lnk.storage.addressMappingEntries.map((entry) => {
      const start = cursor;
      cursor += entry.words * 3; // caller + peer + subject(OLD/NEW)
      return { ...entry, start };
    });
    const nested = lnk.storage.nestedAddressMappingSlots.map((slot) => {
      const start = cursor;
      cursor += 2; // (caller, subject) + (peer, subject)
      return { slot, start };
    });
    return { index: idx, link: lnk, plainStart, maps, nested };
  });
  return { totalExtraWords: cursor, subjectMapLayout, subjectNestedLayout, partnerLayouts };
}

function linkedCodeExpr(hex, links = []) {
  return links.reduce((code, ref) => `_link(${code}, ${ref.start}, LIBRARIES[${ref.library}])`, `hex"${hex}"`);
}

function buildGetterRegressionHarness({
  candHex,
  candLinks = [],
  baseHex = null,
  baseLinks = [],
  libraries = [],
  resolvedLinks = [],
  baseBound,
  compiled,
  storage,
  callModel,
  sharedExits = [],
  needsEthDeal = false,
  needsReverter = false,
}) {
  const plainCount = storage.plainSlots.length;
  const extraLayout = computeExtraWordsLayout(storage, resolvedLinks);
  const extraCount = extraLayout.totalExtraWords;
  const supportedExits = baseHex && baseBound ? sharedExits.filter((e) => e.supported) : [];
  const useExtendedCall = callModel.needsAbiPlans && !callModel.shapeLimitExceeded && callModel.shapes.length > 0;
  const symWords = Math.max(
    ARG_WORDS,
    useExtendedCall ? callModel.symWords : ARG_WORDS,
    ...supportedExits.map((e) => e.symWords),
  );
  const predicates = compiled.properties.map((p, idx) => {
    const maxBound = p.kind === 'bool' ? '1' : `type(${p.abiType}).max`;
    const expected = p.kind === 'bool' ? (p.literal === 'true' ? '1' : '0') : p.literal;
    return {
      index: idx + 1,
      id: p.id,
      signature: p.signature,
      op: p.op,
      maxBound,
      expected,
    };
  });

  const extraParam = extraCount > 0 ? `, bytes32[${extraCount}] memory m` : '';
  const extraArg = extraCount > 0 ? ', m' : '';

  const seedBodyLines = [
    ...storage.plainSlots.map((slot, i) => `        vm.store(target, bytes32(uint256(${slot.toString()})), s[${i}]);`),
  ];

  for (const entry of extraLayout.subjectMapLayout) {
    for (let w = 0; w < entry.words; w++) {
      const cIdx = entry.start + w * 2;
      const pIdx = cIdx + 1;
      if (entry.words === 1) {
        seedBodyLines.push(`        if (caller != peer && uint256(m[${cIdx}]) > type(uint256).max - uint256(m[${pIdx}])) return false;`);
      }
      const addW = w === 0 ? '' : ` + ${w}`;
      seedBodyLines.push(
        `        vm.store(target, bytes32(uint256(keccak256(abi.encode(caller, uint256(${entry.slot.toString()}))))${addW}), m[${cIdx}]);`,
        `        vm.store(target, bytes32(uint256(keccak256(abi.encode(peer, uint256(${entry.slot.toString()}))))${addW}), m[${pIdx}]);`,
      );
    }
  }

  for (const nEntry of extraLayout.subjectNestedLayout) {
    const c0 = nEntry.start;
    const c1 = c0 + 1;
    seedBodyLines.push(
      `        vm.store(target, keccak256(abi.encode(peer, keccak256(abi.encode(caller, uint256(${nEntry.slot.toString()}))))), m[${c0}]);`,
      `        vm.store(target, keccak256(abi.encode(caller, keccak256(abi.encode(peer, uint256(${nEntry.slot.toString()}))))), m[${c1}]);`,
    );
  }

  for (const pLayout of extraLayout.partnerLayouts) {
    const j = pLayout.index;
    const lnk = pLayout.link;
    const partnerExpr = baseHex ? `(isNew ? NEW_LINK_${j} : OLD_LINK_${j})` : `NEW_LINK_${j}`;
    seedBodyLines.push(`        { address partner = ${partnerExpr};`);
    if (lnk.candField.kind === 'storage') {
      if (baseHex) {
        if (lnk.baseField?.kind === 'storage') {
          seedBodyLines.push('          if (!isNew) {');
          if (lnk.baseField.fullSlot) {
            seedBodyLines.push(`            vm.store(target, bytes32(uint256(${lnk.baseField.slot.toString()})), bytes32(uint256(uint160(partner))));`);
          } else {
            const sh = lnk.baseField.offset * 8;
            seedBodyLines.push(
              `            uint256 curB = uint256(vm.load(target, bytes32(uint256(${lnk.baseField.slot.toString()}))));`,
              `            uint256 clrB = curB & ~(uint256(type(uint160).max) << ${sh});`,
              `            vm.store(target, bytes32(uint256(${lnk.baseField.slot.toString()})), bytes32(clrB | (uint256(uint160(partner)) << ${sh})));`,
            );
          }
          seedBodyLines.push('          }');
        }
        seedBodyLines.push('          if (isNew) {');
      }
      if (lnk.candField.fullSlot) {
        seedBodyLines.push(`            vm.store(target, bytes32(uint256(${lnk.candField.slot.toString()})), bytes32(uint256(uint160(partner))));`);
      } else {
        const sh = lnk.candField.offset * 8;
        seedBodyLines.push(
          `            uint256 curC = uint256(vm.load(target, bytes32(uint256(${lnk.candField.slot.toString()}))));`,
          `            uint256 clrC = curC & ~(uint256(type(uint160).max) << ${sh});`,
          `            vm.store(target, bytes32(uint256(${lnk.candField.slot.toString()})), bytes32(clrC | (uint256(uint160(partner)) << ${sh})));`,
        );
      }
      if (baseHex) seedBodyLines.push('          }');
    }

    lnk.storage.plainSlots.forEach((ps, k) => {
      seedBodyLines.push(`          vm.store(partner, bytes32(uint256(${ps.toString()})), m[${pLayout.plainStart + k}]);`);
    });

    for (const pm of pLayout.maps) {
      for (let w = 0; w < pm.words; w++) {
        const cCaller = pm.start + w * 3;
        const cPeer = cCaller + 1;
        const cSelf = cCaller + 2;
        if (pm.words === 1) {
          seedBodyLines.push(
            `          if (uint256(m[${cCaller}]) > type(uint256).max - uint256(m[${cSelf}])) return false;`,
            `          if (caller != peer && uint256(m[${cCaller}]) + uint256(m[${cSelf}]) > type(uint256).max - uint256(m[${cPeer}])) return false;`,
          );
        }
        const addW = w === 0 ? '' : ` + ${w}`;
        seedBodyLines.push(
          `          vm.store(partner, bytes32(uint256(keccak256(abi.encode(caller, uint256(${pm.slot.toString()}))))${addW}), m[${cCaller}]);`,
          `          vm.store(partner, bytes32(uint256(keccak256(abi.encode(peer, uint256(${pm.slot.toString()}))))${addW}), m[${cPeer}]);`,
          `          vm.store(partner, bytes32(uint256(keccak256(abi.encode(target, uint256(${pm.slot.toString()}))))${addW}), m[${cSelf}]);`,
        );
      }
    }

    for (const pn of pLayout.nested) {
      const aCaller = pn.start;
      const aPeer = aCaller + 1;
      seedBodyLines.push(
        `          vm.store(partner, keccak256(abi.encode(target, keccak256(abi.encode(caller, uint256(${pn.slot.toString()}))))), m[${aCaller}]);`,
        `          vm.store(partner, keccak256(abi.encode(target, keccak256(abi.encode(peer, uint256(${pn.slot.toString()}))))), m[${aPeer}]);`,
      );
    }
    seedBodyLines.push('        }');
  }

  if (extraCount === 0 && resolvedLinks.length === 0) {
    seedBodyLines.unshift('        caller; peer; isNew;');
  } else if (resolvedLinks.length === 0) {
    seedBodyLines.unshift('        isNew;');
  }

  const forbiddenAddrs = [
    'OLD',
    'NEW',
    'address(this)',
    'address(vm)',
    ...libraries.map((_, i) => `LIBRARIES[${i}]`),
    ...resolvedLinks.flatMap((_, j) => (baseHex ? [`OLD_LINK_${j}`, `NEW_LINK_${j}`] : [`NEW_LINK_${j}`])),
  ];
  const validActorFn = [
    '    function _validActor(address who) internal view returns (bool) {',
    '        if (uint160(who) <= 0x100) return false;',
    `        return ${forbiddenAddrs.map((expr) => `who != ${expr}`).join(' && ')};`,
    '    }',
  ].join('\n');

  const holdsFns = predicates.map((p) => [
    `    function _holds_${p.index}(address target) internal view returns (bool) {`,
    `        (bool ok, bytes memory res) = target.staticcall(abi.encodeWithSelector(bytes4(keccak256("${p.signature}"))));`,
    '        if (!ok || res.length != 32) return false;',
    '        uint256 word = abi.decode(res, (uint256));',
    `        if (word > ${p.maxBound}) return false;`,
    `        return word ${p.op} ${p.expected};`,
    '    }',
  ].join('\n'));

  const encodeHelperLines = useExtendedCall
    ? [
        `    function _encodeCall(uint256 which, bytes4 rawSel, bytes32[${symWords}] memory a) internal pure returns (bytes memory) {`,
        ...callModel.shapes.map(
          (shape, idx) => `        if (which == ${idx}) return ${encodePlanExpr(shape.selector, shape, 'a')};`,
        ),
        '        return abi.encodePacked(rawSel, a[0], a[1], a[2], a[3]);',
        '    }',
      ]
    : [];

  const holdsAllBody = predicates.map((p) => `_holds_${p.index}(target)`).join(' && ');
  const ethParam = needsEthDeal ? ', uint256 ethBal' : '';
  const ethDealNew = needsEthDeal ? '        vm.deal(NEW, ethBal);\n' : '';

  const checks = [];
  for (const p of predicates) {
    if (baseHex && baseBound) {
      checks.push([
        `    function check_isl_preserve_${p.index}(address caller, address peer, bytes32[${plainCount}] memory s${extraParam}${ethParam}) public {`,
        ...(resolvedLinks.length > 0 ? ['        if (!_validActor(caller) || !_validActor(peer)) return;'] : []),
        ...(needsEthDeal ? ['        vm.deal(OLD, ethBal);', '        vm.deal(NEW, ethBal);'] : []),
        `        if (!_seedWorld(OLD, caller, peer, s${extraArg}, false)) return;`,
        `        if (!_seedWorld(NEW, caller, peer, s${extraArg}, true)) return;`,
        `        if (!_holds_${p.index}(OLD)) return;`,
        `        assert(_holds_${p.index}(NEW));`,
        '    }',
      ].join('\n'));
    }

    if (useExtendedCall) {
      checks.push([
        `    function check_isl_transition_${p.index}(address caller, uint256 which, bytes4 sel, bytes32[${symWords}] memory a, bytes32[${plainCount}] memory s${extraParam}${ethParam}) public {`,
        '        address peer = address(uint160(uint256(a[0])));',
        ...(resolvedLinks.length > 0 || needsEthDeal
          ? ['        if (!_validActor(caller) || (peer != address(0) && !_validActor(peer))) return;']
          : []),
        ethDealNew + `        if (!_seedWorld(NEW, caller, peer, s${extraArg}, true)) return;`,
        '        if (!_holdsAll(NEW)) return;',
        '        bytes memory data = _encodeCall(which, sel, a);',
        '        vm.prank(caller);',
        '        (bool ok,) = NEW.call(data);',
        '        if (!ok) return;',
        `        assert(_holds_${p.index}(NEW));`,
        '    }',
      ].join('\n'));
    } else {
      checks.push([
        `    function check_isl_transition_${p.index}(address caller, bytes4 sel, bytes32[${ARG_WORDS}] memory a, bytes32[${plainCount}] memory s${extraParam}${ethParam}) public {`,
        '        address peer = address(uint160(uint256(a[0])));',
        ...(resolvedLinks.length > 0 || needsEthDeal
          ? ['        if (!_validActor(caller) || (peer != address(0) && !_validActor(peer))) return;']
          : []),
        ethDealNew + `        if (!_seedWorld(NEW, caller, peer, s${extraArg}, true)) return;`,
        '        if (!_holdsAll(NEW)) return;',
        '        bytes memory data = abi.encodePacked(sel, a[0], a[1], a[2], a[3]);',
        '        vm.prank(caller);',
        '        (bool ok,) = NEW.call(data);',
        '        if (!ok) return;',
        `        assert(_holds_${p.index}(NEW));`,
        '    }',
      ].join('\n'));
    }
  }

  for (const exit of supportedExits) {
    const exitSym = Math.max(1, exit.symWords);
    const whichParam = exit.plans.length > 1 ? ', uint256 whichExit' : '';
    const addrGuards = exit.plans
      .flatMap((pl) => pl.addr || [])
      .filter((pos, i, arr) => arr.indexOf(pos) === i && pos < exitSym)
      .map((pos) => [
        `        address addrArg_${pos} = address(uint160(uint256(a[${pos}])));`,
        `        if (!_validActor(addrArg_${pos})) return;`,
      ].join('\n'));
    const linkedCandSlots = new Set(
      resolvedLinks.filter((l) => l.candField?.kind === 'storage' && l.candField.fullSlot).map((l) => l.candField.slot.toString()),
    );
    const slotCollisionGuards = storage.plainSlots
      .map((slot, i) => (linkedCandSlots.has(slot.toString())
        ? null
        : `        if (address(uint160(uint256(s[${i}]))) == OLD || address(uint160(uint256(s[${i}]))) == NEW) return;`))
      .filter(Boolean);
    const encodeLines = exit.plans.length === 1
      ? [`        bytes memory data = ${encodePlanExpr(exit.selector, exit.plans[0], 'a')};`]
      : [
          `        if (whichExit >= ${exit.plans.length}) return;`,
          '        bytes memory data;',
          ...exit.plans.map(
            (pl, idx) => `        if (whichExit == ${idx}) data = ${encodePlanExpr(exit.selector, pl, 'a')};`,
          ),
        ];

    checks.push([
      `    function check_isl_liveness_${exit.index}(address caller, uint256 ethBal, bytes32[${exitSym}] memory a, bytes32[${plainCount}] memory s${extraParam}${whichParam}) public {`,
      '        if (!_validActor(caller)) return;',
      ...addrGuards,
      ...slotCollisionGuards,
      '        address peer = address(uint160(uint256(a[0])));',
      '        if (peer != address(0) && (peer == OLD || peer == NEW)) return;',
      ...(resolvedLinks.length > 0 ? ['        if (peer != address(0) && !_validActor(peer)) return;'] : []),
      '        vm.deal(OLD, ethBal);',
      '        vm.deal(NEW, ethBal);',
      `        if (!_seedWorld(OLD, caller, peer, s${extraArg}, false)) return;`,
      `        if (!_seedWorld(NEW, caller, peer, s${extraArg}, true)) return;`,
      '        if (!_holdsAll(OLD) || !_holdsAll(NEW)) return;',
      ...encodeLines,
      '        vm.prank(caller);',
      '        (bool okOld,) = OLD.call(data);',
      '        if (!okOld) return;',
      '        vm.prank(caller);',
      '        (bool okNew,) = NEW.call(data);',
      '        assert(okNew);',
      '    }',
    ].join('\n'));
  }

  const linkConstDecls = resolvedLinks.flatMap((lnk, j) => [
    ...(baseHex ? [`    address internal constant OLD_LINK_${j} = address(uint160(${lnk.oldAddrHex}));`] : []),
    `    address internal constant NEW_LINK_${j} = address(uint160(${lnk.newAddrHex}));`,
  ]);

  const setUpLines = [
    ...libraries.map((lib, i) => `        LIBRARIES[${i}] = _deploy(${linkedCodeExpr(lib.creation.hex, lib.creation.links)});`),
    ...(needsReverter ? ['        vm.etch(REVERTER, hex"fd");'] : []),
    ...resolvedLinks.flatMap((lnk, j) => [
      ...(baseHex ? [`        vm.etch(OLD_LINK_${j}, ${linkedCodeExpr(lnk.runtime.hex, lnk.runtime.links)});`] : []),
      `        vm.etch(NEW_LINK_${j}, ${linkedCodeExpr(lnk.runtime.hex, lnk.runtime.links)});`,
    ]),
    ...(baseHex ? [`        vm.etch(OLD, ${linkedCodeExpr(baseHex, baseLinks)});`] : []),
    `        vm.etch(NEW, ${linkedCodeExpr(candHex, candLinks)});`,
  ];

  const libHelpers = libraries.length > 0
    ? [
        '    function _deploy(bytes memory code) internal returns (address a) {',
        '        assembly { a := create(0, add(code, 0x20), mload(code)) }',
        '        require(a != address(0), "library deploy failed");',
        '    }',
        '',
        '    function _link(bytes memory code, uint256 offset, address libraryAddress) internal pure returns (bytes memory) {',
        '        bytes20 value = bytes20(libraryAddress);',
        '        for (uint256 i = 0; i < 20; i++) code[offset + i] = value[i];',
        '        return code;',
        '    }',
        '',
      ]
    : [];

  return [
    '// SPDX-License-Identifier: MIT',
    'pragma solidity ^0.8.20;',
    '',
    'interface Vm {',
    '    function store(address target, bytes32 slot, bytes32 value) external;',
    '    function load(address target, bytes32 slot) external view returns (bytes32);',
    '    function prank(address sender) external;',
    '    function etch(address target, bytes calldata code) external;',
    '    function deal(address who, uint256 newBalance) external;',
    '}',
    '',
    'contract IntentFirewallHarness {',
    '    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);',
    '    address internal constant OLD = address(uint160(0xA11CE));',
    '    address internal constant NEW = address(uint160(0xB0B));',
    ...(needsReverter ? ['    address internal constant REVERTER = address(uint160(0xBEEF));'] : []),
    ...linkConstDecls,
    ...(libraries.length > 0 ? [`    address[${libraries.length}] internal LIBRARIES;`] : []),
    '',
    '    function setUp() public {',
    ...setUpLines,
    '    }',
    '',
    ...libHelpers,
    validActorFn,
    '',
    `    function _seedWorld(address target, address caller, address peer, bytes32[${plainCount}] memory s${extraParam}, bool isNew) internal returns (bool) {`,
    ...seedBodyLines,
    '        return true;',
    '    }',
    '',
    ...holdsFns,
    '',
    '    function _holdsAll(address target) internal view returns (bool) {',
    `        return ${holdsAllBody};`,
    '    }',
    ...(encodeHelperLines.length ? ['', ...encodeHelperLines] : []),
    '',
    ...checks,
    '}',
    '',
  ].join('\n');
}

function summarizeCounterexample(ce) {
  if (!ce || typeof ce !== 'object') return null;
  const entries = Object.entries(ce)
    .filter(([k]) => !/(^|_)(s|m)\[|mCaller|mPeer/.test(k))
    .slice(0, 6)
    .map(([k, v]) => `${k.replace(/^p_/, '').replace(/_address|_uint\d+|_bytes\d+|_bool/g, '')}=${v}`);
  return entries.length ? entries.join(', ') : JSON.stringify(ce);
}

function checkUnitClosure(runtime, quietLibraries, linkBindings, partnerAddrBigInts) {
  const storageMap = new Map();
  for (const b of linkBindings) {
    if (b.field.kind === 'storage') {
      storageMap.set(
        b.field.slot,
        b.field.fullSlot ? b.addrBigInt : { offset: b.field.offset, value: b.addrBigInt },
      );
    }
  }
  const reach = analyze('0x' + runtime.hex, runtime.links, {
    features: true,
    quietLibraries,
    storage: storageMap,
    silentCallees: partnerAddrBigInts,
  });
  if (!reach.complete) {
    return { closed: false, reason: `incomplete reachability (${reach.reason})` };
  }
  const forbidden = reach.features.filter((op) => ['CALLCODE', 'CREATE', 'CREATE2', 'SELFDESTRUCT'].includes(op));
  if (forbidden.length > 0) {
    return { closed: false, reason: `reaches ${forbidden.join(', ')}` };
  }
  if (reach.delegatecalls.some((d) => !d.library)) {
    return { closed: false, reason: 'reaches unlinked DELEGATECALL' };
  }
  const hexAllowed = new Set([...partnerAddrBigInts].map((n) => n.toString(16)));
  for (const site of reach.callTargets || []) {
    if (!site.targets || site.targets.some((t) => !hexAllowed.has(t))) {
      return { closed: false, reason: `unlinked CALL target at pc ${site.pc}` };
    }
  }
  for (const site of reach.staticCallTargets || []) {
    const ok = site.targets && site.targets.every((t) => {
      if (t.startsWith('lib:')) return quietLibraries.has(Number(t.slice(4)));
      return hexAllowed.has(t);
    });
    if (!ok) {
      return { closed: false, reason: `unlinked STATICCALL target at pc ${site.pc}` };
    }
  }
  return { closed: true, reach };
}

/**
 * Evaluate one or more ISL specifications against a Candidate (and optional Baseline)
 * build artifact in a Foundry project, with optional multi-contract `links`
 * (`[{ field, contract, artifact? }]`), external library resolution, and ERC-7201
 * namespaced + struct/2D mapping storage models.
 */
async function verifyIntentFirewall({
  dir,
  candidate,
  baseline = null,
  candidateArtifact,
  baseArtifact = null,
  islSpecs = [],
  links = [],
}) {
  if (!Array.isArray(islSpecs) || islSpecs.length === 0) {
    throw new Error('Intent Firewall requires at least one ISL specification.');
  }

  const rawPartners = (links || []).map((lnk, idx) => {
    if (!lnk?.field || !lnk?.contract) {
      throw new Error('Each link requires { field, contract }.');
    }
    const art = lnk.artifact || findProjectArtifact(dir, lnk.contract);
    return {
      index: idx,
      field: String(lnk.field),
      contract: String(lnk.contract),
      artifact: art,
      oldAddrBigInt: 0x10000n + BigInt(idx * 2 + 1),
      newAddrBigInt: 0x10000n + BigInt(idx * 2 + 2),
      oldAddrHex: '0x' + (0x10000 + idx * 2 + 1).toString(16),
      newAddrHex: '0x' + (0x10000 + idx * 2 + 2).toString(16),
    };
  });

  const needsResolution = Boolean(
    dir && (
      hasLibraryDependencies(candidateArtifact) ||
      (baseArtifact && hasLibraryDependencies(baseArtifact)) ||
      rawPartners.some((p) => hasLibraryDependencies(p.artifact))
    ),
  );

  let candRuntime;
  let baseRuntime = null;
  let libraries = [];
  let quietLibraries = new Set();

  if (needsResolution) {
    const artifactList = [
      ...(baseArtifact ? [baseArtifact] : []),
      candidateArtifact,
      ...rawPartners.map((p) => p.artifact),
    ];
    const resolved = resolveBytecode(dir, artifactList);
    if (resolved.errors.length > 0 || resolved.implementations.some((u) => !u)) {
      throw new Error(`Candidate ${candidate} library resolution failed: ${resolved.errors.join('; ')}`);
    }
    let cursor = 0;
    if (baseArtifact) baseRuntime = resolved.implementations[cursor++].runtime;
    candRuntime = resolved.implementations[cursor++].runtime;
    rawPartners.forEach((p) => {
      p.runtime = resolved.implementations[cursor++].runtime;
    });
    libraries = resolved.libraries;
    const libAnalyses = libraries.map((lib) => analyze(lib.runtime.hex, lib.runtime.links, { features: true }));
    quietLibraries = quietLibraryIndices(libAnalyses);
  } else {
    const rawCandHex = candidateArtifact?.deployedBytecode?.object?.replace(/^0x/, '');
    if (!rawCandHex || !/^[0-9a-f]+$/i.test(rawCandHex)) {
      throw new Error(`Candidate ${candidate} has no linked runtime bytecode.`);
    }
    candRuntime = { hex: rawCandHex.toLowerCase(), links: [] };
    if (baseArtifact) {
      const rawBaseHex = baseArtifact?.deployedBytecode?.object?.replace(/^0x/, '');
      if (rawBaseHex && /^[0-9a-f]+$/i.test(rawBaseHex)) {
        baseRuntime = { hex: rawBaseHex.toLowerCase(), links: [] };
      }
    }
    for (const p of rawPartners) {
      const pHex = p.artifact?.deployedBytecode?.object?.replace(/^0x/, '');
      if (!pHex || !/^[0-9a-f]+$/i.test(pHex)) {
        throw new Error(`Linked contract ${p.contract} has no linked runtime bytecode.`);
      }
      p.runtime = { hex: pHex.toLowerCase(), links: [] };
    }
  }

  let allNamespaces = [];
  if (dir && fs.existsSync(path.join(dir, 'out'))) {
    try {
      allNamespaces = await namespaces(dir, cast);
    } catch {
      allNamespaces = [];
    }
  }
  const spacesFor = (hex) => allNamespaces.filter((ns) => hex.includes(hex32(ns.base).slice(2)));
  const candSpaces = spacesFor(candRuntime.hex);
  const baseSpaces = baseRuntime ? spacesFor(baseRuntime.hex) : [];

  const boundImmutableIds = new Set();
  let candHex = candRuntime.hex;
  let baseHex = baseRuntime ? baseRuntime.hex : null;

  const resolvedLinks = [];
  let linkClosureError = null;

  for (const p of rawPartners) {
    const candField = resolveFieldBinding(candidateArtifact, candSpaces, p.field);
    if (!candField) {
      throw new Error(`Candidate ${candidate} has no address/contract field matching link "${p.field}".`);
    }
    const baseField = baseArtifact ? resolveFieldBinding(baseArtifact, baseSpaces, p.field) : null;
    if (candField.kind === 'immutable') {
      candHex = spliceImmutableAddress(candHex, candField.refs, p.newAddrHex);
      boundImmutableIds.add(candField.astId);
    }
    if (baseHex && baseField?.kind === 'immutable') {
      baseHex = spliceImmutableAddress(baseHex, baseField.refs, p.oldAddrHex);
    }

    const partnerReach = analyze('0x' + p.runtime.hex, p.runtime.links, { features: true, quietLibraries });
    const partnerForeign = partnerReach.features.filter((op) =>
      FOREIGN_OPS.includes(op) && !(op === 'DELEGATECALL' && partnerReach.delegatecalls.every((d) => d.library)),
    );
    const partnerUsedLibs = new Set(p.runtime.links.map((l) => l.library));
    const partnerLoudLib = [...partnerUsedLibs].some((idx) => !quietLibraries.has(idx));
    if (!partnerReach.complete || partnerForeign.length > 0 || partnerLoudLib) {
      linkClosureError = `Linked contract ${p.contract} is not provably silent (${!partnerReach.complete ? partnerReach.reason : partnerForeign.join(', ') || 'non-quiet library'}).`;
    }

    const pSpaces = spacesFor(p.runtime.hex);
    resolvedLinks.push({
      ...p,
      candField,
      baseField,
      storage: collectStorageModel(p.artifact, pSpaces),
    });
  }

  const storage = collectStorageModel(candidateArtifact, candSpaces);
  const callModel = buildMutatingCallModel(candidateArtifact.abi);
  const sharedExits = baseArtifact ? collectSharedExitShapes(baseArtifact.abi, candidateArtifact.abi) : [];
  const immRefIds = Object.keys(candidateArtifact?.deployedBytecode?.immutableReferences || {});
  const hasUnboundImmutables = immRefIds.some((id) => !boundImmutableIds.has(id));

  const reachability = analyze('0x' + candHex, candRuntime.links, { features: true, quietLibraries });
  const features = new Set(reachability.features || []);
  const usedLibIndices = new Set(candRuntime.links.map((l) => l.library));
  const allLibsQuiet = [...usedLibIndices].every((idx) => quietLibraries.has(idx));
  const hasUnquietDelegatecall = features.has('DELEGATECALL') && (
    !reachability.complete ||
    !allLibsQuiet ||
    reachability.delegatecalls.some((d) => !d.library)
  );
  const hasHardForeignOp = ['CALLCODE', 'CREATE', 'CREATE2', 'SELFDESTRUCT'].some((op) => features.has(op));

  let linksDischargeCalls = false;
  let baseLinksDischargeCalls = true;
  if (resolvedLinks.length > 0 && !linkClosureError) {
    const newPartnerSet = new Set(resolvedLinks.map((l) => l.newAddrBigInt));
    const candClosure = checkUnitClosure(
      { hex: candHex, links: candRuntime.links },
      quietLibraries,
      resolvedLinks.map((l) => ({ field: l.candField, addrBigInt: l.newAddrBigInt })),
      newPartnerSet,
    );
    linksDischargeCalls = candClosure.closed;
    if (!candClosure.closed) linkClosureError = `Candidate call graph not closed by links: ${candClosure.reason}.`;

    if (baseHex && linksDischargeCalls) {
      const oldPartnerSet = new Set(resolvedLinks.filter((l) => l.baseField).map((l) => l.oldAddrBigInt));
      const baseClosure = checkUnitClosure(
        { hex: baseHex, links: baseRuntime.links },
        quietLibraries,
        resolvedLinks.filter((l) => l.baseField).map((l) => ({ field: l.baseField, addrBigInt: l.oldAddrBigInt })),
        oldPartnerSet,
      );
      baseLinksDischargeCalls = baseClosure.closed;
    }
  }

  // Single-contract instruction-level CEI: complete reachability, no hard foreign
  // opcodes or unquiet DELEGATECALL, no STATICCALL, and zero state accesses after CALL.
  const ceiOrderedCall = !linksDischargeCalls &&
    resolvedLinks.length === 0 &&
    reachability.complete &&
    !hasHardForeignOp &&
    !hasUnquietDelegatecall &&
    !features.has('STATICCALL') &&
    features.has('CALL') &&
    Array.isArray(reachability.lateState) &&
    reachability.lateState.length === 0;

  const hasMutableExternalCall = linksDischargeCalls
    ? false
    : ceiOrderedCall
      ? false
      : (['CALL', 'CALLCODE', 'CREATE', 'CREATE2'].some((op) => features.has(op)) || hasUnquietDelegatecall || !reachability.complete);

  const hasPreserveExternalCall = linksDischargeCalls && baseLinksDischargeCalls
    ? false
    : hasMutableExternalCall;

  const hasStaticExternalCall = !linksDischargeCalls && features.has('STATICCALL');
  let exitLivenessEvaluated = false;

  const claims = [];
  const declaredInvariants = [];
  const islDigests = [];

  for (const specItem of islSpecs) {
    const label = specItem.name || 'policy.isl';
    const source = specItem.source;
    const sha256 = createHash('sha256').update(source, 'utf8').digest('hex');
    islDigests.push(sha256);

    let profile;
    try {
      profile = detectISLProfile(source);
    } catch (error) {
      claims.push({
        id: `isl.${label}.syntax`,
        category: 'intent-firewall',
        source: 'guardefi-isl-compiler',
        epistemicClass: 'PROVEN',
        outcome: 'violated',
        mandatory: true,
        detail: error.message,
      });
      continue;
    }

    if (profile === 'getter') {
      let compiled;
      try {
        compiled = compileISL(source, candidateArtifact.abi);
      } catch (error) {
        claims.push({
          id: `isl.${label}.binding`,
          category: 'intent-firewall',
          source: 'guardefi-isl-compiler',
          epistemicClass: 'PROVEN',
          outcome: 'violated',
          mandatory: true,
          detail: `Candidate ${candidate} breaks ISL getter binding: ${error.message}`,
        });
        continue;
      }

      let baseBound = false;
      if (baseArtifact) {
        try {
          compileISL(source, baseArtifact.abi);
          baseBound = true;
        } catch {
          baseBound = false;
        }
      }

      for (const p of compiled.properties) declaredInvariants.push(p.id);

      if (!storage.supported) {
        for (const p of compiled.properties) {
          claims.push({
            id: `isl.${p.id}`,
            category: 'intent-firewall',
            source: 'guardefi-isl-firewall',
            epistemicClass: 'UNKNOWN',
            outcome: 'unresolved',
            mandatory: true,
            detail: `Contract exceeds ${MAX_SLOTS} plain storage slots; symbolic ISL regression skipped.`,
          });
        }
        continue;
      }

      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-isl-fw-'));
      try {
        const runExitLiveness = Boolean(baseHex && baseBound && sharedExits.length > 0 && !exitLivenessEvaluated);
        if (runExitLiveness) exitLivenessEvaluated = true;
        fs.writeFileSync(path.join(tmp, 'foundry.toml'), '[profile.default]\nsrc = "src"\ntest = "test"\nout = "out"\nvia_ir = false\n');
        fs.mkdirSync(path.join(tmp, 'test'), { recursive: true });
        const harness = buildGetterRegressionHarness({
          candHex,
          candLinks: candRuntime.links,
          baseHex,
          baseLinks: baseRuntime?.links || [],
          libraries,
          resolvedLinks,
          baseBound,
          compiled,
          storage,
          callModel,
          sharedExits: runExitLiveness ? sharedExits : [],
          needsEthDeal: Boolean(ceiOrderedCall || features.has('CALLVALUE') || features.has('SELFBALANCE') || features.has('CALL')),
          needsReverter: ceiOrderedCall,
        });
        fs.writeFileSync(path.join(tmp, 'test', 'IntentFirewallHarness.t.sol'), harness);

        const halmosRes = await runHalmos(tmp, 'IntentFirewallHarness', [
          '--solver', halmosSolver(),
          '--solver-timeout-assertion', '15s',
          '--loop', '2',
        ]);
        const canUpgradeTimeout = !hasMutableExternalCall && !hasUnboundImmutables;
        if (canUpgradeTimeout) {
          for (const altSolver of ['bitwuzla-abs', 'yices', 'z3']) {
            const timedOut = Object.keys(halmosRes).filter((k) => checkerStatus(halmosRes[k]) === 'timeout');
            if (timedOut.length === 0) break;
            const pattern = `^(${timedOut.join('|')})\\(`;
            const fallbackRes = await runHalmos(tmp, 'IntentFirewallHarness', [
              '--function', pattern,
              '--solver', altSolver,
              '--solver-timeout-assertion', '15s',
              '--loop', '2',
            ]);
            for (const checkName of timedOut) {
              const fb = fallbackRes[checkName];
              if (fb && checkerStatus(fb) !== 'timeout' && checkerStatus(fb) !== 'error') {
                halmosRes[checkName] = fb;
              }
            }
          }
        }

        const linkBoundTag = linksDischargeCalls
          ? `linked-contracts:${resolvedLinks.map((l) => `${l.field}->${l.contract}`).join(',')}`
          : null;
        const partnerHasUnmodeledDynamic = resolvedLinks.some((l) => l.storage.hasUnmodeledDynamic || !l.storage.supported);

        const commonModelBounds = [
          ...(storage.addressMappingEntries.length > 0 ? ['address-mappings:2-keys'] : []),
          ...(storage.nestedAddressMappingSlots.length > 0 ? ['nested-address-mappings:2-pairs'] : []),
          ...(storage.hasUnmodeledDynamic ? ['unmodeled-dynamic-storage'] : []),
          ...(hasUnboundImmutables ? ['template-immutables-zeroed'] : []),
          ...(hasStaticExternalCall ? ['unmodeled-staticcall-return'] : []),
          ...(libraries.length > 0 ? [`linked-libraries:${libraries.length}`] : []),
          ...(linkBoundTag ? [linkBoundTag] : []),
          ...(partnerHasUnmodeledDynamic ? ['partner-unmodeled-dynamic-storage'] : []),
          ...(ceiOrderedCall ? ['cei-ordered-external-call'] : []),
        ];

        const bounds = [
          ...(callModel.dynamicBounded ? ['calldata:bounded-dynamic-lengths'] : []),
          ...commonModelBounds,
        ];

        compiled.properties.forEach((p, idx) => {
          const k = idx + 1;
          if (baseHex && baseBound) {
            const pres = halmosRes[`check_isl_preserve_${k}`];
            const st = checkerStatus(pres);
            const presBounds = [
              ...(pres?.boundedLoops > 0 ? [`loops:${pres.boundedLoops}`] : []),
              ...commonModelBounds,
            ];
            claims.push({
              id: `isl.preserve.${p.id}`,
              category: 'intent-firewall',
              source: 'guardefi-isl-firewall',
              epistemicClass: st === 'violated' ? 'PROVEN' : hasPreserveExternalCall ? 'UNKNOWN' : st === 'proven' ? (presBounds.length ? 'BOUNDED' : 'PROVEN') : 'UNKNOWN',
              outcome: st === 'violated' ? 'violated' : hasPreserveExternalCall ? 'unresolved' : (st === 'proven' || st === 'bounded') ? 'satisfied' : 'unresolved',
              mandatory: true,
              detail: st === 'violated'
                ? `Candidate violates ISL state preservation on ${p.id} (${summarizeCounterexample(pres?.counterexample) || 'counterexample'}).`
                : hasPreserveExternalCall
                  ? (linkClosureError || `External or incomplete bytecode reachability leaves ${p.id} preservation unresolved.`)
                  : `Same-storage ISL getter invariant ${p.id} preserved from ${baseline} to ${candidate}.`,
              bounds: presBounds,
              counterexample: st === 'violated' ? summarizeCounterexample(pres?.counterexample) : null,
            });
          }

          const trans = halmosRes[`check_isl_transition_${k}`];
          const st = checkerStatus(trans);
          const transBounds = [
            ...bounds,
            ...(callModel.shapeLimitExceeded ? ['calldata:shape-limit'] : []),
            ...(trans?.boundedLoops > 0 ? [`loops:${trans.boundedLoops}`] : []),
          ];
          const unmodeledTransition = hasMutableExternalCall || hasUnboundImmutables || callModel.shapeLimitExceeded;
          claims.push({
            id: `isl.transition.${p.id}`,
            category: 'intent-firewall',
            source: 'guardefi-isl-firewall',
            epistemicClass: st === 'violated' ? 'PROVEN' : unmodeledTransition ? 'UNKNOWN' : st === 'proven' ? (transBounds.length ? 'BOUNDED' : 'PROVEN') : st === 'bounded' ? 'BOUNDED' : 'UNKNOWN',
            outcome: st === 'violated' ? 'violated' : unmodeledTransition ? 'unresolved' : (st === 'proven' || st === 'bounded') ? 'satisfied' : 'unresolved',
            mandatory: true,
            detail: st === 'violated'
              ? `Candidate state transition violates ISL invariant ${p.id} (${summarizeCounterexample(trans?.counterexample) || 'counterexample'}).`
              : callModel.shapeLimitExceeded
                ? `Mutating function exceeds canonical ABI symbolic shape limits; ${p.id} transition remains unresolved.`
                : (hasMutableExternalCall || hasUnboundImmutables)
                  ? (linkClosureError || `External calls or unbound immutables leave ${p.id} inductive transition unresolved.`)
                  : `ISL invariant ${p.id} preserved across state transitions.`,
            bounds: transBounds,
            counterexample: st === 'violated' ? summarizeCounterexample(trans?.counterexample) : null,
          });
        });

        if (runExitLiveness) {
          for (const exit of sharedExits) {
            if (!exit.supported) {
              claims.push({
                id: `isl.liveness.${exit.sig}`,
                category: 'intent-firewall',
                source: 'guardefi-isl-firewall',
                epistemicClass: 'UNKNOWN',
                outcome: 'unresolved',
                mandatory: true,
                detail: `Exit function ${exit.sig} exceeds canonical ABI symbolic shape limits; liveness preservation unresolved.`,
                bounds: ['calldata:shape-limit'],
                counterexample: null,
              });
              continue;
            }
            const liveRes = halmosRes[`check_isl_liveness_${exit.index}`];
            const st = checkerStatus(liveRes);
            const liveBounds = [
              ...(exit.dynamicBounded ? ['calldata:bounded-dynamic-lengths'] : []),
              ...commonModelBounds,
              ...(liveRes?.boundedLoops > 0 ? [`loops:${liveRes.boundedLoops}`] : []),
            ];
            const unmodeledExit = hasPreserveExternalCall || hasUnboundImmutables;
            claims.push({
              id: `isl.liveness.${exit.sig}`,
              category: 'intent-firewall',
              source: 'guardefi-isl-firewall',
              epistemicClass: st === 'violated' ? 'PROVEN' : unmodeledExit ? 'UNKNOWN' : st === 'proven' ? (liveBounds.length ? 'BOUNDED' : 'PROVEN') : st === 'bounded' ? 'BOUNDED' : 'UNKNOWN',
              outcome: st === 'violated' ? 'violated' : unmodeledExit ? 'unresolved' : (st === 'proven' || st === 'bounded') ? 'satisfied' : 'unresolved',
              mandatory: true,
              detail: st === 'violated'
                ? `Candidate introduces a revert on user exit ${exit.sig} where ${baseline} succeeded (${summarizeCounterexample(liveRes?.counterexample) || 'counterexample'}).`
                : unmodeledExit
                  ? (linkClosureError || `External calls or unbound immutables leave ${exit.sig} exit-liveness preservation unresolved.`)
                  : `User exit ${exit.sig} preserves baseline execution liveness across valid states.`,
              bounds: liveBounds,
              counterexample: st === 'violated' ? summarizeCounterexample(liveRes?.counterexample) : null,
            });
          }
        }
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
      }
    } else {
      // Transaction Behavior Profile (engine 2.3): sound storage-frame verification (core/isl/behavior-verify).
      // A successful call must satisfy pre and post AND leave every other declared storage field unchanged.
      // Without a project adapter (<policy>.adapter.sol) only arbitrary-state checks run: a pass is BOUNDED.
      let report;
      try {
        report = await verifyBehaviors({ policySource: source, project: dir, contract: candidate, adapterSource: specItem.adapter ?? null });
      } catch (error) {
        claims.push({
          id: `isl.${label}.behavior-binding`,
          category: 'intent-firewall',
          source: 'guardefi-isl-compiler',
          epistemicClass: 'PROVEN',
          outcome: 'violated',
          mandatory: true,
          detail: `Candidate ${candidate} breaks ISL behavior binding: ${error.message}`,
        });
        continue;
      }
      if (!report.behaviors.length) {
        claims.push({ id: `isl.${label}.behavior-verification`, category: 'intent-firewall', source: 'guardefi-isl-behavior',
          epistemicClass: 'UNKNOWN', outcome: 'unresolved', mandatory: true,
          detail: `Behavior verification produced no result: ${report.notes.join(' ') || 'no behaviors checked'}`, bounds: report.limits });
        continue;
      }
      for (const b of report.behaviors) {
        declaredInvariants.push(b.id);
        const violated = b.status === 'VIOLATED';
        const satisfied = b.status === 'PROVEN' || b.status === 'PROVEN_UNDER_ASSUMPTIONS';
        const exact = b.status === 'PROVEN' && report.mode === 'full';
        const failed = b.checks.filter((c) => c.status === 'violated');
        claims.push({
          id: `isl.behavior.${b.id}`,
          category: 'intent-firewall',
          source: 'guardefi-isl-behavior',
          epistemicClass: violated ? 'PROVEN' : satisfied ? (exact ? 'PROVEN' : 'BOUNDED') : 'UNKNOWN',
          outcome: violated ? 'violated' : satisfied ? 'satisfied' : 'unresolved',
          mandatory: true,
          detail: violated
            ? `Candidate violates ISL behavior ${b.id}: ${failed.map((c) => `${c.kind} ${c.name}`).join(', ')} (start state ${b.startState}${b.startState === 'any' ? ', which may be unreachable' : ''}).`
            : satisfied
              ? `Candidate satisfies ISL behavior ${b.id}, including the storage frame${b.assumptions.length ? `, under ${b.assumptions.length} unproven assumption(s)` : ''}${report.mode === 'any-state' ? '; deployed-state availability not checked (no adapter)' : ''}.`
              : `ISL behavior ${b.id} is ${b.status}: ${[...b.reasons, ...report.notes].join(' ') || 'not every check was proven'}.`,
          bounds: [...(report.mode === 'any-state' ? ['no-adapter:any-state-only'] : []), ...b.assumptions.map((a) => `assumption:${a}`)],
          counterexample: violated ? summarizeCounterexample(failed[0]?.counterexample) : null,
          verification: { status: b.status, mode: report.mode, maps: b.status ? b.maps : {}, digests: report.digests },
        });
      }
    }
  }

  const combinedIslDigest = createHash('sha256').update(islDigests.join(':'), 'utf8').digest('hex');
  const rawCandDigestHex = candidateArtifact?.deployedBytecode?.object?.replace(/^0x/, '') || candRuntime.hex;
  const rawBaseDigestHex = baseArtifact?.deployedBytecode?.object?.replace(/^0x/, '') || null;
  const canHashCand = /^[0-9a-f]+$/i.test(rawCandDigestHex) ? rawCandDigestHex : candRuntime.hex;
  const canHashBase = rawBaseDigestHex && /^[0-9a-f]+$/i.test(rawBaseDigestHex) ? rawBaseDigestHex : baseRuntime?.hex || null;

  const [candCodehash, baseCodehash, islSpecHash] = await Promise.all([
    cast(['keccak', '0x' + canHashCand]),
    canHashBase ? cast(['keccak', '0x' + canHashBase]) : null,
    cast(['keccak', '0x' + Buffer.from(combinedIslDigest, 'utf8').toString('hex')]),
  ]);

  const receipt = createReleaseReceipt({
    id: `intent-${candidate}-${Date.now()}`,
    protocol: dir ? path.basename(dir) : candidate,
    baseline: baseline && baseCodehash ? { name: baseline, bytecodeHash: baseCodehash } : null,
    candidate: { name: candidate, bytecodeHash: candCodehash },
    intent: {
      format: 'isl',
      specHash: islSpecHash,
      islSha256: islDigests.length === 1 ? islDigests[0] : combinedIslDigest,
      declaredInvariants,
    },
    claims,
    openObligations: claims.filter((c) => c.outcome === 'unresolved').length,
  });

  return {
    schema: 'guardefi.intent-firewall.v1',
    candidate,
    baseline,
    decision: receipt.decision,
    islSha256: receipt.intent.islSha256,
    specHash: islSpecHash,
    declaredInvariants,
    ...(resolvedLinks.length > 0
      ? {
          links: resolvedLinks.map((l) => ({
            field: l.field,
            contract: l.contract,
            binding: l.candField.kind,
            closed: linksDischargeCalls,
          })),
        }
      : {}),
    claims,
    receipt,
  };
}

module.exports = { detectISLProfile, collectStorageModel, verifyIntentFirewall };
