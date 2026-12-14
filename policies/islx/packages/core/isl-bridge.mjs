import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const WHOLESTACK_ISL_CORE_PATH =
  process.env.WHOLESTACK_ISL_CORE_PATH || '';

const CORE_DIR = dirname(fileURLToPath(import.meta.url));
export const ISLX_KERNEL_PATH = resolve(CORE_DIR, '../kernel/index.mjs');

let preloadedKernel = null;
let kernelLoadError = null;
try {
  if (existsSync(ISLX_KERNEL_PATH)) {
    const kmod = await import(pathToFileURL(ISLX_KERNEL_PATH).href);
    if (typeof kmod.compileExecutableIslx === 'function') {
      preloadedKernel = kmod;
    }
  }
} catch (err) {
  kernelLoadError = err?.message || String(err);
}

export async function ensureKernelLoaded() {
  if (preloadedKernel) return preloadedKernel;
  try {
    if (existsSync(ISLX_KERNEL_PATH)) {
      const kmod = await import(pathToFileURL(ISLX_KERNEL_PATH).href);
      if (typeof kmod.compileExecutableIslx === 'function') {
        preloadedKernel = kmod;
        kernelLoadError = null;
        return preloadedKernel;
      }
    }
  } catch (err) {
    kernelLoadError = err?.message || String(err);
  }
  return null;
}

export function getKernelBridgeStatus() {
  return {
    available: Boolean(preloadedKernel?.compileExecutableIslx),
    path: ISLX_KERNEL_PATH,
    error: kernelLoadError,
  };
}

/**
 * Comment- and string-aware balanced-brace extractor for `implementation { ... }` blocks.
 * Delegates to `packages/kernel` `extractImplementationBlock` whenever loaded.
 */
export function extractImplementationBlock(sourceText) {
  if (typeof preloadedKernel?.extractImplementationBlock === 'function') {
    return preloadedKernel.extractImplementationBlock(sourceText);
  }
  const src = String(sourceText || '');
  const len = src.length;
  let i = 0;
  let implStart = -1;
  let braceStart = -1;

  while (i < len) {
    const ch = src[i];
    const next = src[i + 1];
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < len && src[i] !== '\n') i++;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < len && !(src[i] === '*' && src[i + 1] === '/')) i++;
      i += 2;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const q = ch;
      i++;
      while (i < len && src[i] !== q) {
        if (src[i] === '\\') i++;
        i++;
      }
      i++;
      continue;
    }
    if (
      src.slice(i, i + 14) === 'implementation' &&
      (i === 0 || !/[A-Za-z0-9_]/.test(src[i - 1])) &&
      (i + 14 >= len || !/[A-Za-z0-9_]/.test(src[i + 14]))
    ) {
      let j = i + 14;
      while (j < len && /\s/.test(src[j])) j++;
      if (src[j] === '{') {
        implStart = i;
        braceStart = j;
        break;
      }
    }
    i++;
  }

  if (implStart === -1 || braceStart === -1) {
    return { pureIslSource: src, implementationSource: '', hasImplementation: false };
  }

  let depth = 0;
  let end = -1;
  let k = braceStart;
  while (k < len) {
    const ch = src[k];
    const next = src[k + 1];
    if (ch === '/' && next === '/') {
      k += 2;
      while (k < len && src[k] !== '\n') k++;
      continue;
    }
    if (ch === '/' && next === '*') {
      k += 2;
      while (k < len && !(src[k] === '*' && src[k + 1] === '/')) k++;
      k += 2;
      continue;
    }
    if (ch === '"' || ch === "'") {
      const q = ch;
      k++;
      while (k < len && src[k] !== q) {
        if (src[k] === '\\') k++;
        k++;
      }
      k++;
      continue;
    }
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) {
        end = k;
        break;
      }
    }
    k++;
  }

  if (end === -1) {
    return { pureIslSource: src, implementationSource: '', hasImplementation: false };
  }

  const implementationSource = src.slice(braceStart + 1, end).trim();
  const pureIslSource = src.slice(0, implStart) + src.slice(end + 1);
  return { pureIslSource, implementationSource, hasImplementation: true };
}

export function compileExecutableViaKernel(
  implementationSource,
  { domain = 'Unknown', declaredEffects = null, capabilityIrMap = null, capabilityRegistry = null } = {},
) {
  if (!preloadedKernel || typeof preloadedKernel.compileExecutableIslx !== 'function') {
    return {
      available: false,
      ok: true,
      errors: [],
      programIr: null,
      irHash: null,
    };
  }
  const capSource = capabilityRegistry || capabilityIrMap;
  const res = preloadedKernel.compileExecutableIslx(implementationSource, {
    domain,
    declaredEffects,
    ...(capabilityIrMap ? { capabilityIrMap } : {}),
    ...(capabilityRegistry ? { capabilityRegistry } : {}),
  });
  if (
    res.ok &&
    res.programIr &&
    !res.programIr.linked &&
    capSource &&
    Array.isArray(res.programIr.imports) &&
    res.programIr.imports.length > 0 &&
    typeof preloadedKernel.linkCapabilities === 'function'
  ) {
    const linked = preloadedKernel.linkCapabilities(res.programIr, capSource, {
      declaredEffects,
    });
    if (!linked.ok) {
      return {
        available: true,
        ok: false,
        errors: linked.errors || [{ code: 'CAPABILITY_LINK_FAILED', message: 'Failed to link capabilities' }],
        programIr: null,
        irHash: null,
      };
    }
    return {
      available: true,
      ok: true,
      errors: [],
      programIr: linked.programIr || linked,
      irHash: linked.irHash || res.irHash,
      linkedCapabilities: linked.linkedCapabilities || [],
      linked: true,
    };
  }
  return {
    available: true,
    ...res,
  };
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalJson).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  const pairs = [];
  for (const k of keys) {
    if (value[k] === undefined) continue;
    pairs.push(JSON.stringify(k) + ':' + canonicalJson(value[k]));
  }
  return '{' + pairs.join(',') + '}';
}

export function sha256(input) {
  const payload = typeof input === 'string' ? input : canonicalJson(input);
  return createHash('sha256').update(payload).digest('hex');
}

export function deepFreeze(obj) {
  if (obj && typeof obj === 'object' && !Object.isFrozen(obj)) {
    Object.values(obj).forEach(deepFreeze);
    Object.freeze(obj);
  }
  return obj;
}

/**
 * Canonical .islx / ISL transfer specification reference.
 * Parses cleanly through WholeStack isl-core `parseIslDomain` with zero errors
 * while exercising quantifiers (all, any, count, sum), old(...) pre-state references,
 * entity permissions, lifecycle state transitions, and explicit behavioral effects.
 */
export const DEFAULT_TRANSFER_ISLX_SOURCE = `domain IslxLedger {
  version: "1.0.0"

  entity Account {
    id: String [unique]
    owner: String
    available: Int
    reserved: Int
    status: String

    invariants {
      available >= 0
      reserved >= 0
    }

    permissions {
      read: owner
      write: owner
      delete: owner
    }

    lifecycle {
      active -> frozen
      frozen -> closed
    }
  }

  entity Transfer {
    key: String [unique]
    actor: String
    sender: String
    reviewedRecipient: String
    requestedRecipient: String
    amount: Int
    status: String
    providerTxId: String

    invariants {
      amount > 0
      requestedRecipient == reviewedRecipient
      actor == sender
    }

    lifecycle {
      reserved -> unknown
      unknown -> reserved
      reserved -> confirmed
      unknown -> confirmed
      confirmed -> completed
      reserved -> failed
      unknown -> failed
    }
  }

  entity ProviderReceipt {
    key: String [unique]
    providerTxId: String
    providerStatus: String
    amount: Int
    recipient: String
  }

  behavior SubmitTransfer [effects: "reserve, submit, lookup, settle"] {
    description: "Move integer minor units between accounts through a simulated settlement provider."

    actors {
      Owner {
        must: authenticated
      }
    }

    input {
      key: String
      actor: String
      sender: String
      reviewedRecipient: String
      requestedRecipient: String
      amount: Int
    }

    output {
      success: Transfer
    }

    preconditions {
      input.actor == input.sender
      input.requestedRecipient == input.reviewedRecipient
      input.amount > 0
      sender.available >= input.amount
      sender.status == "active"
    }

    postconditions {
      success implies {
        result.status == "completed"
        result.recipient == input.reviewedRecipient
        old(sender.available) - input.amount == sender.available
        old(reviewedRecipient.available) + input.amount == reviewedRecipient.available
        all(Account, a => a.available >= 0 and a.reserved >= 0)
        sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))
        count(Transfer, t => t.key == input.key and t.status == "completed") == 1
        any(ProviderReceipt, r => r.key == input.key and r.providerStatus == "confirmed")
      }
    }

    invariants {
      all(Account, a => a.available >= 0 and a.reserved >= 0)
      sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))
    }
  }

  behavior HandleSettlementWebhook [effects: "webhook, settle"] {
    description: "Process asynchronous settlement confirmation or failure webhook from provider."

    actors {
      ProviderWebhook {
        must: authenticated
      }
    }

    input {
      deliveryId: String
      key: String
      providerStatus: String
      amount: Int
      recipient: String
    }

    output {
      success: Transfer
    }

    preconditions {
      input.amount > 0
      input.providerStatus == "confirmed" or input.providerStatus == "failed"
    }

    postconditions {
      success implies {
        old(transfer.status) == "completed" implies recipient.available == old(recipient.available)
        sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))
        count(Transfer, t => t.key == input.key and t.status == "completed") <= 1
      }
    }
  }

  behavior FreezeAccount [effects: "freeze"] {
    description: "Freeze or close an account while enforcing referential lifecycle integrity for non-terminal transfers."

    actors {
      Owner {
        must: authenticated
      }
    }

    input {
      accountId: String
      actor: String
    }

    output {
      success: Account
    }

    preconditions {
      input.actor == account.owner
      count(Transfer, t => t.sender == input.accountId and (t.status == "reserved" or t.status == "unknown")) == 0
    }

    postconditions {
      success implies {
        result.status == "frozen"
        all(Account, a => a.available >= 0 and a.reserved >= 0)
      }
    }
  }

  invariants LedgerConservation {
    all(Account, a => a.available >= 0 and a.reserved >= 0)
    sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))
  }
}
`;

// Dynamic lazy-loaded bridge to WholeStack isl-core
let cachedIslCore = undefined;
let islCoreLoadError = null;

async function loadIslCoreModule() {
  if (cachedIslCore !== undefined) return cachedIslCore;
  try {
    if (existsSync(WHOLESTACK_ISL_CORE_PATH)) {
      const mod = await import(pathToFileURL(WHOLESTACK_ISL_CORE_PATH).href);
      if (typeof mod.parseIslDomain === 'function') {
        cachedIslCore = mod;
        return cachedIslCore;
      }
    }
  } catch (err) {
    islCoreLoadError = err?.message || String(err);
  }
  cachedIslCore = null;
  return null;
}

// Kick off top-level preload so synchronous compileXyqosSpec can use parseIslDomain immediately
let preloadedIslCore = null;
try {
  if (existsSync(WHOLESTACK_ISL_CORE_PATH)) {
    const mod = await import(pathToFileURL(WHOLESTACK_ISL_CORE_PATH).href);
    if (typeof mod.parseIslDomain === 'function') {
      preloadedIslCore = mod;
      cachedIslCore = mod;
    }
  }
} catch (err) {
  islCoreLoadError = err?.message || String(err);
}

export function getIslCoreBridgeStatus() {
  return {
    available: Boolean(preloadedIslCore?.parseIslDomain),
    path: WHOLESTACK_ISL_CORE_PATH,
    error: islCoreLoadError,
  };
}

/**
 * Normalize Xyqos `.xyq` syntactic sugar into standard ISL before invoking `parseIslDomain`:
 * 1) `effects { reserve, submit, lookup, settle }` inside behavior blocks -> extracted & lowered to `[effects: "..."]`
 * 2) Colon-style quantifiers `all(a in Account: pred)` -> `all(Account, a => pred)`
 * Preserves line counts and captures extracted behavior-level effect declarations losslessly.
 */
function preprocessXyqosSugar(sourceText) {
  const extractedEffectsByBehavior = new Map();
  let normalized = String(sourceText || '');

  // Convert colon-style quantifiers: all(a in Coll: pred) -> all(Coll, a => pred)
  normalized = normalized.replace(
    /\b(all|any|none|count|sum|filter)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s+in\s+([A-Za-z_][A-Za-z0-9_.]*)\s*:/g,
    '$1($3, $2 =>',
  );

  // Extract standalone `effects { ... }` blocks inside behaviors and rewrite into behavior annotations
  const behaviorHeaderRe = /\bbehavior\s+([A-Za-z_][A-Za-z0-9_]*)(\s*\[[^\]]*\])?\s*\{/g;
  const behaviorPositions = [];
  let m;
  while ((m = behaviorHeaderRe.exec(normalized)) !== null) {
    behaviorPositions.push({
      name: m[1],
      start: m.index,
      braceStart: m.index + m[0].length - 1,
    });
  }

  // Find matching closing brace for each behavior and check for `effects { ... }`
  const edits = [];
  for (const b of behaviorPositions) {
    let depth = 0;
    let end = -1;
    for (let i = b.braceStart; i < normalized.length; i++) {
      const ch = normalized[i];
      if (ch === '{') depth++;
      else if (ch === '}') {
        depth--;
        if (depth === 0) {
          end = i;
          break;
        }
      }
    }
    if (end === -1) continue;
    const body = normalized.slice(b.braceStart + 1, end);
    const effectsBlockRe = /\beffects\s*\{([^}]*)\}/g;
    let em;
    while ((em = effectsBlockRe.exec(body)) !== null) {
      const items = em[1]
        .split(/[\s,;]+/)
        .map((s) => s.replace(/^["']|["']$/g, '').trim())
        .filter(Boolean);
      const prev = extractedEffectsByBehavior.get(b.name) || [];
      extractedEffectsByBehavior.set(b.name, [...new Set([...prev, ...items])]);
      edits.push({
        from: b.braceStart + 1 + em.index,
        to: b.braceStart + 1 + em.index + em[0].length,
        replacement: '',
      });
    }
  }

  // Apply removals back-to-front so offsets stay valid
  edits.sort((a, b) => b.from - a.from);
  for (const ed of edits) {
    normalized = normalized.slice(0, ed.from) + ed.replacement + normalized.slice(ed.to);
  }

  return { normalizedSource: normalized, extractedEffectsByBehavior };
}

/**
 * Lossless recursive serializer for WholeStack ISL AST expressions.
 * Strips volatile source-location offsets while preserving 100% of expression semantics
 * including quantifiers (all, any, none, count, sum, filter), old(...) pre-state expressions,
 * implications, logical/binary/unary operators, member paths, calls, and literals.
 */
export function normalizeIslExpr(node, metrics = null) {
  if (!node || typeof node !== 'object') return node;

  switch (node.kind) {
    case 'Identifier':
      return { kind: 'Identifier', name: node.name };
    case 'NumberLiteral':
      return { kind: 'NumberLiteral', value: node.value, isFloat: Boolean(node.isFloat) };
    case 'StringLiteral':
      return { kind: 'StringLiteral', value: node.value };
    case 'BooleanLiteral':
      return { kind: 'BooleanLiteral', value: Boolean(node.value) };
    case 'NullLiteral':
      return { kind: 'NullLiteral', value: null };
    case 'DurationLiteral':
      return { kind: 'DurationLiteral', value: node.value, unit: node.unit };
    case 'ListExpr':
      return {
        kind: 'ListExpr',
        elements: (node.elements || []).map((el) => normalizeIslExpr(el, metrics)),
      };
    case 'MemberExpr':
      return {
        kind: 'MemberExpr',
        object: normalizeIslExpr(node.object, metrics),
        property: node.property?.name ?? normalizeIslExpr(node.property, metrics),
      };
    case 'IndexExpr':
      return {
        kind: 'IndexExpr',
        object: normalizeIslExpr(node.object, metrics),
        index: normalizeIslExpr(node.index, metrics),
      };
    case 'ResultExpr':
      return {
        kind: 'ResultExpr',
        property: node.property?.name ?? null,
      };
    case 'OldExpr':
      if (metrics) metrics.oldRefs.push(formatExpr(node));
      return {
        kind: 'OldExpr',
        expression: normalizeIslExpr(node.expression, metrics),
      };
    case 'QuantifierExpr': {
      const q = {
        kind: 'QuantifierExpr',
        quantifier: node.quantifier,
        variable: node.variable?.name ?? '_',
        collection: normalizeIslExpr(node.collection, metrics),
        predicate: normalizeIslExpr(node.predicate, metrics),
      };
      if (metrics) {
        metrics.quantifiers.push({
          quantifier: q.quantifier,
          variable: q.variable,
          collection: formatExpr(node.collection),
          expression: formatExpr(node),
        });
      }
      return q;
    }
    case 'UnaryExpr':
      return {
        kind: 'UnaryExpr',
        operator: node.operator,
        operand: normalizeIslExpr(node.operand, metrics),
      };
    case 'BinaryExpr':
      return {
        kind: 'BinaryExpr',
        operator: node.operator,
        left: normalizeIslExpr(node.left, metrics),
        right: normalizeIslExpr(node.right, metrics),
      };
    case 'LogicalExpr':
      return {
        kind: 'LogicalExpr',
        operator: node.operator,
        left: normalizeIslExpr(node.left, metrics),
        right: normalizeIslExpr(node.right, metrics),
      };
    case 'ImpliesExpr':
      return {
        kind: 'BinaryExpr',
        operator: 'implies',
        left: normalizeIslExpr(node.antecedent ?? node.left, metrics),
        right: normalizeIslExpr(node.consequent ?? node.right, metrics),
      };
    case 'ConditionalExpr':
      return {
        kind: 'ConditionalExpr',
        condition: normalizeIslExpr(node.condition, metrics),
        thenBranch: normalizeIslExpr(node.thenBranch, metrics),
        elseBranch: normalizeIslExpr(node.elseBranch, metrics),
      };
    case 'CallExpr':
      return {
        kind: 'CallExpr',
        callee: normalizeIslExpr(node.callee, metrics),
        arguments: (node.arguments || []).map((a) => normalizeIslExpr(a, metrics)),
      };
    case 'LambdaExpr':
      return {
        kind: 'LambdaExpr',
        params: (node.params || []).map((p) => p.name ?? String(p)),
        body: normalizeIslExpr(node.body, metrics),
      };
    default: {
      // Preserve unknown expression node kinds losslessly without location noise
      const out = {};
      for (const [k, v] of Object.entries(node)) {
        if (k === 'location') continue;
        if (Array.isArray(v)) out[k] = v.map((item) => normalizeIslExpr(item, metrics));
        else if (v && typeof v === 'object') out[k] = normalizeIslExpr(v, metrics);
        else out[k] = v;
      }
      return out;
    }
  }
}

/**
 * Deterministic canonical expression printer (works on both raw ISL AST and normalized AST).
 */
export function formatExpr(node) {
  if (node === null || node === undefined) return 'null';
  if (typeof node !== 'object') return String(node);

  switch (node.kind) {
    case 'Identifier':
      return node.name;
    case 'NumberLiteral':
      return String(node.value);
    case 'StringLiteral':
      return JSON.stringify(node.value);
    case 'BooleanLiteral':
      return String(node.value);
    case 'NullLiteral':
      return 'null';
    case 'DurationLiteral':
      return `${node.value}${node.unit}`;
    case 'ListExpr':
      return `[${(node.elements || []).map(formatExpr).join(', ')}]`;
    case 'MemberExpr': {
      const prop = typeof node.property === 'string' ? node.property : formatExpr(node.property);
      return `${formatExpr(node.object)}.${prop}`;
    }
    case 'IndexExpr':
      return `${formatExpr(node.object)}[${formatExpr(node.index)}]`;
    case 'ResultExpr':
      return node.property
        ? `result.${typeof node.property === 'string' ? node.property : node.property.name}`
        : 'result';
    case 'OldExpr':
      return `old(${formatExpr(node.expression)})`;
    case 'QuantifierExpr': {
      const v = typeof node.variable === 'string' ? node.variable : node.variable?.name ?? '_';
      return `${node.quantifier}(${formatExpr(node.collection)}, ${v} => ${formatExpr(node.predicate)})`;
    }
    case 'UnaryExpr':
      return node.operator === 'not'
        ? `not (${formatExpr(node.operand)})`
        : `${node.operator}${formatExpr(node.operand)}`;
    case 'BinaryExpr':
    case 'LogicalExpr':
      return `(${formatExpr(node.left)} ${node.operator} ${formatExpr(node.right)})`;
    case 'ImpliesExpr':
      return `(${formatExpr(node.antecedent ?? node.left)} implies ${formatExpr(node.consequent ?? node.right)})`;
    case 'ConditionalExpr':
      return `(${formatExpr(node.condition)} ? ${formatExpr(node.thenBranch)} : ${formatExpr(node.elseBranch)})`;
    case 'CallExpr':
      return `${formatExpr(node.callee)}(${(node.arguments || []).map(formatExpr).join(', ')})`;
    case 'LambdaExpr':
      return `(${(node.params || []).map((p) => (typeof p === 'string' ? p : p.name)).join(', ')}) => ${formatExpr(node.body)}`;
    default:
      return canonicalJson(node);
  }
}

function formatType(typeNode) {
  if (!typeNode) return 'Unknown';
  if (typeof typeNode === 'string') return typeNode;
  if (typeNode.kind === 'PrimitiveType' || typeNode.kind === 'ReferenceType') {
    if (typeof typeNode.name === 'string') return typeNode.name;
    if (typeNode.name?.parts) return typeNode.name.parts.map((p) => p.name).join('.');
    if (typeNode.name?.name) return typeNode.name.name;
  }
  if (typeNode.kind === 'ListType') return `List<${formatType(typeNode.element)}>`;
  if (typeNode.kind === 'MapType') return `Map<${formatType(typeNode.key)}, ${formatType(typeNode.value)}>`;
  if (typeNode.kind === 'OptionalType') return `${formatType(typeNode.inner)}?`;
  return typeNode.name?.name || typeNode.kind || 'Unknown';
}

function extractAnnotations(annotations = []) {
  const map = {};
  for (const ann of annotations || []) {
    const key = ann?.name?.name || ann?.name;
    if (!key) continue;
    let val = true;
    if (ann.value !== undefined) {
      if (ann.value?.kind === 'StringLiteral' || ann.value?.kind === 'NumberLiteral' || ann.value?.kind === 'BooleanLiteral') {
        val = ann.value.value;
      } else if (ann.value?.kind === 'ListExpr') {
        val = (ann.value.elements || []).map((e) => e.value ?? formatExpr(e));
      } else {
        val = formatExpr(ann.value);
      }
    }
    map[key] = val;
  }
  return map;
}

function extractEffectsFromAnnotations(annMap) {
  const raw = annMap.effects ?? annMap.effect;
  if (!raw) return [];
  if (Array.isArray(raw)) return raw.map((x) => String(x).trim()).filter(Boolean);
  return String(raw)
    .split(/[\s,;]+/)
    .map((x) => x.trim())
    .filter(Boolean);
}

function normalizePermissions(permBlock) {
  if (!permBlock || !Array.isArray(permBlock.rules)) return null;
  const out = {};
  for (const rule of permBlock.rules) {
    const allow = rule.allow || {};
    const roles = (allow.roles || []).map((r) => r.name ?? String(r));
    if (allow.owner) roles.unshift('owner');
    out[rule.action] = [...new Set(roles)];
  }
  return out;
}

function normalizeLifecycle(lifecycleSpec) {
  if (!lifecycleSpec || !Array.isArray(lifecycleSpec.transitions)) return null;
  const transitions = [];
  const adjacency = {};
  for (const t of lifecycleSpec.transitions) {
    const from = t.from?.name ?? String(t.from);
    const to = t.to?.name ?? String(t.to);
    const forbidden = Boolean(t.forbidden);
    transitions.push({ from, to, forbidden });
    if (!forbidden) {
      if (!adjacency[from]) adjacency[from] = [];
      if (!adjacency[from].includes(to)) adjacency[from].push(to);
      if (!adjacency[to]) adjacency[to] = [];
    }
  }
  return { transitions, adjacency };
}

function extractDomainFromIslAst(domainAst, extractedEffectsByBehavior, rawSource) {
  const exprMetrics = {
    expressionCount: 0,
    quantifiers: [],
    oldRefs: [],
  };

  const wrapExpr = (expr) => {
    exprMetrics.expressionCount++;
    const normalized = normalizeIslExpr(expr, exprMetrics);
    const quantifiers = [];
    const oldRefs = [];
    collectExprTags(normalized, quantifiers, oldRefs);
    return {
      expression: formatExpr(normalized),
      ast: normalized,
      quantifiers,
      oldRefs,
    };
  };

  const entities = (domainAst.entities || []).map((ent) => {
    const name = ent.name?.name ?? String(ent.name);
    const fields = (ent.fields || []).map((f) => ({
      name: f.name?.name ?? String(f.name),
      type: formatType(f.type),
      optional: Boolean(f.optional),
      annotations: extractAnnotations(f.annotations),
    }));
    const invariants = (ent.invariants || []).map(wrapExpr);
    const permissions = normalizePermissions(ent.permissions);
    const lifecycle = normalizeLifecycle(ent.lifecycle);
    return {
      name,
      annotations: extractAnnotations(ent.annotations),
      fields,
      invariants,
      permissions,
      lifecycle,
    };
  });

  const behaviors = (domainAst.behaviors || []).map((beh) => {
    const name = beh.name?.name ?? String(beh.name);
    const annotations = extractAnnotations(beh.annotations);
    const annEffects = extractEffectsFromAnnotations(annotations);
    const blockEffects = extractedEffectsByBehavior.get(name) || [];
    const effects = [...new Set([...annEffects, ...blockEffects])];

    const actors = (beh.actors || []).map((a) => ({
      name: a.name?.name ?? String(a.name),
      constraints: (a.constraints || []).map((c) => c.name ?? formatExpr(c)),
    }));

    const inputs = (beh.input?.fields || []).map((f) => ({
      name: f.name?.name ?? String(f.name),
      type: formatType(f.type),
      optional: Boolean(f.optional),
    }));

    const outputs = {
      success: beh.output?.success ? formatType(beh.output.success) : null,
      errors: (beh.output?.errors || []).map((e) => e.name?.name ?? String(e.name)),
    };

    const preconditions = (beh.preconditions || []).map(wrapExpr);

    const postconditions = [];
    for (const block of beh.postconditions || []) {
      const condition =
        typeof block.condition === 'string'
          ? block.condition
          : block.condition?.name ?? 'success';
      for (const pred of block.predicates || []) {
        postconditions.push({
          condition,
          ...wrapExpr(pred),
        });
      }
    }

    const invariants = (beh.invariants || []).map(wrapExpr);

    return {
      name,
      description: beh.description?.value ?? null,
      annotations,
      effects,
      actors,
      inputs,
      outputs,
      preconditions,
      postconditions,
      invariants,
      security: (beh.security || []).map((s) => ({
        type: s.type,
        details: formatExpr(s.details),
      })),
    };
  });

  const domainInvariants = [];
  for (const invBlock of domainAst.invariants || []) {
    const blockName = invBlock.name?.name ?? 'DomainInvariant';
    const scope = invBlock.scope ?? 'global';
    for (const pred of invBlock.predicates || []) {
      domainInvariants.push({
        block: blockName,
        scope,
        ...wrapExpr(pred),
      });
    }
  }

  const policies = (domainAst.policies || []).map((p) => ({
    name: p.name?.name ?? String(p.name),
    rules: (p.rules || []).map((r) => ({
      condition: r.condition ? wrapExpr(r.condition) : null,
      action: r.action?.name ?? String(r.action ?? ''),
    })),
  }));

  const allEffects = [...new Set(behaviors.flatMap((b) => b.effects))];
  const intent =
    behaviors.find((b) => b.description)?.description ||
    `Domain ${domainAst.name?.name ?? 'Unknown'} specification`;

  return {
    domain: domainAst.name?.name ?? 'UnnamedDomain',
    version: domainAst.version?.value ?? '1.0.0',
    intent,
    sourceHash: sha256(rawSource),
    entities,
    behaviors,
    domainInvariants,
    policies,
    effects: allEffects,
    parserBridge: {
      engine: 'wholestack-isl-core',
      parsedByIslCore: true,
      islCorePath: WHOLESTACK_ISL_CORE_PATH,
      losslessExpressionCount: exprMetrics.expressionCount,
      quantifiersPreserved: exprMetrics.quantifiers.length,
      oldRefsPreserved: exprMetrics.oldRefs.length,
      quantifiers: exprMetrics.quantifiers,
      oldRefs: exprMetrics.oldRefs,
    },
  };
}

function collectExprTags(ast, quantifiers, oldRefs) {
  if (!ast || typeof ast !== 'object') return;
  if (ast.kind === 'QuantifierExpr') {
    quantifiers.push(ast.quantifier);
  }
  if (ast.kind === 'OldExpr') {
    oldRefs.push(formatExpr(ast));
  }
  for (const v of Object.values(ast)) {
    if (Array.isArray(v)) v.forEach((el) => collectExprTags(el, quantifiers, oldRefs));
    else if (v && typeof v === 'object') collectExprTags(v, quantifiers, oldRefs);
  }
}

/**
 * Fallback recursive expression parser for environments without WholeStack isl-core.
 * Preserves quantifiers (all, any, none, count, sum), old(...), implies, boolean & arithmetic operators.
 */
function tokenizeExpr(src) {
  const tokens = [];
  let i = 0;
  while (i < src.length) {
    if (/\s/.test(src[i])) {
      i++;
      continue;
    }
    const two = src.slice(i, i + 2);
    if (['==', '!=', '>=', '<=', '=>', '->'].includes(two)) {
      tokens.push({ type: 'OP', value: two });
      i += 2;
      continue;
    }
    if ('().,+-*/<>[]'.includes(src[i])) {
      tokens.push({ type: 'PUNCT', value: src[i] });
      i++;
      continue;
    }
    if (src[i] === '"' || src[i] === "'") {
      const q = src[i++];
      let str = '';
      while (i < src.length && src[i] !== q) str += src[i++];
      i++;
      tokens.push({ type: 'STRING', value: str });
      continue;
    }
    if (/[0-9]/.test(src[i])) {
      let num = '';
      while (i < src.length && /[0-9.]/.test(src[i])) num += src[i++];
      tokens.push({ type: 'NUMBER', value: Number(num), isFloat: num.includes('.') });
      continue;
    }
    if (/[A-Za-z_]/.test(src[i])) {
      let id = '';
      while (i < src.length && /[A-Za-z0-9_]/.test(src[i])) id += src[i++];
      tokens.push({ type: 'IDENT', value: id });
      continue;
    }
    i++;
  }
  return tokens;
}

export function parseExpressionFallback(exprStr) {
  const tokens = tokenizeExpr(exprStr);
  let pos = 0;
  const peek = () => tokens[pos];
  const next = () => tokens[pos++];

  function parseImplies() {
    let left = parseOr();
    while (peek()?.type === 'IDENT' && peek().value === 'implies') {
      next();
      const right = parseImplies();
      left = { kind: 'BinaryExpr', operator: 'implies', left, right };
    }
    return left;
  }

  function parseOr() {
    let left = parseAnd();
    while (peek()?.type === 'IDENT' && peek().value === 'or') {
      next();
      const right = parseAnd();
      left = { kind: 'BinaryExpr', operator: 'or', left, right };
    }
    return left;
  }

  function parseAnd() {
    let left = parseComparison();
    while (peek()?.type === 'IDENT' && peek().value === 'and') {
      next();
      const right = parseComparison();
      left = { kind: 'BinaryExpr', operator: 'and', left, right };
    }
    return left;
  }

  function parseComparison() {
    let left = parseAdditive();
    while (
      peek() &&
      ((peek().type === 'OP' && ['==', '!=', '>=', '<='].includes(peek().value)) ||
        (peek().type === 'PUNCT' && ['<', '>'].includes(peek().value)))
    ) {
      const op = next().value;
      const right = parseAdditive();
      left = { kind: 'BinaryExpr', operator: op, left, right };
    }
    return left;
  }

  function parseAdditive() {
    let left = parseMultiplicative();
    while (peek()?.type === 'PUNCT' && ['+', '-'].includes(peek().value)) {
      const op = next().value;
      const right = parseMultiplicative();
      left = { kind: 'BinaryExpr', operator: op, left, right };
    }
    return left;
  }

  function parseMultiplicative() {
    let left = parseUnary();
    while (peek()?.type === 'PUNCT' && ['*', '/'].includes(peek().value)) {
      const op = next().value;
      const right = parseUnary();
      left = { kind: 'BinaryExpr', operator: op, left, right };
    }
    return left;
  }

  function parseUnary() {
    if (peek()?.type === 'IDENT' && peek().value === 'not') {
      next();
      return { kind: 'UnaryExpr', operator: 'not', operand: parseUnary() };
    }
    if (peek()?.type === 'PUNCT' && peek().value === '-') {
      next();
      return { kind: 'UnaryExpr', operator: '-', operand: parseUnary() };
    }
    return parsePostfix();
  }

  function parsePostfix() {
    let expr = parsePrimary();
    while (peek()?.type === 'PUNCT' && peek().value === '.') {
      next();
      const prop = next()?.value ?? '';
      if (expr.kind === 'ResultExpr' && !expr.property) {
        expr = { kind: 'ResultExpr', property: prop };
      } else {
        expr = { kind: 'MemberExpr', object: expr, property: prop };
      }
    }
    return expr;
  }

  function parsePrimary() {
    const t = peek();
    if (!t) return { kind: 'NullLiteral', value: null };
    if (t.type === 'PUNCT' && t.value === '(') {
      next();
      const inner = parseImplies();
      if (peek()?.value === ')') next();
      return inner;
    }
    if (t.type === 'NUMBER') {
      next();
      return { kind: 'NumberLiteral', value: t.value, isFloat: t.isFloat };
    }
    if (t.type === 'STRING') {
      next();
      return { kind: 'StringLiteral', value: t.value };
    }
    if (t.type === 'IDENT') {
      next();
      if (t.value === 'true' || t.value === 'false') {
        return { kind: 'BooleanLiteral', value: t.value === 'true' };
      }
      if (t.value === 'result') {
        return { kind: 'ResultExpr', property: null };
      }
      if (t.value === 'old' && peek()?.value === '(') {
        next();
        const inner = parseImplies();
        if (peek()?.value === ')') next();
        return { kind: 'OldExpr', expression: inner };
      }
      if (
        ['all', 'any', 'none', 'count', 'sum', 'filter'].includes(t.value) &&
        peek()?.value === '('
      ) {
        next();
        const collection = parseImplies();
        let variable = '_';
        let predicate = collection;
        if (peek()?.value === ',') {
          next();
          variable = next()?.value ?? '_';
          if (peek()?.value === '=>') next();
          predicate = parseImplies();
        }
        if (peek()?.value === ')') next();
        return {
          kind: 'QuantifierExpr',
          quantifier: t.value,
          variable,
          collection,
          predicate,
        };
      }
      return { kind: 'Identifier', name: t.value };
    }
    next();
    return { kind: 'Identifier', name: String(t.value) };
  }

  return parseImplies();
}

function parseFallbackDomain(sourceText, extractedEffectsByBehavior) {
  const domainMatch = sourceText.match(/\bdomain\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{/);
  if (!domainMatch) {
    return { ok: false, errors: [{ code: 'PARSE_ERROR', message: 'Missing domain declaration' }], ast: null };
  }
  const versionMatch = sourceText.match(/\bversion\s*:\s*"([^"]+)"/);
  const domain = domainMatch[1];
  const version = versionMatch ? versionMatch[1] : '1.0.0';

  const extractBlocks = (keyword) => {
    const out = [];
    const re = new RegExp(`\\b${keyword}\\s+([A-Za-z_][A-Za-z0-9_]*)(\\s*\\[[^\\]]*\\])?\\s*\\{`, 'g');
    let m;
    while ((m = re.exec(sourceText)) !== null) {
      let depth = 0;
      const start = m.index + m[0].length - 1;
      let end = -1;
      for (let i = start; i < sourceText.length; i++) {
        if (sourceText[i] === '{') depth++;
        else if (sourceText[i] === '}') {
          depth--;
          if (depth === 0) {
            end = i;
            break;
          }
        }
      }
      if (end !== -1) {
        out.push({ name: m[1], annRaw: m[2] || '', body: sourceText.slice(start + 1, end) });
      }
    }
    return out;
  };

  const extractSubBlock = (body, name) => {
    const re = new RegExp(`\\b${name}\\s*\\{`, 'g');
    const m = re.exec(body);
    if (!m) return null;
    let depth = 0;
    const start = m.index + m[0].length - 1;
    for (let i = start; i < body.length; i++) {
      if (body[i] === '{') depth++;
      else if (body[i] === '}') {
        depth--;
        if (depth === 0) return body.slice(start + 1, i);
      }
    }
    return null;
  };

  const exprMetrics = { expressionCount: 0, quantifiers: [], oldRefs: [] };
  const wrapLine = (line) => {
    const ast = parseExpressionFallback(line);
    exprMetrics.expressionCount++;
    const quantifiers = [];
    const oldRefs = [];
    collectExprTags(ast, quantifiers, oldRefs);
    if (quantifiers.length) {
      exprMetrics.quantifiers.push({ quantifier: quantifiers[0], expression: formatExpr(ast) });
    }
    if (oldRefs.length) exprMetrics.oldRefs.push(...oldRefs);
    return { expression: formatExpr(ast), ast, quantifiers, oldRefs };
  };

  const entities = extractBlocks('entity').map(({ name, body }) => {
    const invText = extractSubBlock(body, 'invariants');
    const permText = extractSubBlock(body, 'permissions');
    const lifeText = extractSubBlock(body, 'lifecycle');
    const fields = [];
    for (const rawLine of body.split('\n')) {
      const fm = rawLine.trim().match(/^([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z_][A-Za-z0-9_<>?]*)/);
      if (fm && !['read', 'write', 'delete'].includes(fm[1])) {
        fields.push({ name: fm[1], type: fm[2], optional: fm[2].endsWith('?'), annotations: {} });
      }
    }
    const invariants = invText
      ? invText.split('\n').map((l) => l.trim()).filter(Boolean).map(wrapLine)
      : [];
    let permissions = null;
    if (permText) {
      permissions = {};
      for (const l of permText.split('\n')) {
        const pm = l.trim().match(/^(read|write|delete)\s*:\s*(.+)$/);
        if (pm) permissions[pm[1]] = pm[2].split('|').map((s) => s.trim()).filter(Boolean);
      }
    }
    let lifecycle = null;
    if (lifeText) {
      const transitions = [];
      const adjacency = {};
      for (const l of lifeText.split('\n')) {
        const tm = l.trim().match(/^([A-Za-z_][A-Za-z0-9_]*)\s*->\s*([A-Za-z_][A-Za-z0-9_]*)/);
        if (tm) {
          transitions.push({ from: tm[1], to: tm[2], forbidden: false });
          if (!adjacency[tm[1]]) adjacency[tm[1]] = [];
          if (!adjacency[tm[1]].includes(tm[2])) adjacency[tm[1]].push(tm[2]);
          if (!adjacency[tm[2]]) adjacency[tm[2]] = [];
        }
      }
      lifecycle = { transitions, adjacency };
    }
    return { name, annotations: {}, fields, invariants, permissions, lifecycle };
  });

  const behaviors = extractBlocks('behavior').map(({ name, annRaw, body }) => {
    const effMatch = annRaw.match(/effects\s*:\s*"([^"]+)"/);
    const annEffects = effMatch ? effMatch[1].split(/[\s,;]+/).filter(Boolean) : [];
    const blockEffects = extractedEffectsByBehavior.get(name) || [];
    const effects = [...new Set([...annEffects, ...blockEffects])];
    const descMatch = body.match(/description\s*:\s*"([^"]+)"/);
    const preText = extractSubBlock(body, 'preconditions');
    const postText = extractSubBlock(body, 'postconditions');
    const invText = extractSubBlock(body, 'invariants');
    const preconditions = preText
      ? preText.split('\n').map((l) => l.trim()).filter(Boolean).map(wrapLine)
      : [];
    const postconditions = [];
    if (postText) {
      const inner = postText.replace(/success\s+implies\s*\{/, '').replace(/\}\s*$/, '');
      for (const l of inner.split('\n').map((s) => s.trim()).filter(Boolean)) {
        postconditions.push({ condition: 'success', ...wrapLine(l) });
      }
    }
    const invariants = invText
      ? invText.split('\n').map((l) => l.trim()).filter(Boolean).map(wrapLine)
      : [];
    return {
      name,
      description: descMatch ? descMatch[1] : null,
      annotations: effMatch ? { effects: effMatch[1] } : {},
      effects,
      actors: [],
      inputs: [],
      outputs: { success: null, errors: [] },
      preconditions,
      postconditions,
      invariants,
      security: [],
    };
  });

  const domainInvariants = [];
  for (const inv of extractBlocks('invariants')) {
    for (const l of inv.body.split('\n').map((s) => s.trim()).filter(Boolean)) {
      domainInvariants.push({ block: inv.name, scope: 'global', ...wrapLine(l) });
    }
  }

  return {
    ok: true,
    errors: [],
    ast: {
      domain,
      version,
      intent: behaviors.find((b) => b.description)?.description || `Domain ${domain} specification`,
      sourceHash: sha256(sourceText),
      entities,
      behaviors,
      domainInvariants,
      policies: [],
      effects: [...new Set(behaviors.flatMap((b) => b.effects))],
      parserBridge: {
        engine: 'islx-fallback',
        parsedByIslCore: false,
        islCorePath: WHOLESTACK_ISL_CORE_PATH,
        losslessExpressionCount: exprMetrics.expressionCount,
        quantifiersPreserved: exprMetrics.quantifiers.length,
        oldRefsPreserved: exprMetrics.oldRefs.length,
        quantifiers: exprMetrics.quantifiers,
        oldRefs: exprMetrics.oldRefs,
      },
    },
  };
}

/**
 * Parse an `.islx` / `.isl` (or legacy `.xyq`) source string into a lossless ISLX AST using
 * WholeStack's `parseIslDomain` when available (with ISLX sugar preprocessing and fallback parser).
 */
export function parseIslxSource(sourceText, filename = 'spec.islx') {
  if (typeof sourceText !== 'string' || !sourceText.trim()) {
    return {
      ok: false,
      errors: [{ code: 'EMPTY_SOURCE', message: 'Specification source must be a non-empty string.' }],
      ast: null,
    };
  }

  const { pureIslSource, implementationSource, hasImplementation } =
    extractImplementationBlock(sourceText);

  const { normalizedSource, extractedEffectsByBehavior } = preprocessXyqosSugar(pureIslSource);

  if (preloadedIslCore?.parseIslDomain) {
    const parsed = preloadedIslCore.parseIslDomain(normalizedSource, filename);
    if (!parsed.success || !parsed.domain) {
      const errors = (parsed.errors || []).map((e) => ({
        code: e.code || 'ISL_PARSE_ERROR',
        message: e.message || String(e),
        location: e.location || null,
      }));
      return {
        ok: false,
        errors: errors.length ? errors : [{ code: 'ISL_PARSE_ERROR', message: 'Failed to parse ISL domain.' }],
        ast: null,
      };
    }

    const ast = extractDomainFromIslAst(parsed.domain, extractedEffectsByBehavior, sourceText);
    ast.hasImplementation = hasImplementation;
    ast.implementationSource = hasImplementation ? implementationSource : null;
    return { ok: true, errors: [], ast };
  }

  const fb = parseFallbackDomain(normalizedSource, extractedEffectsByBehavior);
  if (fb.ok && fb.ast) {
    fb.ast.hasImplementation = hasImplementation;
    fb.ast.implementationSource = hasImplementation ? implementationSource : null;
  }
  return fb;
}

/** @deprecated Use parseIslxSource */
export const parseXyqosSource = parseIslxSource;
/** @deprecated Use DEFAULT_TRANSFER_ISLX_SOURCE */
export const DEFAULT_TRANSFER_XYQ_SOURCE = DEFAULT_TRANSFER_ISLX_SOURCE;

export async function ensureIslCoreLoaded() {
  return loadIslCoreModule();
}

/**
 * Canonical `.islx` / ISL lossless compression codec specification reference (`IslxCodec`).
 */
export const DEFAULT_CODEC_ISLX_SOURCE = `domain IslxCodec {
  version: "1.0.0"

  entity FrameEnvelope {
    magic: String
    algId: Int
    rawLength: Int
    crc32: Int
    payloadBytes: Int
    framedBytes: Int
    status: String

    invariants {
      magic == "ISX1"
      algId >= 0
      rawLength >= 0
      crc32 >= 0
      payloadBytes >= 0
      framedBytes >= 13
    }

    lifecycle {
      raw -> encoded
      encoded -> verified
      verified -> decoded
      encoded -> rejected
    }
  }

  entity CodecBuffer {
    rawBytes: Int
    framedBytes: Int
    crc32: Int
    compressionRatioMilli: Int
    status: String
    code: String

    invariants {
      rawBytes >= 0
      framedBytes >= 0
      crc32 >= 0
    }
  }

  behavior EncodeFrame [effects: "pure-byte-transform"] {
    description: "Encode raw bytes into a self-contained ISX1 lossless compressed frame with header magic, algorithm id, big-endian u32 rawLength, big-endian u32 IEEE 802.3 CRC32, and compressed payload."

    input {
      dataBase64: String
    }

    output {
      success: CodecBuffer
    }

    preconditions {
      input.dataBase64 != null
    }

    postconditions {
      success implies {
        result.status == "encoded"
        result.rawBytes >= 0
        result.framedBytes == result.payloadBytes + 13
        result.crc32 >= 0
      }
    }

    invariants {
      all(FrameEnvelope, f => f.magic == "ISX1" and f.rawLength >= 0 and f.crc32 >= 0)
    }
  }

  behavior DecodeFrame [effects: "pure-byte-transform, untrusted-frame-parse"] {
    description: "Verify ISX1 header magic, enforce maxOutputBytes budget before allocating uncompressed output, decode payload losslessly, and verify rawLength and IEEE 802.3 CRC32 before returning bytes."

    input {
      frameBase64: String
      maxOutputBytes: Int
    }

    output {
      success: CodecBuffer
    }

    preconditions {
      input.frameBase64 != null
      input.maxOutputBytes >= 0
      envelope.magic == "ISX1"
      envelope.rawLength <= input.maxOutputBytes
    }

    postconditions {
      success implies {
        result.status == "decoded"
        result.rawBytes >= 0
        result.rawBytes <= input.maxOutputBytes
        result.rawBytes == envelope.rawLength
        result.crc32 == envelope.crc32
        result.dataBase64 == old(original.dataBase64)
      }
    }

    invariants {
      all(FrameEnvelope, f => f.rawLength <= input.maxOutputBytes and f.magic == "ISX1")
      all(CodecBuffer, b => b.rawBytes >= 0)
    }
  }

  invariants CodecIntegrity {
    all(FrameEnvelope, f => f.magic == "ISX1" and f.rawLength >= 0 and f.crc32 >= 0)
    all(CodecBuffer, b => b.rawBytes >= 0 and b.framedBytes >= 0)
  }
}
`;

/** @deprecated Use DEFAULT_CODEC_ISLX_SOURCE */
export const DEFAULT_CODEC_XYQ_SOURCE = DEFAULT_CODEC_ISLX_SOURCE;

/**
 * Canonical `.islx` / ISL 64-bit Deterministic Bytecode VM specification reference (`IslxVM`).
 */
export const DEFAULT_VM_ISLX_SOURCE = `domain IslxVM {
  version: "1.0.0"

  entity VmProgram {
    magic: String
    entryPc: Int
    initialLocals: Int
    codeBytes: Int

    invariants {
      magic == "IVM1"
      entryPc >= 0
      initialLocals >= 0
      initialLocals <= 64
      codeBytes > 0
    }
  }

  entity VmExecution {
    status: String
    exitValue: String
    fuelUsed: Int
    maxFuel: Int
    callDepth: Int
    syscalls: Int
    code: String

    invariants {
      fuelUsed >= 0
      fuelUsed <= maxFuel
      callDepth >= 0
      callDepth <= 64
      syscalls >= 0
    }

    lifecycle {
      ready -> running
      running -> halted
      running -> trapped
    }
  }

  entity LinearMemory {
    sizeBytes: Int
    sliceLen: Int

    invariants {
      sizeBytes == 65536
      sliceLen >= 0
      sliceLen <= 65536
    }
  }

  behavior ExecuteBytecode [effects: "vm_syscall"] {
    description: "Execute an IVM1 64-bit signed two's-complement bytecode program deterministically with bounded fuel, 64KB linear memory, 256-slot operand stack, 64-frame call stack, and gated syscalls."

    input {
      bytecodeBase64: String
      initialMemoryBase64: String
      maxFuel: Int
      overflowPolicy: String
      memorySliceLen: Int
    }

    output {
      success: VmExecution
    }

    preconditions {
      input.bytecodeBase64 != null
      input.maxFuel > 0
      program.magic == "IVM1"
      program.initialLocals <= 64
    }

    postconditions {
      success implies {
        result.fuelUsed >= 1
        result.fuelUsed <= input.maxFuel
        result.callDepth <= 64
        result.syscalls >= 0
        result.status == old(expected.status)
        result.exitValue == old(expected.exitValue)
        all(VmProgram, p => p.magic == "IVM1" and p.initialLocals <= 64)
        all(LinearMemory, m => m.sizeBytes == 65536)
        all(VmExecution, e => e.fuelUsed <= e.maxFuel and e.callDepth <= 64)
      }
    }

    invariants {
      all(VmProgram, p => p.magic == "IVM1" and p.initialLocals <= 64)
      all(LinearMemory, m => m.sizeBytes == 65536)
    }
  }

  invariants VmSafety {
    all(VmProgram, p => p.magic == "IVM1" and p.initialLocals <= 64)
    all(LinearMemory, m => m.sizeBytes == 65536)
    all(VmExecution, e => e.fuelUsed >= 0 and e.fuelUsed <= e.maxFuel and e.callDepth <= 64 and e.syscalls >= 0)
  }
}
`;

/**
 * Canonical `.islx` / ISL Durable CAS + TTL + Monotonic-Version Key-Value Store specification (`IslxKV`).
 */
export const DEFAULT_KV_ISLX_SOURCE = `domain IslxKV {
  version: "1.0.0"

  entity KvEntry {
    key: String [unique]
    value: String
    version: Int
    expiresAtMs: Int?
    exists: Boolean

    invariants {
      version >= 0
    }

    lifecycle {
      absent -> live
      live -> live
      live -> deleted
      live -> expired
      deleted -> live
      expired -> live
    }
  }

  entity VersionWatermark {
    key: String [unique]
    maxVersion: Int

    invariants {
      maxVersion >= 0
    }
  }

  entity KvScanResult {
    totalMatched: Int

    invariants {
      totalMatched >= 0
    }
  }

  behavior PutEntry [effects: "writeJournal"] {
    description: "Store a key-value entry atomically with optional CAS expectedVersion, optional TTL expiration, monotonic version watermark assignment, and durable writeJournal persistence."

    input {
      key: String
      value: String
      nowMs: Int
      ttlMs: Int?
      expectedVersion: Int?
    }

    output {
      success: KvEntry
    }

    preconditions {
      input.key != ""
      input.nowMs >= 0
    }

    postconditions {
      success implies {
        result.status == old(expected.status)
        result.version >= 1
        result.version == old(expected.version)
        all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))
        all(KvEntry, e => e.exists implies e.version >= 1)
        all(KvEntry, e => (e.exists and e.expiresAtMs != null) implies e.expiresAtMs > input.nowMs)
        count(KvEntry, e => e.key == input.key and e.exists) == 1
      }
    }
  }

  behavior GetEntry {
    description: "Read a key at logical timestamp nowMs, hiding deleted or expired entries (nowMs >= expiresAtMs) while preserving monotonic maxVersion."

    input {
      key: String
      nowMs: Int
    }

    output {
      success: KvEntry
    }

    preconditions {
      input.key != ""
      input.nowMs >= 0
    }

    postconditions {
      success implies {
        result.status == old(expected.status)
        result.found == old(expected.found)
        all(KvEntry, e => (e.exists and e.expiresAtMs != null) implies e.expiresAtMs > input.nowMs)
        all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))
      }
    }
  }

  behavior DeleteEntry [effects: "writeJournal"] {
    description: "Delete a live key with optional CAS expectedVersion while preserving its monotonic VersionWatermark across deletes to prevent ABA version reuse."

    input {
      key: String
      nowMs: Int
      expectedVersion: Int?
    }

    output {
      success: VersionWatermark
    }

    preconditions {
      input.key != ""
      input.nowMs >= 0
    }

    postconditions {
      success implies {
        result.status == old(expected.status)
        result.maxVersion >= old(watermark.maxVersion)
        all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))
      }
    }
  }

  behavior ScanPrefix {
    description: "Scan lexicographically sorted live entries matching prefix at nowMs up to limit."

    input {
      prefix: String
      nowMs: Int
      limit: Int?
    }

    output {
      success: KvScanResult
    }

    preconditions {
      input.nowMs >= 0
    }

    postconditions {
      success implies {
        result.totalMatched >= 0
        all(KvEntry, e => (e.exists and e.expiresAtMs != null) implies e.expiresAtMs > input.nowMs)
      }
    }
  }

  behavior CompactStore [effects: "writeJournal"] {
    description: "Purge deleted and expired entries from durable storage while strictly preserving all monotonic VersionWatermark records."

    input {
      nowMs: Int
    }

    output {
      success: KvScanResult
    }

    preconditions {
      input.nowMs >= 0
    }

    postconditions {
      success implies {
        result.status == "compacted"
        result.purgedKeys >= 0
        result.liveKeys >= 0
        result.liveKeys == old(expected.liveKeys)
        all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))
        all(KvEntry, e => e.exists implies e.version >= 1)
      }
    }
  }

  behavior RecoverStore [effects: "readJournal"] {
    description: "Restore durable entries and monotonic version watermarks from readJournal after a crash or restart."

    input {
      nowMs: Int?
    }

    output {
      success: KvScanResult
    }

    postconditions {
      success implies {
        all(VersionWatermark, w => w.maxVersion >= 0)
      }
    }
  }

  invariants KvIntegrity {
    all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))
    all(KvEntry, e => e.exists implies e.version >= 1)
  }
}
`;

function formatFieldAnnotations(annotations = {}) {
  const keys = Object.keys(annotations || {});
  if (keys.length === 0) return '';
  const parts = keys.map((k) => {
    const v = annotations[k];
    if (v === true) return k;
    return `${k}: ${JSON.stringify(v)}`;
  });
  return ` [${parts.join(', ')}]`;
}

function formatTopLevelClause(item) {
  const ast = item?.ast;
  if (!ast) return String(item?.expression || '').trim();
  if (ast.kind === 'BinaryExpr' || ast.kind === 'LogicalExpr') {
    const raw = `${formatExpr(ast.left)} ${ast.operator} ${formatExpr(ast.right)}`;
    // Prefix with `- ` only if it starts with `(` so ISL never parses a new line as CallExpr
    return raw.startsWith('(') ? `- ${raw}` : raw;
  }
  const rendered = formatExpr(ast);
  return rendered.startsWith('(') ? `- ${rendered}` : rendered;
}

/**
 * Deterministically project a canonicalGraph (or lossless AST) back into `.islx` / ISL source text.
 * Used for Section 4 Round-Trip Projection Equivalence verification (`verifySpecRoundTrip`).
 */
export function formatCanonicalGraphToIslx(graphOrAst) {
  const sem = graphOrAst?.semantic ? graphOrAst.semantic : graphOrAst;
  const contracts = graphOrAst?.normative?.contracts || [];
  const domain = sem?.domain || 'UnnamedDomain';
  const version = sem?.version || '1.0.0';
  const lines = [];

  lines.push(`domain ${domain} {`);
  lines.push(`  version: ${JSON.stringify(version)}`);
  lines.push('');

  for (const ent of sem?.entities || []) {
    lines.push(`  entity ${ent.name} {`);
    for (const f of ent.fields || []) {
      const opt = f.optional && !String(f.type).endsWith('?') ? '?' : '';
      const ann = formatFieldAnnotations(f.annotations);
      lines.push(`    ${f.name}: ${f.type}${opt}${ann}`);
    }

    if (ent.invariants && ent.invariants.length > 0) {
      lines.push('');
      lines.push('    invariants {');
      for (const inv of ent.invariants) {
        lines.push(`      ${formatTopLevelClause(inv)}`);
      }
      lines.push('    }');
    }

    if (ent.permissions && Object.keys(ent.permissions).length > 0) {
      lines.push('');
      lines.push('    permissions {');
      for (const [action, roles] of Object.entries(ent.permissions)) {
        lines.push(`      ${action}: ${roles.join(' | ')}`);
      }
      lines.push('    }');
    }

    if (ent.lifecycle && ent.lifecycle.transitions && ent.lifecycle.transitions.length > 0) {
      lines.push('');
      lines.push('    lifecycle {');
      for (const t of ent.lifecycle.transitions) {
        const prefix = t.forbidden ? 'forbid ' : '';
        lines.push(`      ${prefix}${t.from} -> ${t.to}`);
      }
      lines.push('    }');
    }

    lines.push('  }');
    lines.push('');
  }

  for (const beh of sem?.behaviors || []) {
    const effStr =
      beh.effects && beh.effects.length > 0
        ? ` [effects: ${JSON.stringify(beh.effects.join(', '))}]`
        : '';
    lines.push(`  behavior ${beh.name}${effStr} {`);
    if (beh.description) {
      lines.push(`    description: ${JSON.stringify(beh.description)}`);
      lines.push('');
    }
    if (beh.actors && beh.actors.length > 0) {
      lines.push('    actors {');
      for (const a of beh.actors) {
        lines.push(`      ${a.name} {`);
        for (const c of a.constraints || []) {
          lines.push(`        must: ${c}`);
        }
        lines.push('      }');
      }
      lines.push('    }');
      lines.push('');
    }
    if (beh.inputs && beh.inputs.length > 0) {
      lines.push('    input {');
      for (const f of beh.inputs) {
        const opt = f.optional && !String(f.type).endsWith('?') ? '?' : '';
        lines.push(`      ${f.name}: ${f.type}${opt}`);
      }
      lines.push('    }');
      lines.push('');
    }
    if (beh.outputs && beh.outputs.success) {
      lines.push('    output {');
      lines.push(`      success: ${beh.outputs.success}`);
      lines.push('    }');
      lines.push('');
    }
    if (beh.preconditions && beh.preconditions.length > 0) {
      lines.push('    preconditions {');
      for (const pre of beh.preconditions) {
        lines.push(`      ${formatTopLevelClause(pre)}`);
      }
      lines.push('    }');
      lines.push('');
    }
    if (beh.postconditions && beh.postconditions.length > 0) {
      const grouped = new Map();
      for (const post of beh.postconditions) {
        const cond = post.condition || 'success';
        if (!grouped.has(cond)) grouped.set(cond, []);
        grouped.get(cond).push(post);
      }
      lines.push('    postconditions {');
      for (const [cond, preds] of grouped.entries()) {
        lines.push(`      ${cond} implies {`);
        for (const p of preds) {
          lines.push(`        ${formatTopLevelClause(p)}`);
        }
        lines.push('      }');
      }
      lines.push('    }');
      lines.push('');
    }
    if (beh.invariants && beh.invariants.length > 0) {
      lines.push('    invariants {');
      for (const inv of beh.invariants) {
        lines.push(`      ${formatTopLevelClause(inv)}`);
      }
      lines.push('    }');
    }
    lines.push('  }');
    lines.push('');
  }

  // Domain-level invariants (from AST or canonicalGraph contracts)
  const domInvs = sem?.domainInvariants
    ? sem.domainInvariants
    : contracts
        .filter((c) => c.kind === 'domain-invariant')
        .map((c) => ({
          block: c.id.split('.')[1] || 'DomainInvariants',
          ast: c.ast,
          expression: c.expression,
        }));

  if (domInvs.length > 0) {
    const byBlock = new Map();
    for (const inv of domInvs) {
      const blk = inv.block || 'DomainInvariants';
      if (!byBlock.has(blk)) byBlock.set(blk, []);
      byBlock.get(blk).push(inv);
    }
    for (const [blk, preds] of byBlock.entries()) {
      lines.push(`  invariants ${blk} {`);
      for (const p of preds) {
        lines.push(`    ${formatTopLevelClause(p)}`);
      }
      lines.push('  }');
      lines.push('');
    }
  }

  lines.push('}');
  return lines.join('\n') + '\n';
}

/** @deprecated Use formatCanonicalGraphToIslx */
export const formatCanonicalGraphToXyq = formatCanonicalGraphToIslx;
