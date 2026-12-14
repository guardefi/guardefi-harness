import { assertEvidenceBinding, canonicalizeJson, sha256Hex, verifyLineageChain } from './lineage.mjs';

const FIXTURE_ORIGINS = new Set([
  'demo-fixture-not-human-approved',
  'fixture',
  'fixture-only',
  'default',
  'unapproved',
]);

function asIdString(item, fallbackPrefix, index) {
  if (typeof item === 'string') return item;
  if (item && typeof item === 'object') {
    return String(item.id ?? item.name ?? item.key ?? `${fallbackPrefix}-${index}`);
  }
  return `${fallbackPrefix}-${index}`;
}

function isOwnerApprovedFlag(entry, globalApproval) {
  if (!entry || typeof entry !== 'object') {
    return globalApproval === 'owner-signed' || globalApproval === 'owner-approved';
  }
  if (entry.verified === false || entry.approved === false || entry.ownerApproved === false) {
    return false;
  }
  const origin = String(
    entry.origin ?? entry.status ?? entry.mode ?? entry.approvalMode ?? entry.type ?? ''
  ).toLowerCase();
  if (FIXTURE_ORIGINS.has(origin)) return false;
  if (
    entry.verified === true ||
    entry.approved === true ||
    entry.ownerApproved === true ||
    entry.signed === true
  ) {
    return true;
  }
  if (entry.signature || entry.hmac || entry.ownerSignature || entry.signer) {
    return true;
  }
  if (
    origin === 'owner-signed' ||
    origin === 'owner-approved' ||
    origin === 'human-approved' ||
    origin.startsWith('owner-signed')
  ) {
    return true;
  }
  return globalApproval === 'owner-signed' || globalApproval === 'owner-approved';
}

/**
 * Normalize a canonicalGraph (supporting both Xyqos Genesis and legacy-genesis shapes)
 * into deterministic maps/lists for diffing and rendering.
 */
export function normalizeGraph(graph) {
  const g = graph && typeof graph === 'object' ? graph : {};
  const normative = g.normative && typeof g.normative === 'object' ? g.normative : {};
  const semantic = g.semantic && typeof g.semantic === 'object' ? g.semantic : {};

  const intent =
    typeof normative.intent === 'string'
      ? normative.intent
      : normative.intent && typeof normative.intent === 'object'
        ? String(normative.intent.summary ?? normative.intent.description ?? canonicalizeJson(normative.intent))
        : '';
  const intentHash = normative.intentHash ?? sha256Hex(intent);

  const rawApprovals =
    normative.decisionApprovals && typeof normative.decisionApprovals === 'object'
      ? normative.decisionApprovals
      : {};
  const decisionApprovals =
    rawApprovals.approvals && typeof rawApprovals.approvals === 'object'
      ? rawApprovals.approvals
      : rawApprovals;
  const globalApproval = String(normative.approval ?? rawApprovals.status ?? '').toLowerCase();

  // Normalize decisions
  const decisionsResolved = {};
  const unresolvedHazards = [];
  const rawDecisions = normative.decisions;

  if (rawDecisions && typeof rawDecisions === 'object') {
    const resolvedEntries = Array.isArray(rawDecisions.resolved)
      ? rawDecisions.resolved
      : rawDecisions.resolved && typeof rawDecisions.resolved === 'object'
        ? Object.entries(rawDecisions.resolved).map(([id, val]) =>
            val && typeof val === 'object' ? { id, ...val } : { id, value: val }
          )
        : null;
    const unresolvedEntries = Array.isArray(rawDecisions.unresolved)
      ? rawDecisions.unresolved
      : rawDecisions.unresolved && typeof rawDecisions.unresolved === 'object'
        ? Object.entries(rawDecisions.unresolved).map(([id, val]) =>
            val && typeof val === 'object' ? { id, ...val } : { id, reason: String(val) }
          )
        : null;

    if (resolvedEntries || unresolvedEntries) {
      for (const d of resolvedEntries ?? []) {
        const id = String(d.id ?? d.hazardId ?? d.key);
        const approvalEntry = decisionApprovals[id] ?? null;
        const ownerApproved = approvalEntry
          ? isOwnerApprovedFlag(approvalEntry, globalApproval)
          : isOwnerApprovedFlag(d, globalApproval);
        decisionsResolved[id] = {
          id,
          value: d.value ?? d.choice ?? d.selected ?? null,
          origin:
            d.origin ??
            approvalEntry?.origin ??
            approvalEntry?.status ??
            (ownerApproved ? 'owner-signed' : 'fixture-only'),
          ownerApproved,
          approvalEntry,
          hash: d.hash ?? sha256Hex({ id, value: d.value ?? d.choice ?? d.selected ?? null }),
        };
      }
      for (const u of unresolvedEntries ?? []) {
        unresolvedHazards.push(
          typeof u === 'string' ? { id: u, reason: 'unresolved' } : { id: String(u.id ?? u.hazardId ?? 'unknown'), ...u }
        );
      }
    } else if (Array.isArray(rawDecisions)) {
      for (let i = 0; i < rawDecisions.length; i++) {
        const d = rawDecisions[i];
        const id = asIdString(d, 'decision', i);
        const approvalEntry = decisionApprovals[id] ?? null;
        const ownerApproved = approvalEntry
          ? isOwnerApprovedFlag(approvalEntry, globalApproval)
          : isOwnerApprovedFlag(d, globalApproval);
        decisionsResolved[id] = {
          id,
          value: d?.value ?? d?.choice ?? d ?? null,
          origin: d?.origin ?? approvalEntry?.origin ?? (ownerApproved ? 'owner-signed' : 'fixture-only'),
          ownerApproved,
          approvalEntry,
          hash: d?.hash ?? sha256Hex({ id, value: d?.value ?? d?.choice ?? d ?? null }),
        };
      }
    } else {
      const locked = rawDecisions.lockedDecisions ?? rawDecisions;
      for (const key of Object.keys(locked).sort()) {
        if (key === 'unresolvedHazards' || key === 'hazards' || key === 'allResolved') continue;
        const val = locked[key];
        const approvalEntry = decisionApprovals[key] ?? null;
        const value = val && typeof val === 'object' && 'value' in val ? val.value : val;
        const ownerApproved = approvalEntry
          ? isOwnerApprovedFlag(approvalEntry, globalApproval)
          : isOwnerApprovedFlag(val, globalApproval);
        decisionsResolved[key] = {
          id: key,
          value,
          origin: (val && typeof val === 'object' ? val.origin : null) ?? approvalEntry?.origin ?? (ownerApproved ? 'owner-signed' : 'fixture-only'),
          ownerApproved,
          approvalEntry,
          hash: sha256Hex({ id: key, value }),
        };
      }
      for (const u of rawDecisions.unresolvedHazards ?? []) {
        unresolvedHazards.push(typeof u === 'string' ? { id: u, reason: 'unresolved' } : { id: String(u.id ?? 'unknown'), ...u });
      }
    }
  }

  if (Array.isArray(normative.unresolvedHazards)) {
    const existingIds = new Set(unresolvedHazards.map((u) => u.id));
    for (const u of normative.unresolvedHazards) {
      const item = typeof u === 'string' ? { id: u, reason: 'unresolved' } : { id: String(u.id ?? u.hazardId ?? 'unknown'), ...u };
      if (!existingIds.has(item.id)) {
        unresolvedHazards.push(item);
        existingIds.add(item.id);
      }
    }
  }

  // Normalize safety axioms
  const rawAxioms = normative.safetyAxioms ?? normative.axioms ?? [];
  const safetyAxioms = {};
  if (Array.isArray(rawAxioms)) {
    for (let i = 0; i < rawAxioms.length; i++) {
      const a = rawAxioms[i];
      const id = asIdString(a, 'axiom', i);
      const expr = typeof a === 'string' ? a : (a?.predicate ?? a?.rule ?? a?.description ?? canonicalizeJson(a));
      safetyAxioms[id] = {
        id,
        description: typeof a === 'string' ? a : (a?.description ?? expr),
        predicate: expr,
        hash: (typeof a === 'object' && a?.hash) || sha256Hex({ id, predicate: expr }),
      };
    }
  } else if (rawAxioms && typeof rawAxioms === 'object') {
    for (const key of Object.keys(rawAxioms).sort()) {
      const a = rawAxioms[key];
      const expr = typeof a === 'string' ? a : (a?.predicate ?? a?.description ?? canonicalizeJson(a));
      safetyAxioms[key] = {
        id: key,
        description: typeof a === 'string' ? a : (a?.description ?? expr),
        predicate: expr,
        hash: sha256Hex({ id: key, predicate: expr }),
      };
    }
  }

  // Normalize contracts
  const rawContracts = normative.contracts ?? [];
  const contracts = {};
  if (Array.isArray(rawContracts)) {
    for (let i = 0; i < rawContracts.length; i++) {
      const c = rawContracts[i];
      const id = asIdString(c, 'contract', i);
      const predicate = typeof c === 'string' ? c : (c?.predicate ?? c?.clause ?? c?.expression ?? c?.expr ?? canonicalizeJson(c));
      contracts[id] = {
        id,
        name: typeof c === 'object' ? (c?.name ?? id) : id,
        predicate,
        quantifiers: typeof c === 'object' ? (c?.quantifiers ?? []) : [],
        oldRefs: typeof c === 'object' ? (c?.oldRefs ?? []) : [],
        kind: typeof c === 'object' ? (c?.kind ?? 'invariant') : 'invariant',
        safetyAxiomId: typeof c === 'object' ? (c?.safetyAxiomId ?? null) : null,
        hash: (typeof c === 'object' && c?.hash) || sha256Hex({ id, predicate }),
      };
    }
  } else if (rawContracts && typeof rawContracts === 'object') {
    for (const key of Object.keys(rawContracts).sort()) {
      const c = rawContracts[key];
      const predicate = typeof c === 'string' ? c : (c?.predicate ?? c?.clause ?? c?.expression ?? c?.expr ?? canonicalizeJson(c));
      contracts[key] = {
        id: key,
        name: typeof c === 'object' ? (c?.name ?? key) : key,
        predicate,
        quantifiers: typeof c === 'object' ? (c?.quantifiers ?? []) : [],
        oldRefs: typeof c === 'object' ? (c?.oldRefs ?? []) : [],
        kind: typeof c === 'object' ? (c?.kind ?? 'invariant') : 'invariant',
        safetyAxiomId: typeof c === 'object' ? (c?.safetyAxiomId ?? null) : null,
        hash: sha256Hex({ id: key, predicate }),
      };
    }
  }
  const contractsHash = normative.contractsHash ?? sha256Hex(contracts);

  // Normalize semantic entities
  const rawEntities = semantic.entities ?? [];
  const entities = {};
  if (Array.isArray(rawEntities)) {
    for (let i = 0; i < rawEntities.length; i++) {
      const e = rawEntities[i];
      const id = asIdString(e, 'entity', i);
      entities[id] = typeof e === 'string' ? { name: e } : { name: id, ...e };
    }
  } else if (rawEntities && typeof rawEntities === 'object') {
    for (const key of Object.keys(rawEntities).sort()) {
      const e = rawEntities[key];
      entities[key] = typeof e === 'string' ? { name: e } : { name: key, ...e };
    }
  }

  // Normalize effects
  const rawEffects = semantic.effects ?? [];
  const effects = {};
  if (Array.isArray(rawEffects)) {
    for (let i = 0; i < rawEffects.length; i++) {
      const ef = rawEffects[i];
      const id = asIdString(ef, 'effect', i);
      effects[id] = typeof ef === 'string' ? { name: ef } : { name: id, ...ef };
    }
  } else if (rawEffects && typeof rawEffects === 'object') {
    for (const key of Object.keys(rawEffects).sort()) {
      const ef = rawEffects[key];
      effects[key] = typeof ef === 'string' ? { name: ef } : { name: key, ...ef };
    }
  }

  // Normalize state transitions
  const rawTransitions = semantic.stateTransitions ?? semantic.transitions ?? [];
  const transitions = {};
  if (Array.isArray(rawTransitions)) {
    for (let i = 0; i < rawTransitions.length; i++) {
      const t = rawTransitions[i];
      if (typeof t === 'string') {
        transitions[t] = { key: t, raw: t };
      } else if (t && typeof t === 'object') {
        const from = String(t.from ?? t.source ?? 'unknown');
        const to = String(t.to ?? t.target ?? 'terminal');
        const trigger = t.trigger ?? t.event ?? t.on ?? null;
        const key = `${from}->${to}${trigger ? `@${trigger}` : ''}`;
        transitions[key] = { key, from, to, trigger, guard: t.guard ?? null, effect: t.effect ?? null };
      }
    }
  } else if (rawTransitions && typeof rawTransitions === 'object') {
    const addAdjacency = (adj, prefix = '') => {
      for (const from of Object.keys(adj).sort()) {
        const val = adj[from];
        if (val && typeof val === 'object' && !Array.isArray(val)) {
          addAdjacency(val, prefix ? `${prefix}.${from}` : from);
          continue;
        }
        const fromLabel = prefix ? `${prefix}.${from}` : from;
        const targets = Array.isArray(val) ? val : [val];
        if (targets.length === 0) {
          const key = `${fromLabel}->terminal`;
          transitions[key] = { key, from: fromLabel, to: 'terminal', trigger: null, guard: null, effect: null };
        } else {
          for (const toItem of targets) {
            const to = typeof toItem === 'string' ? toItem : String(toItem?.to ?? 'terminal');
            const trigger = typeof toItem === 'object' ? (toItem?.trigger ?? toItem?.event ?? null) : null;
            const key = `${fromLabel}->${to}${trigger ? `@${trigger}` : ''}`;
            transitions[key] = {
              key,
              from: fromLabel,
              to,
              trigger,
              guard: typeof toItem === 'object' ? (toItem?.guard ?? null) : null,
              effect: null,
            };
          }
        }
      }
    };
    addAdjacency(rawTransitions);
  }

  // Normalize permissions & authority
  const permissions = {};
  if (semantic.capabilities) {
    permissions['semantic.capabilities'] = semantic.capabilities;
  }
  if (semantic.authority) {
    permissions['semantic.authority'] = semantic.authority;
  }
  if (normative.authority) {
    permissions['normative.authority'] = normative.authority;
  }
  for (const entityName of Object.keys(entities).sort()) {
    const ent = entities[entityName];
    if (ent.permissions !== undefined) permissions[`entity.${entityName}.permissions`] = ent.permissions;
    if (ent.authority !== undefined) permissions[`entity.${entityName}.authority`] = ent.authority;
    if (ent.actors !== undefined) permissions[`entity.${entityName}.actors`] = ent.actors;
  }
  for (const effName of Object.keys(effects).sort()) {
    const eff = effects[effName];
    if (eff.authority !== undefined) permissions[`effect.${effName}.authority`] = eff.authority;
    if (eff.actor !== undefined) permissions[`effect.${effName}.actor`] = eff.actor;
  }

  const domainObj =
    typeof semantic.domain === 'string'
      ? { id: semantic.domain }
      : semantic.domain && typeof semantic.domain === 'object'
        ? semantic.domain
        : {};

  const graphHash =
    g.graphHash ??
    g.hash ??
    sha256Hex({
      normative,
      semantic,
    });

  const lineage = Array.isArray(g.lineage) ? g.lineage : [];
  const realizations = Array.isArray(g.realizations)
    ? g.realizations
    : Array.isArray(semantic.realizations)
      ? semantic.realizations
      : [];

  const rawCapSources = [
    ...(Array.isArray(semantic.executableIr?.imports) ? semantic.executableIr.imports : []),
    ...(Array.isArray(semantic.linkedCapabilities) ? semantic.linkedCapabilities : []),
    ...(Array.isArray(semantic.capabilityDependencies) ? semantic.capabilityDependencies : []),
    ...(Array.isArray(semantic.capabilities?.linkedCapabilities) ? semantic.capabilities.linkedCapabilities : []),
    ...(Array.isArray(semantic.capabilities?.imports) ? semantic.capabilities.imports : []),
    ...(Array.isArray(normative.capabilityDependencies) ? normative.capabilityDependencies : []),
  ];
  const capDepMap = new Map();
  for (const item of rawCapSources) {
    if (!item) continue;
    const capId = typeof item === 'string' ? item : String(item.capId ?? item.id ?? item.spec ?? 'unknown');
    const alias = typeof item === 'string' ? item : String(item.alias ?? item.as ?? capId);
    const mapKey = `${alias}::${capId}`;
    const prev = capDepMap.get(mapKey) ?? {
      capId,
      alias,
      version: null,
      envelopeSha256: null,
      contractHash: null,
      graphHash: null,
      verified: null,
      declaredEffects: null,
      exportedFunctions: null,
    };
    if (typeof item === 'object') {
      if (item.version !== undefined) prev.version = item.version;
      if (item.envelopeSha256 !== undefined) prev.envelopeSha256 = item.envelopeSha256;
      if (item.contractHash !== undefined) prev.contractHash = item.contractHash;
      if (item.graphHash !== undefined) prev.graphHash = item.graphHash;
      if (item.verified !== undefined) prev.verified = item.verified;
      if (Array.isArray(item.declaredEffects)) prev.declaredEffects = [...item.declaredEffects].sort();
      if (Array.isArray(item.exportedFunctions)) prev.exportedFunctions = [...item.exportedFunctions].sort();
    }
    capDepMap.set(mapKey, prev);
  }
  const capabilityDependencies = Array.from(capDepMap.values()).sort(
    (a, b) => a.alias.localeCompare(b.alias) || a.capId.localeCompare(b.capId)
  );

  return {
    raw: g,
    graphHash,
    domainId: String(domainObj.id ?? domainObj.name ?? semantic.domainId ?? 'unknown.domain'),
    version: String(semantic.version ?? domainObj.version ?? g.version ?? '0.1.0'),
    domainMeta: domainObj,
    intent,
    intentHash,
    globalApproval: normative.approval ?? null,
    decisionsResolved,
    decisionApprovals,
    unresolvedHazards,
    safetyAxioms,
    contracts,
    contractsHash,
    entities,
    effects,
    transitions,
    permissions,
    interfaceAbi: semantic.interfaceAbi ?? null,
    executableIr: semantic.executableIr ?? null,
    executableIrHash:
      semantic.executableIrHash ??
      (semantic.executableIr ? sha256Hex(semantic.executableIr) : null),
    capabilityDependencies,
    realizations,
    lineage,
  };
}

function diffKeyedMap(beforeMap, afterMap) {
  const allKeys = new Set([...Object.keys(beforeMap), ...Object.keys(afterMap)]);
  const added = [];
  const removed = [];
  const modified = [];
  let unchangedCount = 0;

  for (const key of Array.from(allKeys).sort()) {
    const inBefore = Object.prototype.hasOwnProperty.call(beforeMap, key);
    const inAfter = Object.prototype.hasOwnProperty.call(afterMap, key);
    if (!inBefore && inAfter) {
      added.push({ id: key, after: afterMap[key] });
    } else if (inBefore && !inAfter) {
      removed.push({ id: key, before: beforeMap[key] });
    } else {
      const bCanon = canonicalizeJson(beforeMap[key]);
      const aCanon = canonicalizeJson(afterMap[key]);
      if (bCanon !== aCanon) {
        modified.push({ id: key, before: beforeMap[key], after: afterMap[key] });
      } else {
        unchangedCount++;
      }
    }
  }

  return { added, removed, modified, unchangedCount };
}

const WILDCARD_PRINCIPALS = new Set(['anyone', '*', 'public', 'all', 'anonymous']);

function containsWildcardPrincipal(val) {
  if (typeof val === 'string') {
    return WILDCARD_PRINCIPALS.has(val.trim().toLowerCase());
  }
  if (Array.isArray(val)) {
    return val.some((item) => containsWildcardPrincipal(item));
  }
  if (val && typeof val === 'object') {
    return Object.values(val).some((v) => containsWildcardPrincipal(v));
  }
  return false;
}

function isPermissionWeakened(beforeVal, afterVal) {
  if (afterVal === null || afterVal === undefined) {
    return beforeVal !== null && beforeVal !== undefined;
  }
  if (containsWildcardPrincipal(afterVal) && !containsWildcardPrincipal(beforeVal)) {
    return true;
  }
  if (Array.isArray(beforeVal) && Array.isArray(afterVal)) {
    if (beforeVal.length > 0 && afterVal.length === 0) {
      return true;
    }
    return false;
  }
  if (
    beforeVal &&
    afterVal &&
    typeof beforeVal === 'object' &&
    typeof afterVal === 'object' &&
    !Array.isArray(beforeVal) &&
    !Array.isArray(afterVal)
  ) {
    for (const key of Object.keys(beforeVal)) {
      if (isPermissionWeakened(beforeVal[key], afterVal[key])) {
        return true;
      }
    }
  }
  return false;
}

function isVerifiedPatchLineageEntry(entry) {
  if (!entry || typeof entry !== 'object') return false;
  if (entry.approved === true || entry.ownerSignature || entry.signer) {
    return true;
  }
  if (entry.kind === 'policy-patch' && typeof entry.summary === 'string') {
    const match = entry.summary.match(/approver:\s*([^;)]+)/i);
    if (match) {
      const approver = match[1].trim().toLowerCase();
      return Boolean(approver && approver !== 'additive-only' && approver !== 'none' && approver !== 'unapproved');
    }
  }
  return isOwnerApprovedFlag(entry, '');
}

function hasExplicitPatchApproval(beforeNorm, afterNorm, afterRaw) {
  if (afterRaw?.normative?.patchApproved === true) {
    return true;
  }
  if (afterRaw?.normative?.ownerApproval) {
    return isOwnerApprovedFlag(afterRaw.normative.ownerApproval, '');
  }
  const afterApprovalStr = String(afterRaw?.normative?.approval ?? '').toLowerCase();
  const beforeApprovalStr = String(beforeNorm.raw?.normative?.approval ?? '').toLowerCase();
  if (
    (afterApprovalStr === 'owner-signed' || afterApprovalStr === 'owner-approved' || afterApprovalStr === 'human-approved') &&
    afterApprovalStr !== beforeApprovalStr
  ) {
    return true;
  }
  if (afterNorm.lineage.length > beforeNorm.lineage.length) {
    const newEntries = afterNorm.lineage.slice(beforeNorm.lineage.length);
    if (newEntries.some((e) => isVerifiedPatchLineageEntry(e))) {
      return true;
    }
  }
  return false;
}

/**
 * First-class Xyqos Behavioral Diff comparing two canonical graphs across
 * normative decisions, permissions/authority, contracts, safety axioms,
 * effects, and state transitions.
 */
export function computeBehavioralDiff(
  beforeGraph,
  afterGraph,
  { realizationSwapInfo = null, equivalenceEvidence = null } = {}
) {
  const before = normalizeGraph(beforeGraph);
  const after = normalizeGraph(afterGraph);

  if (equivalenceEvidence !== null && equivalenceEvidence !== undefined) {
    assertEvidenceBinding(afterGraph, equivalenceEvidence);
  }

  const hashesMatch = Boolean(before.graphHash && after.graphHash && before.graphHash === after.graphHash);

  // 1. Normative decisions diff
  const decisionMapDiff = diffKeyedMap(
    Object.fromEntries(
      Object.entries(before.decisionsResolved).map(([k, v]) => [k, { id: v.id, value: v.value }])
    ),
    Object.fromEntries(
      Object.entries(after.decisionsResolved).map(([k, v]) => [k, { id: v.id, value: v.value }])
    )
  );
  const normativeDecisionsChanged = [
    ...decisionMapDiff.added.map((d) => ({
      id: d.id,
      changeType: 'added',
      before: null,
      after: d.after.value,
      ownerApproved: Boolean(after.decisionsResolved[d.id]?.ownerApproved),
      origin: after.decisionsResolved[d.id]?.origin ?? 'unknown',
    })),
    ...decisionMapDiff.removed.map((d) => ({
      id: d.id,
      changeType: 'removed',
      before: d.before.value,
      after: null,
      ownerApproved: false,
      origin: 'removed',
    })),
    ...decisionMapDiff.modified.map((d) => ({
      id: d.id,
      changeType: 'modified',
      before: d.before.value,
      after: d.after.value,
      ownerApproved: Boolean(after.decisionsResolved[d.id]?.ownerApproved),
      origin: after.decisionsResolved[d.id]?.origin ?? 'unknown',
    })),
  ];

  // 2. Permissions & authority diff
  const permDiff = diffKeyedMap(before.permissions, after.permissions);
  const permissionsAndAuthorityChanged = [
    ...permDiff.added.map((p) => ({ target: p.id, changeType: 'added', before: null, after: p.after })),
    ...permDiff.removed.map((p) => ({ target: p.id, changeType: 'removed', before: p.before, after: null })),
    ...permDiff.modified.map((p) => ({ target: p.id, changeType: 'modified', before: p.before, after: p.after })),
  ];

  // 3. Contracts diff
  const rawContractDiff = diffKeyedMap(
    Object.fromEntries(
      Object.entries(before.contracts).map(([k, v]) => [
        k,
        { id: v.id, predicate: v.predicate, kind: v.kind, safetyAxiomId: v.safetyAxiomId ?? null },
      ])
    ),
    Object.fromEntries(
      Object.entries(after.contracts).map(([k, v]) => [
        k,
        { id: v.id, predicate: v.predicate, kind: v.kind, safetyAxiomId: v.safetyAxiomId ?? null },
      ])
    )
  );
  const contractsChanged = {
    added: rawContractDiff.added.map((c) => ({ id: c.id, ...c.after })),
    removed: rawContractDiff.removed.map((c) => ({ id: c.id, ...c.before })),
    modified: rawContractDiff.modified.map((c) => ({
      id: c.id,
      before: c.before.predicate,
      after: c.after.predicate,
      safetyAxiomId: c.before.safetyAxiomId ?? c.after.safetyAxiomId ?? null,
    })),
    unchangedCount: rawContractDiff.unchangedCount,
    totalChanged:
      rawContractDiff.added.length + rawContractDiff.removed.length + rawContractDiff.modified.length,
  };

  // 4. Safety axioms diff
  const rawAxiomDiff = diffKeyedMap(before.safetyAxioms, after.safetyAxioms);
  const safetyAxiomsIntact =
    rawAxiomDiff.removed.length === 0 &&
    rawAxiomDiff.modified.length === 0 &&
    after.raw?.normative?.safetyAxiomsViolated !== true &&
    after.raw?.safetyAxiomViolation !== true;
  const safetyAxiomsChanged = {
    added: rawAxiomDiff.added.map((a) => ({ id: a.id, ...a.after })),
    removed: rawAxiomDiff.removed.map((a) => ({ id: a.id, ...a.before })),
    modified: rawAxiomDiff.modified.map((a) => ({ id: a.id, before: a.before, after: a.after })),
    intact: safetyAxiomsIntact,
  };

  // 5. Effects, transitions & entities diff
  const effDiff = diffKeyedMap(before.effects, after.effects);
  const transDiff = diffKeyedMap(before.transitions, after.transitions);
  const entDiff = diffKeyedMap(before.entities, after.entities);
  const effectsAndTransitionsChanged = {
    effects: {
      added: effDiff.added.map((e) => e.after),
      removed: effDiff.removed.map((e) => e.before),
      modified: effDiff.modified.map((e) => ({ id: e.id, before: e.before, after: e.after })),
    },
    transitions: {
      added: transDiff.added.map((t) => t.after),
      removed: transDiff.removed.map((t) => t.before),
      modified: transDiff.modified.map((t) => ({ id: t.id, before: t.before, after: t.after })),
    },
    entities: {
      added: entDiff.added.map((e) => e.after),
      removed: entDiff.removed.map((e) => e.before),
      modified: entDiff.modified.map((e) => ({ id: e.id, before: e.before, after: e.after })),
    },
    totalChanged:
      effDiff.added.length +
      effDiff.removed.length +
      effDiff.modified.length +
      transDiff.added.length +
      transDiff.removed.length +
      transDiff.modified.length +
      entDiff.added.length +
      entDiff.removed.length +
      entDiff.modified.length,
  };

  const intentChanged = before.intentHash !== after.intentHash || before.intent !== after.intent;

  const normativeRulesModifiedCount =
    normativeDecisionsChanged.length +
    permissionsAndAuthorityChanged.length +
    contractsChanged.totalChanged +
    safetyAxiomsChanged.added.length +
    safetyAxiomsChanged.removed.length +
    safetyAxiomsChanged.modified.length +
    (intentChanged ? 1 : 0);

  const semanticChangesCount = effectsAndTransitionsChanged.totalChanged;

  const isImplementationOnlyReplacement = Boolean(
    hashesMatch &&
      normativeRulesModifiedCount === 0 &&
      semanticChangesCount === 0 &&
      equivalenceEvidence?.observationalEquivalencePassed === true
  );

  // Classify risk
  let riskClassification;
  let certificationStatement;

  const equivalenceExplicitlyFailed = equivalenceEvidence?.observationalEquivalencePassed === false;
  const safetyContractViolated =
    contractsChanged.removed.some((c) => Boolean(c.safetyAxiomId)) ||
    contractsChanged.modified.some((c) => Boolean(c.safetyAxiomId));
  const ownerAuthorityWeakened = permissionsAndAuthorityChanged.some(
    (p) =>
      (p.changeType === 'removed' &&
        (p.target.includes('authority') || p.target.includes('permissions') || p.target.includes('actor'))) ||
      isPermissionWeakened(p.before, p.after)
  );

  if (
    !safetyAxiomsIntact ||
    safetyContractViolated ||
    ownerAuthorityWeakened ||
    equivalenceExplicitlyFailed ||
    equivalenceEvidence?.safetyViolation === true
  ) {
    riskClassification = 'safety-axiom-violation';
    if (equivalenceExplicitlyFailed) {
      certificationStatement =
        'Safety / equivalence violation: candidate realization failed observational equivalence against canonical contracts.';
    } else {
      certificationStatement =
        'Safety axiom violation: immutable safety axioms, safety-bound contracts, or owner authority constraints were weakened or removed.';
    }
  } else if (isImplementationOnlyReplacement) {
    riskClassification = 'implementation-only';
    const fromImpl = realizationSwapInfo?.from ?? null;
    const toImpl = realizationSwapInfo?.to ?? null;
    certificationStatement =
      fromImpl && toImpl
        ? `Implementation replaced (${fromImpl} -> ${toImpl}); 0 normative rules modified`
        : 'Implementation replaced (e.g. JS -> Rust); 0 normative rules modified';
  } else if (normativeRulesModifiedCount === 0 && semanticChangesCount === 0 && hashesMatch) {
    // Identical graph hashes, but observationalEquivalencePassed !== true
    riskClassification = 'unapproved-normative-drift';
    certificationStatement =
      'Graph hashes match, but observational equivalence evidence was not provided or did not pass; replacement is NOT certified.';
  } else {
    const allChangedDecisionsApproved = normativeDecisionsChanged.every((d) => d.ownerApproved);
    const changedDecisionIds = new Set(normativeDecisionsChanged.map((d) => `decision.${d.id}`));
    const hasNonDecisionContractChanges =
      contractsChanged.removed.some((c) => !changedDecisionIds.has(c.id)) ||
      contractsChanged.modified.some((c) => !changedDecisionIds.has(c.id)) ||
      contractsChanged.added.some((c) => !changedDecisionIds.has(c.id));

    const hasNonDecisionChanges =
      hasNonDecisionContractChanges ||
      permissionsAndAuthorityChanged.length > 0 ||
      intentChanged ||
      effectsAndTransitionsChanged.totalChanged > 0 ||
      safetyAxiomsChanged.added.length > 0;

    const patchApproved = hasExplicitPatchApproval(before, after, afterGraph);
    const afterLineageValid =
      after.lineage.length === 0 ? true : verifyLineageChain(after.lineage).valid;
    const noNewUnresolved = after.unresolvedHazards.length === 0;

    const approved =
      noNewUnresolved &&
      afterLineageValid &&
      (normativeDecisionsChanged.length > 0 ? allChangedDecisionsApproved : true) &&
      (!hasNonDecisionChanges || patchApproved) &&
      (normativeDecisionsChanged.length > 0 || patchApproved);

    if (approved) {
      riskClassification = 'approved-policy-change';
      certificationStatement = `Approved policy change: ${normativeRulesModifiedCount} normative element(s) updated with owner authorization; all safety axioms preserved.`;
    } else {
      riskClassification = 'unapproved-normative-drift';
      certificationStatement = `Unapproved normative drift: ${normativeRulesModifiedCount} normative and ${semanticChangesCount} semantic change(s) lack owner approval, fail lineage integrity, or leave unresolved hazards.`;
    }
  }

  return {
    beforeGraphHash: before.graphHash,
    afterGraphHash: after.graphHash,
    hashesMatch,
    isImplementationOnlyReplacement,
    riskClassification,
    certificationStatement,
    normativeDecisionsChanged,
    permissionsAndAuthorityChanged,
    contractsChanged,
    safetyAxiomsChanged,
    effectsAndTransitionsChanged,
    intentChanged,
    executableIrChanged: Boolean(before.executableIrHash !== after.executableIrHash),
    unresolvedHazardsAfter: after.unresolvedHazards,
    realizationSwapInfo,
    equivalenceEvidence,
    summary: {
      normativeRulesModifiedCount,
      semanticChangesCount,
      requiresHumanReapproval: riskClassification !== 'implementation-only',
    },
  };
}
