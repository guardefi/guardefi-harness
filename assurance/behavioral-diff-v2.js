// 13-Dimension Behavioral Upgrade Diff & ISL Constitution Mapping (assurance/behavioral-diff-v2.js).
// Answers: "What will this upgrade actually change about the protocol?"
// Evaluates all 13 required comparison dimensions without modifying the frozen core/behavioral-diff.js engine,
// classifies every delta as intended | unexpected | forbidden | unresolved, links deltas to affected ISL
// guarantees, and produces reproducible witness descriptors.
const fs = require('node:fs');
const path = require('node:path');
const { analyzeBehavioralDiff } = require('../core/behavioral-diff');
const { compareLayouts, dangerousOpcodes } = require('../core/generic');
const { keccak256 } = require('../core/keccak');
const { parseISL } = require('../core/isl-compiler');
const { compileBehaviorISL } = require('../core/isl/behavior-profile');

const DIMENSIONS = Object.freeze([
  'function-behavior',
  'authorization',
  'storage-compatibility',
  'asset-flows',
  'state-transitions',
  'external-calls',
  'delegatecalls',
  'reentrancy-boundaries',
  'return-and-revert',
  'events-and-dependencies',
  'economic-behavior',
  'governance-authority',
  'verified-invariants',
]);

const CLASSIFICATIONS = Object.freeze(['intended', 'unexpected', 'forbidden', 'unresolved']);

const ERC7201_RE = /@custom:storage-location\s+erc7201:([A-Za-z0-9_.-]+)/g;
const ECONOMIC_NAME_RE = /(?:fee|rate|price|share|asset|convert|preview|mint|burn|deposit|withdraw|redeem|liquidat|borrow|repay|collateral|totalSupply|totalAssets|exchange)/i;
const GOVERNANCE_NAME_RE = /(?:owner|admin|guardian|pauser|timelock|governor|delay|threshold|quorum|propose|upgrade|authorize|role)/i;
const ASSET_FLOW_NAME_RE = /(?:transfer|withdraw|redeem|sweep|claim|skim|rescue|drain|payout|send|deposit|mint)/i;

function abiItemSignature(item) {
  const paramType = (p) => {
    if (!p || typeof p.type !== 'string') return 'unknown';
    if (!p.type.startsWith('tuple')) return p.type;
    const inner = Array.isArray(p.components) ? p.components.map(paramType) : [];
    return `(${inner.join(',')})${p.type.slice('tuple'.length)}`;
  };
  const inputs = Array.isArray(item.inputs) ? item.inputs.map(paramType) : [];
  return `${item.name}(${inputs.join(',')})`;
}

function selectorOf(sig) {
  return keccak256(sig).slice(0, 10);
}

function extractEvents(abi = []) {
  const out = new Map();
  if (!Array.isArray(abi)) return out;
  for (const item of abi) {
    if (item?.type !== 'event' || typeof item.name !== 'string') continue;
    const sig = abiItemSignature(item);
    const indexedMask = (item.inputs || []).map((i) => (i.indexed ? '1' : '0')).join('');
    out.set(sig, {
      signature: sig,
      topic0: keccak256(sig),
      anonymous: Boolean(item.anonymous),
      indexedMask,
      inputsCount: (item.inputs || []).length,
    });
  }
  return out;
}

function extractErrors(abi = []) {
  const out = new Map();
  if (!Array.isArray(abi)) return out;
  for (const item of abi) {
    if (item?.type !== 'error' || typeof item.name !== 'string') continue;
    const sig = abiItemSignature(item);
    out.set(sig, { signature: sig, selector: selectorOf(sig) });
  }
  return out;
}

function extractFunctions(abi = []) {
  const out = new Map();
  if (!Array.isArray(abi)) return out;
  for (const item of abi) {
    if (item?.type !== 'function' || typeof item.name !== 'string') continue;
    const sig = abiItemSignature(item);
    const outputs = (item.outputs || []).map((o) => o.type).join(',');
    out.set(sig, {
      name: item.name,
      signature: sig,
      selector: selectorOf(sig),
      stateMutability: item.stateMutability || 'nonpayable',
      outputs,
      inputs: item.inputs || [],
    });
  }
  return out;
}

function extractErc7201Namespaces(artifact) {
  const rawMeta = typeof artifact?.metadata === 'string' ? artifact.metadata : JSON.stringify(artifact?.metadata || {});
  const rawAst = JSON.stringify(artifact?.ast || {});
  const combined = `${rawMeta}\n${rawAst}`;
  const found = new Set();
  let match;
  ERC7201_RE.lastIndex = 0;
  while ((match = ERC7201_RE.exec(combined)) !== null) {
    found.add(match[1]);
  }
  return [...found].sort().map((ns) => {
    // EIP-7201 formula: keccak256(abi.encode(uint256(keccak256(ns)) - 1)) & ~bytes32(uint256(0xff))
    const inner = BigInt(keccak256(ns)) - 1n;
    const word = '0x' + inner.toString(16).padStart(64, '0');
    const outer = BigInt(keccak256(word));
    const slot = '0x' + (outer & ~0xffn).toString(16).padStart(64, '0');
    return { namespace: ns, slot };
  });
}

function loadConstitutionGuarantees({ islSource = null, policy = null } = {}) {
  const guarantees = [];
  if (typeof islSource === 'string' && islSource.trim()) {
    try {
      const parsed = parseISL(islSource);
      for (const pred of parsed.properties || parsed.predicates || []) {
        guarantees.push({
          id: pred.id,
          kind: 'isl-getter',
          identifiers: [pred.field, ...(pred.identifiers || [])].filter(Boolean),
          statement: pred.source || pred.id,
        });
      }
    } catch {
      try {
        const beh = compileBehaviorISL(islSource);
        for (const inv of beh.invariants || []) {
          guarantees.push({
            id: inv.id || `isl.invariant.${guarantees.length + 1}`,
            kind: 'isl-invariant',
            identifiers: inv.getters || [],
            statement: inv.source || '',
          });
        }
        for (const b of beh.behaviors || []) {
          guarantees.push({
            id: `isl.behavior.${b.name}`,
            kind: 'isl-behavior',
            identifiers: [b.name, ...(b.changes || [])],
            statement: `behavior ${b.name}`,
          });
        }
      } catch {
        // Unparsed custom ISL remains explicitly surfaced by caller
      }
    }
  }
  if (policy && Array.isArray(policy.guarantees)) {
    for (const g of policy.guarantees) {
      guarantees.push({
        id: g.id,
        kind: 'release-policy',
        identifiers: [...(g.evidence || []), g.id],
        statement: g.statement || g.id,
      });
    }
  }
  return guarantees;
}

function matchAffectedGuarantees(delta, guarantees) {
  const hay = `${delta.dimension} ${delta.locus || ''} ${delta.change}`.toLowerCase();
  const matched = new Set();
  for (const g of guarantees) {
    const idTokens = g.id.toLowerCase().split(/[.:_-]+/).filter((t) => t.length >= 3);
    const identHit = (g.identifiers || []).some((ident) => ident && hay.includes(String(ident).toLowerCase()));
    const dimensionHit =
      (delta.dimension === 'storage-compatibility' && /layout|storage/i.test(g.id)) ||
      (delta.dimension === 'authorization' && /guard|role|owner|auth|admin|pause/i.test(g.id)) ||
      (delta.dimension === 'governance-authority' && /upgrade|governance|authority|admin|safe|timelock/i.test(g.id)) ||
      (delta.dimension === 'asset-flows' && /conservation|solven|asset|withdraw|supply|balance/i.test(g.id)) ||
      (delta.dimension === 'economic-behavior' && /fee|share|virtual|oracle|cap|solven|conservation/i.test(g.id)) ||
      (delta.dimension === 'delegatecalls' && /opcode|delegatecall/i.test(g.id));
    const tokenHit = idTokens.some((tok) => !['isl', 'state', 'eq', 'le', 'ge', 'lt', 'gt', 'constitution'].includes(tok) && hay.includes(tok));
    if (identHit || dimensionHit || tokenHit) matched.add(g.id);
  }
  return [...matched].sort();
}

function buildWitness(delta, { baselineName, candidateName }) {
  if (delta.witness && typeof delta.witness === 'object') {
    const call = delta.witness.call || delta.locus || 'unknown()';
    const args = Object.keys(delta.witness)
      .filter((k) => /^arg\d+$/.test(k))
      .sort()
      .map((k) => delta.witness[k]);
    return {
      status: 'reproducible-counterexample',
      call,
      caller: delta.witness.caller || '0x000000000000000000000000000000000000BEEF',
      arguments: args,
      rawWitness: delta.witness,
      reproductionHint: `cast calldata "${call}" ${args.join(' ')}`.trim(),
    };
  }
  if (delta.locus && /^[A-Za-z0-9_]+\([^)]*\)$/.test(delta.locus)) {
    const sel = selectorOf(delta.locus);
    if (delta.epistemicClass === 'UNKNOWN') {
      return {
        status: 'unresolved',
        selector: sel,
        signature: delta.locus,
        unresolvedReason: 'Requires symbolic or fork execution against concrete storage/dependency state; artifact inspection alone cannot decide equivalence.',
      };
    }
    return {
      status: 'structural-entrypoint-witness',
      selector: sel,
      signature: delta.locus,
      calldataPrefix: sel,
      comparison: `${baselineName} vs ${candidateName} on ${delta.locus}`,
    };
  }
  if (delta.epistemicClass === 'UNKNOWN') {
    return {
      status: 'unresolved',
      unresolvedReason: delta.change,
    };
  }
  return {
    status: 'static-artifact-witness',
    locus: delta.locus || 'contract-level',
    comparison: `${baselineName} -> ${candidateName}`,
  };
}

function mapCoreDeltaDimension(coreDelta) {
  const text = `${coreDelta.category} ${coreDelta.locus || ''} ${coreDelta.change}`;
  if (/storage|slot/i.test(text)) return 'storage-compatibility';
  if (/re-?entranc/i.test(text)) return 'reentrancy-boundaries';
  if (/delegatecall/i.test(text)) return 'delegatecalls';
  if (/external|callee|staticcall/i.test(text)) return 'external-calls';
  if (/upgrade|proxiable|init/i.test(text) && GOVERNANCE_NAME_RE.test(text)) return 'governance-authority';
  if (coreDelta.category === 'fund-movement' || ASSET_FLOW_NAME_RE.test(coreDelta.locus || '')) return 'asset-flows';
  if (coreDelta.category === 'restriction') return 'authorization';
  if (coreDelta.category === 'privilege') {
    return GOVERNANCE_NAME_RE.test(coreDelta.locus || '') ? 'governance-authority' : 'authorization';
  }
  if (ECONOMIC_NAME_RE.test(coreDelta.locus || '')) return 'economic-behavior';
  return 'state-transitions';
}

function classifyDelta(entry, approvedChangesSet) {
  const keyCandidates = [
    entry.id,
    `${entry.dimension}:${entry.locus || '*'}`,
    entry.locus || '',
  ].filter(Boolean);
  const explicitlyApproved = keyCandidates.some((k) => approvedChangesSet.has(k));

  if (entry.impact === 'violation') return 'forbidden';
  if (explicitlyApproved) return 'intended';
  if (entry.epistemicClass === 'UNKNOWN') return 'unresolved';
  if (entry.impact === 'compatible') return 'intended';
  return 'unexpected';
}

/**
 * Full 13-dimension Behavioral Upgrade Diff analyzer.
 */
function analyzeBehavioralDiffV2({
  baselineName = 'Baseline',
  candidateName = 'Candidate',
  baseArtifact,
  candidateArtifact,
  genericChecks = null,
  engineReport = null,
  matchedEvidence = null,
  islSource = null,
  policy = null,
  approvedChanges = [],
  economicReport = null,
} = {}) {
  const coreDiff = analyzeBehavioralDiff({
    baselineName,
    candidateName,
    baseArtifact,
    candidateArtifact,
    genericChecks,
    engineReport,
    matchedEvidence,
  });

  const approvedSet = new Set(Array.isArray(approvedChanges) ? approvedChanges.map(String) : []);
  const guarantees = loadConstitutionGuarantees({ islSource, policy });
  const enrichedDeltas = [];

  const pushDelta = (raw) => {
    const id = raw.id || `${raw.dimension}:${raw.locus || enrichedDeltas.length + 1}`;
    const item = {
      id,
      dimension: raw.dimension,
      category: raw.category || raw.dimension,
      severity: raw.severity || 'medium',
      classification: 'unresolved',
      impact: raw.impact || 'review-required',
      epistemicClass: raw.epistemicClass || 'OBSERVED',
      locus: raw.locus || null,
      change: raw.change,
      affectedGuarantees: [],
      witness: null,
    };
    item.classification = raw.classification || classifyDelta(item, approvedSet);
    item.affectedGuarantees = matchAffectedGuarantees(item, guarantees);
    item.witness = buildWitness({ ...raw, ...item }, { baselineName, candidateName });
    enrichedDeltas.push(item);
  };

  for (const d of coreDiff.deltas) {
    pushDelta({
      ...d,
      dimension: mapCoreDeltaDimension(d),
    });
  }

  // Return-type & custom-error revert surface analysis (`return-and-revert`)
  const baseFns = extractFunctions(baseArtifact.abi);
  const candFns = extractFunctions(candidateArtifact.abi);
  for (const [sig, bFn] of baseFns.entries()) {
    const cFn = candFns.get(sig);
    if (cFn && bFn.outputs !== cFn.outputs) {
      pushDelta({
        dimension: 'return-and-revert',
        category: 'return-and-revert',
        severity: 'high',
        impact: 'violation',
        epistemicClass: 'PROVEN',
        locus: sig,
        change: `ABI return signature of ${sig} changed from (${bFn.outputs}) to (${cFn.outputs}), breaking callers expecting prior ABI decoding.`,
      });
    }
  }
  const baseErrors = extractErrors(baseArtifact.abi);
  const candErrors = extractErrors(candidateArtifact.abi);
  for (const [errSig] of candErrors.entries()) {
    if (!baseErrors.has(errSig)) {
      pushDelta({
        dimension: 'return-and-revert',
        category: 'return-and-revert',
        severity: 'low',
        impact: 'compatible',
        epistemicClass: 'PROVEN',
        locus: errSig,
        change: `Added custom revert error ${errSig} (${candErrors.get(errSig).selector}).`,
      });
    }
  }
  for (const [errSig] of baseErrors.entries()) {
    if (!candErrors.has(errSig)) {
      pushDelta({
        dimension: 'return-and-revert',
        category: 'return-and-revert',
        severity: 'low',
        impact: 'review-required',
        epistemicClass: 'PROVEN',
        locus: errSig,
        change: `Removed custom revert error ${errSig} previously emitted by ${baselineName}.`,
      });
    }
  }

  // Events & downstream indexer/sentinel dependencies (`events-and-dependencies`)
  const baseEvents = extractEvents(baseArtifact.abi);
  const candEvents = extractEvents(candidateArtifact.abi);
  for (const [evSig, bEv] of baseEvents.entries()) {
    const cEv = candEvents.get(evSig);
    if (!cEv) {
      pushDelta({
        dimension: 'events-and-dependencies',
        category: 'events-and-dependencies',
        severity: 'medium',
        impact: 'review-required',
        epistemicClass: 'PROVEN',
        locus: evSig,
        change: `Removed event ${evSig} (topic0 ${bEv.topic0}); downstream indexers or Sentinel watches relying on it will go blind.`,
      });
    } else if (bEv.indexedMask !== cEv.indexedMask || bEv.anonymous !== cEv.anonymous) {
      pushDelta({
        dimension: 'events-and-dependencies',
        category: 'events-and-dependencies',
        severity: 'high',
        impact: 'violation',
        epistemicClass: 'PROVEN',
        locus: evSig,
        change: `Event ${evSig} changed indexed topic layout (${bEv.indexedMask} -> ${cEv.indexedMask}), breaking log topic decoding.`,
      });
    }
  }
  for (const [evSig, cEv] of candEvents.entries()) {
    if (!baseEvents.has(evSig)) {
      pushDelta({
        dimension: 'events-and-dependencies',
        category: 'events-and-dependencies',
        severity: 'info',
        impact: 'compatible',
        epistemicClass: 'PROVEN',
        locus: evSig,
        change: `Added event ${evSig} (topic0 ${cEv.topic0}).`,
      });
    }
  }

  // ERC-7201 namespaced storage check (`storage-compatibility`)
  const baseNs = extractErc7201Namespaces(baseArtifact);
  const candNs = extractErc7201Namespaces(candidateArtifact);
  const candNsSet = new Set(candNs.map((n) => n.namespace));
  for (const ns of baseNs) {
    if (!candNsSet.has(ns.namespace)) {
      pushDelta({
        dimension: 'storage-compatibility',
        category: 'storage-compatibility',
        severity: 'critical',
        impact: 'violation',
        epistemicClass: 'PROVEN',
        locus: `erc7201:${ns.namespace}`,
        change: `Dropped ERC-7201 storage namespace "${ns.namespace}" (root slot ${ns.slot}) present in ${baselineName}.`,
      });
    }
  }

  // Function-behavior & economic-behavior surface shifts
  for (const [sig, cFn] of candFns.entries()) {
    if (!baseFns.has(sig) && ECONOMIC_NAME_RE.test(cFn.name)) {
      pushDelta({
        dimension: 'economic-behavior',
        category: 'economic-behavior',
        severity: cFn.stateMutability === 'view' || cFn.stateMutability === 'pure' ? 'info' : 'medium',
        impact: cFn.stateMutability === 'view' || cFn.stateMutability === 'pure' ? 'compatible' : 'review-required',
        epistemicClass: engineReport ? 'BOUNDED' : 'UNKNOWN',
        locus: sig,
        change: `Candidate introduces economic surface ${sig} (${cFn.stateMutability}).`,
      });
    }
  }
  if (economicReport && Array.isArray(economicReport.probes)) {
    for (const p of economicReport.probes) {
      if (p.status === 'fail') {
        pushDelta({
          dimension: 'economic-behavior',
          category: 'economic-behavior',
          severity: 'critical',
          impact: 'violation',
          epistemicClass: p.assurance === 'bounded' ? 'BOUNDED' : 'OBSERVED',
          locus: p.id,
          change: p.summary || `Economic stress probe ${p.id} detected exploitable behavior.`,
        });
      }
    }
  }

  // Accepted policy exceptions from UpgradeEngine -> explicitly surface as `intended` rather than dropping!
  if (engineReport && Array.isArray(engineReport.findings)) {
    for (const f of engineReport.findings.filter((x) => x.accepted)) {
      pushDelta({
        dimension: 'function-behavior',
        category: 'function-behavior',
        severity: 'low',
        impact: 'compatible',
        classification: 'intended',
        epistemicClass: 'BOUNDED',
        locus: f.property || 'policy-exception',
        change: `Explicitly approved behavioral change (${f.property || 'policy'}): ${f.detail || f.title || 'accepted by policy'}.`,
      });
    }
  }

  // Verified invariants status (`verified-invariants`)
  if (guarantees.length > 0 && !engineReport && !matchedEvidence) {
    pushDelta({
      dimension: 'verified-invariants',
      category: 'verified-invariants',
      severity: 'medium',
      impact: 'review-required',
      classification: 'unresolved',
      epistemicClass: 'UNKNOWN',
      locus: 'constitution',
      change: `${guarantees.length} constitutional/policy guarantee(s) declared but symbolic/live invariant verification was not run in this diff pass.`,
    });
  }

  // Build per-dimension matrix across all 13 required dimensions
  const layoutCheck = baseArtifact.storageLayout && candidateArtifact.storageLayout
    ? compareLayouts(baseArtifact.storageLayout, candidateArtifact.storageLayout)
    : null;
  const badOps = (() => {
    try { return [...dangerousOpcodes(candidateArtifact?.deployedBytecode?.object || '0x')]; }
    catch { return []; }
  })();

  const dimensions = {};
  for (const dim of DIMENSIONS) {
    const dimDeltas = enrichedDeltas.filter((d) => d.dimension === dim);
    const hasForbidden = dimDeltas.some((d) => d.classification === 'forbidden');
    const hasUnexpected = dimDeltas.some((d) => d.classification === 'unexpected');
    const hasUnresolved = dimDeltas.some((d) => d.classification === 'unresolved');
    const status = hasForbidden
      ? 'forbidden'
      : hasUnexpected
      ? 'unexpected'
      : hasUnresolved
      ? 'unresolved'
      : dimDeltas.length > 0
      ? 'intended'
      : (!engineReport && ['function-behavior', 'state-transitions', 'reentrancy-boundaries', 'verified-invariants'].includes(dim))
      ? 'unresolved'
      : 'unchanged';

    dimensions[dim] = {
      dimension: dim,
      status,
      deltaCount: dimDeltas.length,
      affectedGuarantees: [...new Set(dimDeltas.flatMap((d) => d.affectedGuarantees))].sort(),
      ...(dim === 'storage-compatibility' ? { layoutCompatible: layoutCheck ? layoutCheck.length === 0 : null, erc7201Namespaces: candNs } : {}),
      ...(dim === 'delegatecalls' ? { dangerousOpcodes: badOps } : {}),
      deltas: dimDeltas,
    };
  }

  const classificationCounts = Object.fromEntries(
    CLASSIFICATIONS.map((c) => [c, enrichedDeltas.filter((d) => d.classification === c).length])
  );
  const hasUnresolvedDimension = Object.values(dimensions).some((d) => d.status === 'unresolved');

  const recommendedDecision = classificationCounts.forbidden > 0
    ? 'NO_SHIP'
    : (classificationCounts.unexpected > 0 || classificationCounts.unresolved > 0 || hasUnresolvedDimension)
    ? 'REVIEW'
    : coreDiff.recommendedDecision;

  return {
    ...coreDiff,
    schema: 'guardefi.behavioral-diff.v2',
    recommendedDecision,
    dimensionsChecked: DIMENSIONS,
    dimensions,
    classificationSummary: classificationCounts,
    constitutionGuaranteesLinked: [...new Set(enrichedDeltas.flatMap((d) => d.affectedGuarantees))].sort(),
    classifiedDeltas: enrichedDeltas,
    humanSummary: {
      headline: classificationCounts.forbidden > 0
        ? `Blocked (NO_SHIP): ${classificationCounts.forbidden} forbidden behavioral change(s) detected.`
        : (classificationCounts.unexpected > 0 || classificationCounts.unresolved > 0 || hasUnresolvedDimension)
        ? `Needs Review (REVIEW): ${classificationCounts.unexpected} unexpected and ${classificationCounts.unresolved} unresolved change(s).`
        : `Compatible: ${classificationCounts.intended} intended change(s), zero violations.`,
      classifications: classificationCounts,
    },
  };
}

module.exports = {
  DIMENSIONS,
  CLASSIFICATIONS,
  analyzeBehavioralDiffV2,
  extractErc7201Namespaces,
  loadConstitutionGuarantees,
};
