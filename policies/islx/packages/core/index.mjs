import {
  DEFAULT_CODEC_ISLX_SOURCE,
  DEFAULT_CODEC_XYQ_SOURCE,
  DEFAULT_KV_ISLX_SOURCE,
  DEFAULT_TRANSFER_ISLX_SOURCE,
  DEFAULT_TRANSFER_XYQ_SOURCE,
  DEFAULT_VM_ISLX_SOURCE,
  ISLX_KERNEL_PATH,
  WHOLESTACK_ISL_CORE_PATH,
  canonicalJson,
  compileExecutableViaKernel,
  deepFreeze,
  ensureIslCoreLoaded,
  ensureKernelLoaded,
  extractImplementationBlock,
  formatCanonicalGraphToIslx,
  formatCanonicalGraphToXyq,
  formatExpr,
  getIslCoreBridgeStatus,
  getKernelBridgeStatus,
  normalizeIslExpr,
  parseExpressionFallback,
  parseIslxSource,
  parseXyqosSource,
  sha256,
} from './isl-bridge.mjs';
import {
  ALL_SAFETY_AXIOM_IDS,
  CODEC_SAFETY_AXIOMS,
  HAZARD_RULES,
  IMMUTABLE_SAFETY_AXIOMS,
  KV_SAFETY_AXIOMS,
  SAFETY_AXIOM_IDS,
  VM_SAFETY_AXIOMS,
  compileDecisions,
  detectStructuralHazards,
  extractStructuralFeatures,
  generateOwnerKeyPair,
  signDecisionApproval,
  signPatchApproval,
  verifyDecisionApproval,
  verifyPatchApproval,
} from './decisions.mjs';
import {
  appendLineage,
  applySemanticPatch,
  buildCanonicalGraph,
  buildInterfaceAbi,
  computeGraphHash,
  createLineageEntry,
  exportCleanRoomGraph,
} from './graph.mjs';
import {
  CODEC_DEGENERATE_REALIZATIONS,
  DEGENERATE_REALIZATIONS,
  KV_DEGENERATE_REALIZATIONS,
  VM_DEGENERATE_REALIZATIONS,
  evaluateAstExpr,
  evaluateContractPredicates,
  runChallenger,
} from './challenger.mjs';

export const DEFAULT_TRANSFER_DECISIONS = Object.freeze({
  'scarcity-contention': 'first-atomic-reservation-wins',
  'indeterminate-external-effect': 'reconcile-before-retry',
  'referential-lifecycle-deletion': 'block-while-pending',
  'late-or-duplicate-webhook': 'idempotent-monotonic-settlement',
});

export const DEFAULT_CODEC_DECISIONS = Object.freeze({
  'corrupt-frame-policy': 'fail-closed-checksum-error',
  'decompression-bomb-policy': 'enforce-max-output-budget',
});

export const DEFAULT_VM_DECISIONS = Object.freeze({
  'signed-overflow-policy': 'trap-integer-overflow',
  'division-by-zero-policy': 'trap-div-by-zero',
  'execution-budget-policy': 'enforce-fuel-and-callstack-bounds',
});

export const DEFAULT_KV_DECISIONS = Object.freeze({
  'cas-conflict-policy': 'reject-version-mismatch',
  'ttl-expiration-policy': 'strict-at-or-after-expiry',
  'delete-tombstone-policy': 'monotonic-version-across-deletes',
});

/**
 * Compile an `.islx` / ISL specification into a lossless AST, structural decision report,
 * optional executable `ProgramIR` (when an `implementation { ... }` block is present),
 * and deterministic SHA-256 content-addressed 4-layer canonical graph.
 */
export function compileIslxSpec(
  sourceText,
  {
    decisions = {},
    approvals = {},
    verifyOpts = {},
    capabilityIrMap = null,
    capabilityRegistry = null,
    filename = 'spec.islx',
    timestamp,
  } = {},
) {
  const parsed = parseIslxSource(sourceText, filename);
  if (!parsed.ok || !parsed.ast) {
    return {
      ok: false,
      errors: parsed.errors,
      ast: null,
      hazards: [],
      allDecisionsResolved: false,
      executableIr: null,
      executableIrHash: null,
      canonicalGraph: null,
      graphHash: null,
    };
  }

  let executableIr = null;
  let executableIrHash = null;
  const execErrors = [];

  if (parsed.ast.hasImplementation && parsed.ast.implementationSource) {
    const execRes = compileExecutableViaKernel(parsed.ast.implementationSource, {
      domain: parsed.ast.domain,
      declaredEffects: parsed.ast.effects,
      capabilityIrMap,
      capabilityRegistry,
    });
    if (execRes.available) {
      if (execRes.ok) {
        executableIr = execRes.programIr;
        executableIrHash = execRes.irHash;
      } else {
        execErrors.push(...(execRes.errors || []));
      }
    }
  }

  const decisionResult = compileDecisions(parsed.ast, decisions, approvals, verifyOpts);
  const canonicalGraph = buildCanonicalGraph(parsed.ast, decisionResult, {
    ...(timestamp ? { timestamp } : {}),
    executableIr,
    executableIrHash,
  });

  const errors = [...(decisionResult.errors || []), ...execErrors];
  const ok = errors.length === 0;

  return {
    ok,
    errors,
    ast: parsed.ast,
    hazards: decisionResult.hazards,
    unresolvedHazards: decisionResult.unresolvedHazards,
    allDecisionsResolved: decisionResult.allResolved,
    decisionResult,
    executableIr,
    executableIrHash,
    canonicalGraph,
    graphHash: canonicalGraph.graphHash,
  };
}

/** @deprecated Use compileIslxSpec */
export const compileXyqosSpec = compileIslxSpec;

/**
 * Section 4 Round-Trip Projection Equivalence:
 * Compile `.islx` -> `canonicalGraph` -> format back to `.islx` -> re-compile ->
 * prove identical `contractsHash`, structural hazard set, effects/transitions/permissions,
 * and semantic predicate evaluation across all Challenger witnesses.
 */
export function verifySpecRoundTrip(sourceText, options = {}) {
  const first = compileIslxSpec(sourceText, options);
  if (!first.ok || !first.canonicalGraph) {
    return {
      ok: false,
      errors: first.errors || [{ code: 'ROUNDTRIP_INITIAL_COMPILE_FAILED', message: 'Initial compile failed' }],
      contractsHashEqual: false,
      hazardsEqual: false,
      decisionsHashEqual: false,
      challengerEvaluationEqual: false,
      effectsEqual: false,
      transitionsEqual: false,
      permissionsEqual: false,
      diffs: ['Initial compilation failed'],
    };
  }

  const roundTrippedSource = formatCanonicalGraphToIslx(first.canonicalGraph);
  const second = compileIslxSpec(roundTrippedSource, options);
  if (!second.ok || !second.canonicalGraph) {
    return {
      ok: false,
      errors: second.errors || [{ code: 'ROUNDTRIP_RECOMPILE_FAILED', message: 'Re-compile after projection failed' }],
      contractsHashEqual: false,
      hazardsEqual: false,
      decisionsHashEqual: false,
      challengerEvaluationEqual: false,
      effectsEqual: false,
      transitionsEqual: false,
      permissionsEqual: false,
      firstContractsHash: first.canonicalGraph.normative.contractsHash,
      secondContractsHash: null,
      roundTrippedSource,
      diffs: ['Round-tripped .islx source failed to re-compile'],
    };
  }

  const g1 = first.canonicalGraph;
  const g2 = second.canonicalGraph;
  const diffs = [];

  const contractsHashEqual = g1.normative.contractsHash === g2.normative.contractsHash;
  if (!contractsHashEqual) {
    diffs.push(`contractsHash diverged: ${g1.normative.contractsHash} vs ${g2.normative.contractsHash}`);
  }

  const hazards1 = first.hazards.map((h) => ({ id: h.id, options: h.options, affectedBehaviors: h.affectedBehaviors }));
  const hazards2 = second.hazards.map((h) => ({ id: h.id, options: h.options, affectedBehaviors: h.affectedBehaviors }));
  const hazardsEqual = canonicalJson(hazards1) === canonicalJson(hazards2);
  if (!hazardsEqual) {
    diffs.push('Detected structural hazard sets diverged after round-trip');
  }

  const decisionsHashEqual = g1.normative.decisions.decisionsHash === g2.normative.decisions.decisionsHash;
  if (!decisionsHashEqual) {
    diffs.push('decisionsHash diverged after round-trip');
  }

  const effectsEqual = canonicalJson(g1.semantic.effects) === canonicalJson(g2.semantic.effects);
  if (!effectsEqual) diffs.push('semantic.effects diverged after round-trip');

  const transitionsEqual =
    canonicalJson(g1.semantic.stateTransitions) === canonicalJson(g2.semantic.stateTransitions);
  if (!transitionsEqual) diffs.push('semantic.stateTransitions diverged after round-trip');

  const permissionsEqual =
    canonicalJson(g1.semantic.capabilities?.permissions) ===
    canonicalJson(g2.semantic.capabilities?.permissions);
  if (!permissionsEqual) diffs.push('semantic.capabilities.permissions diverged after round-trip');

  const interfaceAbiEqual =
    canonicalJson(g1.semantic.interfaceAbi) === canonicalJson(g2.semantic.interfaceAbi);
  if (!interfaceAbiEqual) diffs.push('semantic.interfaceAbi diverged after round-trip');

  const ch1 = runChallenger(g1);
  const ch2 = runChallenger(g2);
  const normCh = (ch) => ({
    passed: ch.passed,
    mutationKillRate: ch.mutationKillRate,
    loopholes: ch.loopholesFound.map((l) => l.witnessId),
    witnesses: ch.witnessResults.map((w) => ({
      id: w.id,
      killed: w.killed,
      failedClauseIds: w.failedClauses.map((f) => f.id),
    })),
    satisfiability: ch.satisfiability.passed,
  });
  const challengerEvaluationEqual = canonicalJson(normCh(ch1)) === canonicalJson(normCh(ch2));
  if (!challengerEvaluationEqual) {
    diffs.push('Challenger semantic predicate evaluation diverged after round-trip');
  }

  return {
    ok:
      contractsHashEqual &&
      hazardsEqual &&
      decisionsHashEqual &&
      effectsEqual &&
      transitionsEqual &&
      permissionsEqual &&
      interfaceAbiEqual &&
      challengerEvaluationEqual,
    errors: [],
    parsedByIslCore: {
      first: Boolean(first.ast?.parserBridge?.parsedByIslCore),
      second: Boolean(second.ast?.parserBridge?.parsedByIslCore),
    },
    contractsHashEqual,
    hazardsEqual,
    decisionsHashEqual,
    challengerEvaluationEqual,
    effectsEqual,
    transitionsEqual,
    permissionsEqual,
    interfaceAbiEqual,
    firstContractsHash: g1.normative.contractsHash,
    secondContractsHash: g2.normative.contractsHash,
    firstGraphHash: g1.graphHash,
    secondGraphHash: g2.graphHash,
    roundTrippedSource,
    diffs,
  };
}

export {
  DEFAULT_TRANSFER_ISLX_SOURCE,
  DEFAULT_CODEC_ISLX_SOURCE,
  DEFAULT_VM_ISLX_SOURCE,
  DEFAULT_KV_ISLX_SOURCE,
  DEFAULT_TRANSFER_XYQ_SOURCE,
  DEFAULT_CODEC_XYQ_SOURCE,
  WHOLESTACK_ISL_CORE_PATH,
  ISLX_KERNEL_PATH,
  canonicalJson,
  sha256,
  deepFreeze,
  ensureIslCoreLoaded,
  ensureKernelLoaded,
  getIslCoreBridgeStatus,
  getKernelBridgeStatus,
  extractImplementationBlock,
  compileExecutableViaKernel,
  parseIslxSource,
  parseXyqosSource,
  parseExpressionFallback,
  normalizeIslExpr,
  formatExpr,
  formatCanonicalGraphToIslx,
  formatCanonicalGraphToXyq,
  HAZARD_RULES,
  IMMUTABLE_SAFETY_AXIOMS,
  CODEC_SAFETY_AXIOMS,
  VM_SAFETY_AXIOMS,
  KV_SAFETY_AXIOMS,
  SAFETY_AXIOM_IDS,
  ALL_SAFETY_AXIOM_IDS,
  extractStructuralFeatures,
  detectStructuralHazards,
  compileDecisions,
  generateOwnerKeyPair,
  signDecisionApproval,
  verifyDecisionApproval,
  signPatchApproval,
  verifyPatchApproval,
  createLineageEntry,
  appendLineage,
  computeGraphHash,
  buildInterfaceAbi,
  buildCanonicalGraph,
  exportCleanRoomGraph,
  applySemanticPatch,
  DEGENERATE_REALIZATIONS,
  CODEC_DEGENERATE_REALIZATIONS,
  VM_DEGENERATE_REALIZATIONS,
  KV_DEGENERATE_REALIZATIONS,
  evaluateAstExpr,
  evaluateContractPredicates,
  runChallenger,
};
