// GuardeFi Smart-Contract Upgrade Assurance Gate (Frontier 4A)
// Deterministically verifies EVM smart-contract upgrades between v1 (`beforeSource`) and v2 (`afterSource`):
//   1. EVM Storage Slot Compatibility (STORAGE_SLOT_REORDERED, STORAGE_SLOT_TYPE_CHANGED, STORAGE_SLOT_DELETED)
//   2. Normative Invariant, Precondition, Conservation & Fee-Skimming Regression Analysis
//   3. Adversarial Challenger Verification (zero loopholes, zero fuzz escapes)
//   4. Behavioral Diff & Policy Change Governance
//   5. Dual-SMT / Unbounded Proof & Owner Approval Verdict (`SHIP` | `REVIEW` | `NO_SHIP`) + SHA-256 Receipt

import { createHash } from 'node:crypto';
import {
  canonicalJson,
  compileIslxSpec,
  runChallenger,
} from '../core/index.mjs';
import { computeBehavioralDiff } from '../lens/index.mjs';
import { emitSolidityContract } from './solidity-emitter.mjs';

function sha256Hex(value) {
  const payload = typeof value === 'string' ? value : canonicalJson(value);
  return createHash('sha256').update(payload).digest('hex');
}

function normalizeExprText(expr) {
  return String(expr || '')
    .replace(/\s+/g, ' ')
    .trim();
}

// ==================== 1. EVM Storage Slot Collision Detector ====================

export function compareStorageLayouts(beforeLayout = [], afterLayout = []) {
  const slotCollisions = [];
  const storageAdditions = [];

  const keyOf = (entry) => `${entry.scope}::${entry.entity || '_root'}::${entry.field}`;
  const afterByKey = new Map();
  for (const entry of afterLayout) {
    afterByKey.set(keyOf(entry), entry);
  }
  const beforeKeys = new Set();

  // Track max slot/fieldIndex per entity in beforeLayout to verify additions are strictly append-only
  const maxFieldIndexByGroup = new Map();
  for (const entry of beforeLayout) {
    const k = keyOf(entry);
    beforeKeys.add(k);
    const groupKey = `${entry.scope}::${entry.entity || '_root'}`;
    const prevMax = maxFieldIndexByGroup.get(groupKey) ?? -1;
    if ((entry.fieldIndex ?? -1) > prevMax) {
      maxFieldIndexByGroup.set(groupKey, entry.fieldIndex);
    }

    const afterEntry = afterByKey.get(k);
    if (!afterEntry) {
      slotCollisions.push({
        code: 'STORAGE_SLOT_DELETED',
        severity: 'CRITICAL',
        scope: entry.scope,
        entity: entry.entity,
        field: entry.field,
        name: entry.name,
        before: {
          slot: entry.slot,
          offset: entry.offset,
          sizeBytes: entry.sizeBytes,
          fieldIndex: entry.fieldIndex,
          solidityType: entry.solidityType,
          islxType: entry.islxType,
        },
        after: null,
        message: `Storage slot deleted: "${entry.name}" (slot ${entry.slot}, type ${entry.solidityType}) was removed in upgrade.`,
      });
      continue;
    }

    if (entry.solidityType !== afterEntry.solidityType || entry.sizeBytes !== afterEntry.sizeBytes) {
      slotCollisions.push({
        code: 'STORAGE_SLOT_TYPE_CHANGED',
        severity: 'CRITICAL',
        scope: entry.scope,
        entity: entry.entity,
        field: entry.field,
        name: entry.name,
        before: {
          slot: entry.slot,
          offset: entry.offset,
          sizeBytes: entry.sizeBytes,
          fieldIndex: entry.fieldIndex,
          solidityType: entry.solidityType,
          islxType: entry.islxType,
        },
        after: {
          slot: afterEntry.slot,
          offset: afterEntry.offset,
          sizeBytes: afterEntry.sizeBytes,
          fieldIndex: afterEntry.fieldIndex,
          solidityType: afterEntry.solidityType,
          islxType: afterEntry.islxType,
        },
        message: `Storage slot type changed for "${entry.name}": ${entry.solidityType} (${entry.sizeBytes}B) -> ${afterEntry.solidityType} (${afterEntry.sizeBytes}B).`,
      });
    }

    if (
      entry.slot !== afterEntry.slot ||
      entry.offset !== afterEntry.offset ||
      entry.fieldIndex !== afterEntry.fieldIndex
    ) {
      slotCollisions.push({
        code: 'STORAGE_SLOT_REORDERED',
        severity: 'CRITICAL',
        scope: entry.scope,
        entity: entry.entity,
        field: entry.field,
        name: entry.name,
        before: {
          slot: entry.slot,
          offset: entry.offset,
          sizeBytes: entry.sizeBytes,
          fieldIndex: entry.fieldIndex,
          solidityType: entry.solidityType,
          islxType: entry.islxType,
        },
        after: {
          slot: afterEntry.slot,
          offset: afterEntry.offset,
          sizeBytes: afterEntry.sizeBytes,
          fieldIndex: afterEntry.fieldIndex,
          solidityType: afterEntry.solidityType,
          islxType: afterEntry.islxType,
        },
        message: `Storage slot reordered for "${entry.name}": slot ${entry.slot} (offset ${entry.offset}, idx ${entry.fieldIndex}) -> slot ${afterEntry.slot} (offset ${afterEntry.offset}, idx ${afterEntry.fieldIndex}).`,
      });
    }
  }

  // Record append-only additions
  for (const entry of afterLayout) {
    const k = keyOf(entry);
    if (!beforeKeys.has(k)) {
      const groupKey = `${entry.scope}::${entry.entity || '_root'}`;
      const prevMax = maxFieldIndexByGroup.get(groupKey) ?? -1;
      const isAppendOnly = (entry.fieldIndex ?? 0) > prevMax;
      storageAdditions.push({
        scope: entry.scope,
        entity: entry.entity,
        field: entry.field,
        name: entry.name,
        slot: entry.slot,
        offset: entry.offset,
        sizeBytes: entry.sizeBytes,
        fieldIndex: entry.fieldIndex,
        solidityType: entry.solidityType,
        islxType: entry.islxType,
        appendOnly: isAppendOnly,
      });
    }
  }

  return {
    storageCompatible: slotCollisions.length === 0,
    slotCollisions,
    storageAdditions,
  };
}

// ==================== 2. Invariant, Precondition & Conservation Analyzer ====================

function isConservationExpr(expr) {
  const norm = normalizeExprText(expr);
  return (
    /sum\s*\([^)]*available\s*\+\s*[A-Za-z0-9_.]*reserved/.test(norm) &&
    /old\s*\(/.test(norm) &&
    /==/.test(norm)
  );
}

function isExactRecipientCreditExpr(expr) {
  const norm = normalizeExprText(expr).replace(/[()]/g, '');
  return (
    /old\s*reviewedRecipient\.available\s*\+\s*input\.amount\s*==\s*reviewedRecipient\.available/.test(norm) ||
    /reviewedRecipient\.available\s*==\s*old\s*reviewedRecipient\.available\s*\+\s*input\.amount/.test(norm)
  );
}

function isWeakenedComparison(beforeExpr, afterExpr) {
  const b = normalizeExprText(beforeExpr);
  const a = normalizeExprText(afterExpr);
  if (b === a) return false;
  // Weakening strict inequality > to >= or < to <=, or equality == to <= / >=
  if (b.replace(/\s*>\s*/, ' >= ') === a) return true;
  if (b.replace(/\s*<\s*/, ' <= ') === a) return true;
  if (b.replace(/\s*==\s*/, ' <= ') === a) return true;
  if (b.replace(/\s*==\s*/, ' >= ') === a) return true;
  return false;
}

function analyzeContractPreservation(beforeGraph, afterGraph) {
  const beforeContracts = beforeGraph?.normative?.contracts || [];
  const afterContracts = afterGraph?.normative?.contracts || [];

  const afterExprSetByKind = new Map();
  for (const c of afterContracts) {
    const key = `${c.kind}::${c.behavior || ''}::${c.entity || ''}`;
    if (!afterExprSetByKind.has(key)) afterExprSetByKind.set(key, new Set());
    afterExprSetByKind.get(key).add(normalizeExprText(c.expression));
  }

  const allAfterExprs = new Set(afterContracts.map((c) => normalizeExprText(c.expression)));
  const afterBehaviors = new Set((afterGraph?.semantic?.behaviors || []).map((b) => b.name));

  const removedInvariants = [];
  const weakenedInvariants = [];
  const removedPreconditions = [];
  const weakenedPreconditions = [];
  const removedSafetyAxioms = [];

  for (const bc of beforeContracts) {
    const normExpr = normalizeExprText(bc.expression);
    const kindKey = `${bc.kind}::${bc.behavior || ''}::${bc.entity || ''}`;
    const afterSameKind = afterExprSetByKind.get(kindKey) || new Set();

    if (bc.safetyAxiomId) {
      const stillEnforced = afterContracts.some(
        (ac) => ac.safetyAxiomId === bc.safetyAxiomId && normalizeExprText(ac.expression) === normExpr,
      );
      if (!stillEnforced && !removedSafetyAxioms.includes(bc.safetyAxiomId)) {
        removedSafetyAxioms.push(bc.safetyAxiomId);
      }
    }

    if (
      bc.kind === 'domain-invariant' ||
      bc.kind === 'entity-invariant' ||
      bc.kind === 'behavior-invariant'
    ) {
      if (!afterSameKind.has(normExpr) && !allAfterExprs.has(normExpr)) {
        const weakenedCandidate = [...afterSameKind].find((ae) => isWeakenedComparison(normExpr, ae));
        if (weakenedCandidate) {
          weakenedInvariants.push({
            id: bc.id,
            kind: bc.kind,
            behavior: bc.behavior,
            entity: bc.entity,
            before: bc.expression,
            after: weakenedCandidate,
            safetyAxiomId: bc.safetyAxiomId ?? null,
          });
        } else {
          removedInvariants.push({
            id: bc.id,
            kind: bc.kind,
            behavior: bc.behavior,
            entity: bc.entity,
            expression: bc.expression,
            safetyAxiomId: bc.safetyAxiomId ?? null,
          });
        }
      }
    } else if (bc.kind === 'precondition') {
      if (bc.behavior && afterBehaviors.has(bc.behavior) && !afterSameKind.has(normExpr)) {
        const weakenedCandidate = [...afterSameKind].find((ae) => isWeakenedComparison(normExpr, ae));
        if (weakenedCandidate) {
          weakenedPreconditions.push({
            id: bc.id,
            behavior: bc.behavior,
            before: bc.expression,
            after: weakenedCandidate,
            safetyAxiomId: bc.safetyAxiomId ?? null,
          });
        } else {
          removedPreconditions.push({
            id: bc.id,
            behavior: bc.behavior,
            expression: bc.expression,
            safetyAxiomId: bc.safetyAxiomId ?? null,
          });
        }
      }
    } else if (bc.kind === 'postcondition') {
      if (bc.behavior && afterBehaviors.has(bc.behavior) && !afterSameKind.has(normExpr)) {
        // Detect weakened conservation or recipient exact-credit postconditions
        if (isConservationExpr(normExpr) || isExactRecipientCreditExpr(normExpr) || bc.safetyAxiomId) {
          weakenedInvariants.push({
            id: bc.id,
            kind: bc.kind,
            behavior: bc.behavior,
            entity: null,
            before: bc.expression,
            after: null,
            safetyAxiomId: bc.safetyAxiomId ?? null,
          });
        }
      }
    }
  }

  const beforeHadConservation = beforeContracts.some((c) => isConservationExpr(c.expression));
  const afterHasConservation = afterContracts.some((c) => isConservationExpr(c.expression));
  const conservationPreserved = !beforeHadConservation || afterHasConservation;

  const beforeHadExactRecipientCredit = beforeContracts.some((c) => isExactRecipientCreditExpr(c.expression));
  const afterHasExactRecipientCredit = afterContracts.some((c) => isExactRecipientCreditExpr(c.expression));

  // Detect fee-skimming patterns: lost conservation or exact recipient credit, or fee/skim fields paired with conservation loss
  const afterEntitiesText = JSON.stringify(afterGraph?.semantic?.entities || []);
  const afterPostText = afterContracts
    .filter((c) => c.kind === 'postcondition')
    .map((c) => normalizeExprText(c.expression))
    .join('\n');
  const hasFeeSkimSignal =
    /(feeSkim|feeBps|skim)/i.test(afterEntitiesText) ||
    /reviewedRecipient\.available\s*<=\s*old\s*\(\s*reviewedRecipient\.available\s*\)\s*\+\s*input\.amount/.test(afterPostText);

  const feeSkimmingDetected =
    (!conservationPreserved && beforeHadConservation) ||
    (beforeHadExactRecipientCredit && !afterHasExactRecipientCredit) ||
    (hasFeeSkimSignal && !conservationPreserved);

  return {
    removedInvariants,
    weakenedInvariants,
    removedPreconditions,
    weakenedPreconditions,
    removedSafetyAxioms,
    conservationPreserved,
    feeSkimmingDetected,
  };
}

// ==================== 3. SMT Report Classification ====================

function classifySmtReport(smtReport) {
  if (!smtReport || typeof smtReport !== 'object') {
    return {
      provided: false,
      proven: false,
      falsified: false,
      disagreement: false,
      tier: null,
    };
  }

  const tier = smtReport.tier ? String(smtReport.tier) : null;
  const disagreement =
    tier === 'SOLVER_DISAGREEMENT_FAIL_CLOSED' || smtReport.solverAgreement === false;
  const falsified =
    tier === 'FALSIFIED_SMT' ||
    (typeof smtReport.falsifiedCount === 'number' && smtReport.falsifiedCount > 0) ||
    (smtReport.ok === false && !disagreement && tier !== 'UNKNOWN' && tier !== 'UNKNOWN_SMT');

  const proven =
    !disagreement &&
    !falsified &&
    (tier === 'PROVEN_DUAL_SMT' ||
      smtReport.proven === true ||
      smtReport.verified === true ||
      (smtReport.ok === true &&
        (smtReport.provenCount === undefined || smtReport.provenCount > 0) &&
        (smtReport.falsifiedCount ?? 0) === 0));

  return {
    provided: true,
    proven,
    falsified,
    disagreement,
    tier: tier || (proven ? 'PROVEN_DUAL_SMT' : falsified ? 'FALSIFIED_SMT' : 'UNPROVEN'),
  };
}

// ==================== 4. Main GuardeFi Upgrade Assurance Gate ====================

export function verifyGuardeFiUpgrade({
  beforeSource,
  afterSource,
  beforeDecisions = {},
  afterDecisions = {},
  ownerUpgradeApproved = false,
  smtReport = null,
} = {}) {
  const reasons = [];
  const addReason = (code, severity, message, details = undefined) => {
    reasons.push(details !== undefined ? { code, severity, message, details } : { code, severity, message });
  };

  // Compile before & after specs (or accept precompiled canonicalGraph objects)
  const beforeCompiled =
    typeof beforeSource === 'string'
      ? compileIslxSpec(beforeSource, { decisions: beforeDecisions, filename: 'before.islx' })
      : beforeSource?.canonicalGraph
        ? beforeSource
        : { ok: Boolean(beforeSource?.semantic), canonicalGraph: beforeSource, errors: [], unresolvedHazards: [] };

  const afterCompiled =
    typeof afterSource === 'string'
      ? compileIslxSpec(afterSource, { decisions: afterDecisions, filename: 'after.islx' })
      : afterSource?.canonicalGraph
        ? afterSource
        : { ok: Boolean(afterSource?.semantic), canonicalGraph: afterSource, errors: [], unresolvedHazards: [] };

  if (!beforeCompiled.ok || !beforeCompiled.canonicalGraph) {
    addReason('BEFORE_COMPILE_FAILED', 'CRITICAL', 'Baseline (v1) specification failed to compile.', {
      errors: beforeCompiled.errors || [],
    });
  }
  if (!afterCompiled.ok || !afterCompiled.canonicalGraph) {
    addReason('AFTER_COMPILE_FAILED', 'CRITICAL', 'Candidate upgrade (v2) specification failed to compile.', {
      errors: afterCompiled.errors || [],
    });
  }

  if (!beforeCompiled.ok || !afterCompiled.ok || !beforeCompiled.canonicalGraph || !afterCompiled.canonicalGraph) {
    const receipt = {
      schema: 'guardefi.islx-upgrade-receipt.v1',
      verdict: 'NO_SHIP',
      beforeGraphHash: beforeCompiled.canonicalGraph?.graphHash ?? null,
      afterGraphHash: afterCompiled.canonicalGraph?.graphHash ?? null,
      beforeErc7201BaseSlot: null,
      afterErc7201BaseSlot: null,
      storageCompatible: false,
      slotCollisionCount: 0,
      challengerBeforePassed: false,
      challengerAfterPassed: false,
      smtTier: classifySmtReport(smtReport).tier,
      ownerUpgradeApproved: Boolean(ownerUpgradeApproved),
      reasonCodes: reasons.map((r) => r.code),
    };
    return {
      ok: false,
      verdict: 'NO_SHIP',
      reasons,
      storageCompatible: false,
      slotCollisions: [],
      storageAdditions: [],
      invariantChanges: null,
      behavioralDiff: null,
      challengerBefore: null,
      challengerAfter: null,
      beforeSolidity: null,
      afterSolidity: null,
      smtStatus: classifySmtReport(smtReport),
      ownerUpgradeApproved: Boolean(ownerUpgradeApproved),
      receipt,
      receiptSha256: sha256Hex(receipt),
    };
  }

  const beforeGraph = beforeCompiled.canonicalGraph;
  const afterGraph = afterCompiled.canonicalGraph;

  // Emit Solidity contracts + deterministic ERC-7201 storage layouts
  const beforeSolidity = emitSolidityContract(beforeGraph);
  const afterSolidity = emitSolidityContract(afterGraph);

  // 1. Storage layout compatibility check
  const { storageCompatible, slotCollisions, storageAdditions } = compareStorageLayouts(
    beforeSolidity.storageLayout,
    afterSolidity.storageLayout,
  );

  for (const col of slotCollisions) {
    addReason(col.code, 'CRITICAL', col.message, {
      entity: col.entity,
      field: col.field,
      before: col.before,
      after: col.after,
    });
  }

  // 2. Behavioral diff across normative & semantic layers
  const behavioralDiff = computeBehavioralDiff(beforeGraph, afterGraph);

  // 3. Adversarial Challenger on both baseline and candidate upgrade
  const challengerBefore = runChallenger(beforeGraph);
  const challengerAfter = runChallenger(afterGraph);

  if (!challengerAfter.passed || (challengerAfter.loopholesFound || []).length > 0) {
    addReason(
      'CHALLENGER_LOOPHOLE_DETECTED',
      'CRITICAL',
      `Candidate upgrade failed Challenger verification (${challengerAfter.loopholesFound.length} loophole(s), kill rate ${(challengerAfter.mutationKillRate * 100).toFixed(1)}%, fuzz escapes ${challengerAfter.fuzzAudit?.escapedCount ?? 0}).`,
      {
        loopholes: challengerAfter.loopholesFound.map((l) => l.witnessId),
        mutationKillRate: challengerAfter.mutationKillRate,
        fuzzEscapes: challengerAfter.fuzzAudit?.escapedCount ?? 0,
      },
    );
  }

  // 4. Unresolved decision hazards in candidate upgrade
  const unresolvedAfter = afterCompiled.unresolvedHazards || afterGraph.normative?.decisions?.unresolved || [];
  if (unresolvedAfter.length > 0) {
    addReason(
      'UNRESOLVED_DECISION_HAZARDS',
      'CRITICAL',
      `Candidate upgrade leaves ${unresolvedAfter.length} unresolved structural decision hazard(s): ${unresolvedAfter.map((h) => h.id).join(', ')}.`,
      { unresolvedHazards: unresolvedAfter.map((h) => h.id) },
    );
  }

  // 5. Invariant, precondition, conservation & fee-skimming regression checks
  const invariantChanges = analyzeContractPreservation(beforeGraph, afterGraph);

  if (!invariantChanges.conservationPreserved || invariantChanges.feeSkimmingDetected) {
    addReason(
      'CONSERVATION_FEE_SKIM_BREACH',
      'CRITICAL',
      'Upgrade breaches value conservation or permits silent fee-skimming between sender and reviewed recipient.',
      {
        conservationPreserved: invariantChanges.conservationPreserved,
        feeSkimmingDetected: invariantChanges.feeSkimmingDetected,
      },
    );
  }

  for (const axId of invariantChanges.removedSafetyAxioms) {
    addReason(
      'SAFETY_AXIOM_VIOLATION',
      'CRITICAL',
      `Immutable safety axiom "${axId}" was removed or altered in candidate upgrade.`,
      { axiomId: axId },
    );
  }

  for (const rem of invariantChanges.removedInvariants) {
    addReason(
      'INVARIANT_REMOVED',
      'CRITICAL',
      `Invariant "${rem.id}" (${rem.expression}) was removed in candidate upgrade.`,
      rem,
    );
  }

  for (const wk of invariantChanges.weakenedInvariants) {
    addReason(
      'INVARIANT_WEAKENED',
      'CRITICAL',
      `Invariant/postcondition "${wk.id}" was weakened in candidate upgrade.`,
      wk,
    );
  }

  for (const remPre of invariantChanges.removedPreconditions) {
    addReason(
      'PRECONDITION_REMOVED',
      'CRITICAL',
      `Precondition "${remPre.id}" (${remPre.expression}) on ${remPre.behavior} was removed in candidate upgrade.`,
      remPre,
    );
  }

  for (const wkPre of invariantChanges.weakenedPreconditions) {
    addReason(
      'PRECONDITION_WEAKENED',
      'CRITICAL',
      `Precondition "${wkPre.id}" on ${wkPre.behavior} was weakened (${wkPre.before} -> ${wkPre.after}).`,
      wkPre,
    );
  }

  // 6. Behavioral diff authority / safety / unapproved policy checks
  if (behavioralDiff.riskClassification === 'safety-axiom-violation') {
    if (!reasons.some((r) => r.code === 'SAFETY_AXIOM_VIOLATION')) {
      addReason(
        'SAFETY_AXIOM_VIOLATION',
        'CRITICAL',
        behavioralDiff.certificationStatement,
      );
    }
  }

  const decisionsChanged = behavioralDiff.normativeDecisionsChanged || [];
  const hasUnapprovedDecisionMutation =
    decisionsChanged.length > 0 &&
    !ownerUpgradeApproved &&
    decisionsChanged.some((d) => !d.ownerApproved);

  if (hasUnapprovedDecisionMutation) {
    addReason(
      'UNAPPROVED_POLICY_CHANGE',
      'HIGH',
      `Normative policy decision(s) changed without owner approval: ${decisionsChanged.map((d) => `${d.id} (${d.before} -> ${d.after})`).join(', ')}.`,
      { decisionsChanged },
    );
  }

  // 7. SMT verification status
  const smtStatus = classifySmtReport(smtReport);
  if (smtStatus.disagreement) {
    addReason(
      'SMT_SOLVER_DISAGREEMENT',
      'CRITICAL',
      'Dual-SMT solvers disagreed (fail-closed NO_SHIP).',
    );
  } else if (smtStatus.falsified) {
    addReason(
      'SMT_PROOF_FALSIFIED',
      'CRITICAL',
      'SMT solver produced a counterexample falsifying an upgrade safety obligation.',
    );
  }

  // ==================== Verdict Determination (`SHIP` | `REVIEW` | `NO_SHIP`) ====================

  const hasHardBlocker = reasons.some((r) => r.severity === 'CRITICAL' || r.severity === 'HIGH');

  let verdict;
  if (hasHardBlocker) {
    verdict = 'NO_SHIP';
  } else {
    const needsSmtReview = !smtStatus.proven;
    const needsOwnerApproval = !ownerUpgradeApproved;

    if (needsSmtReview) {
      addReason(
        'BOUNDED_ONLY_UNPROVEN',
        'MEDIUM',
        'Storage layout is append-only compatible and Challenger passed, but unbounded SMT/equivalence proof was not provided (bounded-only verification -> REVIEW).',
      );
    }
    if (needsOwnerApproval) {
      addReason(
        'OWNER_UPGRADE_APPROVAL_REQUIRED',
        'MEDIUM',
        'Candidate upgrade passed automated safety checks, but explicit ownerUpgradeApproved sign-off is required before SHIP.',
      );
    }

    if (!needsSmtReview && !needsOwnerApproval) {
      verdict = 'SHIP';
      addReason(
        'UPGRADE_ASSURANCE_VERIFIED',
        'INFO',
        'Storage layout is append-only compatible, all invariants and conservation rules are preserved, Challenger passed (0 loopholes), SMT proof verified, and owner upgrade approval is present.',
      );
    } else {
      verdict = 'REVIEW';
    }
  }

  const receipt = {
    schema: 'guardefi.islx-upgrade-receipt.v1',
    verdict,
    beforeGraphHash: beforeGraph.graphHash ?? null,
    afterGraphHash: afterGraph.graphHash ?? null,
    beforeErc7201BaseSlot: beforeSolidity.erc7201BaseSlot,
    afterErc7201BaseSlot: afterSolidity.erc7201BaseSlot,
    beforeContractSha256: beforeSolidity.contractSha256,
    afterContractSha256: afterSolidity.contractSha256,
    storageCompatible,
    slotCollisionCount: slotCollisions.length,
    storageAdditionCount: storageAdditions.length,
    challengerBeforePassed: Boolean(challengerBefore.passed),
    challengerAfterPassed: Boolean(challengerAfter.passed),
    conservationPreserved: invariantChanges.conservationPreserved,
    feeSkimmingDetected: invariantChanges.feeSkimmingDetected,
    smtTier: smtStatus.tier,
    smtProven: smtStatus.proven,
    ownerUpgradeApproved: Boolean(ownerUpgradeApproved),
    reasonCodes: reasons.map((r) => r.code),
  };

  const receiptSha256 = sha256Hex(receipt);

  return {
    ok: true,
    verdict,
    reasons,
    storageCompatible,
    slotCollisions,
    storageAdditions,
    invariantChanges,
    behavioralDiff,
    challengerBefore,
    challengerAfter,
    beforeSolidity,
    afterSolidity,
    smtStatus,
    ownerUpgradeApproved: Boolean(ownerUpgradeApproved),
    receipt,
    receiptSha256,
  };
}
