// Authoritative Verdict & Authorization Policy (guardefi.verdict-policy.v1).
// Resolves all verdict vocabulary across prover, firewall, differential engine,
// ISL Intent Firewall, Audit Continuity, Dependency Intelligence, and Release
// Receipts into ONE fail-closed authorization lattice.
//
// Invariant: No UNKNOWN, UNVERIFIED, UNSUPPORTED, or BOUNDED mandatory claim
// may ever silently produce SHIP or unattended execution authorization.

const POLICY_VERSION = 'guardefi.verdict-policy.v1';
const CANONICAL_DECISIONS = Object.freeze(['SHIP', 'REVIEW', 'NO_SHIP']);
const AUTHORIZATION_MODES = Object.freeze([
  'VERIFIED_SHIP',
  'WAIVER_AUTHORIZED',
  'BLOCKED_REVIEW_REQUIRED',
  'BLOCKED_NO_SHIP',
]);

/**
 * Normalize legacy subsystem verdict strings and property lists into the
 * authoritative three-state decision (SHIP | REVIEW | NO_SHIP).
 */
function normalizeSubsystemVerdict({
  verdict,
  properties = [],
  findings = [],
  reasons = [],
} = {}) {
  const hasFailedProperty = properties.some((p) =>
    p?.status === 'failed' ||
    p?.status === 'violated' ||
    p?.outcome === 'violated' ||
    Boolean(p?.counterexample)
  );
  const hasViolationFinding = findings.some((f) => !f?.accepted);
  const hasExplicitViolationReason = reasons.some((r) =>
    typeof r === 'string' && /^(function not in spec:|spec check .* did not refute|Incompatible storage)/.test(r)
  );

  if (verdict === 'NO_SHIP' || hasFailedProperty || hasViolationFinding || hasExplicitViolationReason) {
    return 'NO_SHIP';
  }

  const hasUnresolvedOrBounded =
    verdict === 'UNVERIFIED' ||
    verdict === 'UNKNOWN' ||
    verdict === 'UNSUPPORTED' ||
    verdict === 'INCONCLUSIVE' ||
    verdict === 'REVIEW' ||
    properties.some((p) => {
      const st = String(p?.status || '').toLowerCase();
      return (
        p?.epistemicClass === 'BOUNDED' ||
        p?.epistemicClass === 'UNKNOWN' ||
        ['bounded', 'unknown', 'unresolved', 'unsupported', 'timeout', 'error', 'accepted'].includes(st) ||
        p?.proven === false
      );
    });

  if (hasUnresolvedOrBounded) return 'REVIEW';
  if (verdict === 'SHIP' && properties.length > 0 && properties.every((p) => p.proven === true || p.status === 'proven')) {
    return 'SHIP';
  }
  return 'REVIEW';
}

/**
 * Evaluate the complete, authoritative release gate across:
 * - Epistemic claim summary
 * - Expiration & revocation state
 * - Transaction execution envelope match
 * - Live state & dependency assumption health
 * - Audit continuity status
 * - Organization release policy & signed review waivers
 */
function evaluateAuthoritativeReleaseGate({
  epistemicSummary,
  expired = false,
  revoked = false,
  revocationReason = null,
  envelopeMismatchReasons = [],
  assumptionStatus = 'ASSUMPTIONS_HOLD', // ASSUMPTIONS_HOLD | INCOMPLETE_OBSERVATION | ASSUMPTION_INVALIDATED | UNPINNED
  auditContinuityStatus = null, // null | PRESERVED | PARTIAL_CONTINUITY | INVALIDATED
  orgPolicy = null,
  validAttesterCount = 0,
  hasValidReviewWaiver = false,
} = {}) {
  const blockingReasons = [];
  const reviewReasons = [];

  if (!epistemicSummary || typeof epistemicSummary.total !== 'number' || epistemicSummary.total < 1) {
    blockingReasons.push('No verification claims recorded.');
  } else {
    if (epistemicSummary.violated > 0) {
      blockingReasons.push(`${epistemicSummary.violated} verification claim(s) violated.`);
    }
    if (epistemicSummary.unknown > 0) {
      reviewReasons.push(`${epistemicSummary.unknown} claim(s) have UNKNOWN epistemic status.`);
    }
    if (epistemicSummary.boundedMandatory > 0) {
      reviewReasons.push(`${epistemicSummary.boundedMandatory} mandatory claim(s) rely on BOUNDED exploration.`);
    }
    if (epistemicSummary.openObligations > 0) {
      reviewReasons.push(`${epistemicSummary.openObligations} open deployment obligation(s) remain undischarged.`);
    }
    if (epistemicSummary.proven === 0 && epistemicSummary.observed === 0 && epistemicSummary.bounded === 0) {
      reviewReasons.push('Zero proven, bounded, or observed claims established.');
    }
  }

  if (revoked) {
    blockingReasons.push(`Evidence revoked${revocationReason ? `: ${revocationReason}` : '.'}`);
  }
  if (expired) {
    blockingReasons.push('Evidence has expired past its authorized TTL.');
  }
  for (const mismatch of envelopeMismatchReasons) {
    blockingReasons.push(`Execution binding mismatch: ${mismatch}`);
  }

  if (assumptionStatus === 'ASSUMPTION_INVALIDATED') {
    blockingReasons.push('Previously verified on-chain or dependency assumption drifted (stale evidence).');
  } else if (assumptionStatus === 'INCOMPLETE_OBSERVATION' || assumptionStatus === 'UNPINNED') {
    reviewReasons.push(`Live state assumptions are ${assumptionStatus.toLowerCase()}.`);
  }

  if (auditContinuityStatus === 'INVALIDATED') {
    blockingReasons.push('Prior audit guarantee invalidated by candidate upgrade.');
  } else if (auditContinuityStatus === 'PARTIAL_CONTINUITY') {
    if (orgPolicy?.requireFullAuditContinuity) {
      blockingReasons.push('Organization policy forbids partial audit continuity without re-audit.');
    } else {
      reviewReasons.push('Audit continuity is partial; modified paths lack discharging ISL proofs.');
    }
  }

  if (orgPolicy) {
    const minAttesters = Number(orgPolicy.minAttesters ?? 0);
    if (validAttesterCount < minAttesters) {
      reviewReasons.push(`Attester quorum incomplete (${validAttesterCount}/${minAttesters} verified).`);
    }
    if (orgPolicy.requirePinnedAssumptions && assumptionStatus !== 'ASSUMPTIONS_HOLD') {
      if (assumptionStatus !== 'ASSUMPTION_INVALIDATED') {
        reviewReasons.push('Organization policy requires block-pinned live assumptions.');
      }
    }
  }

  if (blockingReasons.length > 0) {
    return {
      policyVersion: POLICY_VERSION,
      decision: 'NO_SHIP',
      executionAuthorized: false,
      authorizationMode: 'BLOCKED_NO_SHIP',
      blockingReasons,
      reviewReasons,
    };
  }

  if (reviewReasons.length > 0) {
    const unknownForbidden = orgPolicy?.forbidUnknownInWaiver !== false && (epistemicSummary?.unknown > 0);
    const quorumMet = !orgPolicy || validAttesterCount >= Number(orgPolicy.minAttesters ?? 0);
    const canWaive = Boolean(
      orgPolicy?.allowBoundedReviewWaiver === true &&
      !unknownForbidden &&
      quorumMet &&
      hasValidReviewWaiver
    );

    return {
      policyVersion: POLICY_VERSION,
      decision: 'REVIEW',
      executionAuthorized: canWaive,
      authorizationMode: canWaive ? 'WAIVER_AUTHORIZED' : 'BLOCKED_REVIEW_REQUIRED',
      blockingReasons: [],
      reviewReasons,
    };
  }

  return {
    policyVersion: POLICY_VERSION,
    decision: 'SHIP',
    executionAuthorized: true,
    authorizationMode: 'VERIFIED_SHIP',
    blockingReasons: [],
    reviewReasons: [],
  };
}

module.exports = {
  POLICY_VERSION,
  CANONICAL_DECISIONS,
  AUTHORIZATION_MODES,
  normalizeSubsystemVerdict,
  evaluateAuthoritativeReleaseGate,
};
