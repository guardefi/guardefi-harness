// Deterministic ShipGate Release Authority & Scanner Verdict Reconciliation (assurance/verdict-authority.js).
// Maintains the strict distinction between scanner/prover classifications (e.g., UNVERIFIED, UNSUPPORTED,
// BOUNDED, PROVEN, VIOLATED) and deterministic ShipGate release decisions (SHIP, REVIEW, NO_SHIP).
//
// Invariants:
// 1. Both REVIEW and NO_SHIP deny automatic execution authorization (authorized: false).
// 2. Evidence suitability is evaluated per guarantee against its non-hierarchical `accepts` set.
// 3. AI / model recommendations have zero authority to promote REVIEW or NO_SHIP to SHIP.
const { normalizeSubsystemVerdict, evaluateAuthoritativeReleaseGate } = require('../core/verdict-policy');
const { decide, stricter, exitCode } = require('./release-policy');

const SCANNER_TO_RELEASE_MAP = Object.freeze({
  PROVEN: { releaseVerdict: 'SHIP', requiresPolicySuitability: true, automaticAuthorization: 'only-if-all-mandatory-satisfied', meaning: 'Verified within formal/symbolic model without bounded truncation.' },
  BOUNDED: { releaseVerdict: 'REVIEW_UNLESS_POLICY_ACCEPTS_BOUNDED', requiresPolicySuitability: true, automaticAuthorization: false, meaning: 'Bounded symbolic check (e.g. Halmos loop/depth bound); never labeled unbounded proof.' },
  UNVERIFIED: { releaseVerdict: 'REVIEW', requiresPolicySuitability: true, automaticAuthorization: false, meaning: 'Scanner/prover could not discharge all obligations; holds release for human review.' },
  UNSUPPORTED: { releaseVerdict: 'REVIEW_OR_NO_SHIP_UNDER_POLICY', requiresPolicySuitability: true, automaticAuthorization: false, meaning: 'Construct outside verification model (e.g. inline assembly SSTORE or arbitrary external CALL); never counted as passing.' },
  INCONCLUSIVE: { releaseVerdict: 'REVIEW_OR_NO_SHIP_UNDER_POLICY', requiresPolicySuitability: true, automaticAuthorization: false, meaning: 'Solver timeout or missing environment/RPC evidence; never counted as passing.' },
  VIOLATED: { releaseVerdict: 'NO_SHIP', requiresPolicySuitability: true, automaticAuthorization: false, meaning: 'Concrete counterexample or mandatory invariant/layout/authority violation.' },
  NO_SHIP: { releaseVerdict: 'NO_SHIP', requiresPolicySuitability: true, automaticAuthorization: false, meaning: 'Mandatory security guarantee or integrity check failed; non-waivable.' },
});

function reconcileReleaseVerdict({
  scannerVerdict = null,
  properties = [],
  findings = [],
  reasons = [],
  policy = null,
  evidence = null,
  aiRecommendation = null,
  expired = false,
  revoked = false,
  envelopeMismatchReasons = [],
} = {}) {
  const normalizedScanner = normalizeSubsystemVerdict({
    verdict: scannerVerdict,
    properties,
    findings,
    reasons,
  });

  let policyDecision = null;
  if (policy && Array.isArray(evidence)) {
    policyDecision = decide(policy, evidence);
  }

  let verdict = policyDecision
    ? stricter(policyDecision.verdict, normalizedScanner === 'NO_SHIP' ? 'NO_SHIP' : 'SHIP')
    : normalizedScanner;

  if (expired || revoked || envelopeMismatchReasons.length > 0) {
    verdict = 'NO_SHIP';
  }

  // AI advisory firewall: AI recommendation is recorded as untrusted metadata and NEVER loosens verdict.
  const aiIgnored = Boolean(aiRecommendation && aiRecommendation === 'SHIP' && verdict !== 'SHIP');

  return {
    schema: 'guardefi.release-verdict-reconciliation.v1',
    verdict,
    authorized: verdict === 'SHIP',
    exitCode: exitCode(verdict),
    rawScannerClassification: scannerVerdict || null,
    normalizedScannerVerdict: normalizedScanner,
    policyVerdict: policyDecision?.verdict || null,
    blockingGuarantees: policyDecision?.blocking || [],
    reviewGuarantees: policyDecision?.review || [],
    expired,
    revoked,
    envelopeMismatchReasons,
    aiAdvisory: aiRecommendation
      ? { recommendation: String(aiRecommendation), authority: 'none', overriddenPolicy: false, ignoredForAuthorization: aiIgnored }
      : null,
  };
}

module.exports = {
  SCANNER_TO_RELEASE_MAP,
  reconcileReleaseVerdict,
  evaluateAuthoritativeReleaseGate,
};
