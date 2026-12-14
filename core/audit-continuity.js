// Audit Continuity (P1).
// Evaluates per-finding and per-invariant audit validity across protocol upgrades
// instead of treating an upgraded contract as binary audited vs. unaudited.
const { createHash } = require('node:crypto');
const { canonical } = require('./canonical-json');
const { verifyReleaseReceipt } = require('./release-receipt');

const SCHEMA_BASELINE_V2 = 'guardefi.audit-continuity.v1';
const SCHEMA_REPORT = 'guardefi.audit-continuity-report.v1';
const HEX32 = /^0x[0-9a-f]{64}$/i;
const ADDRESS = /^0x[0-9a-f]{40}$/i;
const KINDS = new Set(['invariant', 'access-control', 'storage-layout', 'fund-routing', 'external-call']);

function digestOf(value) {
  return createHash('sha256').update(canonical(value), 'utf8').digest('hex');
}

function parseAuditContinuityBaseline(inputRaw) {
  const input = typeof inputRaw === 'string' ? JSON.parse(inputRaw) : inputRaw;
  if (!input || typeof input !== 'object') {
    throw new Error('Invalid audit continuity baseline JSON.');
  }

  // Seamless upgrade path from guardefi.audit-baseline.v1
  if (input.schema === 'guardefi.audit-baseline.v1') {
    const implHash = input.components?.implementation?.bytecodeHash || input.components?.deployment?.bytecodeHash;
    if (!HEX32.test(implHash || '')) {
      throw new Error('v1 audit baseline is missing an implementation or deployment bytecodeHash.');
    }
    return {
      schema: SCHEMA_BASELINE_V2,
      title: String(input.title || 'Imported Audit').trim(),
      auditor: input.auditor ? String(input.auditor).trim() : null,
      chainId: String(input.chainId),
      address: String(input.address).toLowerCase(),
      auditedImplementationHash: implHash.toLowerCase(),
      guarantees: [
        {
          id: 'AUDIT-BYTECODE-IDENTITY',
          title: 'Audited implementation runtime bytecode identity',
          kind: 'storage-layout',
          scopedFunctions: [],
          islPropertyId: null,
        },
      ],
    };
  }

  if (input.schema !== SCHEMA_BASELINE_V2) {
    throw new Error(`Unsupported audit continuity schema: ${input.schema}`);
  }
  if (typeof input.title !== 'string' || !input.title.trim()) {
    throw new Error('Audit continuity baseline requires a non-empty title.');
  }
  if (!/^[1-9][0-9]*$/.test(String(input.chainId || ''))) {
    throw new Error('Audit continuity baseline requires a positive chainId.');
  }
  if (!ADDRESS.test(input.address || '')) {
    throw new Error('Audit continuity baseline requires a valid contract address.');
  }
  if (!HEX32.test(input.auditedImplementationHash || '')) {
    throw new Error('Audit continuity baseline requires auditedImplementationHash (32-byte 0x hash).');
  }
  if (!Array.isArray(input.guarantees) || input.guarantees.length === 0) {
    throw new Error('Audit continuity baseline must declare at least one guarantee or finding.');
  }

  const seen = new Set();
  const guarantees = input.guarantees.map((g) => {
    const id = String(g?.id || '').trim();
    const title = String(g?.title || '').trim();
    const kind = String(g?.kind || 'invariant');
    if (!id || !title || !KINDS.has(kind) || seen.has(id)) {
      throw new Error(`Invalid or duplicate audit guarantee: ${id || 'unnamed'}`);
    }
    seen.add(id);
    return {
      id,
      title,
      kind,
      scopedFunctions: Array.isArray(g.scopedFunctions) ? g.scopedFunctions.map(String) : [],
      islPropertyId: g.islPropertyId ? String(g.islPropertyId) : null,
    };
  });

  return {
    schema: SCHEMA_BASELINE_V2,
    title: input.title.trim(),
    auditor: input.auditor ? String(input.auditor).trim() : null,
    chainId: String(input.chainId),
    address: input.address.toLowerCase(),
    auditedImplementationHash: input.auditedImplementationHash.toLowerCase(),
    guarantees,
  };
}

/**
 * Evaluate which specific audit findings and guarantees survive an upgrade,
 * which are invalidated by behavioral changes/violations, and which require re-audit.
 */
function assessAuditContinuity({
  auditBaseline,
  candidateBytecodeHash,
  behavioralDiff = null,
  receipt = null,
}) {
  const baseline = parseAuditContinuityBaseline(auditBaseline);
  if (!HEX32.test(candidateBytecodeHash || '')) {
    throw new Error('assessAuditContinuity requires a 32-byte 0x candidateBytecodeHash.');
  }
  if (receipt) verifyReleaseReceipt(receipt);

  const candHash = candidateBytecodeHash.toLowerCase();
  const exactBytecodeMatch = candHash === baseline.auditedImplementationHash;
  const claims = receipt?.claims || [];
  const deltas = behavioralDiff?.deltas || [];

  const findMatchingClaims = (islId) => {
    if (!islId) return [];
    return claims.filter((c) => c.id === islId || c.id.endsWith(`.${islId}`) || c.id === `isl.${islId}`);
  };

  const results = baseline.guarantees.map((g) => {
    if (exactBytecodeMatch) {
      return {
        id: g.id,
        title: g.title,
        kind: g.kind,
        status: 'PRESERVED',
        epistemicClass: 'PROVEN',
        reason: 'Candidate runtime bytecode hash is identical to the audited implementation.',
      };
    }

    const scopedDeltas = deltas.filter((d) =>
      g.scopedFunctions.some((fn) => d.locus === fn || (d.change && d.change.includes(fn)) || (d.witness && String(d.witness).includes(fn)))
    );
    const kindViolations = deltas.filter((d) => {
      if (d.impact !== 'violation') return false;
      if (g.kind === 'storage-layout' && d.locus === 'storageLayout') return true;
      if (g.kind === 'access-control' && (d.category === 'privilege' || d.category === 'restriction')) return true;
      if ((g.kind === 'fund-routing' || g.kind === 'external-call') && d.category === 'fund-movement') return true;
      return false;
    });

    const boundClaims = findMatchingClaims(g.islPropertyId);
    const violatedClaim = boundClaims.find((c) => c.outcome === 'violated');
    if (violatedClaim || scopedDeltas.some((d) => d.impact === 'violation') || kindViolations.length > 0) {
      return {
        id: g.id,
        title: g.title,
        kind: g.kind,
        status: 'INVALIDATED',
        epistemicClass: 'PROVEN',
        reason: violatedClaim?.detail || scopedDeltas.find((d) => d.impact === 'violation')?.change || kindViolations[0]?.change,
      };
    }

    if (g.kind === 'storage-layout' && behavioralDiff?.summary?.storageCompatible === true && g.id !== 'AUDIT-BYTECODE-IDENTITY') {
      return {
        id: g.id,
        title: g.title,
        kind: g.kind,
        status: 'PRESERVED',
        epistemicClass: 'PROVEN',
        reason: 'Compiler storage layout compatibility verified across upgrade.',
      };
    }

    if (boundClaims.length > 0 && boundClaims.every((c) => c.outcome === 'satisfied')) {
      const hasBounded = boundClaims.some((c) => c.epistemicClass === 'BOUNDED');
      if (scopedDeltas.some((d) => d.impact === 'review-required')) {
        return {
          id: g.id,
          title: g.title,
          kind: g.kind,
          status: 'BOUNDED_CONTINUITY',
          epistemicClass: 'BOUNDED',
          reason: `ISL property ${g.islPropertyId} held, but scoped function surface changed (${scopedDeltas[0].change}).`,
        };
      }
      return {
        id: g.id,
        title: g.title,
        kind: g.kind,
        status: hasBounded ? 'BOUNDED_CONTINUITY' : 'PRESERVED',
        epistemicClass: hasBounded ? 'BOUNDED' : 'PROVEN',
        reason: hasBounded
          ? `ISL guarantee ${g.islPropertyId} satisfied within solver bounds on candidate.`
          : `ISL guarantee ${g.islPropertyId} proven on candidate implementation.`,
      };
    }

    return {
      id: g.id,
      title: g.title,
      kind: g.kind,
      status: 'REQUIRES_REAUDIT',
      epistemicClass: 'UNKNOWN',
      reason: scopedDeltas.length > 0
        ? `Upgrade modifies audited surface without discharging proof: ${scopedDeltas[0].change}`
        : 'Implementation bytecode changed and no bound ISL property discharged this audit guarantee.',
    };
  });

  const summary = {
    total: results.length,
    preserved: results.filter((r) => r.status === 'PRESERVED').length,
    bounded: results.filter((r) => r.status === 'BOUNDED_CONTINUITY').length,
    requiresReaudit: results.filter((r) => r.status === 'REQUIRES_REAUDIT').length,
    invalidated: results.filter((r) => r.status === 'INVALIDATED').length,
  };

  const overallStatus = summary.invalidated > 0
    ? 'INVALIDATED'
    : summary.requiresReaudit > 0 || summary.bounded > 0
      ? 'PARTIAL_CONTINUITY'
      : 'PRESERVED';

  const body = {
    schema: SCHEMA_REPORT,
    auditTitle: baseline.title,
    auditor: baseline.auditor,
    chainId: baseline.chainId,
    address: baseline.address,
    auditedImplementationHash: baseline.auditedImplementationHash,
    candidateBytecodeHash: candHash,
    exactBytecodeMatch,
    overallStatus,
    summary,
    guarantees: results,
  };

  return {
    ...body,
    integrity: { algorithm: 'SHA-256', canonicalization: 'sorted-json-v1', digest: digestOf(body) },
  };
}

module.exports = {
  SCHEMA_BASELINE_V2,
  SCHEMA_REPORT,
  parseAuditContinuityBaseline,
  assessAuditContinuity,
};
