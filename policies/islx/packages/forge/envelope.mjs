// Proof-Carrying `.islxpkg` Capability Envelopes for ISLX Forge.
// Refuses unverified capabilities (requires challengerReport.passed === true AND evidenceSummary.passed === true),
// produces canonical SHA-256 + HMAC-SHA256 tamper-evident JSON envelopes, and rejects any code/evidence tampering.

import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import {
  canonicalJson,
  compileIslxSpec,
} from '../core/index.mjs';
import {
  canonicalizeProgramIr,
  computeIrHash,
  typecheckProgramIr,
} from '../kernel/index.mjs';

export const ENVELOPE_FORMAT = 'islxpkg/v1';
export const DEFAULT_FORGE_SIGNING_SECRET = 'islx-forge-v1-deterministic-signing-key';

function sha256Hex(str) {
  return createHash('sha256').update(String(str), 'utf8').digest('hex');
}

function hmacSha256Hex(secret, message) {
  return createHmac('sha256', String(secret)).update(String(message), 'utf8').digest('hex');
}

function safeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length !== b.length || a.length === 0) return false;
  try {
    return timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
  } catch {
    return false;
  }
}

function normalizeCapSpec(capId, version) {
  const rawId = String(capId || '').trim();
  if (!rawId) {
    return { capId: '', version: '', capSpec: '' };
  }
  const atIdx = rawId.lastIndexOf('@');
  if (atIdx > 0 && (!version || String(version).trim() === '')) {
    const baseId = rawId.slice(0, atIdx);
    const parsedVer = rawId.slice(atIdx + 1);
    return { capId: baseId, version: parsedVer, capSpec: `${baseId}@${parsedVer}` };
  }
  const baseId = atIdx > 0 ? rawId.slice(0, atIdx) : rawId;
  const ver = String(version || '1.0.0').trim();
  return { capId: baseId, version: ver, capSpec: `${baseId}@${ver}` };
}

function buildEvidenceDigest(challengerSummary, evidenceSummary) {
  return sha256Hex(
    canonicalJson({
      challenger: challengerSummary,
      evidence: evidenceSummary,
    })
  );
}

function buildUnsignedPayload(fields) {
  return {
    manifest: fields.manifest,
    contractHash: fields.contractHash,
    graphHash: fields.graphHash,
    irHash: fields.irHash,
    programIr: fields.programIr,
    declaredEffects: fields.declaredEffects,
    exportedFunctions: fields.exportedFunctions,
    challengerSummary: fields.challengerSummary,
    evidenceSummary: fields.evidenceSummary,
    evidenceDigest: fields.evidenceDigest,
  };
}

/**
 * Builds a tamper-evident Proof-Carrying `.islxpkg` Capability Envelope.
 * Refuses registration (`ok: false, code: 'UNVERIFIED_CAPABILITY'`) unless BOTH
 * `challengerReport.passed === true` AND `evidenceSummary.passed === true`.
 */
export function buildCapabilityEnvelope({
  capId,
  version = '1.0.0',
  islxSource,
  decisions = {},
  challengerReport,
  evidenceSummary,
  signingSecret = DEFAULT_FORGE_SIGNING_SECRET,
  description = '',
  keywords = [],
  timestamp = '2026-01-01T00:00:00.000Z',
  linkedProgramIr = null,
} = {}) {
  const errors = [];

  // Mandatory proof-carrying verification gate
  const challengerPassed = Boolean(challengerReport && challengerReport.passed === true);
  const evidencePassed = Boolean(evidenceSummary && evidenceSummary.passed === true);

  if (!challengerPassed || !evidencePassed) {
    if (!challengerPassed) {
      errors.push({
        code: 'UNVERIFIED_CAPABILITY',
        message: 'Capability envelope rejected: challengerReport.passed must be strictly true',
      });
    }
    if (!evidencePassed) {
      errors.push({
        code: 'UNVERIFIED_CAPABILITY',
        message: 'Capability envelope rejected: evidenceSummary.passed must be strictly true',
      });
    }
    return {
      ok: false,
      code: 'UNVERIFIED_CAPABILITY',
      envelope: null,
      errors,
    };
  }

  const normalized = normalizeCapSpec(capId, version);
  if (!normalized.capId || !normalized.version) {
    return {
      ok: false,
      code: 'INVALID_CAPABILITY_ID',
      envelope: null,
      errors: [{ code: 'INVALID_CAPABILITY_ID', message: 'capId and version are required' }],
    };
  }

  if (typeof islxSource !== 'string' || islxSource.trim().length === 0) {
    return {
      ok: false,
      code: 'MISSING_ISLX_SOURCE',
      envelope: null,
      errors: [{ code: 'MISSING_ISLX_SOURCE', message: 'islxSource must be a non-empty .islx string' }],
    };
  }

  // Compile `.islx` spec into canonical graph + executable ProgramIR
  const compiled = compileIslxSpec(islxSource, {
    decisions,
    filename: `${normalized.capId.replace(/\//g, '-')}.islx`,
    timestamp,
  });

  if (!compiled.ok || !compiled.canonicalGraph) {
    return {
      ok: false,
      code: 'CAPABILITY_COMPILE_FAILED',
      envelope: null,
      errors: compiled.errors || [{ code: 'CAPABILITY_COMPILE_FAILED', message: 'Failed to compile islxSource' }],
    };
  }

  if (!compiled.allDecisionsResolved) {
    return {
      ok: false,
      code: 'UNRESOLVED_HAZARDS',
      envelope: null,
      errors: [
        {
          code: 'UNRESOLVED_HAZARDS',
          message: `Unresolved structural hazards: ${(compiled.unresolvedHazards || []).map((h) => h.id).join(', ')}`,
        },
      ],
    };
  }

  const rawProgramIr = linkedProgramIr || compiled.executableIr;
  if (!rawProgramIr || rawProgramIr.kind !== 'Program') {
    return {
      ok: false,
      code: 'MISSING_EXECUTABLE_IR',
      envelope: null,
      errors: [
        {
          code: 'MISSING_EXECUTABLE_IR',
          message: 'Capability .islx source must include a valid executable implementation { ... } block',
        },
      ],
    };
  }

  const programIr = canonicalizeProgramIr(rawProgramIr);
  const tc = typecheckProgramIr(programIr);
  if (!tc.ok) {
    return {
      ok: false,
      code: 'CAPABILITY_TYPECHECK_FAILED',
      envelope: null,
      errors: tc.errors,
    };
  }

  const irHash = computeIrHash(programIr);
  const contractHash = compiled.canonicalGraph.normative.contractsHash;
  const graphHash = compiled.canonicalGraph.graphHash;

  // Gather declared effects from both normative domain behaviors and executable IR functions
  const effectSet = new Set();
  for (const eff of compiled.canonicalGraph.semantic?.effects || []) {
    if (typeof eff === 'string' && eff.trim()) effectSet.add(eff.trim());
  }
  for (const fn of programIr.functions || []) {
    for (const eff of fn.declaredEffects || []) {
      if (typeof eff === 'string' && eff.trim()) effectSet.add(eff.trim());
    }
    for (const eff of tc.transitiveEffects?.[fn.name] || []) {
      if (typeof eff === 'string' && eff.trim()) effectSet.add(eff.trim());
    }
  }
  const declaredEffects = [...effectSet].sort();

  const exportedFunctions = (programIr.functions || [])
    .filter((fn) => fn.exported)
    .map((fn) => ({
      name: fn.name,
      params: [...(fn.params || [])],
      declaredEffects: [...new Set([...(fn.declaredEffects || []), ...(tc.transitiveEffects?.[fn.name] || [])])].sort(),
    }));

  const challengerSummary = {
    passed: true,
    domainArchetype: challengerReport.domainArchetype || compiled.canonicalGraph.semantic?.interfaceAbi?.archetype || 'generic-isl-domain',
    mutationKillRate: typeof challengerReport.mutationKillRate === 'number' ? challengerReport.mutationKillRate : 1,
    loopholesFound: Array.isArray(challengerReport.loopholesFound) ? challengerReport.loopholesFound.length : 0,
    graphHash: challengerReport.graphHash || graphHash,
  };

  const normalizedEvidenceSummary = JSON.parse(canonicalJson(evidenceSummary));
  const evidenceDigest = buildEvidenceDigest(challengerSummary, normalizedEvidenceSummary);

  const normalizedKeywords = [
    ...new Set(
      (Array.isArray(keywords) ? keywords : [])
        .map((k) => String(k).trim().toLowerCase())
        .filter(Boolean)
    ),
  ].sort();

  const manifest = {
    format: ENVELOPE_FORMAT,
    capId: normalized.capId,
    version: normalized.version,
    capSpec: normalized.capSpec,
    domain: programIr.domain || compiled.ast?.domain || 'Unknown',
    description: String(description || `${normalized.capSpec} verified ISLX capability`),
    keywords: normalizedKeywords,
    createdAt: timestamp,
  };

  const unsignedPayload = buildUnsignedPayload({
    manifest,
    contractHash,
    graphHash,
    irHash,
    programIr,
    declaredEffects,
    exportedFunctions,
    challengerSummary,
    evidenceSummary: normalizedEvidenceSummary,
    evidenceDigest,
  });

  const envelopeSha256 = sha256Hex(canonicalJson(unsignedPayload));
  const hmacSignature = hmacSha256Hex(
    signingSecret,
    canonicalJson({
      envelopeSha256,
      contractHash,
      graphHash,
      irHash,
      evidenceDigest,
    })
  );

  const envelope = {
    ...unsignedPayload,
    envelopeSha256,
    hmacSignature,
  };

  return {
    ok: true,
    code: 'OK',
    envelope,
    errors: [],
  };
}

/**
 * Verifies a Proof-Carrying `.islxpkg` Capability Envelope.
 * Checks structural integrity, ProgramIR hash integrity, Challenger & Evidence proof flags,
 * evidence digest, canonical `envelopeSha256`, HMAC-SHA256 signature, and static IR typecheck.
 * Rejects any tampered code, metadata, or evidence with `code: 'CAPABILITY_TAMPERED'`.
 */
export function verifyCapabilityEnvelope(
  envelope,
  { signingSecret = DEFAULT_FORGE_SIGNING_SECRET } = {}
) {
  const errors = [];
  if (!envelope || typeof envelope !== 'object') {
    return {
      ok: false,
      valid: false,
      code: 'CAPABILITY_TAMPERED',
      errors: [{ code: 'CAPABILITY_TAMPERED', message: 'Envelope must be a non-null object' }],
    };
  }

  const requiredFields = [
    'manifest',
    'contractHash',
    'graphHash',
    'irHash',
    'programIr',
    'declaredEffects',
    'exportedFunctions',
    'challengerSummary',
    'evidenceSummary',
    'evidenceDigest',
    'envelopeSha256',
    'hmacSignature',
  ];
  for (const field of requiredFields) {
    if (envelope[field] === undefined || envelope[field] === null) {
      errors.push({
        code: 'CAPABILITY_TAMPERED',
        message: `Missing required envelope field '${field}'`,
      });
    }
  }
  if (errors.length > 0) {
    return { ok: false, valid: false, code: 'CAPABILITY_TAMPERED', errors };
  }

  if (envelope.manifest.format !== ENVELOPE_FORMAT) {
    return {
      ok: false,
      valid: false,
      code: 'CAPABILITY_TAMPERED',
      errors: [{ code: 'CAPABILITY_TAMPERED', message: `Unsupported envelope format '${envelope.manifest.format}'` }],
    };
  }

  // 1. Verify proof flags were not downgraded
  if (envelope.challengerSummary.passed !== true || envelope.evidenceSummary.passed !== true) {
    return {
      ok: false,
      valid: false,
      code: 'CAPABILITY_TAMPERED',
      errors: [{ code: 'CAPABILITY_TAMPERED', message: 'Envelope proof flags (challenger/evidence) are not passed=true' }],
    };
  }

  // 2. Recompute IR hash from programIr and compare against sealed irHash
  let recomputedIrHash;
  try {
    recomputedIrHash = computeIrHash(envelope.programIr);
  } catch (err) {
    return {
      ok: false,
      valid: false,
      code: 'CAPABILITY_TAMPERED',
      errors: [{ code: 'CAPABILITY_TAMPERED', message: `Malformed programIr: ${err.message}` }],
    };
  }
  if (!safeHexEqual(recomputedIrHash, envelope.irHash)) {
    return {
      ok: false,
      valid: false,
      code: 'CAPABILITY_TAMPERED',
      errors: [
        {
          code: 'CAPABILITY_TAMPERED',
          message: `ProgramIR hash mismatch: expected ${envelope.irHash}, computed ${recomputedIrHash}`,
        },
      ],
    };
  }

  // 3. Recompute evidenceDigest
  const recomputedEvidenceDigest = buildEvidenceDigest(
    envelope.challengerSummary,
    envelope.evidenceSummary
  );
  if (!safeHexEqual(recomputedEvidenceDigest, envelope.evidenceDigest)) {
    return {
      ok: false,
      valid: false,
      code: 'CAPABILITY_TAMPERED',
      errors: [{ code: 'CAPABILITY_TAMPERED', message: 'Evidence digest mismatch (evidence tampered)' }],
    };
  }

  // 4. Recompute envelopeSha256 over canonical unsigned payload
  const unsignedPayload = buildUnsignedPayload(envelope);
  const recomputedEnvelopeSha = sha256Hex(canonicalJson(unsignedPayload));
  if (!safeHexEqual(recomputedEnvelopeSha, envelope.envelopeSha256)) {
    return {
      ok: false,
      valid: false,
      code: 'CAPABILITY_TAMPERED',
      errors: [{ code: 'CAPABILITY_TAMPERED', message: 'Envelope SHA-256 mismatch (envelope tampered)' }],
    };
  }

  // 5. Verify HMAC-SHA256 signature with constant-time comparison
  const expectedHmac = hmacSha256Hex(
    signingSecret,
    canonicalJson({
      envelopeSha256: envelope.envelopeSha256,
      contractHash: envelope.contractHash,
      graphHash: envelope.graphHash,
      irHash: envelope.irHash,
      evidenceDigest: envelope.evidenceDigest,
    })
  );
  if (!safeHexEqual(expectedHmac, envelope.hmacSignature)) {
    return {
      ok: false,
      valid: false,
      code: 'CAPABILITY_TAMPERED',
      errors: [{ code: 'CAPABILITY_TAMPERED', message: 'HMAC signature verification failed' }],
    };
  }

  // 6. Verify ProgramIR statically typechecks and effect-checks cleanly
  const tc = typecheckProgramIr(envelope.programIr);
  if (!tc.ok) {
    return {
      ok: false,
      valid: false,
      code: 'CAPABILITY_TAMPERED',
      errors: [
        { code: 'CAPABILITY_TAMPERED', message: 'ProgramIR failed static effect/well-formedness verification' },
        ...tc.errors,
      ],
    };
  }

  return {
    ok: true,
    valid: true,
    code: 'VERIFIED',
    capSpec: envelope.manifest.capSpec,
    irHash: recomputedIrHash,
    envelopeSha256: recomputedEnvelopeSha,
    errors: [],
  };
}

export function serializeEnvelope(envelope) {
  return `${JSON.stringify(envelope, null, 2)}\n`;
}

export function parseEnvelope(jsonString) {
  return JSON.parse(String(jsonString));
}
