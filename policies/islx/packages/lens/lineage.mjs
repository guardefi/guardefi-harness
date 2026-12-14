import { createHash } from 'node:crypto';

const SHA256_RE = /^[0-9a-f]{64}$/i;
const ZERO_HASH = '0'.repeat(64);

/**
 * Deterministically serialize any JSON-compatible value with sorted object keys.
 */
export function canonicalizeJson(value) {
  if (value === null || value === undefined) {
    return 'null';
  }
  if (typeof value === 'boolean') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    return Number.isFinite(value) ? JSON.stringify(value) : 'null';
  }
  if (typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(',')}]`;
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort();
    const parts = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`);
    return `{${parts.join(',')}}`;
  }
  return JSON.stringify(String(value));
}

/**
 * Compute lowercase hex SHA-256 digest of a string or canonicalized object.
 */
export function sha256Hex(value) {
  const payload = typeof value === 'string' ? value : canonicalizeJson(value);
  return createHash('sha256').update(payload, 'utf8').digest('hex');
}

/**
 * Check whether a value is a 64-character hexadecimal SHA-256 digest.
 */
export function isValidSha256Hex(value) {
  return typeof value === 'string' && SHA256_RE.test(value);
}

/**
 * Compute a deterministic lineage node hash given entry fields and parentHash.
 */
export function computeLineageNodeHash({
  step,
  kind,
  summary,
  parentHash = null,
  payloadHash = null,
  timestamp = undefined,
}) {
  return sha256Hex({
    step: step ?? null,
    kind: kind ?? 'unknown',
    summary: summary ?? '',
    parentHash: parentHash ?? null,
    ...(payloadHash ? { payloadHash } : {}),
    ...(timestamp !== undefined && timestamp !== null ? { timestamp } : {}),
  });
}

function getEntryNodeHash(entry) {
  if (!entry || typeof entry !== 'object') return null;
  return entry.nodeHash ?? entry.hash ?? null;
}

function getEntryParentHash(entry) {
  if (!entry || typeof entry !== 'object') return null;
  return entry.parentHash ?? null;
}

/**
 * Cryptographically verify parent-to-child SHA-256 hash links across a graph's
 * lineage array and flag tampering, missing digests, or broken ancestry.
 */
export function verifyLineageChain(lineageEntries) {
  const entriesList = Array.isArray(lineageEntries)
    ? lineageEntries
    : lineageEntries && typeof lineageEntries === 'object' && Array.isArray(lineageEntries.lineage)
      ? lineageEntries.lineage
      : null;

  if (!entriesList || entriesList.length === 0) {
    const msg = !entriesList
      ? 'Lineage input must be an array of lineage entries.'
      : 'Lineage array is empty; causal history cannot be verified.';
    return {
      valid: false,
      length: 0,
      rootHash: null,
      headHash: null,
      brokenLinks: [
        {
          index: 0,
          step: null,
          kind: null,
          code: !entriesList ? 'INVALID_LINEAGE_INPUT' : 'EMPTY_LINEAGE',
          expectedParentHash: null,
          actualParentHash: null,
          message: msg,
        },
      ],
      errors: [msg],
      entries: [],
    };
  }

  const brokenLinks = [];
  const errors = [];
  const seenNodeHashes = new Set();
  const normalizedEntries = [];

  for (let i = 0; i < entriesList.length; i++) {
    const entry = entriesList[i];
    const step = entry?.step ?? i;
    const kind = typeof entry?.kind === 'string' ? entry.kind : 'unknown';
    const summary = typeof entry?.summary === 'string' ? entry.summary : '';
    const nodeHash = getEntryNodeHash(entry);
    const parentHash = getEntryParentHash(entry);
    let entryValid = true;

    const recordIssue = (code, message, extra = {}) => {
      entryValid = false;
      brokenLinks.push({
        index: i,
        step,
        kind,
        code,
        ...extra,
        message,
      });
      errors.push(`[step ${step} / #${i} (${kind})] ${code}: ${message}`);
    };

    if (!entry || typeof entry !== 'object') {
      recordIssue('INVALID_ENTRY', 'Lineage entry must be an object.');
      normalizedEntries.push({
        index: i,
        step,
        kind,
        summary,
        parentHash: null,
        nodeHash: null,
        valid: false,
      });
      continue;
    }

    if (!isValidSha256Hex(nodeHash)) {
      recordIssue(
        'INVALID_NODE_HASH',
        `Expected 64-char SHA-256 hex nodeHash, got ${JSON.stringify(nodeHash)}.`,
        { actualNodeHash: nodeHash }
      );
    } else {
      const normalizedNode = nodeHash.toLowerCase();
      if (seenNodeHashes.has(normalizedNode)) {
        recordIssue(
          'DUPLICATE_NODE_HASH',
          `Duplicate nodeHash ${normalizedNode} detected (replay or cycle tampering).`,
          { actualNodeHash: normalizedNode }
        );
      }
      seenNodeHashes.add(normalizedNode);
    }

    if (i === 0) {
      const isValidGenesisParent =
        parentHash === null ||
        parentHash === undefined ||
        parentHash === '' ||
        (typeof parentHash === 'string' && parentHash.toLowerCase() === ZERO_HASH);
      if (!isValidGenesisParent) {
        recordIssue(
          'INVALID_GENESIS_PARENT',
          `Genesis entry #0 must have null or zero parentHash, got ${JSON.stringify(parentHash)}.`,
          { expectedParentHash: null, actualParentHash: parentHash }
        );
      }
    } else {
      const prevEntry = entriesList[i - 1];
      const prevNodeHash = getEntryNodeHash(prevEntry);

      if (!isValidSha256Hex(parentHash)) {
        recordIssue(
          'INVALID_PARENT_HASH',
          `Entry #${i} parentHash must be a valid 64-char SHA-256 hex digest, got ${JSON.stringify(parentHash)}.`,
          { expectedParentHash: prevNodeHash, actualParentHash: parentHash }
        );
      } else if (
        isValidSha256Hex(prevNodeHash) &&
        parentHash.toLowerCase() !== prevNodeHash.toLowerCase()
      ) {
        recordIssue(
          'BROKEN_PARENT_LINK',
          `Broken causal link at #${i}: parentHash (${parentHash}) !== previous nodeHash (${prevNodeHash}).`,
          { expectedParentHash: prevNodeHash, actualParentHash: parentHash }
        );
      }

      if (typeof entry.step === 'number' && typeof prevEntry?.step === 'number') {
        if (entry.step <= prevEntry.step) {
          recordIssue(
            'STEP_ORDER_VIOLATION',
            `Step number ${entry.step} is not strictly greater than previous step ${prevEntry.step}.`
          );
        }
      }
    }

    // If an entry embeds an explicit payloadHash alongside payload/data, verify that binding too.
    if (entry.payloadHash !== undefined && entry.payload !== undefined) {
      const computedPayloadHash = sha256Hex(entry.payload);
      if (
        !isValidSha256Hex(entry.payloadHash) ||
        computedPayloadHash !== entry.payloadHash.toLowerCase()
      ) {
        recordIssue(
          'PAYLOAD_HASH_MISMATCH',
          `Entry #${i} payloadHash mismatch: expected ${computedPayloadHash}, got ${entry.payloadHash}.`
        );
      }
    }

    // Verify cryptographic nodeHash binding against entry content whenever nodeHash & summary exist
    // (supports both timestamp-free preimages as in core/graph.mjs and timestamp-included preimages).
    if (entry.nodeHash !== undefined && typeof entry.summary === 'string' && isValidSha256Hex(nodeHash)) {
      const expectedWithoutTs = computeLineageNodeHash({
        step: entry.step,
        kind: entry.kind,
        summary: entry.summary,
        parentHash: entry.parentHash ?? null,
        payloadHash: entry.payloadHash ?? null,
      });
      const expectedWithTs =
        entry.timestamp !== undefined && entry.timestamp !== null
          ? computeLineageNodeHash({
              step: entry.step,
              kind: entry.kind,
              summary: entry.summary,
              parentHash: entry.parentHash ?? null,
              payloadHash: entry.payloadHash ?? null,
              timestamp: entry.timestamp,
            })
          : null;

      const actualLower = nodeHash.toLowerCase();
      if (actualLower !== expectedWithoutTs && actualLower !== expectedWithTs) {
        recordIssue(
          entry.sealed === true ? 'SEALED_NODE_HASH_MISMATCH' : 'NODE_HASH_TAMPERED',
          `Entry #${i} nodeHash mismatch against canonical content preimage: expected ${expectedWithoutTs}${expectedWithTs ? ` (or ${expectedWithTs})` : ''}, got ${nodeHash}.`
        );
      }
    }

    normalizedEntries.push({
      index: i,
      step,
      kind,
      summary,
      parentHash: parentHash ?? null,
      nodeHash: nodeHash ?? null,
      timestamp: entry.timestamp ?? null,
      valid: entryValid,
    });
  }

  const firstNodeHash = getEntryNodeHash(entriesList[0]);
  const lastNodeHash = getEntryNodeHash(entriesList[entriesList.length - 1]);

  return {
    valid: brokenLinks.length === 0,
    length: entriesList.length,
    rootHash: isValidSha256Hex(firstNodeHash) ? firstNodeHash.toLowerCase() : firstNodeHash,
    headHash: isValidSha256Hex(lastNodeHash) ? lastNodeHash.toLowerCase() : lastNodeHash,
    brokenLinks,
    errors,
    entries: normalizedEntries,
  };
}

/**
 * Extract all declared graphHash bindings from an evidence report.
 */
function collectEvidenceHashes(evidenceReport) {
  if (!evidenceReport || typeof evidenceReport !== 'object') return [];
  const candidates = [
    ['graphHash', evidenceReport.graphHash],
    ['sampleCapsule.graphHash', evidenceReport.sampleCapsule?.graphHash],
    ['releaseStatus.graphHash', evidenceReport.releaseStatus?.graphHash],
    ['releaseGate.graphHash', evidenceReport.releaseGate?.graphHash],
    ['challenger.graphHash', evidenceReport.challenger?.graphHash],
  ];
  return candidates
    .filter(([, value]) => typeof value === 'string' && value.length > 0)
    .map(([source, value]) => ({ source, hash: value }));
}

/**
 * Cryptographically verify that an evidenceReport (and optional challengerReport)
 * is bound to the exact canonicalGraph.graphHash and was not substituted from
 * another graph or revision (`EVIDENCE_SUBSTITUTION_DETECTED`).
 */
export function verifyEvidenceBinding(
  canonicalGraph,
  evidenceReport = null,
  challengerReport = null,
  { requireBinding = false } = {}
) {
  const expectedGraphHash =
    canonicalGraph && typeof canonicalGraph === 'object'
      ? (canonicalGraph.graphHash ?? canonicalGraph.hash ?? null)
      : null;

  const evidenceHashes = collectEvidenceHashes(evidenceReport);
  const challengerGraphHash =
    challengerReport && typeof challengerReport === 'object' && typeof challengerReport.graphHash === 'string'
      ? challengerReport.graphHash
      : null;

  const allHashes = [
    ...evidenceHashes,
    ...(challengerGraphHash ? [{ source: 'challengerReport.graphHash', hash: challengerGraphHash }] : []),
  ];

  const evidenceGraphHash = evidenceHashes[0]?.hash ?? null;

  if (!evidenceReport && !challengerReport) {
    return {
      ok: true,
      valid: true,
      bound: false,
      code: null,
      expectedGraphHash,
      evidenceGraphHash: null,
      challengerGraphHash: null,
      mismatchedHashes: [],
      message: 'No evidence report supplied.',
    };
  }

  const mismatchedHashes = [];
  if (expectedGraphHash) {
    for (const item of allHashes) {
      if (item.hash !== expectedGraphHash) {
        mismatchedHashes.push(item);
      }
    }
  } else if (allHashes.length > 1) {
    const first = allHashes[0].hash;
    for (const item of allHashes.slice(1)) {
      if (item.hash !== first) {
        mismatchedHashes.push(item);
      }
    }
  }

  if (mismatchedHashes.length > 0) {
    const details = mismatchedHashes
      .map((m) => `${m.source}=${m.hash}`)
      .join(', ');
    return {
      ok: false,
      valid: false,
      bound: false,
      code: 'EVIDENCE_SUBSTITUTION_DETECTED',
      expectedGraphHash,
      evidenceGraphHash,
      challengerGraphHash,
      mismatchedHashes,
      message: `EVIDENCE_SUBSTITUTION_DETECTED: Evidence graphHash mismatch (${details}) against canonicalGraph.graphHash (${expectedGraphHash}).`,
    };
  }

  if (allHashes.length === 0) {
    if (requireBinding) {
      return {
        ok: false,
        valid: false,
        bound: false,
        code: 'UNBOUND_EVIDENCE',
        expectedGraphHash,
        evidenceGraphHash: null,
        challengerGraphHash: null,
        mismatchedHashes: [],
        message: 'Evidence report lacks a graphHash binding.',
      };
    }
    return {
      ok: true,
      valid: true,
      bound: false,
      code: 'UNBOUND_EVIDENCE',
      expectedGraphHash,
      evidenceGraphHash: null,
      challengerGraphHash: null,
      mismatchedHashes: [],
      message: 'Evidence report has no graphHash field; cannot verify cryptographic binding.',
    };
  }

  return {
    ok: true,
    valid: true,
    bound: true,
    code: null,
    expectedGraphHash,
    evidenceGraphHash: evidenceGraphHash ?? challengerGraphHash,
    challengerGraphHash,
    mismatchedHashes: [],
    message: `Evidence cryptographically bound to graphHash ${expectedGraphHash}.`,
  };
}

/**
 * Throw an Error with code `EVIDENCE_SUBSTITUTION_DETECTED` if evidence or
 * challenger reports carry a graphHash that does not match canonicalGraph.
 */
export function assertEvidenceBinding(canonicalGraph, evidenceReport = null, challengerReport = null) {
  const result = verifyEvidenceBinding(canonicalGraph, evidenceReport, challengerReport);
  if (result.code === 'EVIDENCE_SUBSTITUTION_DETECTED') {
    const err = new Error(result.message);
    err.code = 'EVIDENCE_SUBSTITUTION_DETECTED';
    err.details = result;
    throw err;
  }
  return result;
}
