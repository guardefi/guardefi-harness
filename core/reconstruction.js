// Historical Release Reconstruction (Phase 2).
// Reconstructs a protocol proxy's full upgrade timeline across blocks, linking
// each on-chain upgrade event to its Release Receipt, Organization Policy verdict,
// Audit Continuity report, and Post-Deployment Reconciliation result.
const { createHash } = require('node:crypto');
const { canonical } = require('./canonical-json');
const { verifyReleaseReceipt } = require('./release-receipt');

const SCHEMA = 'guardefi.historical-reconstruction.v1';

function sha256(val) {
  return createHash('sha256').update(canonical(val), 'utf8').digest('hex');
}

function reconstructReleaseHistory({
  protocol,
  chainId,
  proxy,
  events = [], // [{ block, blockHash, txHash, implementation, bytecodeHash, timestamp? }]
  receipts = [],
  reconciliations = [],
  auditContinuityReports = [],
} = {}) {
  if (typeof protocol !== 'string' || !protocol.trim()) throw new Error('Reconstruction requires a protocol name.');
  if (!/^[1-9][0-9]*$/.test(String(chainId || ''))) throw new Error('Reconstruction requires chainId.');
  if (!/^0x[0-9a-f]{40}$/i.test(proxy || '')) throw new Error('Reconstruction requires proxy address.');

  const receiptByCodehash = new Map();
  const receiptByDigest = new Map();
  for (const r of receipts) {
    const v = verifyReleaseReceipt(r, { skipExpirationCheck: true });
    receiptByDigest.set(v.digest, { receipt: r, verified: v });
    const ch = r.subject.candidate.bytecodeHash.toLowerCase();
    if (!receiptByCodehash.has(ch)) receiptByCodehash.set(ch, []);
    receiptByCodehash.get(ch).push({ receipt: r, verified: v });
  }

  const reconByTx = new Map();
  const reconByDigest = new Map();
  for (const rec of reconciliations) {
    if (rec.txHash) reconByTx.set(rec.txHash.toLowerCase(), rec);
    if (rec.receiptDigest) reconByDigest.set(rec.receiptDigest.toLowerCase(), rec);
  }

  const auditByCodehash = new Map();
  for (const aud of auditContinuityReports) {
    if (aud.candidateBytecodeHash) auditByCodehash.set(aud.candidateBytecodeHash.toLowerCase(), aud);
  }

  const orderedEvents = [...events].sort((a, b) => Number(a.block) - Number(b.block));
  const timeline = orderedEvents.map((ev, idx) => {
    const ch = String(ev.bytecodeHash).toLowerCase();
    const txHash = String(ev.txHash).toLowerCase();
    const impl = String(ev.implementation).toLowerCase();

    const matchedReceiptEntry =
      (ev.receiptDigest && receiptByDigest.get(String(ev.receiptDigest).toLowerCase())) ||
      (receiptByCodehash.get(ch) || []).find((entry) =>
        !entry.receipt.subject.proxy || entry.receipt.subject.proxy === proxy.toLowerCase()
      ) || null;

    const recon = reconByTx.get(txHash) || (matchedReceiptEntry && reconByDigest.get(matchedReceiptEntry.verified.digest)) || null;
    const audit = auditByCodehash.get(ch) || null;

    const status = !matchedReceiptEntry
      ? 'UNVERIFIED_ONCHAIN_UPGRADE'
      : recon && recon.status !== 'RECONCILED_MATCH'
        ? 'RECONCILIATION_MISMATCH'
        : matchedReceiptEntry.verified.decision === 'NO_SHIP'
          ? 'UNAUTHORIZED_NO_SHIP_EXECUTED'
          : matchedReceiptEntry.verified.decision === 'REVIEW'
            ? 'EXECUTED_UNDER_REVIEW'
            : 'VERIFIED_RELEASE';

    return {
      sequence: idx + 1,
      block: Number(ev.block),
      blockHash: ev.blockHash ? String(ev.blockHash).toLowerCase() : null,
      txHash,
      implementation: impl,
      bytecodeHash: ch,
      status,
      receipt: matchedReceiptEntry ? {
        id: matchedReceiptEntry.receipt.id,
        digest: matchedReceiptEntry.verified.digest,
        decision: matchedReceiptEntry.verified.decision,
        epistemicSummary: matchedReceiptEntry.verified.epistemicSummary,
        attestationCount: matchedReceiptEntry.verified.attestationCount,
      } : null,
      reconciliation: recon ? {
        status: recon.status,
        reconciledBlock: recon.reconciledBlock,
        digest: recon.integrity?.digest || null,
      } : null,
      auditContinuity: audit ? {
        overallStatus: audit.overallStatus,
        summary: audit.summary,
        digest: audit.integrity?.digest || null,
      } : null,
    };
  });

  const summary = {
    totalUpgrades: timeline.length,
    verifiedReleases: timeline.filter((t) => t.status === 'VERIFIED_RELEASE').length,
    executedUnderReview: timeline.filter((t) => t.status === 'EXECUTED_UNDER_REVIEW').length,
    unverifiedUpgrades: timeline.filter((t) => t.status === 'UNVERIFIED_ONCHAIN_UPGRADE').length,
    anomalies: timeline.filter((t) => ['RECONCILIATION_MISMATCH', 'UNAUTHORIZED_NO_SHIP_EXECUTED'].includes(t.status)).length,
  };

  const body = {
    schema: SCHEMA,
    protocol: protocol.trim(),
    chainId: String(chainId),
    proxy: proxy.toLowerCase(),
    summary,
    timeline,
  };

  return {
    ...body,
    integrity: { algorithm: 'SHA-256', canonicalization: 'sorted-json-v1', digest: sha256(body) },
  };
}

module.exports = { SCHEMA, reconstructReleaseHistory };
