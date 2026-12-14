const fs = require('node:fs/promises');
const { digestOf, verifyEvidence } = require('./evidence');
const { assessCoverage, parseAuditBaseline, readDeployment } = require('./coverage');
const { verifyReleaseReceipt } = require('./release-receipt');

const SCHEMA = 'guardefi.security-passport.v1';
const SCHEMA_V2 = 'guardefi.security-passport.v2';
const PERIODS = [null, 7, 30, 90];
const STATUSES = new Set(['proven', 'failed', 'violated', 'unknown', 'accepted', 'bounded', 'timeout', 'unsupported', 'unresolved', 'error']);
const DAY = 86_400_000;

function runDisclosure(evidence, includeChecks) {
  const sourceDigest = verifyEvidence(evidence);
  const { run } = evidence;
  const checks = [];
  for (const [group, entries] of [['Run', run.checks], ['Engine', run.engine?.checks || []]]) {
    for (const check of entries) {
      if (typeof check?.name !== 'string' || typeof check.status !== 'string') throw new Error('The saved evidence has an invalid check.');
      checks.push({ group, name: check.name, status: STATUSES.has(check.status) ? check.status : 'unknown' });
    }
  }
  const outcomes = {};
  for (const { status } of checks) outcomes[status] = (outcomes[status] || 0) + 1;
  const coverage = {};
  for (const [label, count] of Object.entries({
    boundedChecks: run.engine?.coverage?.bounded,
    solverTimeouts: run.engine?.coverage?.timeout,
    solverErrors: run.engine?.coverage?.error,
    unsupportedAreas: run.engine?.limits?.unsupportedCount,
  })) {
    if (Number.isSafeInteger(count) && count >= 0) coverage[label] = count;
  }
  return {
    sourceDigest, completedAt: run.completedAt, verdict: run.verdict,
    runtimeHash: run.candidate.bytecodeHash.toLowerCase(), specHash: run.specHash.toLowerCase(),
    outcomes, coverage, checks: includeChecks ? checks : null,
  };
}

function observationDisclosure(deployment, runtimeHash, audit) {
  const assessed = assessCoverage(deployment, audit, { bytecodeHash: runtimeHash }, new Map());
  return {
    chainId: assessed.chainId, address: assessed.address, block: assessed.block, blockHash: assessed.blockHash,
    resolution: assessed.resolution, auditApplies: assessed.auditApplies,
    auditSourceDigest: assessed.auditApplies ? digestOf(audit) : null,
    components: assessed.components.map((item) => ({
      role: item.role, address: item.address, observation: item.observation, runtimeHash: item.bytecodeHash,
      releaseComparison: item.releaseStatus, auditComparison: item.auditStatus,
      auditReference: item.auditReference ? { address: item.auditReference.address ?? null, runtimeHash: item.auditReference.bytecodeHash } : null,
    })),
  };
}

function createPassport(evidence, { includeChecks = false, reviewDays = null, deployment = null, audit = null } = {}, now = new Date()) {
  if (typeof includeChecks !== 'boolean' || !PERIODS.includes(reviewDays)) throw new Error('Choose supported passport disclosure settings.');
  const verification = runDisclosure(evidence, includeChecks);
  const observation = deployment ? observationDisclosure(deployment, verification.runtimeHash, audit) : null;
  const body = {
    schema: SCHEMA, generatedAt: now.toISOString(), verification, observation,
    reviewAfter: reviewDays === null ? null : new Date(Date.parse(verification.completedAt) + reviewDays * DAY).toISOString(),
    reviewDays, activeEnforcement: 'unknown',
    limits: [
      'One saved verification run covers the candidate runtime and recorded checks. Other contracts, dependencies and permissions are outside this report.',
      'Tool assumptions, model bounds and the original evidence limit every result. A digest alone does not establish the identity of its issuer.',
      'Audit comparisons use imported reference hashes. Runtime equality does not establish audit authenticity, ongoing enforcement or current chain state.',
    ],
  };
  return { ...body, integrity: { algorithm: 'SHA-256', canonicalization: 'sorted-json-v1', digest: digestOf(body) } };
}

function verifyPassport(packet, { expected, evidence, audit } = {}) {
  if (packet?.schema !== SCHEMA || !Number.isFinite(Date.parse(packet.generatedAt)) ||
      !['SHIP', 'NO_SHIP', 'UNVERIFIED'].includes(packet.verification?.verdict) || !/^[0-9a-f]{64}$/.test(packet.verification.sourceDigest) ||
      !Number.isFinite(Date.parse(packet.verification.completedAt)) || packet.activeEnforcement !== 'unknown' ||
      !PERIODS.includes(packet.reviewDays) || packet.integrity?.algorithm !== 'SHA-256' ||
      packet.integrity.canonicalization !== 'sorted-json-v1') throw new Error('Invalid security passport format.');
  const { integrity, ...body } = packet;
  const digest = digestOf(body);
  if (digest !== integrity.digest || (expected !== undefined && expected !== digest)) throw new Error('Security passport checksum mismatch.');
  if (evidence !== undefined && digestOf(runDisclosure(evidence, packet.verification.checks !== null)) !== digestOf(packet.verification)) {
    throw new Error('Security passport differs from the supplied Release Evidence.');
  }
  const reviewAfter = packet.reviewDays === null ? null : new Date(Date.parse(packet.verification.completedAt) + packet.reviewDays * DAY).toISOString();
  if (reviewAfter !== packet.reviewAfter) throw new Error('Security passport review date differs from its review interval.');
  if (audit !== undefined) {
    const live = packet.observation;
    if (!live?.auditApplies || live.auditSourceDigest !== digestOf(audit)) throw new Error('Security passport audit source differs from the supplied baseline.');
    const replay = observationDisclosure({
      ...live, components: live.components.map((row) => ({ ...row, bytecodeHash: row.runtimeHash })),
    }, packet.verification.runtimeHash, audit);
    if (digestOf(replay) !== digestOf(live)) throw new Error('Security passport comparisons differ from the supplied audit baseline.');
  }
  return digest;
}

// Re-read only the user-selected RPC and the recorded block. No URL comes from the packet.
async function replayPassport(packet, rpcUrl) {
  verifyPassport(packet);
  const previous = packet.observation;
  if (!previous) throw new Error('This passport has no deployment observation to replay.');
  const source = await readDeployment({ rpcUrl, address: previous.address, atBlock: previous.block });
  const audit = previous.auditApplies ? {
    chainId: previous.chainId, address: previous.address,
    components: Object.fromEntries(previous.components.filter((row) => row.auditReference).map((row) =>
      [row.role, { address: row.auditReference.address, bytecodeHash: row.auditReference.runtimeHash }])),
  } : null;
  const replay = observationDisclosure(source, packet.verification.runtimeHash, audit);
  // Audit source includes private metadata. Authenticate it separately with --audit.
  const { auditSourceDigest: _first, ...record } = previous;
  const { auditSourceDigest: _second, ...observed } = replay;
  if (digestOf(record) !== digestOf(observed)) throw new Error('The chain or its pinned deployment differs from the passport observation.');
}

function passportSections(packet) {
  const { verification: run, observation: live } = packet;
  const due = packet.reviewAfter;
  const sections = [
    { title: 'Verification record', rows: [
      ['Run verdict', run.verdict], ['Verification completed', run.completedAt], ['Report generated', packet.generatedAt],
      ['Review due', due ? due + (Date.parse(due) <= Date.parse(packet.generatedAt) ? ' · overdue when generated' : '') : 'No review interval set'],
      ['Candidate runtime hash', run.runtimeHash], ['Specification hash', run.specHash], ['Active enforcement', 'Unknown'],
      ['Release Evidence SHA-256', run.sourceDigest],
    ] },
    { title: 'Verification coverage', rows: [
      ['Recorded outcomes', Object.entries(run.outcomes).map(([status, count]) => count + ' ' + status).join(' · ') || 'No checks recorded'],
      ...Object.entries(run.coverage).map(([key, count]) => [{
        boundedChecks: 'Bounded checks', solverTimeouts: 'Solver timeouts', solverErrors: 'Solver errors', unsupportedAreas: 'Unsupported model areas',
      }[key], String(count)]),
      ['Property details', run.checks === null ? 'Withheld by exporter' : run.checks.length + ' recorded'],
      ...(run.checks || []).map((check) => [check.group + ' · ' + check.name, check.status]),
    ] },
    { title: 'Deployment observation', rows: live ? [
      ['Network', 'Chain ' + live.chainId], ['Contract', live.address], ['Observed block', live.block], ['Block hash', live.blockHash],
      ['Proxy resolution', live.resolution], ['Audit baseline', live.auditApplies ? 'Chain and address match imported reference' : 'No applicable reference'],
      ...(live.auditApplies ? [['Audit baseline SHA-256', live.auditSourceDigest]] : []),
    ] : [['Deployment and audit match', 'Unknown · no block observation included']] },
  ];
  for (const component of live?.components || []) {
    sections.push({ title: component.role + ' comparison', rows: [
      ['Address', component.address || 'Unknown'], ['Runtime hash', component.runtimeHash || component.observation],
      ['Selected release', component.releaseComparison], ['Audit reference', component.auditComparison],
      ...(component.auditReference ? [['Audit runtime hash', component.auditReference.runtimeHash], ['Audit address', component.auditReference.address || 'Unspecified']] : []),
    ] });
  }
  sections.push({ title: 'Scope and integrity', rows: [
    ...packet.limits.map((limit, index) => [['Verification scope', 'Assurance', 'Audit and chain scope'][index], limit]),
    ['Passport SHA-256', packet.integrity.digest],
  ] });
  return sections;
}

function escapeHTML(value) {
  return String(value).replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]);
}

function renderPassport(packet, format) {
  verifyPassport(packet);
  if (format === 'json') return JSON.stringify(packet, null, 2) + '\n';
  if (format === 'svg') {
    const label = 'Guardefi · verification snapshot · ' + packet.verification.verdict + ' · ' + new Date(packet.verification.completedAt).toISOString().slice(0, 10);
    return '<svg xmlns="http://www.w3.org/2000/svg" role="img" aria-labelledby="title" width="430" height="28" viewBox="0 0 430 28"><title id="title">' + label + '</title><rect width="430" height="28" rx="4" fill="#14251c"/><text x="215" y="18" text-anchor="middle" font-family="system-ui,sans-serif" font-size="13" fill="#c9f6da">' + label + '</text></svg>\n';
  }
  if (format !== 'html') throw new Error('Choose a supported passport export format.');
  const sections = passportSections(packet).map(({ title, rows }) =>
    '<section><h2>' + escapeHTML(title) + '</h2><dl>' + rows.map(([key, value]) =>
      '<dt>' + escapeHTML(key) + '</dt><dd>' + escapeHTML(value) + '</dd>').join('') + '</dl></section>').join('');
  return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src &apos;none&apos;; style-src &apos;unsafe-inline&apos;; base-uri &apos;none&apos;; form-action &apos;none&apos;"><title>Guardefi Security Passport</title><style>body{color:#192a22;background:#fafcfa;font:16px/1.5 system-ui;margin:3rem auto;padding:0 1.2rem;max-width:60rem}h1{font-size:2rem}h2{font-size:1.15rem;color:#1d6646;border-top:1px solid #baccbf;padding-top:1rem}dl{display:grid;grid-template-columns:minmax(8em,30%) 1fr;gap:.55rem 1rem}dt{color:#42594c}dd{margin:0;overflow-wrap:anywhere}@media(max-width:34rem){dl{display:block}dd{margin-bottom:.7rem}}@media print{section{break-inside:avoid}}</style></head><body><main><h1>Guardefi Security Passport</h1>' + sections + '</main></body></html>\n';
}

async function verifyCLI(args) {
  const [file, ...flags] = args;
  if (!file || file.startsWith('-') || flags.length % 2 !== 0) throw new Error('Usage: node core/passport.js <passport.json> [--expected <sha256>] [--evidence <evidence.json>] [--audit <baseline.json>] [--rpc-env <variable>]');
  const options = {};
  let rpcUrl;
  for (let i = 0; i < flags.length; i += 2) {
    const [flag, value] = flags.slice(i, i + 2);
    if (flag === '--expected' && /^[0-9a-f]{64}$/i.test(value)) options.expected = value.toLowerCase();
    else if (flag === '--evidence') options.evidence = JSON.parse(await fs.readFile(value, 'utf8'));
    else if (flag === '--audit') options.audit = parseAuditBaseline(await fs.readFile(value, 'utf8'));
    else if (flag === '--rpc-env' && /^[A-Z_][A-Z_0-9]*$/.test(value)) {
      rpcUrl = process.env[value];
      if (!rpcUrl) throw new Error('The selected RPC environment variable is empty.');
    } else throw new Error('Unknown or invalid verification option.');
  }
  const passport = JSON.parse(await fs.readFile(file, 'utf8'));
  const digest = verifyPassport(passport, options);
  if (rpcUrl) await replayPassport(passport, rpcUrl);
  const reviewDue = passport.reviewAfter ? Date.now() >= Date.parse(passport.reviewAfter) : null;
  return { digest, evidenceCompared: options.evidence !== undefined, auditCompared: options.audit !== undefined, observationReplayed: Boolean(rpcUrl), reviewDue };
}
if (require.main === module) verifyCLI(process.argv.slice(2)).then((result) => console.log(JSON.stringify(result))).catch((error) => {
  console.error(error.message); process.exitCode = 1;
});

function createReleasePassport({
  protocol,
  generatedAt = new Date().toISOString(),
  receipt,
  orgPolicyEvaluation = null,
  reconciliation = null,
  auditContinuity = null,
  dependencyReport = null,
  historicalReconstruction = null,
  upgradeHistory = [],
} = {}) {
  if (typeof protocol !== 'string' || !protocol.trim()) {
    throw new Error('Release passport requires a protocol name.');
  }
  if (!Number.isFinite(Date.parse(generatedAt))) {
    throw new Error('Release passport requires a valid ISO-8601 generatedAt timestamp.');
  }
  const verifiedReceipt = verifyReleaseReceipt(receipt, { skipExpirationCheck: true });
  const claimsComplete = verifiedReceipt.epistemicSummary.unknown === 0 &&
    verifiedReceipt.epistemicSummary.boundedMandatory === 0 &&
    verifiedReceipt.epistemicSummary.openObligations === 0 &&
    verifiedReceipt.epistemicSummary.violated === 0;

  const body = {
    schema: SCHEMA_V2,
    protocol: protocol.trim(),
    generatedAt,
    integrityVsAssurance: {
      packetIntegrityProvenByDigest: true,
      underlyingClaimsComplete: claimsComplete,
      distinctionNotice: 'A valid SHA-256 passport digest proves tamper-evidence of this record only; underlying behavioral assurance is bounded by epistemicSummary, reconciliation, and assumption freshness.',
    },
    releaseAssurance: {
      receiptId: receipt.id,
      receiptDigest: verifiedReceipt.digest,
      onChainCommitment: verifiedReceipt.onChainCommitment,
      decision: orgPolicyEvaluation?.decision || verifiedReceipt.decision,
      authorizationMode: orgPolicyEvaluation?.authorizationMode || null,
      epistemicSummary: verifiedReceipt.epistemicSummary,
      attestationCount: verifiedReceipt.attestationCount,
      expiresAt: receipt.policy?.expiresAt || null,
      scopeNotice: receipt.scopeNotice,
    },
    deployment: {
      chainId: receipt.subject.chainId,
      proxy: receipt.subject.proxy,
      block: receipt.subject.block,
      blockHash: receipt.subject.blockHash,
      baseline: receipt.subject.baseline,
      activeCandidate: receipt.subject.candidate,
    },
    reconciliation: reconciliation ? {
      status: reconciliation.status,
      matchesAuthorizedRelease: reconciliation.matchesAuthorizedRelease,
      txHash: reconciliation.txHash,
      reconciledBlock: reconciliation.reconciledBlock,
      reportDigest: reconciliation.integrity?.digest || null,
    } : null,
    intent: receipt.intent,
    auditContinuity: auditContinuity ? {
      auditTitle: auditContinuity.auditTitle,
      overallStatus: auditContinuity.overallStatus,
      summary: auditContinuity.summary,
      reportDigest: auditContinuity.integrity?.digest || null,
    } : null,
    dependencies: dependencyReport ? {
      overallStatus: dependencyReport.overallStatus || dependencyReport.assumptionStatus,
      summary: dependencyReport.summary || null,
      block: dependencyReport.block ?? dependencyReport.observedBlock ?? null,
      reportDigest: dependencyReport.integrity?.digest || null,
    } : null,
    historicalSummary: historicalReconstruction ? {
      ...historicalReconstruction.summary,
      reportDigest: historicalReconstruction.integrity?.digest || null,
    } : null,
    upgradeHistory: Array.isArray(upgradeHistory) ? upgradeHistory.map((item) => ({
      block: Number(item.block),
      txHash: String(item.txHash),
      implementation: String(item.implementation).toLowerCase(),
      bytecodeHash: String(item.bytecodeHash).toLowerCase(),
      receiptDigest: item.receiptDigest ? String(item.receiptDigest).toLowerCase() : null,
    })) : [],
  };
  const passport = {
    ...body,
    integrity: { algorithm: 'SHA-256', canonicalization: 'sorted-json-v1', digest: digestOf(body) },
  };
  verifyReleasePassport(passport);
  return passport;
}

function verifyReleasePassport(passport, { expectedDigest } = {}) {
  if (!passport || passport.schema !== SCHEMA_V2) {
    throw new Error('Invalid v2 Protocol Security Passport.');
  }
  const { integrity, ...body } = passport;
  if (integrity?.algorithm !== 'SHA-256' || integrity.canonicalization !== 'sorted-json-v1' || !/^[0-9a-f]{64}$/.test(integrity.digest || '')) {
    throw new Error('Invalid v2 passport integrity block.');
  }
  if (!['SHIP', 'REVIEW', 'NO_SHIP'].includes(body.releaseAssurance?.decision) || !/^[0-9a-f]{64}$/.test(body.releaseAssurance?.receiptDigest || '')) {
    throw new Error('Invalid v2 passport releaseAssurance summary.');
  }
  const computed = digestOf(body);
  if (computed !== integrity.digest || (expectedDigest && computed !== expectedDigest.toLowerCase())) {
    throw new Error('Protocol Security Passport v2 checksum mismatch.');
  }
  return { valid: true, digest: computed, decision: body.releaseAssurance.decision, protocol: body.protocol };
}

module.exports = {
  createPassport,
  verifyPassport,
  replayPassport,
  passportSections,
  renderPassport,
  createReleasePassport,
  verifyReleasePassport,
};
