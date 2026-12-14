const { canonical } = require('../canonical-json');
const { parseHalmosOutput, checkerStatus } = require('../tools');
const { digest, hash } = require('../engine/replay-runtime');

function summarizeExecution(report) {
  const issues = new Set();
  const batches = (report.batches || []).map((batch) => {
    const identity = digest({ source: batch.harnessSha256, compiled: batch.compiled ?? null,
      configuration: batch.configSha256, args: batch.args, timeoutMs: batch.timeoutMs });
    const { receipt } = batch;
    if (!batch.compiled) issues.add('INFRASTRUCTURE_FAILURE');
    if (!receipt?.output || receipt.interrupted) issues.add('INCOMPLETE_EXECUTION');
    let raw = {};
    if (receipt?.output && !receipt.interrupted) {
      const bytes = Buffer.from(receipt.output, 'base64');
      if (bytes.toString('base64') !== receipt.output || hash(bytes) !== receipt.outputSha256) {
        issues.add('INVALID_EVIDENCE');
      } else {
        try { raw = parseHalmosOutput(bytes); } catch { issues.add('INVALID_EVIDENCE'); }
      }
    }
    const expected = new Set(batch.checks.map(({ name }) => `check_${name}`));
    if (expected.size !== batch.checks.length || Object.keys(raw).some((name) => !expected.has(name))) issues.add('INVALID_EVIDENCE');
    const checks = batch.checks.map(({ name, result }) => {
      const check = raw[`check_${name}`];
      if (checkerStatus(check) !== result) issues.add('INVALID_EVIDENCE');
      if (check?.exitcode === 2) issues.add('SOLVER_TIMEOUT');
      else if (!check || !['proven', 'violated'].includes(result)) issues.add('INCOMPLETE_EXECUTION');
      return { name, result, exitCode: check?.exitcode ?? null, paths: check?.paths ?? null, boundedLoops: check?.boundedLoops ?? null };
    });
    return { identity, checks };
  }).sort((left, right) => {
    const a = canonical(left);
    const b = canonical(right);
    return a < b ? -1 : a > b ? 1 : 0;
  });
  const claims = (rows) => rows.map(({ detail, witness, ...finding }) => canonical(finding)).sort();
  const findings = claims(report.findings);
  if (!batches.length && !report.findings.some((finding) => finding.evidence === 'artifact-policy-violation')) {
    issues.add('INCOMPLETE_EXECUTION');
  }
  const blocked = ['INVALID_EVIDENCE', 'INFRASTRUCTURE_FAILURE', 'SOLVER_TIMEOUT', 'INCOMPLETE_EXECUTION'].find((issue) => issues.has(issue));
  const { seconds, ...coverage } = report.coverage || {};
  return { status: blocked || 'COMPLETE', issues: [...issues].sort(), verdict: report.verdict, batches, findings,
    accepted: claims(report.accepted || []), coverage, notes: report.notes ?? null, externalEffects: report.externalEffects ?? null,
    integrity: digest(report.integrity), openObligations: report.integrity.obligations.length };
}

function compareExecutions(first, second) {
  if (first.status !== 'COMPLETE' || second.status !== 'COMPLETE') {
    return { status: 'COMPARISON_INCOMPLETE', first: first.status, second: second.status };
  }
  if (first.subject !== second.subject || first.profile !== second.profile) return { status: 'INPUT_MISMATCH' };
  const left = first.outcome;
  const right = second.outcome;
  if (canonical(left) === canonical(right)) return { status: 'MATCHED' };
  const index = (batches) => {
    const checks = new Map();
    for (const batch of batches) {
      for (const check of batch.checks) {
        const key = `${batch.identity}:${check.name}`;
        const results = checks.get(key) || new Set();
        results.add(check.result);
        checks.set(key, results);
      }
    }
    return checks;
  };
  const a = index(left.batches);
  const b = index(right.batches);
  const disagreements = [];
  for (const [key, original] of a) {
    const replay = b.get(key);
    if (original.size !== 1 || replay?.size !== 1) continue;
    if (original.has('proven') && replay.has('violated') || original.has('violated') && replay.has('proven')) disagreements.push(key);
  }
  return {
    status: disagreements.length ? 'SEMANTIC_DISAGREEMENT' : 'EVIDENCE_DIVERGENCE',
    disagreements: disagreements.sort(),
    fields: Object.keys(left).filter((key) => canonical(left[key]) !== canonical(right[key])),
  };
}

function terminationStatus({ deadline = false, oomKill = false, exitCode, signal, hasResult }) {
  if (oomKill) return 'RESOURCE_EXHAUSTED';
  if (deadline) return 'WATCHDOG_TIMEOUT';
  if (signal || exitCode !== 0 || !hasResult) return 'INFRASTRUCTURE_FAILURE';
  return null;
}

module.exports = { summarizeExecution, compareExecutions, terminationStatus };
