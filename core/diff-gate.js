'use strict';
/**
 * Diff-scoped PR gating.
 * Compares a head branch run/packet against a base branch manifest/packet
 * so pull requests fail only on newly introduced regressions or touched invariants.
 */
const { normalizeThreeState } = require('./enterprise-format');

function allChecks(packetOrRun) {
  const run = packetOrRun?.evidence?.run || packetOrRun?.run || packetOrRun || {};
  const contract = run.candidate?.name || (typeof run.candidate === 'string' ? run.candidate : '') || run.contract || '';
  // `guardefi check --json` reports group results into suites; notes are context, not findings.
  const suiteItems = (Array.isArray(run.suites) ? run.suites : []).flatMap((suite) => suite.items || [])
    .filter((item) => item.status !== 'note')
    .map((item) => ({ name: item.label, status: item.status, detail: item.detail }));
  const list = [
    ...suiteItems,
    ...(Array.isArray(run.properties) ? run.properties : []),
    ...(Array.isArray(run.checks) ? run.checks : []),
    ...(Array.isArray(run.engine?.checks) ? run.engine.checks : []),
    ...(Array.isArray(run.findings) ? run.findings : []),
  ];
  return { run, contract, list };
}

function extractFindings(packetOrRun) {
  const { contract, list } = allChecks(packetOrRun);
  return list
    .map((item) => {
      const state = normalizeThreeState(item.state ?? item.status ?? (item.proven === true ? 'proven' : item.proven === false ? 'falsified' : 'inconclusive'));
      const ruleId = String(item.ruleId || item.rule || item.name || item.id || 'check');
      const file = item.file || (typeof item.location === 'string' ? item.location.split(':')[0] : '');
      const key = `${ruleId}::${item.contract || contract}::${file}`;
      return { key, ruleId, contract: item.contract || contract, file, state, detail: item.detail || '' };
    })
    .filter((f) => f.state !== 'PROVEN');
}

function evaluateDiffGate(basePacket, headPacket, { touchedFiles = null, failOnInconclusive = true } = {}) {
  const baseFindings = extractFindings(basePacket);
  const headFindings = extractFindings(headPacket);
  const baseKeys = new Set(baseFindings.map((f) => f.key));
  const headKeys = new Set(headFindings.map((f) => f.key));
  const touchedSet = Array.isArray(touchedFiles) && touchedFiles.length
    ? new Set(touchedFiles.map((f) => String(f).replace(/^\.\//, '')))
    : null;

  const newRegressions = headFindings.filter((f) => !baseKeys.has(f.key));
  const fixedFindings = baseFindings.filter((f) => !headKeys.has(f.key));
  const unchangedFindings = headFindings.filter((f) => baseKeys.has(f.key));
  const touchedRegressions = touchedSet
    ? headFindings.filter((f) => f.file && touchedSet.has(f.file.replace(/^\.\//, '')))
    : [];

  const blockingSet = new Map();
  for (const item of [...newRegressions, ...touchedRegressions]) {
    if (item.state === 'FALSIFIED' || (failOnInconclusive && item.state === 'INCONCLUSIVE')) {
      blockingSet.set(item.key, item);
    }
  }
  // Fail closed: a head run with no recorded checks (crashed, empty, or wrong file) proves nothing.
  if (allChecks(headPacket).list.length === 0) {
    blockingSet.set('head::no-results', { key: 'head::no-results', ruleId: 'head-run-has-no-results', contract: '', file: '', state: 'INCONCLUSIVE', detail: 'Head run recorded no checks; cannot gate on it.' });
  }
  const blocking = [...blockingSet.values()];
  const prVerdict = blocking.length === 0 ? 'SHIP' : 'NO_SHIP';
  const exitCode = prVerdict === 'SHIP' ? 0 : 1;

  return {
    prVerdict,
    exitCode,
    counts: {
      newRegressions: newRegressions.length,
      fixedFindings: fixedFindings.length,
      unchangedFindings: unchangedFindings.length,
      touchedRegressions: touchedRegressions.length,
      blocking: blocking.length,
    },
    blocking,
    newRegressions,
    fixedFindings,
    unchangedFindings,
  };
}

module.exports = { extractFindings, evaluateDiffGate };
