const { digestOf, verifyEvidence } = require('./evidence');

const STATUSES = new Set(['proven', 'failed', 'violated', 'accepted', 'bounded', 'unsupported', 'unresolved', 'timeout', 'error', 'unknown']);
const FAILED = new Set(['failed', 'violated']);
const UNRESOLVED = new Set(['unsupported', 'unresolved', 'timeout', 'error', 'unknown']);

function describeRun(packet) {
  const { run, integrity } = packet;
  return { id: run.id, contract: run.candidate.name, completedAt: run.completedAt, verdict: run.verdict,
    project: run.project, runtimeHash: run.candidate.bytecodeHash, digest: integrity.digest };
}

function recordedScope(run) {
  const proposal = run.proposal;
  // Candidate bytes are the comparison subject. Proposal deployment context and supplied inputs are scope.
  const context = proposal ? {
    chainId: proposal.chainId ?? null, proxy: proposal.proxy ?? null, block: proposal.blockHash ?? null,
    gateRuntime: proposal.gateCodehash ?? null, admin: proposal.admin ?? null, attesters: proposal.attesters ?? null,
    quorum: proposal.threshold ?? null, policyVersion: proposal.policyVersion ?? null,
    nonce: proposal.nonce ?? null, initCall: proposal.initCall ?? null,
  } : null;
  return {
    project: run.project, spec: run.specHash.toLowerCase(), baseline: run.baseline?.bytecodeHash.toLowerCase() ?? null,
    version: run.appVersion ?? null, engine: run.engine?.id ?? null,
    kind: proposal ? 'Firewall review' : 'Verification run', proposal: context ? digestOf(context) : null,
  };
}

function indexChecks(run) {
  const map = new Map();
  for (const [group, checks] of [['Run', run.checks], ['Engine', run.engine?.checks ?? []]]) {
    if (!Array.isArray(checks)) throw new Error('Saved engine check records are unreadable.');
    for (const item of checks) {
      if (typeof item?.name !== 'string') throw new Error('Saved check names are unreadable.');
      const key = JSON.stringify([group, item.name]);
      const status = STATUSES.has(item.status) ? item.status : 'unknown';
      const entry = map.get(key) ?? { group, name: item.name, entries: [] };
      entry.entries.push({ status, checks: item.checks ?? null, bounded: item.bounded ?? null,
        unverified: item.unverified ?? null, mandatory: item.mandatory ?? null });
      map.set(key, entry);
    }
  }
  return map;
}

function compareCheck(left, right, aligned) {
  const reference = left?.entries || [];
  const comparison = right?.entries || [];
  const before = reference[0] || null;
  const after = comparison[0] || null;
  let change;
  if (reference.length > 1 || comparison.length > 1) change = 'Ambiguous check name';
  else if (!before) change = 'Only in comparison';
  else if (!after) change = 'Only in reference';
  else if (!aligned) change = 'Scopes differ';
  else if (before.status === after.status) change = digestOf(before) === digestOf(after) ? 'Same result' : 'Coverage changed';
  else if (UNRESOLVED.has(after.status)) change = 'Inconclusive result';
  else if (before.status === 'proven' && FAILED.has(after.status)) change = 'New failed result';
  else if (FAILED.has(before.status) && after.status === 'proven') change = 'Now proven';
  else change = 'Result changed';
  const label = (entries) => entries.length > 1 ? entries.length + ' entries' : entries[0]?.status || 'No entry';
  return { group: (left || right).group, name: (left || right).name, reference: label(reference), comparison: label(comparison),
    before: reference.length === 1 ? before : null, after: comparison.length === 1 ? after : null, change };
}

function compareSavedRuns(reference, comparison) {
  if (!reference || !comparison) throw new Error('Choose two runs with saved Release Evidence.');
  verifyEvidence(reference);
  verifyEvidence(comparison);
  if (reference.run.id === comparison.run.id) throw new Error('Choose two different runs.');
  const left = recordedScope(reference.run);
  const right = recordedScope(comparison.run);
  const fields = { project: 'Project name', spec: 'Specification hash', baseline: 'Baseline runtime',
    version: 'Guardefi version', engine: 'Engine identifier', kind: 'Verification workflow', proposal: 'Proposal block, authority or inputs' };
  const differences = Object.keys(fields).filter((key) => left[key] !== right[key]).map((key) => fields[key]);
  const metadataMissing = !left.version || !right.version || [reference.run, comparison.run].some((run) =>
    (run.engine && !run.engine.id) || (run.proposal && (!run.proposal.blockHash || !run.proposal.chainId || !run.proposal.proxy)));
  const aligned = !differences.length && !metadataMissing;
  const a = indexChecks(reference.run);
  const b = indexChecks(comparison.run);
  const keys = new Set([...a.keys(), ...b.keys()]);
  const rows = Array.from(keys, (key) => compareCheck(a.get(key), b.get(key), aligned));
  return {
    reference: describeRun(reference), comparison: describeRun(comparison), aligned, differences, metadataMissing,
    candidateMatch: reference.run.candidate.bytecodeHash.toLowerCase() === comparison.run.candidate.bytecodeHash.toLowerCase(), rows,
  };
}

module.exports = { compareSavedRuns };
