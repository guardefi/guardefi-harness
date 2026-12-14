const { assessCoverage } = require('./coverage');

const roles = { deployment: 'Contract', implementation: 'Implementation', beacon: 'Beacon' };
const coverageNames = { matches: 'Matches', changed: 'Changed', unknown: 'Unknown' };

function evidenceCoverage(component) {
  if (!component.matches.length) return 'Unknown';
  const verdicts = [...new Set(component.matches.map(({ verdict }) => verdict))].sort();
  return `Matches (${verdicts.join(', ')})`;
}

function driftSnapshot(live, audit, evidence, previous = null) {
  const coverage = assessCoverage(live, audit, null, evidence);
  const observed = {};
  const changes = [];

  function compare(key, label, value) {
    const old = previous?.observed[key];
    if (old !== undefined && old !== value) changes.push({ label, before: old, after: value });
    observed[key] = value;
  }

  for (const [role, name] of Object.entries(roles)) {
    const component = coverage.components.find((part) => part.role === role);
    const unresolved = live.resolution === 'unresolved' ||
      (role === 'implementation' && live.resolution === 'beacon' && !component?.address);
    if (role !== 'deployment' && !unresolved) {
      compare(`${role}:address`, `${name} address`, component?.address || 'Absent');
      if (!component?.address) {
        compare(`${role}:audit`, `${name} audit coverage`, 'Unknown');
        compare(`${role}:evidence`, `${name} Release Evidence`, 'Unknown');
      }
    }
    if (!component?.address || component.observation === 'unknown') continue;
    compare(`${role}:hash`, `${name} bytecode`, component.bytecodeHash || 'Absent');
    compare(`${role}:audit`, `${name} audit coverage`, coverageNames[component.auditStatus]);
    compare(`${role}:evidence`, `${name} Release Evidence`, evidenceCoverage(component));
  }

  const known = { ...previous?.observed, ...observed };
  for (const role of ['implementation', 'beacon']) {
    if (observed[`${role}:address`] !== 'Absent') continue;
    delete known[`${role}:hash`];
  }
  return {
    changes,
    snapshot: {
      block: live.block, blockHash: live.blockHash, observed: known, resolution: live.resolution,
      components: coverage.components.map(({ role, address, bytecodeHash, observation, auditStatus, releaseStatus }) =>
        ({ role, address, bytecodeHash, observation, auditStatus, releaseStatus })),
    },
  };
}

function validateObservation(watch, live) {
  if (live.chainId !== watch.chainId) throw new Error('RPC returned a different chain. Check the endpoint.');
  if (live.address !== watch.address) throw new Error('RPC returned a different contract address.');
  const previous = watch.snapshot;
  if (previous && (BigInt(live.block) < BigInt(previous.block) ||
      (live.block === previous.block && live.blockHash !== previous.blockHash))) {
    throw new Error('RPC block changed or moved backward. Sentinel kept the previous snapshot.');
  }
}

// Compare a dependency-intelligence report against the last known per-dependency status.
function dependencyChanges(previous, report) {
  const status = {};
  const changes = [];
  for (const dep of report.dependencies) {
    const after = dep.drifts.length ? `${dep.status}: ${dep.drifts[0]}` : dep.status;
    const before = previous?.[dep.id];
    if (before !== undefined ? before !== after : dep.status !== 'ASSUMPTIONS_HOLD') {
      changes.push({ label: `Dependency ${dep.id} (${dep.role})`, before: before ?? 'Unchecked', after });
    }
    status[dep.id] = after;
  }
  return { status, changes };
}

module.exports = { driftSnapshot, validateObservation, dependencyChanges };
