const { createHash } = require('node:crypto');
const { canonical } = require('../canonical-json');
const registry = require('./assumptions.json');
const { CONTEXT } = require('./harness');
const { summarizeExternalEffects } = require('./external-effects');

const digest = (value) => createHash('sha256').update(canonical(value)).digest('hex');
const own = (object, key) => Object.hasOwn(object, key);
const supported = (basis) => ({ status: 'supported', basis });
const unresolved = (basis) => ({ status: 'unresolved', basis });

function inspectSemantics(analyses, { vault = false } = {}) {
  const units = analyses.flat();
  const complete = analyses.length === 2 && analyses.every((side) => side.length) && units.every((unit) => unit.complete);
  const reads = [...new Set(units.flatMap((unit) => unit.blockReads))].sort();
  const features = new Set(units.flatMap((unit) => unit.features));
  const context = reads.filter((op) => own(CONTEXT, op));
  const otherReads = reads.filter((op) => !own(CONTEXT, op));
  const mutable = ['CALL', 'CALLCODE', 'CREATE', 'CREATE2'].filter((op) => features.has(op));
  const staticFrame = features.has('STATICCALL');
  // A static frame cannot write transitively, but can inspect intermediate
  // state or return arbitrary data. Static calls still owe external evidence.
  const delegated = features.has('DELEGATECALL') && (!complete ||
    units.some((unit) => unit.delegatecalls.some((site) => !site.library)));
  const isolated = complete && !mutable.length && !staticFrame && !delegated;
  // Effectively callback-free: every unit leaves its state alone after the first
  // call that can run foreign code, so a callback sees committed state and its
  // effects equal a later transaction's. Static frames cannot write at all.
  // Return data, external state and token semantics stay separate obligations.
  const late = units.flatMap((unit) => unit.lateState || []);
  const ordered = complete && !delegated && !features.has('CALLCODE') && units.every((unit) => Array.isArray(unit.lateState)) && !late.length;
  const callbacks = isolated
    ? supported('No reachable unbound invocation in the reviewed runtime and linked units.')
    : ordered
      ? supported(`Effectively callback-free: no reachable state access follows an external invocation (${[...mutable, ...(staticFrame ? ['STATICCALL'] : [])].join(', ')}) on any path.`)
      : unresolved(!complete ? 'Bytecode reachability is incomplete.' :
        [mutable.length && `Unbound mutable invocations: ${mutable.join(', ')}.`,
          late.length && `State access after an external invocation: ${[...new Set(late.map(({ op, pc }) => `${op}@${pc}`))].slice(0, 8).join(', ')}.`,
          staticFrame && 'STATICCALL forbids state writes within a static frame, but read-only callbacks and return data are unmodeled.',
          delegated && 'DELEGATECALL can reach code without proven linked provenance.'].filter(Boolean).join(' '));
  const accountReads = ['BALANCE', 'EXTCODESIZE', 'EXTCODECOPY', 'EXTCODEHASH', 'SELFDESTRUCT'].filter((op) => features.has(op));
  return {
    context,
    features: [...features].sort(),
    externalEffects: summarizeExternalEffects(analyses),
    assumptions: {
      analysis: complete ? supported('All analyzed runtime units completed reachability.') : unresolved('One or more runtime units lack complete reachability.'),
      'block-context': !complete || otherReads.length
        ? unresolved(!complete ? 'Incomplete reachability leaves environmental reads unclassified.' : `Unsupported block inputs: ${otherReads.join(', ')}.`)
        : context.length
          ? supported(`The modeled calls share symbolic ${context.join(', ')}.`)
          : supported('No reachable block reads in analyzed runtime units.'),
      callbacks,
      'external-state': !isolated || accountReads.length
        ? unresolved('External code, account observations or side effects are not bound by this run.')
        : supported('No reachable external dependency or unbound account observation in analyzed runtimes.'),
      delegatecall: features.has('DELEGATECALL') || features.has('CALLCODE')
        ? unresolved('Delegated execution requires a live code and call-frame binding.')
        : complete ? supported('No reachable delegated call in analyzed runtimes.') : unresolved('Delegated execution cannot be excluded.'),
      token: vault || !isolated
        ? unresolved('The asset stub and unknown external callees do not quantify token semantics.')
        : supported('No token dependency entered by the analyzed bytecode.'),
    },
  };
}

const pending = {
  execution: 'Constructor inputs, actual immutables, EVM fork and deployment code are unbound.',
  storage: 'A projection of tracked storage is insufficient to justify all relevant reads and writes.',
  'transaction-order': 'The engine explores one post-upgrade call and one optional initializer.',
  calldata: 'Canonical ABI shapes and fixed call representatives omit relevant encodings and ETH value.',
  caller: 'The harness excludes address aliases and multi-privilege scenarios.',
  gas: 'The harness does not establish equivalence under the applicable gas schedule and budgets.',
  hashing: 'Mapping and output comparisons rely on the solver Keccak abstraction without a discharge of its scope.',
  outcomes: 'Selected final-state observations omit full return, revert, event and interaction traces.',
  proxy: 'The harness proxy is synthetic; concrete dispatch and implementation transitions are unbound.',
  solver: 'Summary results do not establish a complete, independently replayable obligation inventory.',
  policy: 'Policy exception applicability and omitted cases have not been independently discharged.',
  release: 'No admitted input-to-evidence binding proves the requested ISL properties for these exact deployed runtimes.',
};

function completePropertyInventory(properties) {
  const present = new Set(properties.map(({ name }) => name));
  return [...properties, ...registry.mandatoryForUpgrade.filter((name) => !present.has(name)).map((name) => ({
    name, status: 'unresolved', mandatory: true, checks: 0, unverified: 1, bounded: 0, findings: 0, accepted: 0,
  }))];
}

function assessIntegrity(properties, observations = {}) {
  const assumptions = Object.fromEntries(Object.keys(registry.assumptions).map((id) => [
    id, observations[id] || unresolved(pending[id] || 'No applicability or support evidence recorded.'),
  ]));
  const seen = new Set();
  const obligations = [];
  const entries = properties.map(({ name, status }) => {
    const declared = own(registry.properties, name) && registry.properties[name];
    const duplicate = seen.has(name);
    seen.add(name);
    if (!declared || duplicate) {
      obligations.push({ property: name, reason: duplicate ? 'Duplicate property report.' : 'Property is undeclared.' });
      return { name, status, assumptions: [], semantics: [], bounds: [] };
    }
    for (const id of declared.assumptions) {
      const evidence = assumptions[id];
      if (!evidence || evidence.status !== 'supported' || !evidence.basis) {
        obligations.push({ property: name, assumption: id, reason: evidence?.basis || 'Assumption is undeclared or lacks evidence.' });
      }
    }
    if (status !== 'proven') obligations.push({ property: name, reason: `Property status is ${status}.` });
    return { name, status, ...declared };
  });
  for (const name of registry.mandatoryForUpgrade) {
    if (!seen.has(name)) obligations.push({ property: name, reason: 'Mandatory property evidence is missing.' });
  }
  for (const id of Object.keys(observations)) {
    if (!own(registry.assumptions, id)) obligations.push({ assumption: id, reason: 'Observed assumption is undeclared.' });
  }
  if (assumptions.release.status !== 'supported' || !assumptions.release.basis) {
    obligations.push({ assumption: 'release', reason: assumptions.release.basis || 'Missing release binding evidence.' });
  }
  return { schema: registry.schema, registryDigest: digest(registry), status: obligations.length ? 'incomplete' : 'complete', properties: entries, assumptions, obligations };
}

module.exports = { assessIntegrity, completePropertyInventory, inspectSemantics };
