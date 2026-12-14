const fs = require('node:fs');
const path = require('node:path');
const { canonical } = require('../canonical-json');
const { compareLayouts } = require('../generic');
const { inspectProofPackage } = require('../engine/proof-package');
const { digest, hash } = require('../engine/replay-runtime');

// Decomposition suggestions are prerequisite scopes. Each property still
// requires its own use-site proof and keeps its original gate obligation.
const FAMILIES = {
  execution: ['Deployment identity', 'Authenticated code, immutable values, dependency links and fork', 'Linear in authenticated input bytes', 'per-account binding', ['baseline', 'candidate', 'compiler', 'environment', 'dependencies']],
  analysis: ['Incomplete reachable semantics', 'Checked runtime reachability and unresolved-instruction inventory', 'State space can grow exponentially', 'per runtime and reachable frame', ['baseline', 'candidate', 'compiler', 'engine', 'dependencies']],
  storage: ['Projected storage domain', 'Layout plus reachable reads/writes, aliases, namespaces and initial-state proof', 'Layout scan is finite; state relations can be unbounded', 'per disjoint footprint plus alias obligations', ['baseline', 'candidate', 'compiler', 'environment', 'dependencies']],
  'transaction-order': ['Single-transaction bound', 'Inductive invariants or justified transition-sequence bounds', 'State space exponential in sequence bound; general unbounded', 'inductive transition obligations', ['baseline', 'candidate', 'policy', 'environment', 'dependencies']],
  calldata: ['Partial call domain', 'Selector inventory, malformed encoding, fallback, ETH value and argument domain coverage', 'Finite ABI shapes; arbitrary inputs require abstraction', 'per entry point with an exhaustive fallback partition', ['baseline', 'candidate', 'compiler', 'policy', 'engine']],
  caller: ['Restricted caller domain', 'Real proxy, origin and role alias coverage including overlapping privileges', 'Role combinations grow exponentially', 'caller partitions with exhaustiveness proof', ['baseline', 'candidate', 'policy', 'environment', 'dependencies']],
  'external-state': ['Unbound external accounts', 'Authenticated dependency code and state or sound relational effect summaries', 'General reachable effects are unbounded', 'per pinned dependency and call site', ['baseline', 'candidate', 'dependencies', 'environment', 'policy']],
  callbacks: ['Unknown callback transitions', 'Proved frame outcomes, callback entrypoints, sequencing and reentrancy closure', 'Unbounded recursion and state in the general case', 'per closed call component with induction or justified bound', ['baseline', 'candidate', 'dependencies', 'environment', 'policy']],
  delegatecall: ['Unbound caller-context execution', 'Pinned targets and proof of storage, caller, value and context effects', 'General transitive dispatch is unbounded', 'per proven target plus shared caller footprint', ['baseline', 'candidate', 'compiler', 'dependencies', 'environment']],
  'block-context': ['Incomplete environment semantics', 'Fork and authenticated block binding or complete symbolic environment domain', 'Finite field inventory; symbolic relations can be expensive', 'per environmental read plus consistency constraints', ['baseline', 'candidate', 'environment', 'dependencies', 'engine']],
  gas: ['Absent metering relation', 'Fork-specific costing, forwarding, refunds, access state and exceptional halts', 'Path dependent; general equivalence is unbounded', 'per instruction/frame summary with composition proof', ['baseline', 'candidate', 'environment', 'dependencies', 'engine']],
  hashing: ['Solver hash abstraction', 'Justification for the hash abstraction and each equality or alias conclusion', 'Per-use proof; broad cryptographic assumptions', 'per hash construction and security property', ['baseline', 'candidate', 'engine', 'policy']],
  outcomes: ['Incomplete observable trace', 'Success, revert, rollback, return data, events and external effects relation', 'Trace state space grows with path and callback depth', 'per observable under compatible trace scopes', ['baseline', 'candidate', 'policy', 'dependencies', 'environment']],
  token: ['Unbound asset semantics', 'Token identity and allowance, callback, fee and balance guarantees', 'Protocol specific; general external state is unbounded', 'per token implementation and use site', ['baseline', 'candidate', 'dependencies', 'environment', 'policy']],
  proxy: ['Synthetic proxy and upgrade path', 'Authenticated dispatch, reserved slots, authority, initializer and future upgrade evidence', 'Finite identity checks plus relational transition proof', 'dispatch and each transition, joined at live identity', ['baseline', 'candidate', 'environment', 'policy', 'dependencies']],
  solver: ['Incomplete checker inventory', 'Reproducible raw checker receipts with bounds and precondition reachability', 'Path search and solver complexity vary by obligation', 'per checker job plus inventory completeness', ['baseline', 'candidate', 'compiler', 'engine', 'environment', 'dependencies', 'policy']],
  policy: ['Unverified policy exceptions', 'Exact authorized policy revision and proof of remaining mandatory obligations', 'Finite rule and binding checks plus semantic obligations', 'per clause and discharge ledger', ['policy', 'baseline', 'candidate', 'environment', 'dependencies']],
  release: ['Absent independent deployment proof', 'Complete deployment certificate, trusted receipt and signer authority', 'Finite validation of bindings plus all upstream proof costs', 'aggregate only; no partial coverage can authorize', ['policy', 'baseline', 'candidate', 'environment', 'engine', 'dependencies', 'compiler', 'receipt']],
};

function classifyObligations(body) {
  const source = body.archive.report.integrity;
  const properties = new Map(source.properties.map((entry) => [entry.name, entry]));
  const families = new Map();
  const duplicates = new Map();
  const obligations = source.obligations.map((entry, index) => {
    const id = `O${String(index + 1).padStart(3, '0')}`;
    const property = properties.get(entry.property);
    const family = entry.assumption || `property:${entry.property}`;
    const declaration = entry.assumption && FAMILIES[entry.assumption];
    const [rootCause, requiredEvidence, complexity, decomposition, dependencies] = declaration || [
      property?.status === 'violated' ? 'Confirmed policy violation'
        : property?.status === 'unsupported' || property?.status === 'unresolved' ? 'Mandatory property left open' : 'Unclassified proof obligation',
      property?.status === 'violated' ? 'Corrected subject and fresh property check' : 'Complete justified property result',
      property?.name === 'layout' ? 'Finite compiler layout comparison' : 'Depends on property path and state space',
      'requires property-specific evidence', ['baseline', 'candidate', 'compiler', 'policy', 'engine', 'environment', 'dependencies'],
    ];
    const group = families.get(family) || { id: family, memberIds: [], dependencies };
    group.memberIds.push(id);
    families.set(family, group);
    const key = canonical(entry);
    const duplicateOf = duplicates.get(key) || null;
    if (!duplicateOf) duplicates.set(key, id);
    return {
      id, original: entry, family, duplicateOf, rootCause, requiredEvidence, complexity, decomposition, dependencies,
      affectedBehavior: property?.semantics ?? ['Deployment authorization'],
      proofBounds: property?.bounds ?? [], gateStatus: 'OPEN',
    };
  });
  return {
    schema: 'guardefi.obligation-dependency-graph.v1', registryDigest: source.registryDigest,
    obligations, groups: [...families.values()], authorization: 'BLOCKED',
  };
}

function inputIdentities(body) {
  const { archive } = body;
  const implementations = new Set([archive.manifest.baseline.id, archive.manifest.candidate.id]);
  return {
    baseline: archive.manifest.baseline.sha256,
    candidate: archive.manifest.candidate.sha256,
    compiler: digest({ tool: archive.toolchain.tools.solc, artifacts: body.compilation }),
    engine: digest({ toolchain: archive.toolchain, registry: archive.report.integrity.registryDigest }),
    policy: digest({ policy: archive.recipe.policy, isl: body.isl.sha256 }),
    dependencies: digest(archive.manifest.artifacts.filter(({ id }) => !implementations.has(id))),
    environment: null,
    receipt: null,
  };
}

function invalidationPlan(graph, previous, current) {
  const keys = [...new Set([...Object.keys(previous), ...Object.keys(current)])].sort();
  const changed = keys.filter((key) => previous[key] !== current[key]);
  const groups = graph.groups.map(({ id, dependencies }) => {
    const invalidatedBy = dependencies.filter((key) => changed.includes(key));
    const unbound = dependencies.filter((key) => !previous[key] || !current[key]);
    return {
      id, invalidatedBy, unbound, status: invalidatedBy.length ? 'INVALIDATED' : unbound.length ? 'UNBOUND' : 'UNCHANGED_INPUTS',
      reusableProof: false,
    };
  });
  return { changed, groups, authorization: 'BLOCKED' };
}

function verifyLayoutRejection(packet, expected, cache) {
  const body = inspectProofPackage(packet, expected);
  const artifact = (side) => {
    const { id } = body.archive.manifest[side];
    return JSON.parse(Buffer.from(body.artifacts.find((entry) => entry.id === id).contents, 'base64'));
  };
  const key = digest({ rule: 'compiler-layout-policy-v1',
    checker: hash(fs.readFileSync(path.join(__dirname, '..', 'generic.js'))),
    baseline: body.archive.manifest.baseline, candidate: body.archive.manifest.candidate,
    compiler: inputIdentities(body).compiler });
  const cached = cache?.get(key);
  const problems = cached || compareLayouts(artifact('baseline').storageLayout, artifact('candidate').storageLayout);
  if (cache && !cached) {
    if (cache.size >= 32) cache.delete(cache.keys().next().value);
    cache.set(key, problems);
  }
  const recorded = body.archive.report.findings.filter((finding) =>
    finding.rule === 'layout' && finding.evidence === 'artifact-policy-violation').map(({ detail }) => detail);
  const same = body.archive.report.verdict === 'NO_SHIP' && recorded.length > 0 && canonical(problems) === canonical(recorded);
  return { schema: 'guardefi.static-layout-rejection.v1', key, packageDigest: expected,
    status: same ? 'MATCHED_REJECTION' : 'NO_REUSABLE_RESULT',
    checkerWork: cached ? 'REUSED_EXACT_LAYOUT_COMPARISON' : 'RECOMPUTED_LAYOUT_COMPARISON',
    ...(same ? { verdict: 'NO_SHIP', findings: [...problems] } : {}),
    openDeploymentObligations: body.archive.report.integrity.obligations.length, authorization: 'BLOCKED' };
}

function replayLayoutRejection(packet, expected) {
  return verifyLayoutRejection(packet, expected, null);
}

function createLayoutVerifier() {
  const cache = new Map();
  return (packet, expected) => verifyLayoutRejection(packet, expected, cache);
}

module.exports = { classifyObligations, inputIdentities, invalidationPlan, replayLayoutRejection, createLayoutVerifier };
