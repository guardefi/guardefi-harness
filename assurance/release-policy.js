// Release Policy: what is authorized. Deterministic evaluation of evidence against declared guarantees.
//   SHIP    authorized: every mandatory guarantee passed with an accepted kind of evidence.
//   REVIEW  blocked: evidence is incomplete or unsuitable, or an advisory check requires review.
//   NO_SHIP blocked: a mandatory guarantee failed or policy treats a violation as blocking.
// The set of guarantees comes from the policy (and the spec it is built from), never from the evidence supplied.
const { createHash } = require('node:crypto');
const { canonical } = require('../core/canonical-json');

const LEGACY_POLICY_SCHEMA = 'guardefi.release-policy.v1';
const POLICY_SCHEMA = 'guardefi.release-policy.v2';
// Kinds of evidence. They are not ranked: a proof, a simulation and a live read establish different things,
// so each guarantee lists the kinds it accepts.
//   proven     unbounded proof            bounded    symbolic result within declared model bounds
//   simulation executed transaction/fork  static     analysis of code or build artifacts
//   runtime    live chain observation     none       no evidence (only with status unknown)
const ASSURANCE = Object.freeze(['proven', 'bounded', 'simulation', 'static', 'runtime', 'none']);
const STATUSES = new Set(['pass', 'fail', 'unknown']);
const ID = /^[a-z0-9][a-z0-9._:-]{0,127}$/;
const POLICY_KEYS = new Set(['schema', 'name', 'version', 'guarantees', 'failOnUnclaimedEvidence', 'advisoryFailure']);
const GUARANTEE_KEYS = new Set(['id', 'statement', 'mandatory', 'accepts', 'evidence']);

function deepFreeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const v of Object.values(value)) deepFreeze(v);
  }
  return value;
}

function parsePolicy(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('Release policy must be a JSON object.');
  for (const key of Object.keys(input)) if (!POLICY_KEYS.has(key)) throw new Error(`Unknown release policy field: ${key}`);
  const policy = { failOnUnclaimedEvidence: true, advisoryFailure: 'REVIEW', ...input };
  if (![POLICY_SCHEMA, LEGACY_POLICY_SCHEMA].includes(policy.schema)) {
    throw new Error(`Release policy must use schema ${POLICY_SCHEMA} or ${LEGACY_POLICY_SCHEMA}.`);
  }
  if (typeof policy.name !== 'string' || !policy.name || typeof policy.version !== 'string' || !policy.version) throw new Error('Release policy needs a name and version.');
  if (typeof policy.failOnUnclaimedEvidence !== 'boolean') throw new Error('failOnUnclaimedEvidence must be true or false.');
  if (!['NO_SHIP', 'REVIEW'].includes(policy.advisoryFailure)) throw new Error('advisoryFailure must be NO_SHIP or REVIEW.');
  if (!Array.isArray(policy.guarantees) || !policy.guarantees.length) throw new Error('A release policy must declare at least one guarantee.');
  const ids = new Set();
  for (const g of policy.guarantees) {
    if (!g || typeof g !== 'object') throw new Error('Each guarantee must be an object.');
    for (const key of Object.keys(g)) if (!GUARANTEE_KEYS.has(key)) throw new Error(`Unknown field ${key} in guarantee ${g.id}.`);
    if (!ID.test(g.id || '') || ids.has(g.id)) throw new Error(`Invalid or duplicate guarantee id: ${g.id}`);
    ids.add(g.id);
    if (typeof g.statement !== 'string' || !g.statement) throw new Error(`Guarantee ${g.id} needs a statement.`);
    if (typeof g.mandatory !== 'boolean') throw new Error(`Guarantee ${g.id} must say whether it is mandatory.`);
    if (!Array.isArray(g.accepts) || !g.accepts.length || !g.accepts.every((a) => ASSURANCE.includes(a) && a !== 'none') || new Set(g.accepts).size !== g.accepts.length) {
      throw new Error(`Guarantee ${g.id} must list the evidence kinds it accepts (${ASSURANCE.filter((a) => a !== 'none').join(', ')}).`);
    }
    if (!Array.isArray(g.evidence) || !g.evidence.length || !g.evidence.every((e) => ID.test(e)) || new Set(g.evidence).size !== g.evidence.length) {
      throw new Error(`Guarantee ${g.id} must name at least one evidence source.`);
    }
  }
  if (!policy.guarantees.some((g) => g.mandatory)) throw new Error('A release policy must have at least one mandatory guarantee.');
  return policy;
}

/** Hash of the normalized policy. Receipts carry it, so any policy edit invalidates earlier evidence. */
const policyDigest = (policy) => createHash('sha256').update(canonical(parsePolicy(policy)), 'utf8').digest('hex');

function checkItem(item) {
  if (!item || !ID.test(item.source || '') || !STATUSES.has(item.status) || !ASSURANCE.includes(item.assurance)) {
    throw new Error(`Invalid evidence item: ${JSON.stringify(item)}`);
  }
  if (item.status !== 'unknown' && item.assurance === 'none') throw new Error(`Evidence ${item.source} decides a result with no assurance.`);
  return { source: item.source, status: item.status, assurance: item.assurance, detail: item.detail ?? null };
}

const guarantee = (id, statement, evidence, accepts, mandatory = true) => ({ id, statement, mandatory, accepts, evidence });

/**
 * Policy for an upgrade, built from what the project declares, not from what the checks happened to report.
 * spec: the parsed spec/*.spec.json or null. hasBaseline: the release replaces a known implementation.
 */
function upgradePolicy({ spec = null, hasBaseline = false, name = 'GuardeFi upgrade policy' } = {}) {
  const guarantees = [];
  if (spec && (spec.status === 'draft' || spec.authorized === false)) throw new Error('The project spec is an unreviewed draft (status: draft / authorized: false).');
  if (spec) {
    guarantees.push(guarantee('approved-interface', 'The candidate exposes only functions the spec approves.', ['spec:approved-interface'], ['static']));
    for (const p of spec.properties) guarantees.push(guarantee(`spec.${p.toLowerCase()}`, `Spec property ${p} holds for the candidate.`, [`spec:${p.toLowerCase()}`], ['proven', 'bounded']));
  }
  if (hasBaseline) {
    guarantees.push(
      guarantee('storage-layout', 'Existing storage variables keep their slot, type and name.', ['generic:layout'], ['static']),
      guarantee('no-dangerous-opcodes', 'No new SELFDESTRUCT, DELEGATECALL or CALLCODE.', ['generic:opcodes'], ['static']),
      guarantee('roles-not-expanded', 'A caller without a role cannot change a role it could not change before.', ['generic:roles'], ['proven', 'bounded']),
      guarantee('guards-not-removed', 'A call the old code rejected from an unprivileged caller is still rejected.', ['generic:guards'], ['proven', 'bounded']),
    );
    if (!spec) {
      for (const p of ['layout', 'opcodes', 'guards', 'mutations', 'values', 'capabilities', 'upgrade', 'init', 'reentrancy', 'context']) {
        guarantees.push(guarantee(`engine.${p}`, `Upgrade engine property ${p} holds.`, [`engine:${p}`], ['proven', 'bounded', 'static']));
      }
    }
  }
  if (!guarantees.length) throw new Error('Nothing to verify: the project has no spec and the release names no baseline.');
  return deepFreeze({ schema: POLICY_SCHEMA, name, version: '1', failOnUnclaimedEvidence: true, advisoryFailure: 'REVIEW', guarantees });
}

/** Policy for a proposed multisig transaction. Every check is mandatory; reviewTransaction always emits each source. */
const TRANSACTION_POLICY = deepFreeze({
  schema: POLICY_SCHEMA, name: 'GuardeFi transaction policy', version: '1', failOnUnclaimedEvidence: true, advisoryFailure: 'REVIEW',
  guarantees: [
    guarantee('tx.decoded', 'Every call that would execute is decoded.', ['tx:decoded'], ['static']),
    guarantee('tx.no-untrusted-delegatecall', 'No delegatecall to a target the policy does not trust.', ['tx:delegatecall'], ['static']),
    guarantee('tx.simulated', 'The transaction succeeds when simulated from the multisig at a pinned block.', ['tx:simulation'], ['simulation']),
    guarantee('tx.upgrades-reviewed', 'Every new implementation matches a SHIP release receipt.', ['tx:upgrade-reviewed'], ['runtime', 'static']),
    guarantee('tx.privileges-authorized', 'Every privilege grant goes to an authorized principal.', ['tx:privilege-authorized'], ['static']),
    guarantee('tx.recipients-approved', 'Every asset recipient is on the allowlist.', ['tx:recipients-approved'], ['static']),
    guarantee('tx.nonce-current', 'The transaction uses the multisig\'s next nonce.', ['tx:nonce-current'], ['runtime', 'static']),
  ],
});
const LEGACY_TRANSACTION_POLICY = deepFreeze({ ...TRANSACTION_POLICY, schema: LEGACY_POLICY_SCHEMA });

/** Evidence items from a core/prove.js result. Halmos spec results are labelled bounded, not unbounded proofs. */
function evidenceFromProof(proof) {
  const items = [];
  const STATIC = new Set(['upgrade_layout', 'upgrade_opcodes']);
  for (const p of proof.properties || []) {
    if (p.name === 'Spec harness self-check' || p.name === 'Approved contract interface') continue;
    const status = p.status === 'proven' || (p.status === undefined && p.proven) ? 'pass'
      : p.status === 'failed' || p.status === 'violated' || (p.status === undefined && p.proven === false && p.counterexample) ? 'fail' : 'unknown';
    const source = p.name.startsWith('upgrade_') ? `generic:${p.name.slice(8)}` : `spec:${p.name}`;
    items.push({ source: source.toLowerCase(), status, assurance: status === 'unknown' ? 'none' : STATIC.has(p.name) ? 'static' : 'bounded',
      detail: p.counterexample ? `Counterexample: ${JSON.stringify(p.counterexample)}` : p.name });
  }
  if (proof.properties?.some((p) => !p.name.startsWith('upgrade_'))) {
    const outside = (proof.reasons || []).filter((r) => r.startsWith('function not in spec: ')).map((r) => r.slice(22));
    items.push({ source: 'spec:approved-interface', status: outside.length ? 'fail' : 'pass', assurance: 'static',
      detail: outside.length ? `Functions outside the approved interface: ${outside.join(', ')}` : 'Every external function is in the approved spec.' });
  }
  for (const p of proof.engineReport?.properties || []) {
    const status = ['proven', 'bounded', 'accepted'].includes(p.status) ? 'pass' : ['violated', 'failed'].includes(p.status) ? 'fail' : 'unknown';
    items.push({ source: `engine:${p.name}`.toLowerCase(), status,
      assurance: status === 'unknown' ? 'none' : p.status === 'proven' ? 'proven' : p.status === 'bounded' ? 'bounded' : 'static',
      detail: `${p.name}: ${p.status}${p.findings ? `, ${p.findings} finding(s)` : ''}${p.unverified ? `, ${p.unverified} unverified` : ''}` });
  }
  return items.map(checkItem);
}

/** Evidence items from an ISL getter observation (core/isl-observation.js) of the proposed deployment. A live read, not a proof. */
function evidenceFromIslObservation(observation) {
  return observation.proposed.results.map((r) => checkItem({
    source: `isl:${String(r.id).toLowerCase()}`,
    status: r.status === 'satisfied' ? 'pass' : r.status === 'violated' ? 'fail' : 'unknown',
    assurance: r.status === 'inconclusive' ? 'none' : 'runtime',
    detail: `${r.signature} = ${r.value ?? 'unreadable'} on ${observation.proposed.address} at block ${observation.block} (${observation.blockHash})`,
  }));
}

/** Decide the release. Pure and deterministic: the same policy and evidence give identical output. */
function decide(policyInput, evidenceInput) {
  const policy = parsePolicy(policyInput);
  if (!Array.isArray(evidenceInput)) throw new Error('Evidence must be a list.');
  const evidence = evidenceInput.map(checkItem).sort((a, b) => (canonical(a) < canonical(b) ? -1 : canonical(a) > canonical(b) ? 1 : 0));
  const claimed = new Set(policy.guarantees.flatMap((g) => g.evidence));

  const results = policy.guarantees.map((g) => {
    const items = evidence.filter((e) => g.evidence.includes(e.source));
    const missing = g.evidence.filter((source) => !items.some((e) => e.source === source));
    const rejected = items.filter((e) => e.status === 'pass' && !g.accepts.includes(e.assurance));
    let status = 'pass';
    let reason = null;
    if (items.some((e) => e.status === 'fail')) { status = 'fail'; reason = 'An evidence source reports a violation.'; }
    else if (missing.length) { status = 'unknown'; reason = `No evidence from ${missing.join(', ')}.`; }
    else if (items.some((e) => e.status === 'unknown')) { status = 'unknown'; reason = 'An evidence source could not decide.'; }
    else if (rejected.length) { status = 'unknown'; reason = `This guarantee accepts ${g.accepts.join('/')} evidence; got ${[...new Set(rejected.map((e) => e.assurance))].join('/')}.`; }
    return { id: g.id, statement: g.statement, mandatory: g.mandatory, accepts: g.accepts, status, reason,
      assurance: [...new Set(items.map((e) => e.assurance))].sort(), evidence: items };
  }).sort((a, b) => (a.id < b.id ? -1 : 1));

  // Evidence no guarantee claims is never silently ignored: a violation or an undecided check blocks or forces review.
  const unclaimed = evidence.filter((e) => !claimed.has(e.source));
  const legacy = policy.schema === LEGACY_POLICY_SCHEMA;
  const blocking = [];
  const review = [];
  const pending = results.filter(r => r.status !== 'pass');
  for (const r of [...pending.filter(r => r.mandatory), ...pending.filter(r => !r.mandatory)]) {
    const blocks = r.mandatory ? legacy || r.status === 'fail'
      : r.status === 'fail' && policy.advisoryFailure === 'NO_SHIP';
    (blocks ? blocking : review).push(r.id);
  }
  for (const source of new Set(unclaimed.filter((e) => e.status !== 'pass').map((e) => e.source))) {
    const blocks = policy.failOnUnclaimedEvidence &&
      (legacy || unclaimed.some(e => e.source === source && e.status === 'fail'));
    (blocks ? blocking : review).push(`unclaimed:${source}`);
  }
  const verdict = blocking.length ? 'NO_SHIP' : review.length ? 'REVIEW' : 'SHIP';
  return {
    verdict, authorized: verdict === 'SHIP',
    policy: { name: policy.name, version: policy.version, digest: policyDigest(policy) },
    blocking, review, guarantees: results,
    unclaimedEvidence: unclaimed,
  };
}

const ORDER = { SHIP: 0, REVIEW: 1, NO_SHIP: 2 };
/** The stricter of two verdicts. Used to combine this policy with the frozen engine's own release gate. */
function stricter(a, b) {
  if (!Object.hasOwn(ORDER, a) || !Object.hasOwn(ORDER, b)) {
    throw new Error(`Unknown verdict ${!Object.hasOwn(ORDER, a) ? a : b}.`);
  }
  return ORDER[a] >= ORDER[b] ? a : b;
}

/** Process exit code for CI: SHIP 0, NO_SHIP 1, usage or runtime error 2, REVIEW 3. Only 0 authorizes. */
const EXIT_CODES = { SHIP: 0, NO_SHIP: 1, REVIEW: 3 };
const exitCode = (verdict) => Object.hasOwn(EXIT_CODES, verdict) ? EXIT_CODES[verdict] : 2;

module.exports = { ASSURANCE, POLICY_SCHEMA, TRANSACTION_POLICY, LEGACY_TRANSACTION_POLICY, deepFreeze, parsePolicy, policyDigest, upgradePolicy,
  evidenceFromProof, evidenceFromIslObservation, decide, stricter, exitCode };
