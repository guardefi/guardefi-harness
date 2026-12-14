// Differential upgrade verification with no hand-written spec.
//
// Old and new implementation run side by side from the same arbitrary, live
// storage. The relations checked, all on existing state:
//
//   guards        a call the old code rejects is still rejected
//   mutations     an existing function changes only what it changed before
//   values        the same call leaves balances, supply and assets the same
//   capabilities  a new function gives no kind of caller a power over
//                 existing state that this kind of caller did not have
//   upgrade       an outsider cannot touch the proxy slots, and whoever
//                 could upgrade still can
//   init          the initializer call given for the upgrade can run, and
//                 the bare implementation is no more open than before
//
// These are modeled property results. The proof integrity gate decides
// whether their scope and evidence support a release verdict.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { runHalmos, halmosSolver, checkerStatus: statusOf } = require('../tools');
const { compareLayouts, dangerousOpcodes } = require('../generic');
const { buildModel, ERC1967 } = require('./model');
const { harnessSource } = require('./harness');
const { matchException } = require('./policy');
const { resolveBytecode } = require('./bytecode');
const { screenUpgrade } = require('./screen');
const { analyze, quietLibraryIndices } = require('./provenance');
const { assessIntegrity, completePropertyInventory, inspectSemantics } = require('./integrity');
const { issueProofCertificate } = require('./proof-certificate');
const { upgradeAuthority, immutablesOf } = require('./upgrade-authority');

// v4 (engine 2.4): bytecode upgrade authority (upgrade-path findings) and deployment-bound reports.
// v5 (engine 2.5): deployment defects observed at the pinned block are NO_SHIP findings (rule 'deployment').
// v6 (engine 2.6.1): a deployment without a recognised initializer lock is unresolved, not an initializer defect.
const ENGINE_ID = 'GuardeFi.UpgradeEngine.v6';
const UPGRADE_SELECTORS = new Set(['3659cfe6', '4f1ef286']); // upgradeTo, upgradeToAndCall
const MAX_ROUNDS = 6;
// Halmos processes run at once. Each explores paths on one core.
const JOBS = Math.max(1, Number(process.env.GUARDEFI_HALMOS_JOBS) || 3);
const CHUNK = 4; // ungrouped checks per Halmos process

// `unresolved`: the checks ran but could not decide the property. Like a
// timeout it blocks SHIP; it is never read as proof.
const RANK = { proven: 0, accepted: 1, bounded: 2, violated: 3, timeout: 4, unsupported: 4, error: 4, unresolved: 4 };
const worst = (list) => list.reduce((a, b) => (RANK[b] > RANK[a] ? b : a), 'proven');

let active = 0;
const waiting = [];
async function slot(fn) {
  while (active >= JOBS) await new Promise((resolve) => waiting.push(resolve));
  active++;
  try {
    return await fn();
  } finally {
    active--;
    waiting.shift()?.();
  }
}

// A probe batch may carry `stop` (an AbortController): the first
// counterexample aborts the runs in flight and skips the ones still queued.
const halmosRun = (model, plan) => (plan.replayRuntime?.schedule || slot)(() =>
  (plan.stop?.signal.aborted ? {} : halmosOnce(model, plan))).then((r) => {
  if (plan.stop && Object.values(r).some((x) => statusOf(x) === 'violated')) plan.stop.abort();
  return r;
});

async function halmosOnce(model, plan) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-engine-'));
  try {
    const execution = plan.replayRuntime?.prepare(tmp);
    const solc = plan.solc ? `solc = "${plan.solc}"\n` : '';
    const config = `[profile.default]\nsrc = "src"\ntest = "test"\nout = "out"\n${execution?.foundry || solc}`;
    fs.writeFileSync(path.join(tmp, 'foundry.toml'), config);
    fs.mkdirSync(path.join(tmp, 'test'));
    const source = harnessSource(model, plan);
    fs.writeFileSync(path.join(tmp, 'test', 'Engine.t.sol'), source);
    if (!execution && process.env.GUARDEFI_KEEP) fs.copyFileSync(path.join(tmp, 'test', 'Engine.t.sol'), process.env.GUARDEFI_KEEP);
    // Branch conditions keep Halmos' 1ms default: an undecided branch is
    // explored both ways and only assertion queries decide a result.
    // Bitwuzla settles the storage-and-hash queries of balance checks that
    // Yices leaves unknown within the same time.
    // gate: 5 s per query, 30 s on retry, 60 s per probe or equivalence run.
    // audit: 30 s, 120 s on retry, 10 minutes, and an hour for any other run.
    const query = plan.slow ? (plan.audit ? '120s' : '30s') : (plan.audit ? '30s' : '5s');
    const timeout = plan.probe || plan.quick ? (plan.audit ? 600000 : 60000) : plan.audit ? 3600000 : undefined;
    const args = [...(execution?.solverArgs || ['--solver', halmosSolver()]),
      '--solver-timeout-assertion', query, '--solver-threads', '1', '--loop', '2'];
    let receipt = null;
    const result = await runHalmos(tmp, 'Engine', args, {
      ...(execution ? { cwd: tmp, env: execution.env, executable: execution.halmos, includeRaw: true } : {}),
      ...(timeout ? { timeout } : {}),
      ...(plan.stop ? { signal: plan.stop.signal } : {}),
      receipt: (value) => { receipt = value; },
    });
    plan.record?.({
      harnessSha256: createHash('sha256').update(source).digest('hex'),
      configSha256: createHash('sha256').update(config).digest('hex'),
      ...(execution ? { compiled: execution.compiled() } : {}),
      solc: plan.solc,
      args,
      timeoutMs: timeout || 600000,
      checks: plan.checks.map(({ name }) => ({ name, result: statusOf(result[`check_${name}`]) })),
      receipt,
    });
    return result;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

/**
 * Run checks; returns check name -> Halmos result (null when none came back).
 * A check whose queries ran out of time runs once more with a longer limit
 * per query, unless its probe batch already ended.
 */
async function execute(model, plan, checks) {
  const out = await executeOnce(model, plan, checks);
  if (plan.slow || plan.stop?.signal.aborted) return out;
  const slow = checks.filter((c) => statusOf(out[c.name]) === 'timeout');
  return slow.length ? { ...out, ...(await executeOnce(model, { ...plan, slow: true }, slow)) } : out;
}

async function executeOnce(model, plan, checks) {
  const out = {};
  const tasks = [];
  // Calls into the bare implementation explore every call shape: alone.
  const heavy = checks.filter((c) => c.kind === 'lock');
  const light = checks.filter((c) => c.kind !== 'lock');
  const chunks = [...heavy.map((c) => [c])];
  const size = plan.quick ? 2 : CHUNK; // a capped run loses every result it holds
  for (let i = 0; i < light.length; i += size) chunks.push(light.slice(i, i + size));
  for (const chunk of chunks) {
    tasks.push(halmosRun(model, { ...plan, checks: chunk }).then((r) => {
      for (const c of chunk) out[c.name] = r[`check_${c.name}`] ?? null;
    }));
  }
  await Promise.all(tasks);
  return out;
}

/** The call a counterexample makes, in words. */
function witness(model, r, fixedShape) {
  const cex = r?.counterexample || {};
  const get = (name) => Object.entries(cex).find(([k]) => k === name)?.[1];
  const shape = model.shapes[fixedShape ?? Number(get('which') ?? -1)];
  const out = {};
  if (shape) out.call = shape.sig;
  if (get('caller')) out.caller = get('caller');
  for (const [k, v] of Object.entries(cex)) {
    const m = k.match(/^a\[(\d+)\]$/);
    if (m && shape && Number(m[1]) < shape.words.filter((w) => w === 'sym').length) out[`arg${m[1]}`] = v;
  }
  return { shape: shape ? model.shapes.indexOf(shape) : -1, text: out };
}

const isInitName = (sig) => /^_?(re)?init/i.test(sig || '');

/**
 * Verify one upgrade. `init` is the calldata the upgrade transaction runs on
 * the new code (hex, may be empty). `policy` is a parsed policy file or null.
 * Returns scoped property results, proof integrity and the release verdict.
 */
/** What a report rests on, by property, so a SHIP shows its bounds up front. */
function withAssurance(report, mode) {
  const by = (statuses) => report.properties.filter((p) => p.mandatory && statuses.includes(p.status)).map((p) => p.name);
  return {
    ...report,
    mode,
    assurance: {
      proven: by(['proven']),
      bounded: by(['bounded']),
      accepted: by(['accepted']),
      violated: by(['violated']),
      unresolved: by(['unresolved']),
      unverified: by(['timeout', 'error', 'unsupported']),
      bounds: report.notes?.bounded || [],
    },
  };
}

/**
 * Verify one upgrade. `mode` is 'gate' (stop at the first confirmed rejection,
 * short budgets) or 'audit' (run every check and probe, long budgets). Both
 * apply the same verdict rule.
 */
async function verifyUpgrade(options) {
  const mode = options.mode || 'gate';
  if (!['gate', 'audit'].includes(mode)) throw new Error(`unknown verification mode: ${mode}`);
  let report;
  try {
    report = await verifyIn({ ...options, audit: mode === 'audit' });
  } catch (error) {
    report = {
      engine: ENGINE_ID, properties: [], findings: [], accepted: [], unusedExceptions: [],
      coverage: {}, notes: { unsupported: [error.message], bounded: [], liveStateRecognized: false },
    };
  }
  const { observations, ...results } = report;
  // Deployment evidence at a pinned block can discharge the proxy assumption only.
  if (options.deployment) {
    // Loaded only here. A replay passes `deploymentRead`, which answers from the archived chain reads.
    const { dischargeDeployment } = require('./deployment');
    results.deployment = await dischargeDeployment(options.deployment, { artifact: options.artifact, baseArtifact: options.baseArtifact, read: options.deploymentRead })
      .catch((error) => ({ status: 'unresolved', basis: error.message, evidence: {}, problems: [error.message] }));
  }
  const observed = results.deployment?.status === 'supported'
    ? { ...observations, proxy: { status: 'supported', basis: results.deployment.basis } } : observations;
  // With the proxy bound to the reviewed code, pinned callees can discharge callbacks.
  if (results.deployment?.status === 'supported' && observed?.callbacks && observed.callbacks.status !== 'supported') {
    const { bindCallees } = require('./callee-binding');
    results.callees = await bindCallees(options.deployment, { dir: options.dir, artifact: options.artifact, baseArtifact: options.baseArtifact, init: options.init, read: options.deploymentRead })
      .catch((error) => ({ status: 'unresolved', basis: error.message, evidence: {} }));
    if (results.callees.status === 'supported') {
      const before = observed.callbacks.basis;
      observed.callbacks = { status: 'supported', basis: results.callees.basis };
      const reentrancy = results.properties.find((p) => p.name === 'reentrancy');
      if (reentrancy?.status === 'unsupported') Object.assign(reentrancy, { status: 'proven', unverified: 0 });
      if (results.notes?.unsupported) results.notes.unsupported = results.notes.unsupported.filter((note) => note !== before);
    }
  }
  results.properties = completePropertyInventory(results.properties);
  const integrity = assessIntegrity(results.properties, observed);
  const findings = results.findings.map((finding) => ({
    ...finding,
    evidence: ['layout', 'opcode', 'upgrade-path'].includes(finding.rule) ? 'artifact-policy-violation' : 'modeled-counterexample',
  }));
  // A deployment defect observed on chain at the pinned block is a confirmed violation, not an open assumption.
  for (const v of results.deployment?.status === 'violated' ? results.deployment.violations : []) {
    findings.push({ rule: 'deployment', category: 'deployment', check: v.check, detail: v.detail, evidence: 'observed-deployment-violation',
      block: results.deployment.evidence?.block ?? null, blockHash: results.deployment.evidence?.blockHash ?? null });
  }
  const confirmed = findings.some((finding) => ['artifact-policy-violation', 'observed-deployment-violation'].includes(finding.evidence));
  const scoped = { ...results, findings, integrity, mode };
  const certificate = integrity.status === 'complete' && !findings.length ? issueProofCertificate(scoped) : null;
  const verdict = confirmed ? 'NO_SHIP' : certificate ? 'SHIP' : 'UNVERIFIED';
  return withAssurance({ ...scoped, verdict, certificate }, mode);
}

async function verifyIn({ dir, artifact, baseArtifact, init = '', policy = null, audit = false, replayRuntime = null }) {
  if (!baseArtifact.storageLayout?.storage || !artifact.storageLayout?.storage) throw new Error('build artifacts carry no storage layout');
  const migration = [];
  const namespaced = artifact.deployedBytecode?.object?.toLowerCase().includes('f0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a');
  const layoutProblems = compareLayouts(baseArtifact.storageLayout, artifact.storageLayout, namespaced ? migration : null);
  const execution = resolveBytecode(dir, [baseArtifact, artifact]);
  const opcodes = (side) => new Set([
    ...dangerousOpcodes(execution.implementations[side]?.runtime.hex || ''),
    ...[...execution.graphs[side]].flatMap((index) => [...dangerousOpcodes(execution.libraries[index].runtime.hex)]),
  ]);
  const oldOpcodes = opcodes(0);
  const newOpcodes = opcodes(1);
  // A new DELEGATECALL is accepted only where bytecode provenance shows every
  // one, in the implementation and its libraries, calls a linked library.
  // A library that cannot itself invoke foreign code is a quiet DELEGATECALL target.
  const libraries = execution.libraries.map((unit) => analyze(unit.runtime.hex, unit.runtime.links, { features: true }));
  const quietLibraries = quietLibraryIndices(libraries);
  const analysis = [0, 1].map((side) => [
    ...(execution.implementations[side] ? [analyze(execution.implementations[side].runtime.hex, execution.implementations[side].runtime.links, { features: true, quietLibraries })] : []),
    ...[...(execution.graphs[side] || [])].map((index) => libraries[index]),
  ]);
  const libraryCalls = Boolean(execution.graphs[1]?.size) && analysis[1].every((a) => a.complete && a.delegatecalls.every((d) => d.library));
  const semantics = inspectSemantics(analysis);
  const addedOpcodes = execution.errors.length ? [] : [...newOpcodes].filter((opcode) => !oldOpcodes.has(opcode) && !(opcode === 'DELEGATECALL' && libraryCalls));
  // Who can write the implementation slot, from bytecode. A UUPS baseline
  // whose candidate can provably never write it again, or whose candidate's
  // proxiableUUID() never returns the slot, is a confirmed static violation.
  const authority = [0, 1].map((side) => (execution.implementations[side]
    ? upgradeAuthority(execution.implementations[side].runtime.hex, { immutables: immutablesOf(side ? artifact : baseArtifact) })
    : { status: 'unresolved', reason: 'unresolved bytecode', proxiable: 'unknown' }));
  const upgradeProblems = authority[0].status !== 'guarded' ? [] : [
    authority[1].status === 'none' && 'no reachable instruction in the new implementation writes the ERC-1967 implementation slot; the proxy could never be upgraded again',
    // Only an ERC-1822 baseline (its own proxiableUUID() answers the slot) makes a wrong answer a violation;
    // a baseline without the check upgrades to the candidate regardless.
    authority[0].proxiable === 'ok' && authority[1].proxiable === 'wrong' && "the new implementation's proxiableUUID() never returns the ERC-1967 implementation slot; a UUPS upgrade to it reverts",
  ].filter(Boolean);
  const upgradeAuthorityNote = { old: authority[0], new: authority[1] };
  // An audit still checks behaviour after a new opcode, but not across a
  // broken layout or unresolved bytecode.
  if (migration.length || layoutProblems.length || execution.errors.length || upgradeProblems.length || (addedOpcodes.length && !audit)) {
    const findings = [
      ...layoutProblems.map((detail) => ({ rule: 'layout', category: 'layout', detail, witness: {} })),
      ...upgradeProblems.map((detail) => ({ rule: 'upgrade-path', category: 'upgrade', detail, witness: {} })),
      ...addedOpcodes.map((opcode) => ({ rule: 'opcode', category: 'opcodes', detail: `new ${opcode} opcode`, witness: {} })),
    ];
    return {
      engine: ENGINE_ID,
      observations: semantics.assumptions,
      externalEffects: semantics.externalEffects,
      properties: [
        { name: 'layout', mandatory: true, status: layoutProblems.length ? 'violated' : migration.length ? 'unsupported' : 'proven', checks: 1, unverified: Number(!!migration.length), bounded: 0, findings: layoutProblems.length, accepted: 0 },
        { name: 'opcodes', mandatory: true, status: execution.errors.length ? 'unsupported' : addedOpcodes.length ? 'violated' : 'proven', checks: 1, unverified: Number(Boolean(execution.errors.length)), bounded: 0, findings: addedOpcodes.length, accepted: 0 },
        ...['guards', 'mutations', 'values', 'capabilities', 'upgrade', 'init'].map((name) => (name === 'upgrade' && upgradeProblems.length
          ? { name, mandatory: true, status: 'violated', checks: 1, unverified: 0, bounded: 0, findings: upgradeProblems.length, accepted: 0 }
          : { name, mandatory: true, status: 'unsupported', checks: 0, unverified: 1, bounded: 0, findings: 0, accepted: 0 })),
      ],
      findings,
      accepted: [],
      unusedExceptions: policy?.exceptions || [],
      coverage: { checks: 2, proven: Number(!layoutProblems.length && !migration.length) + Number(!addedOpcodes.length && !execution.errors.length), bounded: 0, answered: 0, timeout: 0, error: 0, seconds: 0, callShapes: 0, trackedWords: 0, callerKinds: 0, targets: 0 },
      notes: { bounded: [], unsupported: migration.length ? [...migration, ...execution.errors] : execution.errors.length ? execution.errors : ['behavioral checks skipped after a confirmed static violation'], liveStateRecognized: false, upgradeAuthority: upgradeAuthorityNote },
    };
  }
  const model = await buildModel({ dir, artifact, baseArtifact, execution, includeViews: semantics.context.length > 0,
    ...(replayRuntime ? { castTool: replayRuntime.cast } : {}) });
  const { assumptions: observations, context, externalEffects } = inspectSemantics(analysis, { vault: model.vault });
  const { shapes, targets, classes, observables } = model;
  const solc = '0.8.28';
  if (!/^(?:0x)?(?:[0-9a-f]{2})*$/i.test(init)) throw new Error('Invalid initializer calldata.');
  const batches = [];
  const base = { init: init.replace(/^0x/, ''), runtime: execution.implementations.map((a) => a.runtime.hex), solc, audit, context, replayRuntime,
    record: (batch) => batches.push(batch) };
  let probeFindings = [];
  if (!policy?.exceptions?.length) {
    const rejection = await screenUpgrade({ model, artifact, execute: (checks, opts) => execute(model, { ...base, ...opts }, checks), statusOf, witness, exhaustive: audit });
    if (rejection && !audit) return { engine: ENGINE_ID, observations, externalEffects, batches, ...rejection };
    // An audit keeps what the probes found and runs every check as well.
    if (rejection) probeFindings = rejection.findings.map((f) => ({ ...f, source: 'probe' }));
  }
  const idx = (pred) => shapes.map((s, i) => (pred(s) ? i : -1)).filter((i) => i >= 0);
  const OLDS = idx((s) => s.inOld && !s.contextOnly);
  const NEWALL = idx((s) => s.inNew && !s.contextOnly);
  const NEWONLY = idx((s) => s.inNew && !s.inOld && !s.contextOnly);
  const sameCall = (i) => shapes.map((s, j) => (s.sig === shapes[i].sig ? j : -1)).filter((j) => j >= 0);
  const storageTargets = targets.map((t, i) => (t.kind !== 'observable' ? i : -1)).filter((i) => i >= 0);
  const mutationTargets = storageTargets.filter((t) => targets[t].proxy !== 'implementation');
  const implTarget = targets.findIndex((t) => t.proxy === 'implementation');

  const results = {}; // check name -> halmos result
  const defs = {}; // check name -> check definition
  const runChecks = async (checks, opts = {}) => {
    if (checks.length === 0) return;
    for (const c of checks) defs[c.name] = c;
    Object.assign(results, await execute(model, { ...base, ...opts }, checks));
  };

  // ---- stage 1: everything that needs no earlier answer. A call that
  // provably behaves the same in both worlds needs no guard or mutation check;
  // the others get them once that is known.
  const stage1 = [];
  if (context.length) stage1.push({ name: 'context_compare', kind: 'contextCompare', shapes: idx((s) => s.inOld) });
  const equiv = OLDS.map((i) => ({ name: `e_${i}`, kind: 'equiv', shape: i }));
  observables.forEach((o, i) => stage1.push({ name: `v_${i}`, kind: 'value', observable: i, shapes: OLDS, skip: [] }));
  for (const t of storageTargets.filter((t) => targets[t].kind === 'slot')) stage1.push({ name: `u_${t}`, kind: 'reach', side: 'new', target: t, klass: 0, shapes: NEWALL, skip: [] });
  stage1.push({ name: 'lock_old', kind: 'lock', side: 'old' }, { name: 'lock_new', kind: 'lock', side: 'new' });
  stage1.push({ name: 'path_any', kind: 'reach', side: 'old', target: implTarget, klass: null, shapes: OLDS, skip: [] });
  if (base.init) stage1.push({ name: 'init_runs', kind: 'initRuns' });
  if (NEWONLY.length) targets.forEach((t, i) => stage1.push({ name: `n_${i}`, kind: 'reach', side: 'new', target: i, klass: null, shapes: NEWONLY, skip: [] }));
  const differs = async () => {
    // Equivalence only saves work: a capped run falls back to detailed checks.
    await runChecks(equiv, { quick: true });
    const rest = OLDS.filter((i) => statusOf(results[`e_${i}`]) !== 'proven');
    if (!rest.length) return;
    await runChecks([
      ...rest.map((i) => ({ name: `g_${i}`, kind: 'guard', shape: i, klass: null })),
      ...mutationTargets.map((t) => ({ name: `m_${t}`, kind: 'mutation', target: t, shapes: rest, skip: [] })),
    ]);
  };
  await Promise.all([differs(), runChecks(stage1)]);

  // ---- stage 2: break findings down by kind of caller
  const stage2 = [];
  const loosened = OLDS.filter((i) => statusOf(results[`g_${i}`]) === 'violated');
  const knownUpgradeFailure = loosened.some((i) => UPGRADE_SELECTORS.has(shapes[i].selector)) ||
    storageTargets.some((t) => targets[t].kind === 'slot' && statusOf(results[`u_${t}`]) === 'violated');
  if (statusOf(results.path_any) !== 'violated' && !knownUpgradeFailure) {
    await runChecks([{ name: 'path_new_any', kind: 'reach', side: 'new', target: implTarget, klass: null, shapes: NEWALL, skip: [] }]);
  }
  for (const i of loosened) {
    classes.forEach((_, k) => stage2.push({ name: `gc_${i}_${k}`, kind: 'guard', shape: i, klass: k }));
    stage2.push({ name: `gr_${i}`, kind: 'guard', shape: i, klass: null, notIn: classes.map((_, k) => k) });
  }
  const writable = NEWONLY.length ? targets.map((_, i) => i).filter((i) => statusOf(results[`n_${i}`]) === 'violated') : [];
  // New code first: only a kind of caller that can change a target through a
  // new function needs the old code compared.
  for (const t of writable) classes.forEach((_, k) => stage2.push({ name: `cn_${k}_${t}`, kind: 'reach', side: 'new', target: t, klass: k, shapes: NEWONLY, skip: [] }));
  const canUpgrade = !knownUpgradeFailure && (statusOf(results.path_any) === 'violated' || statusOf(results.path_new_any) === 'violated');
  if (canUpgrade) {
    classes.forEach((_, k) => {
      stage2.push({ name: `po_${k}`, kind: 'reach', side: 'old', target: implTarget, klass: k, shapes: OLDS, skip: [] });
      stage2.push({ name: `pn_${k}`, kind: 'reach', side: 'new', target: implTarget, klass: k, shapes: NEWALL, skip: [] });
    });
  }
  await runChecks(stage2);
  const can = (name) => statusOf(results[name]) === 'violated';
  const cannot = (name) => ['proven', 'bounded'].includes(statusOf(results[name]));
  await runChecks(writable.flatMap((t) => classes.map((_, k) => k).filter((k) => can(`cn_${k}_${t}`))
    .map((k) => ({ name: `co_${k}_${t}`, kind: 'reach', side: 'old', target: t, klass: k, shapes: OLDS, skip: [] }))));

  // ---- the same state on both sides. "Can this kind of caller change it"
  // was asked of old and new over all states. Where both sides can, look for
  // one state where only one can: the other side's counterexample state, then
  // the default state. Pairs left open are compared over all states only.
  const stateOf = (r) => {
    const cex = r?.counterexample || {};
    const out = { s: {} };
    for (const [k, v] of Object.entries(cex)) {
      const m = k.match(/^s\[(\d+)\]$/);
      if (m) out.s[m[1]] = v;
      else if (['caller', 'admin', 'tid', 'eth'].includes(k)) out[k] = v;
    }
    return out;
  };
  const refine = [];
  const capPairs = writable.flatMap((t) => classes.map((_, k) => ({ k, t })).filter(({ k }) => can(`cn_${k}_${t}`) && can(`co_${k}_${t}`)));
  for (const { k, t } of capPairs) {
    refine.push(
      { name: `cw_${k}_${t}`, kind: 'reach', side: 'old', target: t, klass: k, shapes: OLDS, skip: [], fix: stateOf(results[`cn_${k}_${t}`]) },
      { name: `czn_${k}_${t}`, kind: 'reach', side: 'new', target: t, klass: k, shapes: NEWONLY, skip: [], zero: k },
      { name: `czo_${k}_${t}`, kind: 'reach', side: 'old', target: t, klass: k, shapes: OLDS, skip: [], zero: k },
    );
  }
  const upPairs = canUpgrade ? classes.map((_, k) => k).filter((k) => can(`po_${k}`) && can(`pn_${k}`)) : [];
  // Both sides let one kind of caller upgrade and no state separates them.
  // Bytecode settles it when, in old and new, every path that writes the
  // implementation slot checks only that the caller is the address in the
  // same storage field: then who can upgrade is the same in every state. The
  // new implementation must also answer proxiableUUID() with the slot.
  const authorityResolves = authority.every((a) => a.status === 'guarded') && authority[0].owner === authority[1].owner &&
    authority[1].proxiable === 'ok';
  upgradeAuthorityNote.resolved = upPairs.length > 0 && authorityResolves;
  for (const k of upPairs) {
    refine.push(
      { name: `pgw_${k}`, kind: 'reach', side: 'old', target: implTarget, klass: k, shapes: OLDS, skip: [], fix: stateOf(results[`pn_${k}`]) },
      { name: `plw_${k}`, kind: 'reach', side: 'new', target: implTarget, klass: k, shapes: NEWALL, skip: [], fix: stateOf(results[`po_${k}`]) },
      { name: `pzn_${k}`, kind: 'reach', side: 'new', target: implTarget, klass: k, shapes: NEWALL, skip: [], zero: k },
      { name: `pzo_${k}`, kind: 'reach', side: 'old', target: implTarget, klass: k, shapes: OLDS, skip: [], zero: k },
    );
  }
  await runChecks(refine);
  const capRefined = (k, t) => cannot(`cw_${k}_${t}`) ? `cn_${k}_${t}` : can(`czn_${k}_${t}`) && cannot(`czo_${k}_${t}`) ? `czn_${k}_${t}` : null;
  const gained = (k) => cannot(`pgw_${k}`) ? `pn_${k}` : can(`pzn_${k}`) && cannot(`pzo_${k}`) ? `pzn_${k}` : null;
  const lost = (k) => cannot(`plw_${k}`) ? `po_${k}` : can(`pzo_${k}`) && cannot(`pzn_${k}`) ? `pzo_${k}` : null;
  // Pairs neither refinement settles: both sides can act, and no state was
  // found where only one can. Nothing proves the new code grants no more.
  const unresolved = [
    ...capPairs.filter(({ k, t }) => !capRefined(k, t)).map(({ k, t }) => ({ property: 'capabilities', detail: `${classes[k].label} can change ${targets[t].label} through new and through old functions; no state found where only one side can, and none proven where the new side grants more` })),
    ...upPairs.filter((k) => !gained(k) && !lost(k) && !authorityResolves).map((k) => ({ property: 'upgrade', detail: `${classes[k].label} can upgrade through old and through new code; no state found where only one side can, and none proven where the new side grants more` })),
  ];

  // ---- findings, policy, and re-checks with accepted calls taken out
  const exceptions = (policy?.exceptions || []).map((e) => ({ ...e, used: false }));
  const accepted = [];
  let findings = [];
  const collect = () => {
    const out = [];
    const violated = (name) => statusOf(results[name]) === 'violated';
    for (const i of loosened) {
      const sig = shapes[i].sig;
      const category = UPGRADE_SELECTORS.has(shapes[i].selector) ? 'upgrade' : isInitName(sig) ? 'init' : 'access';
      classes.forEach((c, k) => {
        if (violated(`gc_${i}_${k}`)) out.push({ rule: 'guard', category, function: sig, class: c.label, check: `gc_${i}_${k}`, detail: `${sig} now accepts a call from ${c.label} that the old code rejects`, witness: witness(model, results[`gc_${i}_${k}`], i).text });
      });
      if (violated(`gr_${i}`)) out.push({ rule: 'guard', category, function: sig, class: 'a caller with several privileges', check: `gr_${i}`, fixed: true, detail: `${sig} now accepts a call the old code rejects`, witness: witness(model, results[`gr_${i}`], i).text });
    }
    for (const t of mutationTargets) {
      if (!violated(`m_${t}`)) continue;
      const w = witness(model, results[`m_${t}`]);
      const category = targets[t].kind === 'slot' ? 'upgrade' : isInitName(w.text.call) ? 'init' : 'access';
      out.push({ rule: 'mutation', category, function: w.text.call, target: targets[t].label, check: `m_${t}`, shape: w.shape, detail: `${w.text.call} now changes ${targets[t].label}, which the same call did not change before`, witness: w.text });
    }
    observables.forEach((o, i) => {
      if (!violated(`v_${i}`)) return;
      const w = witness(model, results[`v_${i}`]);
      out.push({ rule: 'value', category: 'asset', function: w.text.call, target: o.label, check: `v_${i}`, shape: w.shape, detail: `the same ${w.text.call} call leaves ${o.label} different from before`, witness: w.text });
    });
    for (const t of writable) {
      classes.forEach((c, k) => {
        if (!violated(`cn_${k}_${t}`)) return;
        const check = cannot(`co_${k}_${t}`) ? `cn_${k}_${t}` : violated(`co_${k}_${t}`) ? capRefined(k, t) : null;
        if (!check) return;
        const w = witness(model, results[check]);
        const category = targets[t].kind === 'slot' ? 'upgrade' : targets[t].kind === 'observable' ? 'asset' : isInitName(w.text.call) ? 'init' : 'access';
        out.push({ rule: 'capability', category, function: w.text.call, target: targets[t].label, class: c.label, check, shape: w.shape, detail: `${c.label} can now change ${targets[t].label} through ${w.text.call}, and could not change it before`, witness: w.text });
      });
    }
    for (const t of storageTargets.filter((t) => targets[t].kind === 'slot')) {
      if (violated(`u_${t}`)) {
        const w = witness(model, results[`u_${t}`]);
        out.push({ rule: 'upgrade', category: 'upgrade', function: w.text.call, target: targets[t].label, class: 'anyone', check: `u_${t}`, fixed: true, detail: `anyone can change the ${targets[t].label} through ${w.text.call}`, witness: w.text });
      }
    }
    if (canUpgrade) {
      classes.forEach((c, k) => {
        const both = violated(`po_${k}`) && violated(`pn_${k}`);
        const lostBy = both ? lost(k) : violated(`po_${k}`) && cannot(`pn_${k}`) ? `po_${k}` : null;
        const gainedBy = both ? gained(k) : violated(`pn_${k}`) && cannot(`po_${k}`) ? `pn_${k}` : null;
        if (lostBy) {
          out.push({ rule: 'upgrade-lost', category: 'upgrade', class: c.label, check: `pn_${k}`, detail: `${c.label} could upgrade and no longer can`, witness: witness(model, results[lostBy]).text });
        }
        if (gainedBy) {
          out.push({ rule: 'upgrade-gained', category: 'upgrade', class: c.label, check: `pn_${k}`, fixed: true, detail: `${c.label} can now upgrade and could not before`, witness: witness(model, results[gainedBy]).text });
        }
      });
    }
    // The bare implementation: only a regression counts.
    if (['proven', 'bounded'].includes(statusOf(results.lock_old)) && statusOf(results.lock_new) === 'violated') {
      const w = witness(model, results.lock_new);
      out.push({ rule: 'implementation-open', category: 'init', function: w.text.call, check: 'lock_new', fixed: true, detail: `the new implementation contract can be changed by calling it directly (${w.text.call}); the old one could not`, witness: w.text });
    }
    if (base.init && statusOf(results.init_runs) === 'proven') {
      out.push({ rule: 'init-fails', category: 'init', check: 'init_runs', fixed: true, detail: 'the initializer call given for this upgrade never succeeds', witness: {} });
    }
    return out;
  };

  for (let round = 0; ; round++) {
    findings = collect();
    const rerun = [];
    let changed = false;
    for (const f of findings) {
      if (f.fixed) continue;
      const e = exceptions.find((x) => matchException(x, f));
      if (!e) continue;
      e.used = true;
      changed = true;
      accepted.push({ ...f, reason: e.reason });
      if (f.rule === 'guard') {
        results[f.check] = { exitcode: 0, boundedLoops: 0 };
      } else if (f.rule === 'upgrade-lost') {
        results[`po_${f.check.slice(3)}`] = { exitcode: 0, boundedLoops: 0 };
      } else {
        // Take every variant of the accepted call out and look again.
        const d = defs[f.check];
        d.skip = [...new Set([...d.skip, ...sameCall(f.shape)])];
        if (!rerun.includes(d)) rerun.push(d);
      }
    }
    if (!changed) break;
    if (round >= MAX_ROUNDS) {
      findings.push({ rule: 'policy', category: 'access', fixed: true, check: '', detail: `gave up re-checking after ${MAX_ROUNDS} rounds of accepted exceptions`, witness: {} });
      break;
    }
    await runChecks(rerun);
  }

  // ---- coverage
  const names = Object.keys(defs);
  const group = (prefixes) => names.filter((n) => prefixes.some((p) => n.startsWith(p)));
  const propertyOf = (label, checkNames, rules, mandatory = true) => {
    const mine = findings.filter((f) => rules.includes(f.rule));
    const mineAccepted = accepted.filter((f) => rules.includes(f.rule));
    // A "reach" check is a question: a counterexample there is an answer, not a failure.
    const statuses = checkNames.map((n) => {
      const s = statusOf(results[n]);
      const guard = /^g_(\d+)$/.exec(n);
      if (guard && s === 'violated' && classes.every((_, k) => results[`gc_${guard[1]}_${k}`]) && results[`gr_${guard[1]}`]) return 'proven';
      // A call not proven equivalent was checked in detail instead.
      if (n.startsWith('e_')) return 'proven';
      const reach = /^(n_|cn_|co_|u_|path_any$|path_new_any$|po_|pn_)/.test(n);
      return reach && s === 'violated' ? 'proven' : s;
    });
    let status = worst(statuses);
    if (mine.length) status = 'violated';
    else if (RANK[status] <= RANK.accepted && mineAccepted.length) status = 'accepted';
    const count = (s) => checkNames.filter((n) => !n.startsWith('e_') && statusOf(results[n]) === s).length;
    return { name: label, mandatory, status, checks: checkNames.length, unverified: count('timeout') + count('error'), bounded: count('bounded'), findings: mine.length, accepted: mineAccepted.length };
  };
  const properties = [
    { name: 'layout', mandatory: true, status: layoutProblems.length ? 'violated' : 'proven', checks: 1, unverified: 0, bounded: 0, findings: layoutProblems.length, accepted: 0 },
    { name: 'opcodes', mandatory: true, status: addedOpcodes.length ? 'violated' : 'proven', checks: 1, unverified: 0, bounded: 0, findings: addedOpcodes.length, accepted: 0 },
    propertyOf('guards', group(['g_', 'gc_', 'gr_', 'e_']), ['guard']),
    propertyOf('mutations', group(['m_', 'e_']), ['mutation']),
    propertyOf('values', group(['v_']), ['value']),
    propertyOf('capabilities', group(['n_', 'cn_', 'co_']), ['capability']),
    propertyOf('upgrade', group(['u_', 'path_any', 'path_new_any', 'po_', 'pn_']), ['upgrade', 'upgrade-lost', 'upgrade-gained']),
    propertyOf('init', group(['lock_', 'init_runs']), ['implementation-open', 'init-fails']),
  ];
  for (const prop of properties) {
    const open = unresolved.filter((u) => u.property === prop.name).length;
    if (!open || prop.findings) continue;
    prop.unverified += open;
    if (RANK[prop.status] < RANK.unresolved) prop.status = 'unresolved';
  }
  // The bare implementation is held to what the old one already guaranteed:
  // lock_old is a question, and lock_new counts only when the old one was locked.
  const initProp = properties.find((p) => p.name === 'init');
  const lockOld = statusOf(results.lock_old);
  const initParts = [];
  if (lockOld !== 'violated') initParts.push(lockOld, statusOf(results.lock_new) === 'violated' ? 'proven' : statusOf(results.lock_new));
  if ('init_runs' in defs) {
    const result = statusOf(results.init_runs);
    initParts.push(result === 'violated' ? 'proven' : result === 'proven' ? 'violated' : result);
  }
  if (initProp.findings === 0) {
    initProp.status = worst(initParts);
    initProp.unverified = initParts.filter((x) => RANK[x] === 4).length;
  }
  const implementationOpenBefore = lockOld === 'violated';
  const unsupported = [...model.notes.unsupported];
  if (unsupported.length) properties.push({ name: 'model', mandatory: true, status: 'unsupported', checks: 0, unverified: unsupported.length, bounded: 0, findings: 0, accepted: 0 });
  for (const [name, id] of [['reentrancy', 'callbacks'], ['context', 'block-context']]) {
    const verified = observations[id].status === 'supported';
    const result = name === 'context' && context.length ? results.context_compare : null;
    const status = verified ? (name === 'context' && context.length ? statusOf(result) : 'proven') : 'unsupported';
    if (statusOf(result) === 'violated') {
      findings.push({
        rule: 'context', category: 'context', fixed: true,
        detail: 'Modeled call success or return/revert data differs under shared symbolic block inputs.',
        witness: witness(model, result).text,
      });
    }
    properties.push({ name, mandatory: true, status, checks: 1, unverified: Number(RANK[status] === 4), bounded: Number(status === 'bounded'), findings: Number(status === 'violated'), accepted: 0 });
    if (!verified) unsupported.push(observations[id].basis);
  }
  if (context.length) model.notes.bounded.add(`shared symbolic block inputs per modeled call: ${context.join(', ')}`);

  findings.push(...layoutProblems.map((detail) => ({ rule: 'layout', category: 'layout', detail, witness: {} })));
  findings.push(...addedOpcodes.map((opcode) => ({ rule: 'opcode', category: 'opcodes', detail: `new ${opcode} opcode`, witness: {} })));

  const all = names.map((n) => statusOf(results[n]));
  return {
    engine: ENGINE_ID,
    observations,
    externalEffects,
    batches,
    properties,
    findings: [...findings.map(({ check, shape, fixed, ...f }) => ({ ...f, exceptable: !fixed })), ...probeFindings],
    accepted: accepted.map(({ check, shape, fixed, ...f }) => f),
    unusedExceptions: exceptions.filter((e) => !e.used).map(({ used, ...e }) => e),
    coverage: {
      checks: names.length,
      proven: all.filter((s) => s === 'proven').length,
      bounded: all.filter((s) => s === 'bounded').length,
      answered: all.filter((s) => s === 'violated').length,
      unresolved: unresolved.length,
      timeout: all.filter((s) => s === 'timeout').length,
      error: all.filter((s) => s === 'error').length,
      seconds: Math.round(names.reduce((a, n) => a + (results[n]?.seconds || 0), 0) * 10) / 10,
      callShapes: shapes.length,
      trackedWords: model.words.length,
      callerKinds: classes.length,
      targets: targets.length,
    },
    notes: { bounded: [...model.notes.bounded], unsupported, unresolved: unresolved.map((u) => u.detail), liveStateRecognized: model.live.recognized, implementationOpenBefore, upgradeAuthority: upgradeAuthorityNote },
  };
}

module.exports = { verifyUpgrade, ENGINE_ID, ERC1967 };
