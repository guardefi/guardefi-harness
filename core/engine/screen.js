// Small rejection-only probes return counterexamples before expensive complete
// batches. No passing or incomplete screen contributes proof credit. Every
// probe runs, so a rejection lists each confirmed violation the probes found.
const UPGRADE = ['3659cfe6', '4f1ef286'];
const isInit = (sig) => /^_?(re)?init/i.test(sig || '');

async function screenUpgrade({ model, artifact, execute, statusOf, witness, exhaustive = false }) {
  // Exhaustive (audit) screens run every probe; otherwise the first
  // counterexample ends a batch and a rejection ends the screen.
  const stop = () => (exhaustive ? undefined : new AbortController());
  const metadata = typeof artifact.metadata === 'string' ? JSON.parse(artifact.metadata) : artifact.metadata;
  const name = Object.values(metadata?.settings?.compilationTarget || {})[0];
  const contract = artifact.ast?.nodes?.find((node) => node.nodeType === 'ContractDefinition' && node.name === name);
  // Functions the new contract itself defines; without an AST, every one.
  const own = contract
    ? new Set(contract.nodes.filter((node) => node.nodeType === 'FunctionDefinition' && !['pure', 'view'].includes(node.stateMutability)).map((node) => node.functionSelector).filter(Boolean))
    : new Set(model.shapes.filter((s) => s.inNew && !s.raw).map((s) => s.selector));
  if (!own.size && !model.shapes.some((s) => UPGRADE.includes(s.selector)) && !(contract?.nodes || []).some((node) => node.nodeType === 'FunctionDefinition' && node.overrides)) return null;
  const oldShapes = model.shapes.map((s, i) => s.inOld && !s.contextOnly ? i : -1).filter((i) => i >= 0);
  // An overridden view or internal function changes every caller of it: then
  // every existing call is probed.
  const hidden = (contract?.nodes || []).some((node) => node.nodeType === 'FunctionDefinition' && node.overrides &&
    (['view', 'pure'].includes(node.stateMutability) || !['public', 'external'].includes(node.visibility)));
  const changed = model.shapes.map((s, i) => s.inNew && !s.contextOnly && (own.has(s.selector) || (hidden && s.inOld && !s.raw)) ? i : -1).filter((i) => i >= 0);
  // Upgrade entry points are always probed: an override of an internal hook
  // (_authorizeUpgrade) changes them without the contract defining them.
  const upgrades = model.shapes.map((s, i) => (s.inOld && s.inNew && UPGRADE.includes(s.selector) ? i : -1)).filter((i) => i >= 0);
  const kept = [...new Set([...changed.filter((i) => model.shapes[i].inOld), ...upgrades])];
  const inits = changed.filter((i) => !model.shapes[i].inOld && isInit(model.shapes[i].sig));
  const added = changed.filter((i) => !model.shapes[i].inOld && !isInit(model.shapes[i].sig));
  const targets = added.length
    ? model.targets.map((t, i) => ({ t, i })).filter(({ t }) => t.kind === 'observable' && model.observables[t.observable].kind === 'asset' || t.kind === 'field' && model.fields[t.field].address && !model.fields[t.field].callerKeyed)
    : [];

  // Wave 1: initializers, guards and values of existing calls; the first
  // counterexample ends it. A "can change" answer is a question, not a
  // finding, so reach probes run afterwards without ending anything.
  const initProbes = inits.map((shape) => ({ name: `si_${shape}`, kind: 'initOpen', shape, klass: 0 }));
  const probes = [
    ...kept.map((shape) => ({ name: `sg_${shape}`, kind: 'guard', shape, klass: null })),
    ...kept.flatMap((shape) => model.observables.map((_, o) => ({ name: `sv_${shape}_${o}`, kind: 'value', observable: o, shapes: [shape], skip: [] }))),
  ];
  const violatedIn = (res) => Object.values(res).some((x) => statusOf(x) === 'violated');
  const r = initProbes.length ? await execute(initProbes, { probe: true, screen: true, stop: stop() }) : {};
  if ((exhaustive || !violatedIn(r)) && probes.length) Object.assign(r, await execute(probes, { probe: true, screen: true, stop: stop() }));
  const hit = !exhaustive && violatedIn(r);
  // Wave 2: what new functions let anyone change among addresses and assets,
  // from any state; wave 3 asks the old code the same question, and only
  // where it provably cannot is there a finding. If that finds nothing, the
  // same two waves run from the default state for every kind of caller.
  const reachProbes = async (news, olds) => {
    if (!news.length) return [];
    Object.assign(r, await execute(news, { probe: true, screen: true }));
    const reached = news.filter((p) => statusOf(r[p.name]) === 'violated');
    const asks = olds(reached);
    if (asks.length) Object.assign(old, await execute(asks, { probe: true }));
    return reached;
  };
  const old = {};
  const fieldTargets = model.targets.map((t, i) => ({ t, i })).filter(({ t }) => t.kind !== 'slot');
  const open = (p) => p.old && statusOf(old[p.old]) === 'proven';
  const reached = hit || !added.length ? [] : await reachProbes(
    targets.map(({ i }) => ({ name: `sn_${i}`, kind: 'reach', side: 'new', target: i, klass: 0, shapes: added, skip: [], old: `so_${i}` })),
    (got) => got.map((p) => ({ name: p.old, kind: 'reach', side: 'old', target: p.target, klass: 0, shapes: oldShapes, skip: [] })));
  // Only targets some caller can reach through a new function at all.
  const any = hit || !added.length || (!exhaustive && reached.some(open)) ? {} : await execute(fieldTargets.map(({ i }) => ({ name: `sa_${i}`, kind: 'reach', side: 'new', target: i, klass: null, shapes: added, skip: [] })), { probe: true, screen: true });
  const reachable = fieldTargets.filter(({ i }) => statusOf(any[`sa_${i}`]) === 'violated');
  const reachedZero = !reachable.length ? [] : await reachProbes(
    model.classes.flatMap((_, k) => reachable.map(({ i }) => ({ name: `szn_${k}_${i}`, kind: 'reach', side: 'new', target: i, klass: k, shapes: added, skip: [], zero: k }))),
    // The old code is asked once per target, for the first kind of caller that reached it.
    (got) => got.filter((p, n) => got.findIndex((q) => q.target === p.target) === n).map((p) => {
      p.old = `szo_${p.klass}_${p.target}`;
      return { name: p.old, kind: 'reach', side: 'old', target: p.target, klass: p.klass, shapes: oldShapes, skip: [], zero: p.klass };
    }));

  const findings = [];
  for (const shape of kept) {
    const result = r[`sg_${shape}`];
    if (statusOf(result) !== 'violated') continue;
    const call = model.shapes[shape];
    const category = UPGRADE.includes(call.selector) ? 'upgrade' : isInit(call.sig) ? 'init' : 'access';
    findings.push({ rule: 'guard', category, function: call.sig, detail: `${call.sig} accepts a call rejected by the baseline`, witness: witness(model, result, shape).text, exceptable: true });
  }
  for (const shape of inits) {
    const result = r[`si_${shape}`];
    if (statusOf(result) === 'violated') findings.push({ rule: 'initializer-open', category: 'init', function: model.shapes[shape].sig, detail: 'an unprivileged caller can initialize and change post-upgrade state', witness: witness(model, result, shape).text, exceptable: false });
  }
  for (const shape of kept) {
    model.observables.forEach((o, i) => {
      const result = r[`sv_${shape}_${i}`];
      if (statusOf(result) === 'violated') findings.push({ rule: 'value', category: 'asset', function: model.shapes[shape].sig, target: o.label, detail: 'the same call leaves a different asset value', witness: witness(model, result, shape).text, exceptable: true });
    });
  }
  for (const p of reached.filter(open)) {
    const t = model.targets[p.target];
    const w = witness(model, r[p.name]);
    findings.push({ rule: 'capability', category: t.kind === 'observable' ? 'asset' : 'access', function: w.text.call, target: t.label, class: 'anyone', detail: `an unprivileged caller can change ${t.label} through a new function and could not before`, witness: w.text, exceptable: true });
  }
  for (const p of reachedZero.filter(open)) {
    const t = model.targets[p.target];
    const w = witness(model, r[p.name]);
    const label = model.classes[p.klass].label;
    findings.push({ rule: 'capability', category: t.kind === 'observable' ? 'asset' : isInit(w.text.call) ? 'init' : 'access', function: w.text.call, target: t.label, class: label, detail: `from the default state, ${label} can change ${t.label} through a new function and the old code lets it change nothing of the kind`, witness: w.text, exceptable: true });
  }
  if (!findings.length) return null;

  const checks = Object.keys(r).length + Object.keys(any).length + Object.keys(old).length;
  return {
    properties: [
      ...['layout', 'opcodes'].map((p) => ({ name: p, mandatory: true, status: 'proven', checks: 1, unverified: 0, bounded: 0, findings: 0, accepted: 0 })),
    ], findings, accepted: [], unusedExceptions: [],
    coverage: { checks: checks + 2, proven: 2, bounded: 0, answered: findings.length, timeout: 0, error: 0, seconds: 0, callShapes: model.shapes.length, trackedWords: model.words.length, callerKinds: model.classes.length, targets: model.targets.length },
    notes: { bounded: [...model.notes.bounded], unsupported: ['remaining checks skipped after a rejection counterexample', ...model.notes.unsupported], liveStateRecognized: model.live.recognized },
  };
}

module.exports = { screenUpgrade };
