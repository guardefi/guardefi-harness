import { normalizeGraph } from './diff.mjs';
import { assertEvidenceBinding, canonicalizeJson, sha256Hex, verifyLineageChain } from './lineage.mjs';

/**
 * Determine honest Release Gate status from graph, evidence, challenger, and lineage.
 */
export function determineReleaseGate(norm, evidenceReport, challengerReport, lineageAudit) {
  const reasons = [];

  if (norm.unresolvedHazards.length > 0) {
    reasons.push(`${norm.unresolvedHazards.length} unresolved hazard(s)`);
  }

  const resolvedList = Object.values(norm.decisionsResolved);
  const unapprovedDecisions = resolvedList.filter((d) => !d.ownerApproved);
  if (resolvedList.length === 0) {
    reasons.push('no resolved normative decisions');
  } else if (unapprovedDecisions.length > 0) {
    reasons.push(
      `fixture/unapproved decision(s): ${unapprovedDecisions.map((d) => d.id).join(', ')}`
    );
  }

  if (!lineageAudit.valid) {
    reasons.push('lineage hash-chain verification failed');
  }

  const explicitGateStatus =
    evidenceReport?.releaseGate?.status ?? evidenceReport?.releaseStatus ?? null;
  if (explicitGateStatus && explicitGateStatus !== 'SHIP') {
    reasons.push(`evidence release status is ${explicitGateStatus}`);
  } else if (!evidenceReport) {
    reasons.push('no world simulation evidence supplied');
  } else if (evidenceReport.passedAll === false || evidenceReport.observationalEquivalencePassed === false) {
    reasons.push('simulation or observational equivalence failed');
  }

  if (challengerReport && challengerReport.passed === false) {
    reasons.push('challenger loophole audit failed');
  }

  const authorized =
    explicitGateStatus === 'SHIP' &&
    reasons.length === 0 &&
    norm.unresolvedHazards.length === 0 &&
    unapprovedDecisions.length === 0 &&
    lineageAudit.valid;

  return {
    badge: authorized ? 'SHIP' : 'DEVELOPMENT ONLY / NO_SHIP',
    authorized,
    reasons,
  };
}

function normalizePerRealization(evidenceReport, norm) {
  const rows = [];
  const perReal = evidenceReport?.perRealization;
  if (perReal && typeof perReal === 'object' && !Array.isArray(perReal)) {
    for (const name of Object.keys(perReal).sort()) {
      const r = perReal[name] ?? {};
      rows.push({
        name,
        passed: r.passed ?? r.passedSeeds ?? r.passedCount ?? (r.pass === true ? 1 : 0),
        total: r.total ?? r.totalSeeds ?? evidenceReport?.totalSeeds ?? null,
        failed: r.failed ?? r.failedSeeds ?? r.failedCount ?? 0,
        elapsedMs: r.elapsedMs ?? null,
        kind: r.kind ?? r.language ?? null,
      });
    }
  } else if (Array.isArray(evidenceReport?.realizations)) {
    for (const item of evidenceReport.realizations) {
      if (typeof item === 'string') {
        rows.push({ name: item, passed: null, total: null, failed: null, elapsedMs: null, kind: null });
      } else if (item && typeof item === 'object') {
        rows.push({
          name: String(item.name ?? item.id ?? 'unknown'),
          passed: item.passed ?? item.passedCount ?? null,
          total: item.total ?? item.totalSeeds ?? evidenceReport?.totalSeeds ?? null,
          failed: item.failed ?? item.failedCount ?? null,
          elapsedMs: item.elapsedMs ?? null,
          kind: item.kind ?? item.language ?? null,
        });
      }
    }
  } else if (norm.realizations.length > 0) {
    for (const item of norm.realizations) {
      const name = typeof item === 'string' ? item : String(item?.name ?? item?.id ?? 'unknown');
      rows.push({ name, passed: null, total: null, failed: null, elapsedMs: null, kind: item?.kind ?? null });
    }
  }
  return rows;
}

function normalizeDefectiveMatrix(evidenceReport) {
  const raw =
    evidenceReport?.mutants ??
    evidenceReport?.defectiveCandidates ??
    evidenceReport?.defectiveResults ??
    evidenceReport?.negativeControls ??
    null;

  if (!raw) {
    const dr = evidenceReport?.defectiveRejections;
    if (dr && typeof dr === 'object' && typeof dr.total === 'number' && typeof dr.rejected === 'number') {
      return [
        {
          name: `aggregate (${dr.rejected}/${dr.total})`,
          rejected: dr.rejected === dr.total,
          seed: null,
          violations: [],
          summaryOnly: true,
          total: dr.total,
          rejectedCount: dr.rejected,
        },
      ];
    }
    return [];
  }
  const list = [];
  if (Array.isArray(raw)) {
    for (const item of raw) {
      if (!item || typeof item !== 'object') continue;
      const name = String(item.name ?? item.id ?? 'unknown');
      const rejected = item.rejected !== undefined ? Boolean(item.rejected) : item.pass === false;
      list.push({
        name,
        rejected,
        seed: item.seed ?? item.failedSeed ?? null,
        violations: Array.isArray(item.violations) ? item.violations : [],
      });
    }
  } else if (typeof raw === 'object') {
    for (const name of Object.keys(raw).sort()) {
      const item = raw[name] ?? {};
      const rejected = item.rejected !== undefined ? Boolean(item.rejected) : item.pass === false;
      list.push({
        name,
        rejected,
        seed: item.seed ?? item.failedSeed ?? null,
        violations: Array.isArray(item.violations) ? item.violations : [],
      });
    }
  }
  return list;
}

function normalizeChallenger(challengerReport, evidenceReport) {
  const raw = challengerReport ?? evidenceReport?.challenger ?? null;
  if (!raw) return null;
  if (Array.isArray(raw)) {
    return {
      passed: raw.every((w) => w.refinedRejects !== false),
      loopholesFound: raw.filter((w) => w.weakAccepts && !w.refinedRejects).length,
      mutationKillRate: null,
      witnessResults: raw,
      proposals: raw.map((w) => w.proposal).filter(Boolean),
    };
  }
  const witnessResults = Array.isArray(raw.witnessResults)
    ? raw.witnessResults
    : Array.isArray(raw.witnesses)
      ? raw.witnesses
      : [];
  const proposals = Array.isArray(raw.proposals)
    ? raw.proposals
    : witnessResults.map((w) => w.proposal).filter(Boolean);
  return {
    passed: raw.passed ?? null,
    loopholesFound: Array.isArray(raw.loopholesFound)
      ? raw.loopholesFound.length
      : (raw.loopholesFound ?? null),
    mutationKillRate: raw.mutationKillRate ?? null,
    witnessResults,
    proposals,
  };
}

function walkIrExpr(expr, stats) {
  if (!expr || typeof expr !== 'object') return;
  switch (expr.kind) {
    case 'CallExpr':
      if (expr.callee) stats.calls.add(String(expr.callee));
      for (const a of expr.args ?? []) walkIrExpr(a, stats);
      break;
    case 'PerformExpr':
      if (expr.effect) stats.performs.add(String(expr.effect));
      walkIrExpr(expr.args, stats);
      break;
    case 'ConditionalExpr':
      stats.branches += 1;
      walkIrExpr(expr.test, stats);
      walkIrExpr(expr.consequent, stats);
      walkIrExpr(expr.alternate, stats);
      break;
    case 'UnaryExpr':
      walkIrExpr(expr.argument, stats);
      break;
    case 'BinaryExpr':
      walkIrExpr(expr.left, stats);
      walkIrExpr(expr.right, stats);
      break;
    case 'ObjectExpr':
      for (const p of expr.properties ?? []) walkIrExpr(p.value, stats);
      break;
    case 'ArrayExpr':
      for (const el of expr.elements ?? []) walkIrExpr(el, stats);
      break;
    case 'MemberExpr':
      walkIrExpr(expr.object, stats);
      break;
    case 'IndexExpr':
      walkIrExpr(expr.object, stats);
      walkIrExpr(expr.index, stats);
      break;
    default:
      break;
  }
}

function walkIrStmts(stmts, stats, loopDepth = 0) {
  if (!Array.isArray(stmts)) return;
  for (const s of stmts) {
    if (!s || typeof s !== 'object') continue;
    stats.statements += 1;
    switch (s.kind) {
      case 'LetStmt':
        walkIrExpr(s.init, stats);
        break;
      case 'AssignStmt':
        walkIrExpr(s.target, stats);
        walkIrExpr(s.value, stats);
        break;
      case 'IfStmt':
        stats.branches += 1;
        walkIrExpr(s.test, stats);
        walkIrStmts(s.consequent, stats, loopDepth);
        if (s.alternate) walkIrStmts(s.alternate, stats, loopDepth);
        break;
      case 'WhileStmt': {
        stats.whileLoops += 1;
        const nextDepth = loopDepth + 1;
        if (nextDepth > stats.maxLoopDepth) stats.maxLoopDepth = nextDepth;
        walkIrExpr(s.test, stats);
        walkIrStmts(s.body, stats, nextDepth);
        break;
      }
      case 'ReturnStmt':
        walkIrExpr(s.argument, stats);
        break;
      case 'ExprStmt':
        walkIrExpr(s.expression, stats);
        break;
      default:
        break;
    }
  }
}

/**
 * Deterministically summarize a canonical ProgramIR (function signatures,
 * declared effects, state declarations, and static call/loop/branch bounds).
 */
export function summarizeExecutableIr(executableIr, executableIrHash = null) {
  if (!executableIr || typeof executableIr !== 'object') return null;
  const stateDecls = (executableIr.stateDecls ?? []).map((st) => ({
    name: String(st.name),
    initKind: st.init?.kind ?? typeof st.init,
    initValue: st.init?.literalType ? st.init.value : canonicalizeJson(st.init ?? null),
  }));

  const functions = (executableIr.functions ?? []).map((fn) => {
    const stats = {
      statements: 0,
      whileLoops: 0,
      maxLoopDepth: 0,
      branches: 0,
      calls: new Set(),
      performs: new Set(),
    };
    walkIrStmts(fn.body ?? [], stats, 0);
    const params = Array.isArray(fn.params) ? fn.params : [];
    const declaredEffects = Array.isArray(fn.declaredEffects) ? fn.declaredEffects : [];
    const calls = [...stats.calls].sort();
    const performs = [...stats.performs].sort();
    const signature = `${fn.exported ? 'export fn' : 'fn'} ${fn.name}(${params.join(', ')})${
      declaredEffects.length > 0 ? ` effects { ${declaredEffects.join(', ')} }` : ''
    }`;
    return {
      name: fn.name,
      exported: Boolean(fn.exported),
      params,
      declaredEffects,
      signature,
      statementCount: stats.statements,
      whileLoopCount: stats.whileLoops,
      maxLoopDepth: stats.maxLoopDepth,
      branchCount: stats.branches,
      calls,
      performs,
      directRecursion: calls.includes(fn.name),
    };
  });

  const imports = (executableIr.imports ?? [])
    .map((imp) =>
      typeof imp === 'string'
        ? { capId: imp, alias: imp }
        : {
            capId: String(imp.capId ?? imp.id ?? imp.spec ?? 'unknown'),
            alias: String(imp.alias ?? imp.as ?? imp.capId ?? 'unknown'),
            version: imp.version ?? null,
            envelopeSha256: imp.envelopeSha256 ?? null,
            contractHash: imp.contractHash ?? null,
            graphHash: imp.graphHash ?? null,
            verified: imp.verified ?? null,
          }
    )
    .sort((a, b) => a.alias.localeCompare(b.alias) || a.capId.localeCompare(b.capId));

  return {
    domain: executableIr.domain ?? null,
    protocol: executableIr.protocol ?? 'islx-stdio/v1',
    irHash: executableIrHash ?? sha256Hex(executableIr),
    imports,
    stateDecls,
    functions,
  };
}

/**
 * Build a deterministic, normalized model for both Markdown and HTML Lens renderers.
 */
export function buildLensModel(canonicalGraph, evidenceReport = null, challengerReport = null) {
  assertEvidenceBinding(canonicalGraph, evidenceReport, challengerReport);
  const norm = normalizeGraph(canonicalGraph);
  const executableIrSummary = summarizeExecutableIr(norm.executableIr, norm.executableIrHash);
  const lineageAudit = verifyLineageChain(norm.lineage);
  const releaseGate = determineReleaseGate(norm, evidenceReport, challengerReport, lineageAudit);
  const realizations = normalizePerRealization(evidenceReport, norm);
  const defectiveMatrix = normalizeDefectiveMatrix(evidenceReport);
  const challenger = normalizeChallenger(challengerReport, evidenceReport);

  const eventCounts =
    evidenceReport?.eventCounts && typeof evidenceReport.eventCounts === 'object'
      ? Object.fromEntries(
          Object.keys(evidenceReport.eventCounts)
            .sort()
            .map((k) => [k, evidenceReport.eventCounts[k]])
        )
      : evidenceReport?.events && typeof evidenceReport.events === 'object'
        ? Object.fromEntries(
            Object.keys(evidenceReport.events)
              .sort()
              .map((k) => [k, evidenceReport.events[k]])
          )
        : null;

  const webhookEvents = eventCounts
    ? Object.entries(eventCounts).filter(([k]) => k.toLowerCase().includes('webhook'))
    : [];

  const limitations = [];
  const seenLim = new Set();
  const pushLim = (txt) => {
    if (txt && !seenLim.has(txt)) {
      seenLim.add(txt);
      limitations.push(txt);
    }
  };
  for (const h of norm.unresolvedHazards) {
    pushLim(`Unresolved normative hazard "${h.id}": ${h.reason ?? 'awaiting explicit decision'}`);
  }
  if (Array.isArray(evidenceReport?.limitations)) {
    for (const l of evidenceReport.limitations) pushLim(String(l));
  }
  if (!releaseGate.authorized) {
    pushLim(`Production authorization: NONE (${releaseGate.badge}).`);
  }
  pushLim('Simulated algebraic-effect provider & local process/journal only (no real funds or live payment network).');

  const capsule = evidenceReport?.sampleCapsule ?? null;
  const capsuleHash = capsule ? sha256Hex(canonicalizeJson(capsule)) : null;

  return {
    norm,
    executableIrSummary,
    lineageAudit,
    releaseGate,
    realizations,
    defectiveMatrix,
    challenger,
    eventCounts,
    webhookEvents,
    capsule,
    capsuleHash,
    limitations,
  };
}

/**
 * Render a 100% deterministic Markdown Lens report covering all 4 Xyqos layers
 * plus cryptographic Lineage and explicit limitations.
 */
export function renderLensMarkdown(canonicalGraph, evidenceReport = null, challengerReport = null) {
  const m = buildLensModel(canonicalGraph, evidenceReport, challengerReport);
  const { norm, lineageAudit, releaseGate, realizations, defectiveMatrix, challenger, eventCounts, webhookEvents } = m;

  const lines = [];

  // Header
  lines.push('# Xyqos Lens — Deterministic Verification & Traceability Report');
  lines.push('');
  lines.push(`- **Graph SHA-256:** \`${norm.graphHash}\``);
  lines.push(
    `- **Release Gate:** \`${releaseGate.badge}\`${
      releaseGate.reasons.length > 0 ? ` (${releaseGate.reasons.join('; ')})` : ''
    }`
  );
  lines.push(`- **Domain:** \`${norm.domainId}\` (v${norm.version})`);
  lines.push(`- **Contracts SHA-256:** \`${norm.contractsHash}\``);
  lines.push('');

  // 01 · Normative Layer
  lines.push('## 01 · Normative Layer');
  lines.push('');
  lines.push(`- **Intent** (\`intentHash: ${norm.intentHash}\`): ${norm.intent || '_Not specified_'}`);
  lines.push('');

  lines.push('### Resolved Decisions');
  const resolvedList = Object.values(norm.decisionsResolved);
  if (resolvedList.length === 0) {
    lines.push('- _None resolved yet._');
  } else {
    for (const d of resolvedList) {
      const approvalBadge = d.ownerApproved
        ? `owner-signed (\`${d.origin}\`)`
        : `fixture / NOT owner-signed (\`${d.origin}\`)`;
      lines.push(`- \`${d.id}\`: **${d.value}** — approval: ${approvalBadge} · \`decisionHash: ${d.hash}\``);
    }
  }
  lines.push('');

  lines.push('### Explicit Unresolved Hazards');
  if (norm.unresolvedHazards.length > 0) {
    lines.push('> [!WARNING]');
    lines.push(
      `> **${norm.unresolvedHazards.length} UNRESOLVED HAZARD(S) — RELEASE BLOCKED (\`${releaseGate.badge}\`)**`
    );
    lines.push('');
    for (const h of norm.unresolvedHazards) {
      const opts = Array.isArray(h.options) && h.options.length > 0 ? ` | options: ${h.options.map((o) => `\`${o}\``).join(', ')}` : '';
      const trigger = h.trigger || h.astTrigger ? ` | trigger: \`${h.trigger ?? h.astTrigger}\`` : '';
      lines.push(`- **UNRESOLVED** \`${h.id}\`: ${h.reason ?? h.description ?? 'requires explicit normative decision'}${trigger}${opts}`);
    }
  } else {
    lines.push('- None (0 unresolved hazards).');
  }
  lines.push('');

  lines.push('### Platform Safety Axioms');
  const axiomList = Object.values(norm.safetyAxioms);
  if (axiomList.length === 0) {
    lines.push('- _None declared._');
  } else {
    for (const a of axiomList) {
      const detail = a.predicate && a.predicate !== a.id ? ` — \`${a.predicate}\`` : '';
      lines.push(`- \`${a.id}\`${detail} · \`axiomHash: ${a.hash}\``);
    }
  }
  lines.push('');

  lines.push('### Mandatory Contracts');
  const contractList = Object.values(norm.contracts);
  if (contractList.length === 0) {
    lines.push('- _None declared._');
  } else {
    for (const c of contractList) {
      const meta = [];
      if (Array.isArray(c.quantifiers) && c.quantifiers.length > 0) {
        meta.push(`quantifiers: ${c.quantifiers.join(', ')}`);
      }
      if (Array.isArray(c.oldRefs) && c.oldRefs.length > 0) {
        meta.push(`oldRefs: ${c.oldRefs.join(', ')}`);
      }
      const metaSuffix = meta.length > 0 ? ` (${meta.join('; ')})` : '';
      lines.push(`- \`${c.id}\` [${c.kind}]: \`${c.predicate}\`${metaSuffix} · \`clauseHash: ${c.hash}\``);
    }
  }
  lines.push('');

  // 02 · Semantic Graph
  lines.push('## 02 · Semantic Graph');
  lines.push('');
  lines.push('### Entities');
  const entityList = Object.values(norm.entities);
  if (entityList.length === 0) {
    lines.push('- _None declared._');
  } else {
    for (const e of entityList) {
      const fields = Array.isArray(e.fields) ? e.fields.map((f) => (typeof f === 'string' ? f : f.name)).join(', ') : '';
      const perms = e.permissions ? ` | permissions: \`${canonicalizeJson(e.permissions)}\`` : '';
      lines.push(`- \`${e.name}\`${fields ? ` (fields: ${fields})` : ''}${perms}`);
    }
  }
  lines.push('');

  lines.push('### Declared Effects');
  const effectList = Object.values(norm.effects);
  if (effectList.length === 0) {
    lines.push('- _None declared._');
  } else {
    for (const ef of effectList) {
      const auth = ef.authority ? ` | authority: \`${ef.authority}\`` : '';
      const desc = ef.description ? ` — ${ef.description}` : '';
      lines.push(`- \`${ef.name}\`${auth}${desc}`);
    }
  }
  lines.push('');

  lines.push('### Lifecycle State Transitions');
  const transitionList = Object.values(norm.transitions);
  if (transitionList.length === 0) {
    lines.push('- _None declared._');
  } else {
    for (const t of transitionList) {
      if (t.raw) {
        lines.push(`- ${t.raw}`);
      } else {
        const trig = t.trigger ? ` [on \`${t.trigger}\`]` : '';
        const guard = t.guard ? ` (guard: \`${t.guard}\`)` : '';
        lines.push(`- \`${t.from}\` -> \`${t.to}\`${trig}${guard}`);
      }
    }
  }
  lines.push('');

  if (norm.interfaceAbi) {
    lines.push('### Interface ABI (`islx-stdio/v1`)');
    lines.push(...renderInterfaceAbiLines(norm.interfaceAbi));
    lines.push('');
  }

  if (norm.capabilityDependencies && norm.capabilityDependencies.length > 0) {
    lines.push('### Linked Capability Dependencies (`.islxpkg`)');
    for (const dep of norm.capabilityDependencies) {
      const meta = [];
      if (dep.version) meta.push(`v${dep.version}`);
      if (dep.verified !== null && dep.verified !== undefined) meta.push(`verified=${dep.verified}`);
      if (dep.envelopeSha256) meta.push(`envelopeSha256: \`${dep.envelopeSha256}\``);
      if (dep.contractHash) meta.push(`contractHash: \`${dep.contractHash}\``);
      if (dep.graphHash) meta.push(`graphHash: \`${dep.graphHash}\``);
      if (dep.declaredEffects?.length) meta.push(`effects=[${dep.declaredEffects.join(', ')}]`);
      if (dep.exportedFunctions?.length) meta.push(`exports=[${dep.exportedFunctions.join(', ')}]`);
      lines.push(`- \`use capability "${dep.capId}" as ${dep.alias}\`${meta.length > 0 ? ` — ${meta.join(', ')}` : ''}`);
    }
    lines.push('');
  }

  if (m.executableIrSummary) {
    const ir = m.executableIrSummary;
    lines.push('### Executable IR');
    lines.push(`- **IR SHA-256:** \`${ir.irHash}\` (protocol: \`${ir.protocol}\`)`);
    if (ir.imports && ir.imports.length > 0) {
      lines.push(
        `- **Program Imports:** ${ir.imports.map((imp) => `\`${imp.capId}\` as \`${imp.alias}\``).join(', ')}`
      );
    }
    if (ir.stateDecls.length === 0) {
      lines.push('- **State Fields:** _None (stateless)_');
    } else {
      lines.push(
        `- **State Fields:** ${ir.stateDecls.map((s) => `\`${s.name}\` (\`${s.initKind}\`: \`${s.initValue}\`)`).join(', ')}`
      );
    }
    if (ir.functions.length === 0) {
      lines.push('- **Functions:** _None_');
    } else {
      for (const fn of ir.functions) {
        const bounds = `stmts=${fn.statementCount}, whileLoops=${fn.whileLoopCount} (maxDepth=${fn.maxLoopDepth}), branches=${fn.branchCount}, recursive=${fn.directRecursion}`;
        const callsStr = fn.calls.length > 0 ? `calls=[${fn.calls.join(', ')}]` : 'calls=[]';
        const perfStr = fn.performs.length > 0 ? `performs=[${fn.performs.join(', ')}]` : 'performs=[]';
        lines.push(`- \`${fn.signature}\` — ${bounds}; ${callsStr}; ${perfStr}`);
      }
    }
    lines.push('');
  }

  // 03 · Realizations
  lines.push('## 03 · Realizations');
  lines.push('');
  if (realizations.length === 0) {
    lines.push('- _No realizations registered or executed in this report._');
  } else {
    for (const r of realizations) {
      const score =
        r.passed !== null && r.total !== null
          ? ` — ${r.passed}/${r.total} passed`
          : r.passed !== null
            ? ` — ${r.passed} passed`
            : '';
      const timing = r.elapsedMs !== null ? ` (${r.elapsedMs} ms)` : '';
      lines.push(`- \`${r.name}\`${r.kind ? ` [${r.kind}]` : ''}${score}${timing}`);
    }
  }
  if (evidenceReport) {
    const eq = evidenceReport.observationalEquivalencePassed;
    const eqText = eq === true ? 'PASSED (observational + external-effect equivalence)' : eq === false ? 'FAILED' : 'NOT REPORTED';
    lines.push(`- **Observational Equivalence:** ${eqText}`);
  }
  lines.push('');

  // 04 · Evidence & Challenger Audit
  lines.push('## 04 · Evidence & Challenger Audit');
  lines.push('');

  lines.push('### Seeded Fault-World Results');
  if (!evidenceReport) {
    lines.push('- _No simulation evidence report supplied._');
  } else {
    const totalSeeds = evidenceReport.totalSeeds ?? evidenceReport.seedCount ?? 'unknown';
    const passedAll = evidenceReport.passedAll;
    const elapsed = evidenceReport.elapsedMs !== undefined ? ` in ${evidenceReport.elapsedMs} ms` : '';
    lines.push(`- **Suite Summary:** totalSeeds=\`${totalSeeds}\`, passedAll=\`${passedAll}\`${elapsed}`);
    if (eventCounts) {
      const pairs = Object.entries(eventCounts).map(([k, v]) => `\`${k}\`: ${v}`);
      lines.push(`- **Injected Fault & Execution Events:** ${pairs.join(', ')}`);
    }
    if (Array.isArray(evidenceReport.failures) && evidenceReport.failures.length > 0) {
      lines.push(`- **Failures (${evidenceReport.failures.length}):**`);
      for (const f of evidenceReport.failures.slice(0, 10)) {
        lines.push(`  - seed \`${f.seed ?? '?'}\` (${f.realization ?? 'unknown'}): ${Array.isArray(f.violations) ? f.violations.join(', ') : canonicalizeJson(f)}`);
      }
    }
  }
  lines.push('');

  lines.push('### Live Webhook Race Coverage');
  if (!evidenceReport) {
    lines.push('- _No simulation evidence report supplied._');
  } else if (evidenceReport.webhookCoverage && typeof evidenceReport.webhookCoverage === 'object') {
    for (const k of Object.keys(evidenceReport.webhookCoverage).sort()) {
      lines.push(`- \`${k}\`: ${evidenceReport.webhookCoverage[k]}`);
    }
  } else if (webhookEvents.length > 0) {
    for (const [k, v] of webhookEvents) {
      lines.push(`- \`${k}\`: ${v} executed deliveries`);
    }
  } else {
    lines.push('- _No webhook race counts recorded in evidence report._');
  }
  lines.push('');

  lines.push('### Defective-Candidate Rejection Matrix');
  if (defectiveMatrix.length === 0) {
    lines.push('- _No defective-candidate control results supplied._');
  } else if (defectiveMatrix.length === 1 && defectiveMatrix[0].summaryOnly) {
    const agg = defectiveMatrix[0];
    lines.push(`- **Rejection Rate:** ${agg.rejectedCount}/${agg.total} rejected`);
  } else {
    const rejectedCount = defectiveMatrix.filter((d) => d.rejected).length;
    lines.push(`- **Rejection Rate:** ${rejectedCount}/${defectiveMatrix.length} rejected`);
    for (const d of defectiveMatrix) {
      const status = d.rejected ? 'REJECTED' : 'FAILED_TO_REJECT';
      const seedInfo = d.seed !== null ? ` at seed ${d.seed}` : '';
      const viols = d.violations.length > 0 ? ` [${d.violations.join(', ')}]` : '';
      lines.push(`- \`${d.name}\`: **${status}**${seedInfo}${viols}`);
    }
  }
  lines.push('');

  lines.push('### Challenger Loophole Audit');
  if (!challenger) {
    lines.push('- _No challenger audit report supplied._');
  } else {
    const killRate =
      challenger.mutationKillRate !== null && challenger.mutationKillRate !== undefined
        ? `${challenger.mutationKillRate}`
        : 'not reported';
    lines.push(
      `- **Audit Summary:** passed=\`${challenger.passed}\`, loopholesFound=\`${challenger.loopholesFound ?? 0}\`, mutationKillRate=\`${killRate}\``
    );
    for (const w of challenger.witnessResults) {
      const wid = w.id ?? w.name ?? 'witness';
      const weak = w.weakAccepts !== undefined ? `weakAccepts=${w.weakAccepts}` : '';
      const ref = w.refinedRejects !== undefined ? `refinedRejects=${w.refinedRejects}` : '';
      const killed = w.killed !== undefined ? `killed=${w.killed}` : '';
      const accepted =
        w.acceptedByFullContract !== undefined
          ? `acceptedByFullContract=${w.acceptedByFullContract}`
          : '';
      const flags = [killed, accepted, weak, ref].filter(Boolean).join(', ');
      const detail = w.proposal ? ` — proposal: ${w.proposal}` : w.description ? ` — ${w.description}` : '';
      lines.push(`- \`${wid}\`${flags ? ` (${flags})` : ''}${detail}`);
    }
  }
  lines.push('');

  lines.push('### Deterministic Replay Verification');
  if (!evidenceReport) {
    lines.push('- _No simulation evidence report supplied._');
  } else {
    const replayStatus =
      evidenceReport.replayDeterminismPassed === true
        ? 'PASSED'
        : evidenceReport.replayDeterminismPassed === false
          ? 'FAILED'
          : evidenceReport.replayedTraces !== undefined
            ? `${evidenceReport.replayedTraces} replayed`
            : 'NOT REPORTED';
    lines.push(`- **Replay Determinism:** ${replayStatus}`);
    if (m.capsuleHash) {
      lines.push(
        `- **Sample Witness Capsule:** seed=\`${m.capsule.seed ?? '?'}\`, \`capsuleHash: ${m.capsuleHash}\``
      );
    }
  }
  lines.push('');

  lines.push('### Unresolved / Limitations');
  for (const lim of m.limitations) {
    lines.push(`- ${lim}`);
  }
  lines.push('');

  // Xyqos Lineage
  lines.push('## Xyqos Lineage');
  lines.push('');
  lines.push(
    `- **Chain Integrity:** ${
      lineageAudit.valid
        ? `VALID (${lineageAudit.length} entry/entries, \`headHash: ${lineageAudit.headHash}\`)`
        : `INVALID / TAMPER DETECTED (${lineageAudit.errors.join('; ')})`
    }`
  );
  if (lineageAudit.entries.length === 0) {
    lines.push('- _No lineage entries recorded._');
  } else {
    for (const entry of lineageAudit.entries) {
      const parent = entry.parentHash ? `\`parent: ${entry.parentHash}\`` : '`parent: genesis`';
      const ts = entry.timestamp ? ` @ ${entry.timestamp}` : '';
      const flag = entry.valid ? '' : ' **[INVALID LINK]**';
      lines.push(
        `- [step ${entry.step}] \`${entry.kind}\`${ts}: ${entry.summary || '_no summary_'} — ${parent} -> \`nodeHash: ${entry.nodeHash}\`${flag}`
      );
    }
  }

  return lines.join('\n');
}

function renderValueDeterministic(val) {
  if (val === null || val === undefined) return 'null';
  if (typeof val === 'string') return val;
  if (typeof val === 'number' || typeof val === 'boolean') return String(val);
  return canonicalizeJson(val);
}

function renderInterfaceAbiLines(abi) {
  if (!abi || typeof abi !== 'object') return ['- _No interfaceAbi declared._'];
  const out = [];
  const protocol = abi.protocol ?? 'islx-stdio/v1';
  out.push(`- **Protocol:** \`${protocol}\``);
  if (abi.domain) out.push(`- **ABI Domain:** \`${abi.domain}\``);
  if (abi.transport) out.push(`- **Transport:** ${renderValueDeterministic(abi.transport)}`);
  if (abi.reentrancy) {
    out.push(`- **Re-entrancy Rule:** ${renderValueDeterministic(abi.reentrancy)}`);
  }

  if (abi.framing && typeof abi.framing === 'object') {
    out.push('- **Message Framing:**');
    for (const k of Object.keys(abi.framing).sort()) {
      out.push(`  - \`${k}\`: \`${renderValueDeterministic(abi.framing[k])}\``);
    }
  }

  if (abi.methods) {
    out.push('- **Methods:**');
    const methodList = Array.isArray(abi.methods)
      ? abi.methods.map((m) => [m.name ?? m.method ?? 'unknown', m])
      : Object.keys(abi.methods)
          .sort()
          .map((k) => [k, abi.methods[k]]);
    for (const [name, spec] of methodList) {
      out.push(`  - \`${name}\`: \`${canonicalizeJson(spec)}\``);
    }
  }

  if (abi.effects) {
    out.push('- **Host Effect Callbacks:**');
    const effectList = Array.isArray(abi.effects)
      ? abi.effects.map((e) => [e.name ?? e.effect ?? 'unknown', e])
      : Object.keys(abi.effects)
          .sort()
          .map((k) => [k, abi.effects[k]]);
    for (const [name, spec] of effectList) {
      out.push(`  - \`${name}\`: \`${canonicalizeJson(spec)}\``);
    }
  }

  const handledKeys = new Set(['protocol', 'domain', 'transport', 'reentrancy', 'framing', 'methods', 'effects']);
  for (const extraKey of Object.keys(abi).sort()) {
    if (handledKeys.has(extraKey)) continue;
    out.push(`- **${extraKey}:** \`${renderValueDeterministic(abi[extraKey])}\``);
  }

  return out;
}

function stripCleanRoomLeaks(obj) {
  if (Array.isArray(obj)) {
    return obj.map((item) => stripCleanRoomLeaks(item));
  }
  if (obj && typeof obj === 'object') {
    const out = {};
    for (const key of Object.keys(obj)) {
      if (key === 'behavioralRules' || key === 'executableIr' || key === 'executableIrHash') {
        continue;
      }
      out[key] = stripCleanRoomLeaks(obj[key]);
    }
    return out;
  }
  return obj;
}

/**
 * Render a deterministic, clean-room specification bundle (`lensMd` + `stdioAbiMd`)
 * containing 100% of normative rules, invariants, decisions, and `islx-stdio/v1`
 * wire schemas with ZERO implementation source code or procedural walkthroughs.
 */
export function renderCleanRoomBundle(canonicalGraph, { declarativeOnly = true } = {}) {
  const preparedGraph = declarativeOnly ? stripCleanRoomLeaks(canonicalGraph) : canonicalGraph;
  const norm = normalizeGraph(preparedGraph);
  const lensMd = renderLensMarkdown(preparedGraph, null, null);
  const abi = norm.interfaceAbi;
  const protocol = abi?.protocol ?? 'islx-stdio/v1';

  const abiLines = [];
  abiLines.push(`# ISLX Clean-Room Wire ABI — \`${norm.domainId}\` (\`${protocol}\`)`);
  abiLines.push('');
  abiLines.push(`- **Graph SHA-256:** \`${norm.graphHash}\``);
  abiLines.push(`- **Contracts SHA-256:** \`${norm.contractsHash}\``);
  abiLines.push(`- **Domain:** \`${norm.domainId}\` (v${norm.version})`);
  abiLines.push(`- **Protocol:** \`${protocol}\``);
  abiLines.push('');

  abiLines.push('## 1. Normative Decisions & Safety Axioms (Must Uphold)');
  abiLines.push('');
  abiLines.push(`- **Intent:** ${norm.intent || '_Not specified_'}`);
  for (const d of Object.values(norm.decisionsResolved)) {
    abiLines.push(`- **Decision** \`${d.id}\`: \`${d.value}\``);
  }
  if (norm.unresolvedHazards.length > 0) {
    abiLines.push(
      `- **WARNING — Unresolved Hazards:** ${norm.unresolvedHazards.map((h) => `\`${h.id}\``).join(', ')}`
    );
  }
  for (const ax of Object.values(norm.safetyAxioms)) {
    abiLines.push(`- **Safety Axiom** \`${ax.id}\`: \`${ax.predicate}\``);
  }
  for (const c of Object.values(norm.contracts)) {
    abiLines.push(`- **Contract** \`${c.id}\` [${c.kind}]: \`${c.predicate}\``);
  }
  abiLines.push('');

  abiLines.push('## 2. Stdio Framing & Re-entrancy Protocol');
  abiLines.push('');
  abiLines.push('- Transport: newline-delimited UTF-8 JSON frames over `stdin` (Host -> Candidate) and `stdout` (Candidate -> Host). Flush `stdout` after every frame.');
  abiLines.push('- Host -> Candidate call: `{"type":"call","callId":1,"method":"<name>","params":{...}}`');
  abiLines.push('- Candidate -> Host effect request: `{"type":"effect","callId":1,"effectId":1,"effect":"<effectName>","args":{...}}`');
  abiLines.push('- Host -> Candidate effect reply: `{"type":"effect_result","callId":1,"effectId":1,"result":{...}}`');
  abiLines.push('- Candidate -> Host completion: `{"type":"result","callId":1,"result":{...}}`');
  abiLines.push('- **Re-entrancy rule:** While awaiting `effect_result` for `callId:1`, host MAY send nested `{"type":"call","callId":2,...}` (e.g., `onWebhook`); candidate stdin loop MUST dispatch nested `"call"` frames before receiving `effect_result` for `callId:1`.');
  abiLines.push('');

  abiLines.push('## 3. Canonical Domain Interface ABI');
  abiLines.push('');
  if (abi) {
    abiLines.push(...renderInterfaceAbiLines(abi));
  } else {
    abiLines.push(`- **Declared Effects:** ${Object.keys(norm.effects).map((e) => `\`${e}\``).join(', ') || '_none_'}`);
    abiLines.push(
      `- **State Transitions:** ${Object.values(norm.transitions).map((t) => `\`${t.from ?? t.raw} -> ${t.to ?? 'terminal'}\``).join(', ') || '_none_'}`
    );
  }

  const stdioAbiMd = abiLines.join('\n');

  if (declarativeOnly) {
    const leakRe = /\b(executableIr|behavioralRules)\b|### Executable IR/;
    if (leakRe.test(lensMd) || leakRe.test(stdioAbiMd)) {
      const err = new Error(
        'DECLARATIVE_ONLY_VIOLATION: Clean-room bundle must not contain executableIr or procedural behavioralRules.'
      );
      err.code = 'DECLARATIVE_ONLY_VIOLATION';
      throw err;
    }
  }

  return {
    lensMd,
    stdioAbiMd,
    graphHash: norm.graphHash,
    domain: norm.domainId,
    protocol,
    declarativeOnly: Boolean(declarativeOnly),
  };
}
