import { buildLensModel } from './lens.mjs';
import { canonicalizeJson } from './lineage.mjs';

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function shortHash(hash, len = 12) {
  if (!hash) return 'none';
  const s = String(hash);
  return s.length > len ? `${s.slice(0, len)}…` : s;
}

function renderTraceDrawer(label, detailsObj) {
  const rows = Object.entries(detailsObj)
    .filter(([, v]) => v !== undefined && v !== null && v !== '')
    .map(
      ([k, v]) =>
        `<div class="trace-row"><span class="trace-key">${escapeHtml(k)}</span><code class="trace-val">${escapeHtml(
          typeof v === 'string' ? v : canonicalizeJson(v)
        )}</code></div>`
    )
    .join('');

  return `<details class="trace-drawer"><summary>${escapeHtml(label)}</summary><div class="trace-body">${rows}</div></details>`;
}

function renderDiffSection(diffReport) {
  if (!diffReport || typeof diffReport !== 'object') return '';

  const risk = String(diffReport.riskClassification ?? 'unknown');
  const riskClass =
    risk === 'implementation-only'
      ? 'badge-ok'
      : risk === 'approved-policy-change'
        ? 'badge-info'
        : risk === 'safety-axiom-violation'
          ? 'badge-danger'
          : 'badge-warn';

  const implBanner = diffReport.isImplementationOnlyReplacement
    ? `<div class="callout callout-ok"><strong>CERTIFIED IMPLEMENTATION-ONLY REPLACEMENT:</strong> ${escapeHtml(
        diffReport.certificationStatement ?? 'Implementation replaced; 0 normative rules modified.'
      )}</div>`
    : `<div class="callout ${risk === 'safety-axiom-violation' ? 'callout-danger' : risk === 'approved-policy-change' ? 'callout-info' : 'callout-warn'}"><strong>${escapeHtml(
        risk.toUpperCase()
      )}:</strong> ${escapeHtml(diffReport.certificationStatement ?? '')}</div>`;

  const decisionsRows = (diffReport.normativeDecisionsChanged ?? []).map(
    (d) => `<tr>
      <td><code>${escapeHtml(d.id)}</code> <span class="pill">${escapeHtml(d.changeType)}</span></td>
      <td><code>${escapeHtml(d.before ?? '—')}</code></td>
      <td><code>${escapeHtml(d.after ?? '—')}</code></td>
      <td>${d.ownerApproved ? '<span class="badge badge-ok">owner-signed</span>' : '<span class="badge badge-warn">unapproved</span>'}</td>
    </tr>`
  );

  const permRows = (diffReport.permissionsAndAuthorityChanged ?? []).map(
    (p) => `<tr>
      <td><code>${escapeHtml(p.target)}</code> <span class="pill">${escapeHtml(p.changeType)}</span></td>
      <td><code>${escapeHtml(p.before === null ? '—' : canonicalizeJson(p.before))}</code></td>
      <td><code>${escapeHtml(p.after === null ? '—' : canonicalizeJson(p.after))}</code></td>
      <td><span class="badge badge-info">authority</span></td>
    </tr>`
  );

  const contracts = diffReport.contractsChanged ?? { added: [], removed: [], modified: [] };
  const contractRows = [
    ...(contracts.added ?? []).map(
      (c) => `<tr><td><code>${escapeHtml(c.id)}</code> <span class="pill">added</span></td><td>—</td><td><code>${escapeHtml(c.predicate)}</code></td><td><span class="badge badge-info">contract</span></td></tr>`
    ),
    ...(contracts.removed ?? []).map(
      (c) => `<tr><td><code>${escapeHtml(c.id)}</code> <span class="pill">removed</span></td><td><code>${escapeHtml(c.predicate)}</code></td><td>—</td><td><span class="badge badge-warn">removed</span></td></tr>`
    ),
    ...(contracts.modified ?? []).map(
      (c) => `<tr><td><code>${escapeHtml(c.id)}</code> <span class="pill">modified</span></td><td><code>${escapeHtml(c.before)}</code></td><td><code>${escapeHtml(c.after)}</code></td><td><span class="badge badge-info">modified</span></td></tr>`
    ),
  ];

  const axioms = diffReport.safetyAxiomsChanged ?? { added: [], removed: [], modified: [] };
  const axiomRows = [
    ...(axioms.added ?? []).map(
      (a) => `<tr><td>axiom <code>${escapeHtml(a.id)}</code> <span class="pill">added</span></td><td>—</td><td><code>${escapeHtml(a.predicate ?? a.description ?? a.id)}</code></td><td><span class="badge badge-ok">axiom added</span></td></tr>`
    ),
    ...(axioms.removed ?? []).map(
      (a) => `<tr><td>axiom <code>${escapeHtml(a.id)}</code> <span class="pill">removed</span></td><td><code>${escapeHtml(a.predicate ?? a.description ?? a.id)}</code></td><td>—</td><td><span class="badge badge-danger">axiom removed</span></td></tr>`
    ),
    ...(axioms.modified ?? []).map(
      (a) => `<tr><td>axiom <code>${escapeHtml(a.id)}</code> <span class="pill">modified</span></td><td><code>${escapeHtml(canonicalizeJson(a.before))}</code></td><td><code>${escapeHtml(canonicalizeJson(a.after))}</code></td><td><span class="badge badge-danger">axiom modified</span></td></tr>`
    ),
  ];

  const intentRows = diffReport.intentChanged
    ? [
        `<tr><td><code>normative.intent</code> <span class="pill">modified</span></td><td><code>changed</code></td><td><code>updated</code></td><td><span class="badge badge-warn">intent</span></td></tr>`,
      ]
    : [];

  const effTrans = diffReport.effectsAndTransitionsChanged ?? {
    effects: { added: [], removed: [], modified: [] },
    transitions: { added: [], removed: [], modified: [] },
    entities: { added: [], removed: [], modified: [] },
  };
  const semanticRows = [
    ...(effTrans.effects?.added ?? []).map(
      (e) => `<tr><td>effect <code>${escapeHtml(e.name ?? canonicalizeJson(e))}</code> <span class="pill">added</span></td><td>—</td><td><code>${escapeHtml(canonicalizeJson(e))}</code></td><td><span class="badge badge-info">effect</span></td></tr>`
    ),
    ...(effTrans.effects?.removed ?? []).map(
      (e) => `<tr><td>effect <code>${escapeHtml(e.name ?? canonicalizeJson(e))}</code> <span class="pill">removed</span></td><td><code>${escapeHtml(canonicalizeJson(e))}</code></td><td>—</td><td><span class="badge badge-warn">effect</span></td></tr>`
    ),
    ...(effTrans.effects?.modified ?? []).map(
      (e) => `<tr><td>effect <code>${escapeHtml(e.id ?? canonicalizeJson(e))}</code> <span class="pill">modified</span></td><td><code>${escapeHtml(canonicalizeJson(e.before))}</code></td><td><code>${escapeHtml(canonicalizeJson(e.after))}</code></td><td><span class="badge badge-info">effect</span></td></tr>`
    ),
    ...(effTrans.transitions?.added ?? []).map(
      (t) => `<tr><td>transition <code>${escapeHtml(t.key ?? canonicalizeJson(t))}</code> <span class="pill">added</span></td><td>—</td><td><code>${escapeHtml(canonicalizeJson(t))}</code></td><td><span class="badge badge-info">transition</span></td></tr>`
    ),
    ...(effTrans.transitions?.removed ?? []).map(
      (t) => `<tr><td>transition <code>${escapeHtml(t.key ?? canonicalizeJson(t))}</code> <span class="pill">removed</span></td><td><code>${escapeHtml(canonicalizeJson(t))}</code></td><td>—</td><td><span class="badge badge-warn">transition</span></td></tr>`
    ),
    ...(effTrans.transitions?.modified ?? []).map(
      (t) => `<tr><td>transition <code>${escapeHtml(t.id ?? canonicalizeJson(t))}</code> <span class="pill">modified</span></td><td><code>${escapeHtml(canonicalizeJson(t.before))}</code></td><td><code>${escapeHtml(canonicalizeJson(t.after))}</code></td><td><span class="badge badge-info">transition</span></td></tr>`
    ),
    ...(effTrans.entities?.added ?? []).map(
      (e) => `<tr><td>entity <code>${escapeHtml(e.name ?? canonicalizeJson(e))}</code> <span class="pill">added</span></td><td>—</td><td><code>${escapeHtml(canonicalizeJson(e))}</code></td><td><span class="badge badge-info">entity</span></td></tr>`
    ),
    ...(effTrans.entities?.removed ?? []).map(
      (e) => `<tr><td>entity <code>${escapeHtml(e.name ?? canonicalizeJson(e))}</code> <span class="pill">removed</span></td><td><code>${escapeHtml(canonicalizeJson(e))}</code></td><td>—</td><td><span class="badge badge-warn">entity</span></td></tr>`
    ),
    ...(effTrans.entities?.modified ?? []).map(
      (e) => `<tr><td>entity <code>${escapeHtml(e.id ?? canonicalizeJson(e))}</code> <span class="pill">modified</span></td><td><code>${escapeHtml(canonicalizeJson(e.before))}</code></td><td><code>${escapeHtml(canonicalizeJson(e.after))}</code></td><td><span class="badge badge-info">entity</span></td></tr>`
    ),
  ];

  const allDiffRows = [
    ...axiomRows,
    ...intentRows,
    ...decisionsRows,
    ...permRows,
    ...contractRows,
    ...semanticRows,
  ];

  return `
  <section id="behavioral-diff" class="panel">
    <div class="panel-head">
      <h2>Behavioral Diff Inspector</h2>
      <span class="badge ${riskClass}">${escapeHtml(risk)}</span>
    </div>
    ${implBanner}
    <div class="diff-grid">
      <div class="diff-col">
        <div class="diff-col-label">Before Graph</div>
        <code>${escapeHtml(diffReport.beforeGraphHash ?? '—')}</code>
        ${diffReport.realizationSwapInfo?.from ? `<div class="muted">Realization: <code>${escapeHtml(diffReport.realizationSwapInfo.from)}</code></div>` : ''}
      </div>
      <div class="diff-col">
        <div class="diff-col-label">After Graph</div>
        <code>${escapeHtml(diffReport.afterGraphHash ?? '—')}</code>
        ${diffReport.realizationSwapInfo?.to ? `<div class="muted">Realization: <code>${escapeHtml(diffReport.realizationSwapInfo.to)}</code></div>` : ''}
      </div>
    </div>
    <div class="metrics-row">
      <div class="metric"><span class="metric-label">Hashes Match</span><strong>${diffReport.hashesMatch ? 'YES' : 'NO'}</strong></div>
      <div class="metric"><span class="metric-label">Impl-Only Swap</span><strong>${diffReport.isImplementationOnlyReplacement ? 'TRUE' : 'FALSE'}</strong></div>
      <div class="metric"><span class="metric-label">Normative Modified</span><strong>${escapeHtml(diffReport.summary?.normativeRulesModifiedCount ?? 0)}</strong></div>
      <div class="metric"><span class="metric-label">Semantic Modified</span><strong>${escapeHtml(diffReport.summary?.semanticChangesCount ?? 0)}</strong></div>
    </div>
    ${
      allDiffRows.length === 0
        ? '<p class="muted">0 behavioral, contract, decision, or transition differences detected between before and after graphs.</p>'
        : `<table class="diff-table">
            <thead><tr><th>Element</th><th>Before</th><th>After</th><th>Status</th></tr></thead>
            <tbody>${allDiffRows.join('')}</tbody>
          </table>`
    }
    ${renderTraceDrawer('Diff Traceability Receipt', {
      beforeGraphHash: diffReport.beforeGraphHash,
      afterGraphHash: diffReport.afterGraphHash,
      riskClassification: diffReport.riskClassification,
      isImplementationOnlyReplacement: diffReport.isImplementationOnlyReplacement,
      observationalEquivalencePassed: diffReport.equivalenceEvidence?.observationalEquivalencePassed ?? 'not-supplied',
      safetyAxiomsIntact: diffReport.safetyAxiomsChanged?.intact ?? true,
    })}
  </section>`;
}

/**
 * Render a self-contained, deterministic, high-contrast HTML Inspector with
 * interactive collapsible traceability drawers and optional Behavioral Diff view.
 */
export function renderLensHtml(
  canonicalGraph,
  evidenceReport = null,
  challengerReport = null,
  diffReport = null
) {
  const m = buildLensModel(canonicalGraph, evidenceReport, challengerReport);
  const { norm, lineageAudit, releaseGate, realizations, defectiveMatrix, challenger, eventCounts, webhookEvents } = m;

  const gateClass = releaseGate.authorized ? 'badge-ok' : 'badge-danger';
  const resolvedList = Object.values(norm.decisionsResolved);
  const axiomList = Object.values(norm.safetyAxioms);
  const contractList = Object.values(norm.contracts);
  const entityList = Object.values(norm.entities);
  const effectList = Object.values(norm.effects);
  const transitionList = Object.values(norm.transitions);

  const rejectedCount = defectiveMatrix.filter((d) => d.rejected).length;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Xyqos Lens — ${escapeHtml(norm.domainId)} (${escapeHtml(shortHash(norm.graphHash, 12))})</title>
<style>
  :root {
    --bg: #0b1020;
    --panel: #121a2f;
    --panel-alt: #0f1628;
    --border: #263252;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --ok-bg: #052e16;
    --ok-fg: #4ade80;
    --ok-bd: #166534;
    --warn-bg: #451a03;
    --warn-fg: #fbbf24;
    --warn-bd: #92400e;
    --danger-bg: #450a0a;
    --danger-fg: #f87171;
    --danger-bd: #991b1b;
    --info-bg: #082f49;
    --info-fg: #38bdf8;
    --info-bd: #075985;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.5;
    font-size: 14px;
  }
  header.topbar {
    background: #070b16;
    border-bottom: 1px solid var(--border);
    padding: 20px 28px;
  }
  .topbar-inner, main {
    max-width: 1180px;
    margin: 0 auto;
  }
  main {
    padding: 24px 28px 56px;
    display: flex;
    flex-direction: column;
    gap: 20px;
  }
  h1 { margin: 0 0 8px; font-size: 22px; letter-spacing: -0.01em; }
  h2 { margin: 0; font-size: 16px; color: var(--accent); text-transform: uppercase; letter-spacing: 0.05em; }
  h3 { margin: 16px 0 8px; font-size: 14px; color: #e2e8f0; border-bottom: 1px solid var(--border); padding-bottom: 4px; }
  code {
    font-family: var(--mono);
    font-size: 12px;
    background: #090e1c;
    border: 1px solid #1e293b;
    padding: 2px 6px;
    border-radius: 4px;
    color: #e2e8f0;
    word-break: break-all;
  }
  .meta-bar {
    display: flex;
    flex-wrap: wrap;
    gap: 10px 18px;
    align-items: center;
    margin-top: 8px;
    color: var(--muted);
  }
  .controls {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 14px;
  }
  .btn {
    background: var(--panel);
    color: var(--text);
    border: 1px solid var(--border);
    padding: 5px 10px;
    border-radius: 5px;
    cursor: pointer;
    font-size: 12px;
  }
  .btn:hover { border-color: var(--accent); color: var(--accent); }
  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-family: var(--mono);
    font-size: 11px;
    font-weight: 700;
    border: 1px solid transparent;
  }
  .badge-ok { background: var(--ok-bg); color: var(--ok-fg); border-color: var(--ok-bd); }
  .badge-warn { background: var(--warn-bg); color: var(--warn-fg); border-color: var(--warn-bd); }
  .badge-danger { background: var(--danger-bg); color: var(--danger-fg); border-color: var(--danger-bd); }
  .badge-info { background: var(--info-bg); color: var(--info-fg); border-color: var(--info-bd); }
  .pill {
    display: inline-block;
    padding: 1px 6px;
    border-radius: 4px;
    background: #1e293b;
    color: #cbd5e1;
    font-family: var(--mono);
    font-size: 11px;
  }
  .panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 18px 20px;
  }
  .panel-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    margin-bottom: 12px;
  }
  .callout {
    padding: 10px 14px;
    border-radius: 6px;
    border: 1px solid var(--border);
    margin: 10px 0;
  }
  .callout-ok { background: var(--ok-bg); border-color: var(--ok-bd); color: var(--ok-fg); }
  .callout-warn { background: var(--warn-bg); border-color: var(--warn-bd); color: var(--warn-fg); }
  .callout-danger { background: var(--danger-bg); border-color: var(--danger-bd); color: var(--danger-fg); }
  .callout-info { background: var(--info-bg); border-color: var(--info-bd); color: var(--info-fg); }
  .item-card {
    background: var(--panel-alt);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 10px 12px;
    margin: 8px 0;
  }
  .item-top {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 10px;
    flex-wrap: wrap;
  }
  details.trace-drawer {
    margin-top: 8px;
    border-top: 1px dashed #293656;
    padding-top: 6px;
  }
  details.trace-drawer summary {
    cursor: pointer;
    font-size: 12px;
    color: var(--accent);
    user-select: none;
  }
  .trace-body {
    margin-top: 6px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .trace-row {
    display: flex;
    gap: 10px;
    align-items: baseline;
    flex-wrap: wrap;
  }
  .trace-key {
    min-width: 140px;
    font-size: 11px;
    color: var(--muted);
    font-family: var(--mono);
  }
  .muted { color: var(--muted); }
  table {
    width: 100%;
    border-collapse: collapse;
    margin: 10px 0;
    font-size: 13px;
  }
  th, td {
    text-align: left;
    padding: 8px 10px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }
  th { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; }
  .diff-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
    gap: 12px;
    margin: 10px 0;
  }
  .diff-col {
    background: var(--panel-alt);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 10px 12px;
  }
  .diff-col-label {
    font-size: 11px;
    text-transform: uppercase;
    color: var(--muted);
    margin-bottom: 4px;
  }
  .metrics-row {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 10px;
    margin: 10px 0;
  }
  .metric {
    background: var(--panel-alt);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 8px 12px;
  }
  .metric-label { display: block; font-size: 11px; color: var(--muted); }
  ul.clean { margin: 6px 0; padding-left: 20px; }
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <h1>Xyqos Lens — Deterministic Verification &amp; Traceability Inspector</h1>
    <div class="meta-bar">
      <span class="badge ${gateClass}">${escapeHtml(releaseGate.badge)}</span>
      <span>Domain: <code>${escapeHtml(norm.domainId)}</code> (v${escapeHtml(norm.version)})</span>
      <span>Graph SHA-256: <code>${escapeHtml(norm.graphHash)}</code></span>
    </div>
    ${
      releaseGate.reasons.length > 0
        ? `<div class="muted" style="margin-top:6px;">Gate notes: ${escapeHtml(releaseGate.reasons.join('; '))}</div>`
        : ''
    }
    <div class="controls">
      <button type="button" class="btn" onclick="toggleAllDrawers(true)">Expand All Trace Drawers</button>
      <button type="button" class="btn" onclick="toggleAllDrawers(false)">Collapse All Trace Drawers</button>
    </div>
  </div>
</header>

<main>
  ${renderDiffSection(diffReport)}

  <section id="layer-01" class="panel">
    <div class="panel-head">
      <h2>01 · Normative Layer</h2>
      <span class="pill">contractsHash: ${escapeHtml(shortHash(norm.contractsHash, 14))}</span>
    </div>

    <div class="item-card">
      <div class="item-top">
        <div><strong>Intent:</strong> ${escapeHtml(norm.intent || 'Not specified')}</div>
        <span class="badge badge-info">intent</span>
      </div>
      ${renderTraceDrawer('Intent Traceability Receipt', {
        intentHash: norm.intentHash,
        domainId: norm.domainId,
        version: norm.version,
      })}
    </div>

    <h3>Resolved Decisions</h3>
    ${
      resolvedList.length === 0
        ? '<p class="muted">No normative decisions resolved yet.</p>'
        : resolvedList
            .map(
              (d) => `<div class="item-card">
                <div class="item-top">
                  <div><code>${escapeHtml(d.id)}</code> &rarr; <strong>${escapeHtml(d.value)}</strong></div>
                  <span class="badge ${d.ownerApproved ? 'badge-ok' : 'badge-warn'}">${
                    d.ownerApproved ? 'owner-signed' : `fixture / ${escapeHtml(d.origin)}`
                  }</span>
                </div>
                ${renderTraceDrawer('Decision Hash & Approval Receipt', {
                  decisionId: d.id,
                  value: d.value,
                  origin: d.origin,
                  ownerApproved: d.ownerApproved,
                  decisionHash: d.hash,
                  approvalReceipt: d.approvalEntry ?? 'none',
                })}
              </div>`
            )
            .join('')
    }

    <h3>Explicit Unresolved Hazards</h3>
    ${
      norm.unresolvedHazards.length > 0
        ? `<div class="callout callout-danger"><strong>UNRESOLVED HAZARDS (${norm.unresolvedHazards.length}) — BLOCKS RELEASE</strong></div>` +
          norm.unresolvedHazards
            .map(
              (h) => `<div class="item-card">
                <div class="item-top">
                  <div><strong>${escapeHtml(h.id)}</strong>: ${escapeHtml(h.reason ?? h.description ?? 'Unresolved normative ambiguity')}</div>
                  <span class="badge badge-danger">UNRESOLVED</span>
                </div>
                ${renderTraceDrawer('Hazard AST Trigger & Options', {
                  hazardId: h.id,
                  trigger: h.trigger ?? h.astTrigger ?? 'AST structural ambiguity',
                  options: h.options ?? [],
                })}
              </div>`
            )
            .join('')
        : '<div class="callout callout-ok">0 unresolved hazards.</div>'
    }

    <h3>Platform Safety Axioms</h3>
    ${
      axiomList.length === 0
        ? '<p class="muted">None declared.</p>'
        : axiomList
            .map(
              (a) => `<div class="item-card">
                <div class="item-top">
                  <div><code>${escapeHtml(a.id)}</code>${a.predicate && a.predicate !== a.id ? ` — ${escapeHtml(a.predicate)}` : ''}</div>
                  <span class="badge badge-ok">immutable axiom</span>
                </div>
                ${renderTraceDrawer('Axiom Traceability Receipt', {
                  axiomId: a.id,
                  predicate: a.predicate,
                  axiomHash: a.hash,
                })}
              </div>`
            )
            .join('')
    }

    <h3>Mandatory Contracts</h3>
    ${
      contractList.length === 0
        ? '<p class="muted">None declared.</p>'
        : contractList
            .map(
              (c) => `<div class="item-card">
                <div class="item-top">
                  <div><code>${escapeHtml(c.id)}</code> <span class="pill">${escapeHtml(c.kind)}</span> <code>${escapeHtml(c.predicate)}</code></div>
                  <span class="badge badge-info">contract</span>
                </div>
                ${renderTraceDrawer('Contract Clause Predicate Receipt', {
                  clauseId: c.id,
                  kind: c.kind,
                  predicate: c.predicate,
                  quantifiers: c.quantifiers,
                  oldRefs: c.oldRefs,
                  clauseHash: c.hash,
                })}
              </div>`
            )
            .join('')
    }
  </section>

  <section id="layer-02" class="panel">
    <div class="panel-head">
      <h2>02 · Semantic Graph</h2>
      <span class="pill">${entityList.length} entities · ${effectList.length} effects · ${transitionList.length} transitions</span>
    </div>

    <h3>Entities</h3>
    ${
      entityList.length === 0
        ? '<p class="muted">None declared.</p>'
        : entityList
            .map(
              (e) => `<div class="item-card">
                <div class="item-top"><strong><code>${escapeHtml(e.name)}</code></strong><span class="pill">entity</span></div>
                ${renderTraceDrawer('Entity Schema & Authority', e)}
              </div>`
            )
            .join('')
    }

    <h3>Declared Effects</h3>
    ${
      effectList.length === 0
        ? '<p class="muted">None declared.</p>'
        : effectList
            .map(
              (ef) => `<div class="item-card">
                <div class="item-top"><div><code>${escapeHtml(ef.name)}</code>${ef.description ? ` — ${escapeHtml(ef.description)}` : ''}</div><span class="pill">effect</span></div>
                ${renderTraceDrawer('Effect Capability Receipt', ef)}
              </div>`
            )
            .join('')
    }

    <h3>Lifecycle State Transitions</h3>
    ${
      transitionList.length === 0
        ? '<p class="muted">None declared.</p>'
        : `<table><thead><tr><th>From</th><th>To</th><th>Trigger / Guard</th></tr></thead><tbody>${transitionList
            .map(
              (t) =>
                `<tr><td><code>${escapeHtml(t.from ?? t.raw)}</code></td><td><code>${escapeHtml(
                  t.to ?? '—'
                )}</code></td><td>${t.trigger ? `<code>${escapeHtml(t.trigger)}</code>` : '<span class="muted">—</span>'}${
                  t.guard ? ` (guard: <code>${escapeHtml(t.guard)}</code>)` : ''
                }</td></tr>`
            )
            .join('')}</tbody></table>`
    }
    ${
      norm.interfaceAbi
        ? `<h3>Interface ABI (<code>${escapeHtml(norm.interfaceAbi.protocol ?? 'islx-stdio/v1')}</code>)</h3>
           <div class="item-card">
             <div class="item-top">
               <div>Protocol <code>${escapeHtml(norm.interfaceAbi.protocol ?? 'islx-stdio/v1')}</code>${
                 norm.interfaceAbi.domain ? ` — domain <code>${escapeHtml(norm.interfaceAbi.domain)}</code>` : ''
               }</div>
               <span class="badge badge-info">stdio-abi</span>
             </div>
             ${renderTraceDrawer('Interface ABI Wire Schemas', norm.interfaceAbi)}
           </div>`
        : ''
    }
    ${
      norm.capabilityDependencies && norm.capabilityDependencies.length > 0
        ? `<h3>Linked Capability Dependencies (<code>.islxpkg</code>)</h3>
           ${norm.capabilityDependencies
             .map(
               (dep) => `<div class="item-card">
                 <div class="item-top">
                   <div><code>use capability "${escapeHtml(dep.capId)}" as ${escapeHtml(dep.alias)}</code></div>
                   <span class="badge ${dep.verified === false ? 'badge-danger' : 'badge-ok'}">${
                     dep.verified === false ? 'unverified' : '.islxpkg capability'
                   }</span>
                 </div>
                 ${renderTraceDrawer('Capability Envelope & Hash Receipt', dep)}
               </div>`
             )
             .join('')}`
        : ''
    }
    ${
      m.executableIrSummary
        ? `<h3>Executable IR</h3>
           <div class="item-card">
             <div class="item-top">
               <div>IR SHA-256: <code>${escapeHtml(m.executableIrSummary.irHash)}</code> · ${
                 m.executableIrSummary.imports?.length ?? 0
               } import(s) · ${
                 m.executableIrSummary.stateDecls.length
               } state field(s) · ${m.executableIrSummary.functions.length} function(s)</div>
               <span class="badge badge-info">executable-ir</span>
             </div>
             ${renderTraceDrawer('State Declarations, Imports & IR Metadata', {
               irHash: m.executableIrSummary.irHash,
               protocol: m.executableIrSummary.protocol,
               imports: m.executableIrSummary.imports ?? [],
               stateDecls: m.executableIrSummary.stateDecls,
             })}
           </div>
           ${m.executableIrSummary.functions
             .map(
               (fn) => `<div class="item-card">
                 <div class="item-top">
                   <div><code>${escapeHtml(fn.signature)}</code></div>
                   <span class="badge ${fn.exported ? 'badge-ok' : 'badge-info'}">${
                     fn.exported ? 'exported rpc' : 'internal fn'
                   }</span>
                 </div>
                 ${renderTraceDrawer('Static Call, Effect & Loop Bounds', {
                   declaredEffects: fn.declaredEffects,
                   statementCount: fn.statementCount,
                   whileLoopCount: fn.whileLoopCount,
                   maxLoopDepth: fn.maxLoopDepth,
                   branchCount: fn.branchCount,
                   directRecursion: fn.directRecursion,
                   calls: fn.calls,
                   performs: fn.performs,
                 })}
               </div>`
             )
             .join('')}`
        : ''
    }
  </section>

  <section id="layer-03" class="panel">
    <div class="panel-head">
      <h2>03 · Realizations</h2>
      ${
        evidenceReport
          ? `<span class="badge ${evidenceReport.observationalEquivalencePassed ? 'badge-ok' : 'badge-danger'}">${
              evidenceReport.observationalEquivalencePassed ? 'EQUIVALENCE PASSED' : 'EQUIVALENCE FAILED'
            }</span>`
          : '<span class="badge badge-warn">NOT EXECUTED</span>'
      }
    </div>
    ${
      realizations.length === 0
        ? '<p class="muted">No realizations registered or executed.</p>'
        : `<table><thead><tr><th>Realization</th><th>Kind</th><th>Passed / Total</th><th>Elapsed</th></tr></thead><tbody>${realizations
            .map(
              (r) =>
                `<tr><td><code>${escapeHtml(r.name)}</code></td><td>${escapeHtml(r.kind ?? '—')}</td><td>${
                  r.passed !== null ? `${escapeHtml(r.passed)}/${escapeHtml(r.total ?? '?')}` : '—'
                }</td><td>${r.elapsedMs !== null ? `${escapeHtml(r.elapsedMs)} ms` : '—'}</td></tr>`
            )
            .join('')}</tbody></table>`
    }
  </section>

  <section id="layer-04" class="panel">
    <div class="panel-head">
      <h2>04 · Evidence &amp; Challenger Audit</h2>
      <span class="pill">${
        evidenceReport ? `seeds: ${escapeHtml(evidenceReport.totalSeeds ?? evidenceReport.seedCount ?? '?')}` : 'no evidence'
      }</span>
    </div>

    <h3>Seeded Fault-World &amp; Live Webhook Races</h3>
    ${
      !evidenceReport
        ? '<p class="muted">No simulation evidence report supplied.</p>'
        : `<div class="metrics-row">
            <div class="metric"><span class="metric-label">Total Seeds</span><strong>${escapeHtml(evidenceReport.totalSeeds ?? evidenceReport.seedCount ?? '—')}</strong></div>
            <div class="metric"><span class="metric-label">All Passed</span><strong>${escapeHtml(evidenceReport.passedAll)}</strong></div>
            <div class="metric"><span class="metric-label">Replay Determinism</span><strong>${escapeHtml(evidenceReport.replayDeterminismPassed ?? '—')}</strong></div>
            <div class="metric"><span class="metric-label">Elapsed</span><strong>${escapeHtml(evidenceReport.elapsedMs ?? '—')} ms</strong></div>
          </div>
          ${renderTraceDrawer('Simulation Event & Webhook Counts', {
            ...(eventCounts ?? {}),
            webhookEventsCount: webhookEvents.length,
            sampleCapsuleSeed: m.capsule?.seed ?? 'none',
            sampleCapsuleHash: m.capsuleHash ?? 'none',
          })}`
    }

    <h3>Defective-Candidate Rejection Matrix</h3>
    ${
      defectiveMatrix.length === 0
        ? '<p class="muted">No defective-candidate negative control results supplied.</p>'
        : defectiveMatrix.length === 1 && defectiveMatrix[0].summaryOnly
          ? `<div class="callout ${defectiveMatrix[0].rejected ? 'callout-ok' : 'callout-danger'}"><strong>${escapeHtml(
              defectiveMatrix[0].rejectedCount
            )}/${escapeHtml(defectiveMatrix[0].total)} defective realizations rejected.</strong></div>`
          : `<div class="callout ${rejectedCount === defectiveMatrix.length ? 'callout-ok' : 'callout-danger'}"><strong>${rejectedCount}/${defectiveMatrix.length} defective realizations rejected.</strong></div>
          <table><thead><tr><th>Candidate</th><th>Status</th><th>Seed</th><th>Violations</th></tr></thead><tbody>${defectiveMatrix
            .map(
              (d) =>
                `<tr><td><code>${escapeHtml(d.name)}</code></td><td><span class="badge ${
                  d.rejected ? 'badge-ok' : 'badge-danger'
                }">${d.rejected ? 'REJECTED' : 'FAILED_TO_REJECT'}</span></td><td>${escapeHtml(
                  d.seed ?? '—'
                )}</td><td>${
                  d.violations.length > 0
                    ? d.violations.map((v) => `<code>${escapeHtml(v)}</code>`).join(' ')
                    : '<span class="muted">none</span>'
                }</td></tr>`
            )
            .join('')}</tbody></table>`
    }

    <h3>Challenger Loophole Audit</h3>
    ${
      !challenger
        ? '<p class="muted">No challenger audit report supplied.</p>'
        : `<div class="metrics-row">
            <div class="metric"><span class="metric-label">Passed</span><strong>${escapeHtml(challenger.passed)}</strong></div>
            <div class="metric"><span class="metric-label">Loopholes Found</span><strong>${escapeHtml(challenger.loopholesFound ?? 0)}</strong></div>
            <div class="metric"><span class="metric-label">Mutation Kill Rate</span><strong>${escapeHtml(challenger.mutationKillRate ?? '—')}</strong></div>
          </div>
          ${challenger.witnessResults
            .map((w) => {
              const isRejected = w.killed !== undefined ? w.killed === true : w.refinedRejects !== false;
              const detail = w.proposal ?? w.description ?? null;
              return `<div class="item-card">
                <div class="item-top">
                  <div><code>${escapeHtml(w.id ?? w.name ?? 'witness')}</code>${detail ? ` — ${escapeHtml(detail)}` : ''}</div>
                  <span class="badge ${isRejected ? 'badge-ok' : 'badge-danger'}">${
                    isRejected ? 'killed / rejected' : 'loophole open'
                  }</span>
                </div>
                ${renderTraceDrawer('Witness Synthesis Trace', w)}
              </div>`;
            })
            .join('')}`
    }

    <h3>Unresolved / Limitations</h3>
    <ul class="clean">
      ${m.limitations.map((l) => `<li>${escapeHtml(l)}</li>`).join('')}
    </ul>
  </section>

  <section id="lineage" class="panel">
    <div class="panel-head">
      <h2>Xyqos Lineage</h2>
      <span class="badge ${lineageAudit.valid ? 'badge-ok' : 'badge-danger'}">${
        lineageAudit.valid ? `CHAIN VALID (${lineageAudit.length})` : 'TAMPER / BROKEN ANCESTRY'
      }</span>
    </div>
    ${
      !lineageAudit.valid
        ? `<div class="callout callout-danger"><strong>Lineage Integrity Failure:</strong> ${escapeHtml(
            lineageAudit.errors.join('; ')
          )}</div>`
        : ''
    }
    ${
      lineageAudit.entries.length === 0
        ? '<p class="muted">No lineage entries recorded.</p>'
        : lineageAudit.entries
            .map(
              (e) => `<div class="item-card">
                <div class="item-top">
                  <div>[step ${escapeHtml(e.step)}] <code>${escapeHtml(e.kind)}</code> — ${escapeHtml(
                    e.summary || 'no summary'
                  )}</div>
                  <span class="badge ${e.valid ? 'badge-ok' : 'badge-danger'}">${
                    e.valid ? 'linked' : 'broken'
                  }</span>
                </div>
                ${renderTraceDrawer('Cryptographic Ancestry Receipt', {
                  step: e.step,
                  kind: e.kind,
                  parentHash: e.parentHash ?? 'genesis (null)',
                  nodeHash: e.nodeHash,
                  timestamp: e.timestamp ?? 'deterministic (none)',
                })}
              </div>`
            )
            .join('')
    }
  </section>
</main>

<script>
function toggleAllDrawers(openState) {
  var drawers = document.querySelectorAll('details.trace-drawer');
  for (var i = 0; i < drawers.length; i++) {
    drawers[i].open = Boolean(openState);
  }
}
</script>
</body>
</html>
`;
}
