'use strict';
/**
 * Portable, self-contained `.guardefi` proof packet format (v1).
 * Bundles scrubbed evidence, pinned execution manifest, optional SARIF 2.1.0,
 * and git waivers under a canonical SHA-256 integrity seal so external auditors
 * or teammates can drag-and-drop the bundle into their own local GuardeFi app.
 */
const { createHash } = require('node:crypto');
const { canonical } = require('./canonical-json');
const { scrubObject } = require('./secret-scrub');
const { formatUtcTimestamp, toChecksumAddress, normalizeThreeState } = require('./enterprise-format');

const PACKET_SCHEMA = 'guardefi.packet.v1';

function createProofPacket({ evidence, manifest = null, sarif = null, gitWaivers = null }) {
  if (!evidence || typeof evidence !== 'object') {
    throw new Error('Cannot create proof packet without evidence.');
  }
  const body = scrubObject({
    schemaVersion: PACKET_SCHEMA,
    exportedAtUtc: new Date().toISOString(),
    evidence,
    manifest,
    sarif,
    gitWaivers: Array.isArray(gitWaivers) ? gitWaivers : null,
  });
  const packetSha256 = createHash('sha256').update(canonical(body), 'utf8').digest('hex');
  return {
    ...body,
    integrity: {
      algorithm: 'sha256',
      packetSha256,
    },
  };
}

function verifyProofPacket(input) {
  let parsed = input;
  if (typeof input === 'string') {
    try {
      parsed = JSON.parse(input);
    } catch (error) {
      return { valid: false, packet: null, reason: `Invalid JSON: ${error.message}` };
    }
  }
  if (!parsed || typeof parsed !== 'object') {
    return { valid: false, packet: null, reason: 'Proof packet must be a JSON object.' };
  }
  if (parsed.schemaVersion !== PACKET_SCHEMA) {
    return { valid: false, packet: null, reason: `Unsupported packet schema: ${parsed.schemaVersion || 'unknown'}` };
  }
  const claimed = parsed.integrity?.packetSha256;
  if (typeof claimed !== 'string' || !/^[0-9a-f]{64}$/i.test(claimed)) {
    return { valid: false, packet: null, reason: 'Missing or invalid SHA-256 packet seal.' };
  }
  const { integrity, ...body } = parsed;
  const computed = createHash('sha256').update(canonical(body), 'utf8').digest('hex');
  if (computed !== claimed.toLowerCase()) {
    return { valid: false, packet: null, reason: 'Packet integrity check failed — contents have been modified.' };
  }
  // The seal is a plain SHA-256: it catches accidental edits, not a deliberate re-seal.
  return { valid: true, authenticated: false, packet: parsed, reason: null, packetSha256: computed };
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// Official GuardeFi shield mark path verbatim from site/index.html (#gf-mark, viewBox 0 0 100 131.7)
const GUARDEFI_SHIELD_PATH = 'M2.0,28.88L2.17,42.45L3.19,42.28L2.17,43.3L2.0,51.95L2.85,65.18L5.22,74.85L8.11,81.8L12.69,89.94L18.79,98.08L34.82,114.79L39.06,118.86L40.33,118.78L39.99,119.63L49.92,129.72L76.46,103.17L86.3,90.79L89.86,84.86L93.25,77.39L95.63,70.1L97.66,59.58L46.78,59.58L46.86,73.41L52.8,65.27L90.88,65.35L87.31,77.56L81.55,88.59L72.73,99.1L54.75,115.22L54.75,105.04L81.04,83.67L81.38,70.78L55.17,70.69L51.7,74.34L76.63,74.51L76.63,81.8L49.83,102.66L49.75,119.88L44.91,114.71L45.25,99.44L22.52,82.48L22.86,75.19L19.13,75.19L19.13,84.69L40.5,101.31L40.5,110.98L27.1,99.1L15.4,84.86L15.57,69.93L22.01,69.76L22.01,44.15L47.96,28.88L47.96,15.48L27.53,27.95L10.99,36.69L10.99,60.43L14.47,60.35L14.72,39.06L44.23,22.44L43.98,26.76L18.11,41.94L18.28,65.69L11.84,65.86L11.92,77.14L9.46,71.63L7.43,62.47L7.09,32.45L26.34,23.37L50.08,8.61L62.13,16.93L71.8,22.69L92.74,32.28L92.49,53.9L97.66,53.48L98.0,28.88L83.67,23.03L71.8,16.93L61.96,10.82L50.08,2.0L35.5,12.35L25.32,18.45L13.28,24.39Z M25.75,46.52L26.25,56.53L25.75,79.26L27.36,79.34L49.92,96.47L72.56,78.75L66.03,78.66L50.76,89.18L33.55,75.36L33.21,49.24L50.76,37.96L69.42,47.29L87.74,47.29L87.91,35.92L71.46,28.12L57.55,20.32L57.12,15.31L53.48,12.69L53.05,27.53L57.04,29.14L57.12,24.98L69.42,31.34L83.84,38.3L83.41,42.96L76.37,43.05L51.1,30.49Z';

function verdictClassName(verdict) {
  const v = String(verdict || '').toUpperCase();
  if (['SHIP', 'PASS', 'PASSED', 'CLEAN', 'VALID', 'MATCHED', 'RECONCILED_MATCH', 'AUTHORIZED', 'PRESERVED', 'OBSERVED_LOW_RISK'].includes(v) || v.startsWith('FORK_VERIFIED')) {
    return 'verdict-ship';
  }
  if (['NO_SHIP', 'FAIL', 'FAILED', 'INVALID', 'BLOCKED', 'INVALIDATED', 'HIGH_RISK_SIGNALS'].includes(v) || v.startsWith('BLOCKED')) {
    return 'verdict-noship';
  }
  return 'verdict-review';
}

/**
 * Generates a self-contained, zero-CDN, official GuardeFi branded HTML report
 * (obsidian black, crisp white, phosphor-mint green matching guardefi.net) with
 * official SVG shield mark and subtle tiled vector watermark. Prints cleanly to PDF.
 */
function renderExecutiveHtml(packet, { context, brand, subtitle, title } = {}) {
  const ev = packet.evidence || {};
  const run = ev.run || ev;
  const manifest = packet.manifest || run.manifest || null;
  const contract = run.candidate?.name || run.contract || 'Smart Contract';
  const verdict = run.verdict || 'INCONCLUSIVE';
  const verdictCls = verdictClassName(verdict);
  const when = formatUtcTimestamp(packet.exportedAtUtc || run.at || new Date());
  const checks = [...(run.checks || []), ...(run.properties || []), ...(run.engine?.checks || [])];
  const totals = { PROVEN: 0, FALSIFIED: 0, INCONCLUSIVE: 0 };
  const rows = checks.map((c) => {
    const state = normalizeThreeState(c.status ?? c.state ?? (c.proven === true ? 'proven' : c.proven === false ? 'falsified' : 'inconclusive'));
    totals[state]++;
    return `<tr><td><code class="prop-name">${escapeHtml(c.name || c.id)}</code></td><td><span class="state-pill ${state}"><strong>${escapeHtml(state)}</strong></span></td><td class="detail-cell">${escapeHtml(c.detail || '—')}</td></tr>`;
  }).join('\n');

  const proposal = run.proposal ? `
    <section class="card">
      <div class="section-head"><span class="section-idx">02</span><h2>On-Chain Proposal Binding</h2></div>
      <dl class="facts-grid">
        <dt>Chain ID</dt><dd><code>${escapeHtml(run.proposal.chainId)}</code></dd>
        <dt>Proxy</dt><dd><code>${escapeHtml(toChecksumAddress(run.proposal.proxy || ''))}</code></dd>
        <dt>Candidate</dt><dd><code>${escapeHtml(toChecksumAddress(run.proposal.candidate?.address || ''))}</code></dd>
        <dt>Block</dt><dd><code>${escapeHtml(run.proposal.block ?? '—')}</code></dd>
      </dl>
    </section>` : '';

  const gitLine = manifest?.git?.commitSha
    ? `${manifest.git.commitSha}${manifest.git.dirty ? ` (DIRTY: ${manifest.git.dirtyFilesCount} uncommitted)` : ' (clean)'}`
    : 'Not recorded';

  const reportTitle = title || 'GuardeFi Verification Summary';
  const shortDigest = (packet.integrity?.packetSha256 || '').slice(0, 16) || 'offline-record';
  const resultsIdx = run.proposal ? '03' : '02';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(reportTitle)} — ${escapeHtml(contract)}</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #07100f;
    --bg2: #0a1615;
    --bg3: #0e1c1a;
    --deep: #040a09;
    --fg: #ffffff;
    --fg-soft: #e4eee8;
    --fg2: rgba(228, 238, 232, 0.72);
    --fg3: rgba(228, 238, 232, 0.52);
    --mint: #a6f0cc;
    --emerald: #10b981;
    --emerald-bg: rgba(16, 185, 129, 0.14);
    --line: rgba(166, 240, 204, 0.12);
    --line2: rgba(166, 240, 204, 0.24);
    --ok: #a6f0cc;
    --ok-bg: rgba(166, 240, 204, 0.11);
    --bad: #ff7b72;
    --bad-bg: rgba(255, 123, 114, 0.13);
    --warn: #e6c36b;
    --warn-bg: rgba(230, 195, 107, 0.13);
    --sans: "Geist", -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
    --mono: "Geist Mono", ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  }
  *, *::before, *::after { box-sizing: border-box; }
  html { background: var(--bg); }
  body {
    position: relative;
    margin: 0;
    min-height: 100vh;
    background-color: var(--bg);
    background-image:
      radial-gradient(ellipse 75% 42% at 50% -6%, rgba(166, 240, 204, 0.085), transparent 68%),
      linear-gradient(rgba(166, 240, 204, 0.032) 1px, transparent 1px),
      linear-gradient(90deg, rgba(166, 240, 204, 0.032) 1px, transparent 1px);
    background-size: 100% 100%, 88px 88px, 88px 88px;
    color: var(--fg-soft);
    font: 400 14.5px/1.6 var(--sans);
    -webkit-font-smoothing: antialiased;
    padding: 36px 20px 56px;
  }
  /* Full-page subtle inline vector watermark (zero external assets, CSP-clean) */
  .gf-watermark-bg {
    position: fixed;
    inset: 0;
    width: 100%;
    height: 100%;
    pointer-events: none;
    z-index: 0;
    opacity: 0.042;
    color: var(--mint);
  }
  .report-shell {
    position: relative;
    z-index: 1;
    max-width: 960px;
    margin: 0 auto;
  }
  /* Official GuardeFi top brand ribbon */
  .brand-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    padding: 12px 18px;
    margin-bottom: 18px;
    background: var(--deep);
    border: 1px solid var(--line2);
    border-radius: 10px;
  }
  .brand-lockup {
    display: inline-flex;
    align-items: center;
    gap: 12px;
  }
  .logo-crest {
    display: grid;
    place-items: center;
    width: 38px;
    height: 38px;
    border-radius: 9px;
    background: linear-gradient(180deg, #0d1d1a 0%, #050c0b 100%);
    border: 1px solid var(--line2);
    box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.08);
    flex-shrink: 0;
  }
  .logo-crest svg { width: 20px; height: 26px; color: var(--fg); }
  .brand-name {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .brand-wordmark {
    font: 600 15.5px/1 var(--sans);
    letter-spacing: -0.025em;
    color: var(--fg);
  }
  .brand-wordmark span { color: var(--mint); }
  .brand-sub {
    font: 500 10px/1 var(--mono);
    letter-spacing: 0.14em;
    text-transform: uppercase;
    color: var(--fg3);
  }
  .brand-right {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    justify-content: flex-end;
  }
  .client-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 5px 10px;
    border-radius: 999px;
    background: var(--bg3);
    border: 1px solid var(--line2);
    font: 500 11px/1 var(--mono);
    color: var(--fg);
  }
  .client-chip b { color: var(--mint); font-weight: 600; }
  .seal-chip {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 5px 10px;
    border-radius: 999px;
    background: rgba(166, 240, 204, 0.07);
    border: 1px solid var(--line2);
    font: 500 10.5px/1 var(--mono);
    letter-spacing: 0.06em;
    color: var(--mint);
  }
  .seal-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--mint);
    box-shadow: 0 0 8px var(--mint);
  }
  /* Hero report header */
  header.report-header {
    position: relative;
    overflow: hidden;
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 20px;
    padding: 26px 28px;
    margin-bottom: 18px;
    background: linear-gradient(135deg, var(--bg2) 0%, var(--bg3) 100%);
    border: 1px solid var(--line2);
    border-radius: 12px;
  }
  header.report-header::before {
    content: "";
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    height: 2px;
    background: linear-gradient(90deg, var(--mint), var(--emerald) 45%, transparent);
  }
  .header-watermark {
    position: absolute;
    right: 18px;
    bottom: -24px;
    width: 112px;
    height: 146px;
    color: var(--mint);
    opacity: 0.055;
    pointer-events: none;
  }
  .eyebrow {
    font: 500 10.5px/1 var(--mono);
    letter-spacing: 0.14em;
    text-transform: uppercase;
    color: var(--mint);
    margin-bottom: 10px;
  }
  h1 {
    margin: 0 0 8px;
    font: 500 28px/1.12 var(--sans);
    letter-spacing: -0.035em;
    color: var(--fg);
  }
  .meta-line {
    font: 400 13px/1.5 var(--mono);
    color: var(--fg2);
  }
  .meta-line strong { color: var(--fg); font-weight: 500; }
  .verdict {
    position: relative;
    z-index: 1;
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 10px 16px;
    border-radius: 8px;
    font: 700 13px/1 var(--mono);
    letter-spacing: 0.1em;
    text-transform: uppercase;
    white-space: nowrap;
    border: 1px solid currentColor;
  }
  .verdict-ship { background: var(--ok-bg); color: var(--ok); box-shadow: 0 0 24px -10px rgba(166, 240, 204, 0.55); }
  .verdict-noship { background: var(--bad-bg); color: var(--bad); }
  .verdict-review { background: var(--warn-bg); color: var(--warn); }
  .context-banner {
    margin: 0 0 18px;
    padding: 11px 16px;
    background: var(--bg2);
    border: 1px solid var(--line);
    border-left: 3px solid var(--mint);
    border-radius: 8px;
    font: 400 12.5px/1.5 var(--mono);
    color: var(--fg2);
  }
  /* Three-state summary KPI grid */
  .summary {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 12px;
    margin: 0 0 18px;
  }
  .summary div {
    position: relative;
    padding: 16px 18px;
    background: var(--bg2);
    border: 1px solid var(--line);
    border-top: 3px solid currentColor;
    border-radius: 10px;
    font: 500 11px/1.3 var(--mono);
    letter-spacing: 0.08em;
    text-transform: uppercase;
  }
  .summary b {
    display: block;
    margin-bottom: 4px;
    font: 600 30px/1.05 var(--mono);
    letter-spacing: -0.03em;
    font-variant-numeric: tabular-nums;
    color: var(--fg);
  }
  .summary .PROVEN { color: var(--ok); }
  .summary .PROVEN b { color: var(--ok); }
  .summary .FALSIFIED { color: var(--bad); }
  .summary .FALSIFIED b { color: var(--bad); }
  .summary .INCONCLUSIVE { color: var(--warn); }
  .summary .INCONCLUSIVE b { color: var(--warn); }
  /* Sections & cards */
  section.card {
    position: relative;
    background: var(--bg2);
    border: 1px solid var(--line);
    border-radius: 12px;
    padding: 20px 24px;
    margin-bottom: 16px;
  }
  .section-head {
    display: flex;
    align-items: center;
    gap: 10px;
    margin-bottom: 14px;
    padding-bottom: 10px;
    border-bottom: 1px solid var(--line);
  }
  .section-idx {
    font: 600 10.5px/1 var(--mono);
    color: var(--mint);
    padding: 4px 7px;
    border: 1px solid var(--line2);
    border-radius: 4px;
    background: var(--deep);
  }
  h2 {
    margin: 0;
    font: 500 13px/1 var(--mono);
    text-transform: uppercase;
    letter-spacing: 0.1em;
    color: var(--fg);
  }
  dl.facts-grid {
    display: grid;
    grid-template-columns: 185px 1fr;
    gap: 10px 18px;
    margin: 0;
    font-size: 13px;
  }
  dt {
    font: 500 11px/1.6 var(--mono);
    text-transform: uppercase;
    letter-spacing: 0.07em;
    color: var(--fg3);
  }
  dd {
    margin: 0;
    color: var(--fg);
    font-variant-numeric: tabular-nums;
    overflow-wrap: anywhere;
  }
  code {
    font-family: var(--mono);
    font-size: 12px;
    color: var(--fg-soft);
    background: rgba(166, 240, 204, 0.07);
    padding: 2px 6px;
    border-radius: 4px;
  }
  .prop-name { color: var(--fg); background: rgba(255, 255, 255, 0.06); }
  .table-wrap { overflow-x: auto; border: 1px solid var(--line); border-radius: 8px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { border-bottom: 1px solid var(--line); padding: 11px 12px; text-align: left; vertical-align: top; }
  tbody tr:last-child td { border-bottom: none; }
  tbody tr:nth-child(even) { background: rgba(166, 240, 204, 0.02); }
  thead th {
    background: var(--deep);
    font: 600 10.5px/1 var(--mono);
    text-transform: uppercase;
    letter-spacing: 0.09em;
    color: var(--fg3);
  }
  .detail-cell { color: var(--fg2); overflow-wrap: anywhere; }
  .state-pill {
    display: inline-block;
    padding: 3px 9px;
    border-radius: 999px;
    font: 600 10.5px/1.2 var(--mono);
    letter-spacing: 0.06em;
    border: 1px solid currentColor;
    white-space: nowrap;
  }
  .state-pill.PROVEN { color: var(--ok); background: var(--ok-bg); }
  .state-pill.FALSIFIED { color: var(--bad); background: var(--bad-bg); }
  .state-pill.INCONCLUSIVE { color: var(--warn); background: var(--warn-bg); }
  p, td { overflow-wrap: anywhere; }
  /* Official footer */
  footer.report-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    flex-wrap: wrap;
    margin-top: 22px;
    padding: 16px 20px;
    background: var(--deep);
    border: 1px solid var(--line);
    border-radius: 10px;
    font: 400 11.5px/1.55 var(--mono);
    color: var(--fg3);
  }
  .footer-brand {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    color: var(--fg2);
  }
  .footer-brand svg { width: 14px; height: 18px; color: var(--mint); }
  @media (max-width: 640px) {
    body { padding: 18px 12px 32px; }
    .brand-bar { flex-direction: column; align-items: flex-start; }
    header.report-header { flex-direction: column; padding: 20px; }
    .summary { grid-template-columns: 1fr; }
    dl.facts-grid { grid-template-columns: 1fr; gap: 4px; }
    dd { margin-bottom: 10px; }
    th, td { padding: 8px 8px; }
  }
  @media print {
    :root {
      color-scheme: light;
      --bg: #ffffff;
      --bg2: #ffffff;
      --bg3: #f5fbf8;
      --deep: #f4f7f5;
      --fg: #07100f;
      --fg-soft: #111b19;
      --fg2: #34433e;
      --fg3: #52635d;
      --mint: #059669;
      --emerald: #047857;
      --line: #d4e2dc;
      --line2: #07100f;
      --ok: #065f46;
      --ok-bg: #ecfdf5;
      --bad: #991b1b;
      --bad-bg: #fef2f2;
      --warn: #854d0e;
      --warn-bg: #fefce8;
    }
    html, body {
      background: #ffffff !important;
      padding: 0;
      -webkit-print-color-adjust: exact;
      print-color-adjust: exact;
    }
    .gf-watermark-bg { opacity: 0.055; color: #059669; }
    .logo-crest { background: #07100f !important; border-color: #059669 !important; }
    .logo-crest svg { color: #ffffff !important; }
    code { background: #f0f5f2; color: #07100f; }
    tr, .summary, section.card, header.report-header { break-inside: avoid; }
  }
</style>
</head>
<body>
  <svg class="gf-watermark-bg" aria-hidden="true" focusable="false" xmlns="http://www.w3.org/2000/svg">
    <defs>
      <pattern id="gf-wm-tile" width="280" height="220" patternUnits="userSpaceOnUse" patternTransform="rotate(-24)">
        <g transform="translate(22 24) scale(0.38)">
          <path fill="currentColor" d="${GUARDEFI_SHIELD_PATH}"/>
        </g>
        <text x="72" y="54" fill="currentColor" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="11" font-weight="700" letter-spacing="3">GUARDEFI</text>
        <text x="72" y="70" fill="currentColor" font-family="ui-monospace,SFMono-Regular,Menlo,monospace" font-size="8.5" letter-spacing="2">VERIFICATION RECORD</text>
      </pattern>
    </defs>
    <rect width="100%" height="100%" fill="url(#gf-wm-tile)"/>
  </svg>

  <div class="report-shell">
    <div class="brand-bar">
      <div class="brand-lockup">
        <span class="logo-crest" aria-hidden="true">
          <svg viewBox="0 0 100 131.7" xmlns="http://www.w3.org/2000/svg"><path fill="currentColor" d="${GUARDEFI_SHIELD_PATH}"/></svg>
        </span>
        <div class="brand-name">
          <div class="brand-wordmark">Guarde<span>Fi</span></div>
          <div class="brand-sub">Official Security Verification Report</div>
        </div>
      </div>
      <div class="brand-right">
        ${brand ? `<span class="client-chip">Prepared for <b>${escapeHtml(brand)}</b></span>` : ''}
        <span class="seal-chip"><span class="seal-dot" aria-hidden="true"></span>SHA-256 · ${escapeHtml(shortDigest)}</span>
      </div>
    </div>

    <header class="report-header">
      <svg class="header-watermark" viewBox="0 0 100 131.7" aria-hidden="true" focusable="false" xmlns="http://www.w3.org/2000/svg"><path fill="currentColor" d="${GUARDEFI_SHIELD_PATH}"/></svg>
      <div>
        <div class="eyebrow">Cryptographic Release &amp; Upgrade Assurance</div>
        <h1>${escapeHtml(reportTitle)}</h1>
        <div class="meta-line"><strong>${escapeHtml(contract)}</strong> · Generated ${escapeHtml(when)}${subtitle ? ` · ${escapeHtml(subtitle)}` : ''}</div>
      </div>
      <span class="verdict ${verdictCls}">${escapeHtml(verdict)}</span>
    </header>

    ${context ? `<p class="context-banner">${escapeHtml(context)}</p>` : ''}

    <div class="summary">
      <div class="FALSIFIED"><b>${totals.FALSIFIED}</b>Falsified</div>
      <div class="INCONCLUSIVE"><b>${totals.INCONCLUSIVE}</b>Inconclusive</div>
      <div class="PROVEN"><b>${totals.PROVEN}</b>Proven</div>
    </div>

    <section class="card">
      <div class="section-head"><span class="section-idx">01</span><h2>Execution Manifest &amp; Integrity Seal</h2></div>
      <dl class="facts-grid">
        <dt>Packet SHA-256</dt><dd><code>${escapeHtml(packet.integrity?.packetSha256 || '—')}</code></dd>
        <dt>Manifest SHA-256</dt><dd><code>${escapeHtml(manifest?.manifestSha256 || '—')}</code></dd>
        <dt>Git Commit</dt><dd><code>${escapeHtml(gitLine)}</code></dd>
        <dt>Candidate Bytecode</dt><dd><code>${escapeHtml(run.candidate?.bytecodeHash || run.codehash || '—')}</code></dd>
        <dt>Specification Hash</dt><dd><code>${escapeHtml(run.specHash || '—')}</code></dd>
      </dl>
    </section>

    ${proposal}

    <section class="card">
      <div class="section-head"><span class="section-idx">${resultsIdx}</span><h2>Three-State Verification Results (${checks.length})</h2></div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Property</th><th>State</th><th>Detail</th></tr></thead>
          <tbody>${rows || '<tr><td colspan="3">No individual properties recorded.</td></tr>'}</tbody>
        </table>
      </div>
    </section>

    <footer class="report-footer">
      <span class="footer-brand">
        <svg viewBox="0 0 100 131.7" aria-hidden="true" xmlns="http://www.w3.org/2000/svg"><path fill="currentColor" d="${GUARDEFI_SHIELD_PATH}"/></svg>
        <span>GuardeFi Security Platform · guardefi.net · support@guardefi.net</span>
      </span>
      <span>Generated offline by GuardeFi. Zero external assets. Counts describe recorded checks. This summary does not authorize a release.</span>
    </footer>
  </div>
</body>
</html>`;
}

module.exports = {
  PACKET_SCHEMA,
  GUARDEFI_SHIELD_PATH,
  createProofPacket,
  verifyProofPacket,
  renderExecutiveHtml,
};
