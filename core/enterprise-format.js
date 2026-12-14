'use strict';
/**
 * Enterprise formatting utilities shared by CLI, Desktop backend, and tests:
 * - Canonical UTC timestamps (`YYYY-MM-DD HH:MM:SS UTC`)
 * - EIP-55 checksummed Ethereum addresses via pure-JS Keccak-256
 * - Chain-aware block explorer URLs
 * - Strict three-state verdict normalization (PROVEN / FALSIFIED / INCONCLUSIVE)
 * - Copy-as-Markdown & Copy-as-CLI generators (with automatic secret scrubbing)
 */
const { keccak256 } = require('./keccak');
const { scrubSecrets } = require('./secret-scrub');

const EXPLORERS = Object.freeze({
  1: 'https://etherscan.io',
  10: 'https://optimistic.etherscan.io',
  56: 'https://bscscan.com',
  100: 'https://gnosisscan.io',
  137: 'https://polygonscan.com',
  8453: 'https://basescan.org',
  42161: 'https://arbiscan.io',
  43114: 'https://snowtrace.io',
  11155111: 'https://sepolia.etherscan.io',
});

/**
 * Format an ISO string, Date, or epoch ms as `YYYY-MM-DD HH:MM:SS UTC`.
 */
function formatUtcTimestamp(input) {
  if (input === null || input === undefined || input === '') return '—';
  const d = input instanceof Date ? input : new Date(input);
  if (Number.isNaN(d.getTime())) return String(input);
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ` +
    `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`;
}

/**
 * Convert a 20-byte hex address to EIP-55 mixed-case checksum format.
 * Returns the original input unchanged if it is not a valid 40-hex-char 0x address.
 */
function toChecksumAddress(address) {
  if (typeof address !== 'string') return '';
  const trimmed = address.trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(trimmed)) return trimmed;
  const lower = trimmed.slice(2).toLowerCase();
  const hash = keccak256(lower).slice(2);
  let out = '0x';
  for (let i = 0; i < 40; i++) {
    out += parseInt(hash[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  }
  return out;
}

function shortChecksumAddress(address) {
  const full = toChecksumAddress(address);
  if (!/^0x[0-9a-fA-F]{40}$/.test(full)) return full;
  return `${full.slice(0, 6)}…${full.slice(-4)}`;
}

function formatLabeledAddress(address, label) {
  const short = shortChecksumAddress(address);
  return label ? `${label} (${short})` : short;
}

function explorerUrlFor(value, chainId = 1, kind = 'address') {
  const base = EXPLORERS[Number(chainId)] || EXPLORERS[1];
  const clean = typeof value === 'string' ? value.trim() : '';
  if (!clean) return base;
  if (kind === 'tx' && /^0x[0-9a-fA-F]{64}$/.test(clean)) return `${base}/tx/${clean}`;
  if (kind === 'block' && /^\d+$/.test(clean)) return `${base}/block/${clean}`;
  if (/^0x[0-9a-fA-F]{40}$/.test(clean)) return `${base}/address/${toChecksumAddress(clean)}`;
  return base;
}

/**
 * Strict three-state normalization:
 *   PROVEN        — mathematically proved / satisfied with zero counterexamples
 *   FALSIFIED     — violated / failed / counterexample found / NO_SHIP
 *   INCONCLUSIVE  — timeout, solver error, bounded/partial coverage, unknown, or RPC hiccup
 * Never collapses timeout, error, or bounded into PROVEN.
 */
function normalizeThreeState(raw) {
  if (raw === true) return 'PROVEN';
  if (raw === false) return 'FALSIFIED';
  const s = String(raw || '').trim().toLowerCase();
  if (['proven', 'passed', 'pass', 'satisfied', 'ship', 'complete'].includes(s)) return 'PROVEN';
  if (['falsified', 'violated', 'failed', 'fail', 'no_ship', 'counterexample', 'rejected'].includes(s)) return 'FALSIFIED';
  return 'INCONCLUSIVE';
}

function formatFindingMarkdown(finding, meta = {}) {
  const state = normalizeThreeState(finding.state || finding.status || (finding.proven === true ? 'proven' : finding.proven === false ? 'falsified' : 'inconclusive'));
  const badge = state === 'PROVEN' ? 'PASS (PROVEN)' : state === 'FALSIFIED' ? 'FAIL (FALSIFIED)' : 'INCONCLUSIVE';
  const lines = [
    `### [${badge}] \`${finding.name || finding.id || 'check'}\``,
  ];
  if (meta.contract) lines.push(`- **Contract:** \`${meta.contract}\`${meta.baseline ? ` (baseline \`${meta.baseline}\`)` : ''}`);
  if (meta.commitSha) lines.push(`- **Commit:** \`${meta.commitSha.slice(0, 12)}\`${meta.dirty ? ' *(dirty working tree)*' : ''}`);
  if (finding.location) lines.push(`- **Location:** \`${finding.location}\``);
  if (finding.detail) lines.push(`- **Detail:** ${scrubSecrets(String(finding.detail))}`);
  if (finding.counterexample && typeof finding.counterexample === 'object' && Object.keys(finding.counterexample).length) {
    const ce = Object.entries(finding.counterexample).map(([k, v]) => `${k}=${v}`).join(', ');
    lines.push(`- **Counterexample:** \`${scrubSecrets(ce)}\``);
  } else if (typeof finding.counterexample === 'string' && finding.counterexample.trim()) {
    lines.push(`- **Counterexample:** \`${scrubSecrets(finding.counterexample.trim())}\``);
  }
  const cmd = formatReproCommand(finding, meta);
  if (cmd) lines.push('', '```bash', cmd, '```');
  return lines.join('\n');
}

function formatRunMarkdown(run, meta = {}) {
  const verdict = run.verdict || 'INCONCLUSIVE';
  const when = formatUtcTimestamp(run.at || meta.timestampUtc || new Date());
  const contract = run.contract || run.candidate?.name || 'Contract';
  const baseline = run.baseline?.name || (typeof run.baseline === 'string' ? run.baseline : null);
  const props = Array.isArray(run.properties) ? run.properties : Array.isArray(run.checks) ? run.checks : [];
  const counts = { PROVEN: 0, FALSIFIED: 0, INCONCLUSIVE: 0 };
  for (const p of props) {
    const st = normalizeThreeState(p.status ?? p.state ?? (p.proven === true ? 'proven' : p.proven === false ? 'falsified' : 'inconclusive'));
    counts[st]++;
  }
  const lines = [
    `## GuardeFi Verification Report — \`${verdict}\``,
    '',
    `- **Contract:** \`${contract}\`${baseline ? ` vs \`${baseline}\`` : ''}`,
    `- **Timestamp:** ${when}`,
  ];
  if (meta.commitSha) lines.push(`- **Git:** \`${meta.commitSha.slice(0, 12)}\`${meta.dirty ? ' (dirty working tree)' : ' (clean)'}`);
  if (run.codehash || run.candidate?.bytecodeHash) lines.push(`- **Bytecode Hash:** \`${run.codehash || run.candidate.bytecodeHash}\``);
  if (meta.digest) lines.push(`- **Evidence Digest:** \`${meta.digest}\``);
  lines.push(`- **Summary:** ${counts.PROVEN} PROVEN · ${counts.FALSIFIED} FALSIFIED · ${counts.INCONCLUSIVE} INCONCLUSIVE`);
  if (props.length) {
    lines.push('', '| Property | Verdict | Detail |', '| --- | --- | --- |');
    for (const p of props) {
      const st = normalizeThreeState(p.status ?? p.state ?? (p.proven === true ? 'proven' : p.proven === false ? 'falsified' : 'inconclusive'));
      const detail = scrubSecrets(String(p.detail || '')).replace(/\|/g, '\\|').slice(0, 120);
      lines.push(`| \`${p.name || p.id}\` | **${st}** | ${detail || '—'} |`);
    }
  }
  const cmd = formatReproCommand({ name: props.find((p) => normalizeThreeState(p.status ?? p.proven) !== 'PROVEN')?.name }, { contract, baseline });
  if (cmd) lines.push('', '### Reproduce Locally', '```bash', cmd, '```');
  return lines.join('\n');
}

function formatReproCommand(finding = {}, meta = {}) {
  const safeName = (v) => String(v || '').replace(/[^A-Za-z0-9_.:/-]/g, '');
  const contract = safeName(meta.contract);
  const baseline = safeName(meta.baseline);
  const prop = safeName(finding.name || finding.id);
  if (prop && /^check_|^test_|^invariant_/.test(prop)) {
    const target = contract ? `--match-contract ${contract} ` : '';
    return `forge test ${target}--match-test ${prop} -vvvv`;
  }
  if (contract && baseline) return `npx @guardefi/cli check . ${contract} ${baseline} --repro`;
  if (contract) return `npx @guardefi/cli check . ${contract} --repro`;
  return 'npx @guardefi/cli check . --repro';
}

module.exports = {
  EXPLORERS,
  formatUtcTimestamp,
  toChecksumAddress,
  shortChecksumAddress,
  formatLabeledAddress,
  explorerUrlFor,
  normalizeThreeState,
  formatFindingMarkdown,
  formatRunMarkdown,
  formatReproCommand,
};
