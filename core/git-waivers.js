'use strict';
/**
 * Git-native waivers (`.guardefi/waivers.json`).
 * Replaces opaque database dismiss buttons with versioned, auditable overrides
 * requiring a justification, UTC expiration date, and exact 40-char git commit SHA
 * so teams can enforce dual-control natively via GitHub CODEOWNERS and signed commits.
 */
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');

const WAIVERS_REL_PATH = path.join('.guardefi', 'waivers.json');
const WAIVERS_SCHEMA = 'guardefi.git-waivers.v1';
const SHA_RE = /^[0-9a-f]{40}$/i;

function validateGitWaiver(entry, { now = Date.now(), currentCommitSha = null, isAncestor = null } = {}) {
  const errors = [];
  if (!entry || typeof entry !== 'object') return { valid: false, errors: ['Waiver must be an object.'] };
  if (typeof entry.ruleId !== 'string' || !entry.ruleId.trim()) errors.push('ruleId is required.');
  if (typeof entry.justification !== 'string' || entry.justification.trim().length < 12) {
    errors.push('justification must be at least 12 characters.');
  }
  const expMs = Date.parse(entry.expiresAt || '');
  if (!Number.isFinite(expMs)) errors.push('expiresAt must be a valid ISO-8601 UTC timestamp.');
  else if (expMs <= now) errors.push(`Waiver expired at ${entry.expiresAt}.`);
  if (typeof entry.commitSha !== 'string' || !SHA_RE.test(entry.commitSha.trim())) {
    errors.push('commitSha must be a full 40-character hexadecimal Git commit SHA.');
  } else if (isAncestor ? !isAncestor(entry.commitSha.trim()) : currentCommitSha && entry.commitSha.toLowerCase() !== currentCommitSha.toLowerCase()) {
    errors.push(`Waiver commit ${entry.commitSha.slice(0, 10)} is not in the history of HEAD${currentCommitSha ? ` ${currentCommitSha.slice(0, 10)}` : ''}.`);
  }
  return { valid: errors.length === 0, errors };
}

function loadGitWaivers(projectDir) {
  const file = path.join(projectDir, WAIVERS_REL_PATH);
  if (!fs.existsSync(file)) return { exists: false, path: file, waivers: [] };
  const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (raw?.schemaVersion !== WAIVERS_SCHEMA || !Array.isArray(raw.waivers)) {
    throw new Error(`${WAIVERS_REL_PATH} must use schemaVersion "${WAIVERS_SCHEMA}" with a waivers array.`);
  }
  return { exists: true, path: file, waivers: raw.waivers };
}

function addGitWaiver(projectDir, input) {
  const record = {
    id: input.id || `wvr_${randomUUID().slice(0, 12)}`,
    ruleId: String(input.ruleId || '').trim(),
    contract: input.contract ? String(input.contract).trim() : null,
    justification: String(input.justification || '').trim(),
    expiresAt: String(input.expiresAt || '').trim(),
    commitSha: String(input.commitSha || '').trim().toLowerCase(),
    approvers: Array.isArray(input.approvers) ? input.approvers.map(String).filter(Boolean) : [],
    createdAtUtc: new Date().toISOString(),
  };
  const check = validateGitWaiver(record);
  if (!check.valid) throw new Error(`Invalid waiver: ${check.errors.join(' ')}`);

  const loaded = fs.existsSync(path.join(projectDir, WAIVERS_REL_PATH))
    ? loadGitWaivers(projectDir)
    : { path: path.join(projectDir, WAIVERS_REL_PATH), waivers: [] };
  const next = [...loaded.waivers.filter((w) => w.id !== record.id), record];
  fs.mkdirSync(path.dirname(loaded.path), { recursive: true });
  fs.writeFileSync(
    loaded.path,
    JSON.stringify({ schemaVersion: WAIVERS_SCHEMA, waivers: next }, null, 2) + '\n',
    'utf8',
  );
  return { path: loaded.path, waiver: record, waivers: next };
}

function evaluateGitWaivers(findings, waivers, { now = Date.now(), currentCommitSha = null, isAncestor = null } = {}) {
  const activeWaivers = [];
  const rejectedWaivers = [];
  for (const w of waivers || []) {
    const check = validateGitWaiver(w, { now, currentCommitSha, isAncestor });
    if (check.valid) activeWaivers.push(w);
    else rejectedWaivers.push({ waiver: w, errors: check.errors });
  }

  const waived = [];
  const remaining = [];
  for (const finding of findings || []) {
    const id = finding.ruleId || finding.name || finding.id;
    const match = activeWaivers.find(
      (w) => w.ruleId === id && (!w.contract || w.contract === finding.contract),
    );
    if (match) waived.push({ finding, waiver: match });
    else remaining.push(finding);
  }
  return { activeWaivers, rejectedWaivers, waived, remaining };
}

module.exports = {
  WAIVERS_REL_PATH,
  WAIVERS_SCHEMA,
  validateGitWaiver,
  loadGitWaivers,
  addGitWaiver,
  evaluateGitWaivers,
};
