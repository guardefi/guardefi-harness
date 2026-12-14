'use strict';
/**
 * Git-native repository configuration (`.guardefi/constitution.toml`).
 * Versioned right inside the project repo so policy thresholds, solver guardrails,
 * and protected invariants go through normal Pull Requests and CODEOWNERS review.
 */
const fs = require('node:fs');
const path = require('node:path');

const CONFIG_REL_PATH = path.join('.guardefi', 'constitution.toml');

const DEFAULT_CONFIG = Object.freeze({
  policy: {
    require_clean_git: true,
    fail_on_inconclusive: true,
    waiver_file: '.guardefi/waivers.json',
    toolchain_lock: '.guardefi/toolchain.lock.json',
  },
  guardrails: {
    max_workers: 4,
    max_memory_mb: 4096,
    per_invariant_timeout_sec: 120,
  },
  rules: {
    invariants: ['storage_layout_preserved', 'no_unrestricted_selfdestruct', 'access_control_preserved'],
    protected_paths: ['src/', 'contracts/'],
    severity_fail_threshold: 'high',
  },
});

function parseScalar(raw) {
  const s = raw.trim();
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (/^-?\d+$/.test(s)) return Number(s);
  if (/^-?\d+\.\d+$/.test(s)) return Number(s);
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    const items = [];
    let current = '';
    let quote = null;
    for (let i = 0; i < inner.length; i++) {
      const ch = inner[i];
      if (quote) {
        current += ch;
        if (ch === quote && inner[i - 1] !== '\\') quote = null;
      } else if (ch === '"' || ch === "'") {
        quote = ch;
        current += ch;
      } else if (ch === ',') {
        if (current.trim()) items.push(parseScalar(current));
        current = '';
      } else {
        current += ch;
      }
    }
    if (current.trim()) items.push(parseScalar(current));
    return items;
  }
  return s;
}

function stripComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === quote && line[i - 1] !== '\\') quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

function parseSimpleToml(text) {
  const root = {};
  let section = root;
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = stripComment(rawLine).trim();
    if (!line) continue;
    const secMatch = /^\[([A-Za-z0-9_.-]+)\]$/.exec(line);
    if (secMatch) {
      const name = secMatch[1];
      section = (root[name] ||= {});
      continue;
    }
    const eq = line.indexOf('=');
    if (eq > 0) {
      const key = line.slice(0, eq).trim();
      const val = line.slice(eq + 1).trim();
      section[key] = parseScalar(val);
    }
  }
  return root;
}

function serializeToml(config) {
  const merged = {
    policy: { ...DEFAULT_CONFIG.policy, ...(config?.policy || {}) },
    guardrails: { ...DEFAULT_CONFIG.guardrails, ...(config?.guardrails || {}) },
    rules: { ...DEFAULT_CONFIG.rules, ...(config?.rules || {}) },
  };
  const fmt = (v) => {
    if (Array.isArray(v)) return `[${v.map((x) => JSON.stringify(String(x))).join(', ')}]`;
    if (typeof v === 'string') return JSON.stringify(v);
    return String(v);
  };
  const lines = [
    '# GuardeFi Git-Native Constitution & Guardrails',
    '# Commit this file to enforce reviewable policy changes through Pull Requests.',
    '',
  ];
  for (const [sec, fields] of Object.entries(merged)) {
    lines.push(`[${sec}]`);
    for (const [k, v] of Object.entries(fields)) {
      lines.push(`${k} = ${fmt(v)}`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

function loadRepoConfig(projectDir) {
  if (!projectDir) return { exists: false, path: null, config: DEFAULT_CONFIG };
  const file = path.join(projectDir, CONFIG_REL_PATH);
  if (!fs.existsSync(file)) return { exists: false, path: file, config: DEFAULT_CONFIG };
  const parsed = parseSimpleToml(fs.readFileSync(file, 'utf8'));
  return {
    exists: true,
    path: file,
    config: {
      policy: { ...DEFAULT_CONFIG.policy, ...(parsed.policy || {}) },
      guardrails: { ...DEFAULT_CONFIG.guardrails, ...(parsed.guardrails || {}) },
      rules: { ...DEFAULT_CONFIG.rules, ...(parsed.rules || {}) },
    },
  };
}

function initRepoConfig(projectDir, overrides = {}) {
  const file = path.join(projectDir, CONFIG_REL_PATH);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const text = serializeToml(overrides);
  fs.writeFileSync(file, text, 'utf8');
  return loadRepoConfig(projectDir);
}

module.exports = {
  CONFIG_REL_PATH,
  DEFAULT_CONFIG,
  parseSimpleToml,
  serializeToml,
  loadRepoConfig,
  initRepoConfig,
};
