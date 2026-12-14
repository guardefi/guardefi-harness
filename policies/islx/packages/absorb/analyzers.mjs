// Deterministic Static Legacy Code Analyzer for `islx absorb`.
// Supports TypeScript/JavaScript (.ts/.tsx/.js/.mjs/.cjs), Python (.py), and Rust (.rs).
// Zero external dependencies, zero LLM calls, 100% deterministic line-accurate extraction.

import { createHash } from 'node:crypto';
import { extname } from 'node:path';

export const SUPPORTED_LANGUAGES = Object.freeze(['typescript', 'javascript', 'python', 'rust']);

export const SILENT_ASSUMPTION_CATEGORIES = Object.freeze({
  implicitRetryPolicy: Object.freeze({
    id: 'implicitRetryPolicy',
    title: 'Implicit Retry & Indeterminate Network Reconciliation Policy',
    summary: 'External submission or network calls retry blindly or leave timeout reconciliation unspecified.',
    mappedHazards: Object.freeze(['indeterminate-external-effect']),
    recommendedDecisions: Object.freeze({ 'indeterminate-external-effect': 'reconcile-before-retry' }),
  }),
  implicitNumericRepresentation: Object.freeze({
    id: 'implicitNumericRepresentation',
    title: 'Implicit Numeric Representation & Overflow Semantics',
    summary: 'Uses IEEE-754 floating-point currency math or implicit wrapping integer arithmetic without locked policy.',
    mappedHazards: Object.freeze(['scarcity-contention', 'signed-overflow-policy']),
    recommendedDecisions: Object.freeze({
      'scarcity-contention': 'first-atomic-reservation-wins',
      'signed-overflow-policy': 'trap-integer-overflow',
    }),
  }),
  implicitErrorHandling: Object.freeze({
    id: 'implicitErrorHandling',
    title: 'Implicit Error Handling & Silent Failure Swallowing',
    summary: 'Catches/discards failures silently (`catch {}`, `except: pass`, `let _ =`) or skips fail-closed integrity checks.',
    mappedHazards: Object.freeze(['corrupt-frame-policy', 'indeterminate-external-effect']),
    recommendedDecisions: Object.freeze({
      'corrupt-frame-policy': 'fail-closed-checksum-error',
      'indeterminate-external-effect': 'reconcile-before-retry',
    }),
  }),
  implicitConcurrencyModel: Object.freeze({
    id: 'implicitConcurrencyModel',
    title: 'Implicit Concurrency, Contention & Webhook Idempotency Model',
    summary: 'Mutates shared balances, sessions, or versioned state without atomic reservation, CAS rejection, or webhook dedup.',
    mappedHazards: Object.freeze(['scarcity-contention', 'late-or-duplicate-webhook', 'cas-conflict-policy']),
    recommendedDecisions: Object.freeze({
      'scarcity-contention': 'first-atomic-reservation-wins',
      'late-or-duplicate-webhook': 'idempotent-monotonic-settlement',
      'cas-conflict-policy': 'reject-version-mismatch',
    }),
  }),
  implicitDeleteSemantics: Object.freeze({
    id: 'implicitDeleteSemantics',
    title: 'Implicit Deletion, Lifecycle & TTL Expiration Semantics',
    summary: 'Hard-deletes accounts or resets version watermarks on delete/compact, or drifts on TTL expiration boundaries.',
    mappedHazards: Object.freeze(['referential-lifecycle-deletion', 'delete-tombstone-policy', 'ttl-expiration-policy']),
    recommendedDecisions: Object.freeze({
      'referential-lifecycle-deletion': 'block-while-pending',
      'delete-tombstone-policy': 'monotonic-version-across-deletes',
      'ttl-expiration-policy': 'strict-at-or-after-expiry',
    }),
  }),
  implicitMemoryBound: Object.freeze({
    id: 'implicitMemoryBound',
    title: 'Implicit Pre-Allocation Memory & Output Budget Bounds',
    summary: 'Allocates buffers from untrusted header/input lengths before enforcing a strict output memory ceiling.',
    mappedHazards: Object.freeze(['decompression-bomb-policy']),
    recommendedDecisions: Object.freeze({ 'decompression-bomb-policy': 'enforce-max-output-budget' }),
  }),
});

export const DEFECT_CATALOG = Object.freeze({
  FLOAT_CURRENCY_ROUNDING: Object.freeze({
    code: 'FLOAT_CURRENCY_ROUNDING',
    severity: 'critical',
    title: 'IEEE-754 Floating-Point Currency Arithmetic',
    remediation: 'Represent all monetary amounts in integer minor units (Int / i64 cents) with exact conservation invariants.',
  }),
  BLIND_RETRY_WITHOUT_RECONCILE: Object.freeze({
    code: 'BLIND_RETRY_WITHOUT_RECONCILE',
    severity: 'critical',
    title: 'Blind Retry Loop Without Provider Lookup Reconciliation',
    remediation: 'Lock `indeterminate-external-effect: reconcile-before-retry` and call `lookup` before retrying any timed-out submit.',
  }),
  SILENT_CATCH_SWALLOW: Object.freeze({
    code: 'SILENT_CATCH_SWALLOW',
    severity: 'high',
    title: 'Silent Error Swallowing',
    remediation: 'Propagate deterministic failure statuses (`crashed`, `unknown`, `rejected`) via explicit algebraic effects instead of swallowing exceptions.',
  }),
  MISSING_ACTOR_AUTHORITY: Object.freeze({
    code: 'MISSING_ACTOR_AUTHORITY',
    severity: 'critical',
    title: 'Missing Actor == Sender Authorization Check',
    remediation: 'Enforce immutable safety axiom `input.actor == input.sender` and `input.requestedRecipient == input.reviewedRecipient` as preconditions.',
  }),
  DUPLICATE_WEBHOOK_UNCHECKED: Object.freeze({
    code: 'DUPLICATE_WEBHOOK_UNCHECKED',
    severity: 'critical',
    title: 'Non-Idempotent Duplicate Webhook Double-Credit',
    remediation: 'Lock `late-or-duplicate-webhook: idempotent-monotonic-settlement` and ignore already-settled deliveries/transfers.',
  }),
  ABA_VERSION_RESET_ON_DELETE: Object.freeze({
    code: 'ABA_VERSION_RESET_ON_DELETE',
    severity: 'critical',
    title: 'ABA Version Watermark Reset on Delete/Compaction',
    remediation: 'Lock `delete-tombstone-policy: monotonic-version-across-deletes` and retain per-key `VersionWatermark.maxVersion` monotonically.',
  }),
  UNBOUNDED_LENGTH_ALLOCATION: Object.freeze({
    code: 'UNBOUNDED_LENGTH_ALLOCATION',
    severity: 'critical',
    title: 'Unbounded Pre-Budget Length Allocation (Decompression Bomb)',
    remediation: 'Lock `decompression-bomb-policy: enforce-max-output-budget` and check `rawLength <= maxOutputBytes` BEFORE allocating output buffers.',
  }),
  TTL_BOUNDARY_DRIFT: Object.freeze({
    code: 'TTL_BOUNDARY_DRIFT',
    severity: 'high',
    title: 'TTL Expiration Boundary Drift (`<` vs `<=`)',
    remediation: 'Lock `ttl-expiration-policy: strict-at-or-after-expiry` so entries with `nowMs >= expiresAtMs` are uniformly expired.',
  }),
  IMPLICIT_WRAPPING_ARITHMETIC: Object.freeze({
    code: 'IMPLICIT_WRAPPING_ARITHMETIC',
    severity: 'high',
    title: 'Implicit Wrapping Integer Arithmetic Without Locked Overflow Policy',
    remediation: 'Replace unchecked `wrapping_*` arithmetic with checked `i64_checked_add`/`i64_checked_sub`/`i64_checked_mul` trapping on overflow.',
  }),
  MISSING_CHECKSUM_VERIFICATION: Object.freeze({
    code: 'MISSING_CHECKSUM_VERIFICATION',
    severity: 'high',
    title: 'Unverified Binary Frame Checksum (CRC-32 Ignored)',
    remediation: 'Lock `corrupt-frame-policy: fail-closed-checksum-error` and verify IEEE 802.3 CRC-32 fail-closed before returning bytes.',
  }),
});

export function detectLanguage(filename = '', source = '') {
  const ext = extname(String(filename || '')).toLowerCase();
  if (ext === '.ts' || ext === '.tsx' || ext === '.mts' || ext === '.cts') return 'typescript';
  if (ext === '.js' || ext === '.jsx' || ext === '.mjs' || ext === '.cjs') return 'javascript';
  if (ext === '.py' || ext === '.pyi') return 'python';
  if (ext === '.rs') return 'rust';

  const text = String(source || '');
  if (/\b(?:pub\s+)?fn\s+[a-zA-Z_]\w*\s*\(/.test(text) && (/\bstruct\s+\w+/.test(text) || /->\s*Result</.test(text) || /\blet\s+mut\b/.test(text))) {
    return 'rust';
  }
  if (/(?:^|\n)\s*(?:async\s+)?def\s+[a-zA-Z_]\w*\s*\([^)]*\)\s*(?:->\s*[^:]+)?\s*:/m.test(text)) {
    return 'python';
  }
  if (/\binterface\s+\w+|\btype\s+\w+\s*=|:\s*(?:string|number|boolean|Promise<)/.test(text)) {
    return 'typescript';
  }
  return 'javascript';
}

function sha256Text(text) {
  return createHash('sha256').update(String(text || ''), 'utf8').digest('hex');
}

/**
 * Strip comments from a single line (outside quotes) so defect detectors match real code,
 * while preserving the original trimmed line for accurate diagnostic snippets.
 */
function stripInlineComment(line, language, state) {
  const s = String(line || '');
  if (language === 'python') {
    const trimmed = s.trim();
    if (state.inTripleQuote) {
      const idx = s.indexOf(state.inTripleQuote);
      if (idx >= 0) {
        state.inTripleQuote = null;
        return stripInlineComment(s.slice(idx + 3), language, state);
      }
      return '';
    }
    if (trimmed.startsWith('"""') || trimmed.startsWith("'''")) {
      const delim = trimmed.slice(0, 3);
      const rest = trimmed.slice(3);
      if (rest.includes(delim)) return '';
      state.inTripleQuote = delim;
      return '';
    }
    let quote = null;
    for (let i = 0; i < s.length; i += 1) {
      const ch = s[i];
      if (quote) {
        if (ch === '\\') { i += 1; continue; }
        if (ch === quote) quote = null;
      } else {
        if (ch === '"' || ch === "'") quote = ch;
        else if (ch === '#') return s.slice(0, i);
      }
    }
    return s;
  }

  // TypeScript / JavaScript / Rust
  let out = '';
  let quote = null;
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i];
    const next = s[i + 1];
    if (state.inBlockComment) {
      if (ch === '*' && next === '/') {
        state.inBlockComment = false;
        i += 1;
      }
      continue;
    }
    if (quote) {
      out += ch;
      if (ch === '\\' && i + 1 < s.length) {
        out += s[i + 1];
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '/' && next === '*') {
      state.inBlockComment = true;
      i += 1;
      continue;
    }
    if (ch === '/' && next === '/') {
      break;
    }
    if (ch === '"' || ch === "'" || (ch === '`' && language !== 'rust')) {
      quote = ch;
    }
    out += ch;
  }
  return out;
}

function buildLineTable(source, language) {
  const rawLines = String(source || '').split(/\r?\n/);
  const state = { inBlockComment: false, inTripleQuote: null };
  return rawLines.map((raw, idx) => ({
    line: idx + 1,
    raw,
    snippet: raw.trim(),
    code: stripInlineComment(raw, language, state),
  }));
}

function extractBraceBlock(lines, startIndex) {
  let depth = 0;
  let seenOpen = false;
  for (let i = startIndex; i < lines.length; i += 1) {
    const code = lines[i].code;
    for (let c = 0; c < code.length; c += 1) {
      if (code[c] === '{') {
        depth += 1;
        seenOpen = true;
      } else if (code[c] === '}') {
        depth -= 1;
        if (seenOpen && depth <= 0) {
          return i;
        }
      }
    }
  }
  return lines.length - 1;
}

function extractPythonBlock(lines, startIndex) {
  const headerRaw = lines[startIndex].raw;
  const baseIndent = headerRaw.length - headerRaw.trimStart().length;
  let end = startIndex;
  for (let i = startIndex + 1; i < lines.length; i += 1) {
    const trimmed = lines[i].code.trim();
    if (trimmed.length === 0) continue;
    const indent = lines[i].raw.length - lines[i].raw.trimStart().length;
    if (indent <= baseIndent) break;
    end = i;
  }
  return end;
}

export function extractStateStructures(source, language) {
  const lines = buildLineTable(source, language);
  const structures = [];
  const seen = new Set();

  const addStruct = (name, kind, line, snippet, fields = []) => {
    const key = `${kind}:${name}`;
    if (seen.has(key)) return;
    seen.add(key);
    structures.push({ name, kind, line, snippet, fields });
  };

  if (language === 'typescript' || language === 'javascript') {
    for (let i = 0; i < lines.length; i += 1) {
      const { code, line, snippet } = lines[i];
      const iface = code.match(/^\s*(?:export\s+)?(interface|class)\s+([A-Za-z_]\w*)/);
      if (iface) {
        const end = extractBraceBlock(lines, i);
        const fields = [];
        for (let j = i + 1; j <= end; j += 1) {
          const fm = lines[j].code.match(/^\s*(?:readonly\s+|public\s+|private\s+)?([A-Za-z_]\w*)\??\s*:\s*([^;=]+)/);
          if (fm) fields.push({ name: fm[1], type: fm[2].trim() });
        }
        addStruct(iface[2], iface[1], line, snippet, fields);
        continue;
      }
      const coll = code.match(/^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_]\w*)\s*(?::[^=]+)?=\s*(?:new\s+(Map|Set)\b|\[\]|\{\})/);
      if (coll) {
        addStruct(coll[1], coll[2] ? `collection:${coll[2]}` : 'collection', line, snippet);
      }
    }
  } else if (language === 'python') {
    for (let i = 0; i < lines.length; i += 1) {
      const { code, line, snippet } = lines[i];
      const cls = code.match(/^\s*class\s+([A-Za-z_]\w*)/);
      if (cls) {
        addStruct(cls[1], 'class', line, snippet);
        continue;
      }
      const field = code.match(/^\s*self\.([A-Za-z_]\w*)\s*(?::\s*([^=]+))?=\s*(\{\}|\[\]|dict\(|set\()/);
      if (field) {
        addStruct(field[1], 'collection:dict', line, snippet, field[2] ? [{ name: field[1], type: field[2].trim() }] : []);
      }
    }
  } else if (language === 'rust') {
    for (let i = 0; i < lines.length; i += 1) {
      const { code, line, snippet } = lines[i];
      const st = code.match(/^\s*(?:pub\s+)?(struct|enum)\s+([A-Za-z_]\w*)/);
      if (st) {
        const end = extractBraceBlock(lines, i);
        const fields = [];
        for (let j = i + 1; j <= end; j += 1) {
          const fm = lines[j].code.match(/^\s*(?:pub\s+)?([A-Za-z_]\w*)\s*:\s*([^,]+)/);
          if (fm) fields.push({ name: fm[1], type: fm[2].trim() });
        }
        addStruct(st[2], st[1], line, snippet, fields);
      }
    }
  }

  return structures;
}

export function extractEntrypoints(source, language) {
  const lines = buildLineTable(source, language);
  const fns = [];

  if (language === 'typescript' || language === 'javascript') {
    for (let i = 0; i < lines.length; i += 1) {
      const { code, line, snippet } = lines[i];
      const m = code.match(/^\s*(export\s+)?(async\s+)?function\s+([A-Za-z_]\w*)\s*\(([^)]*)/);
      if (m) {
        const endLine = extractBraceBlock(lines, i) + 1;
        fns.push({
          name: m[3],
          exported: Boolean(m[1]),
          async: Boolean(m[2]),
          params: m[4].trim(),
          line,
          endLine,
          snippet,
        });
        continue;
      }
      const arrow = code.match(/^\s*(export\s+)?const\s+([A-Za-z_]\w*)\s*=\s*(async\s+)?\(([^)]*)\)\s*(?::[^=]+)?=>/);
      if (arrow) {
        const endLine = extractBraceBlock(lines, i) + 1;
        fns.push({
          name: arrow[2],
          exported: Boolean(arrow[1]),
          async: Boolean(arrow[3]),
          params: arrow[4].trim(),
          line,
          endLine,
          snippet,
        });
      }
    }
  } else if (language === 'python') {
    for (let i = 0; i < lines.length; i += 1) {
      const { code, line, snippet } = lines[i];
      const m = code.match(/^\s*(async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)/);
      if (m) {
        const name = m[2];
        const endLine = extractPythonBlock(lines, i) + 1;
        // Collect full param list across multi-line def
        let sig = code;
        let k = i;
        while (!sig.includes('):') && !sig.includes('->') && k + 1 < lines.length && k < i + 10) {
          k += 1;
          sig += ' ' + lines[k].code.trim();
        }
        const pm = sig.match(/\(([^)]*)\)/);
        fns.push({
          name,
          exported: !name.startsWith('_'),
          async: Boolean(m[1]),
          params: pm ? pm[1].trim() : m[3].trim(),
          line,
          endLine,
          snippet,
        });
      }
    }
  } else if (language === 'rust') {
    for (let i = 0; i < lines.length; i += 1) {
      const { code, line, snippet } = lines[i];
      const m = code.match(/^\s*(pub\s+)?(async\s+)?fn\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\(([^)]*)/);
      if (m) {
        const endLine = extractBraceBlock(lines, i) + 1;
        let sig = code;
        let k = i;
        while (!sig.includes('{') && k + 1 < lines.length && k < i + 10) {
          k += 1;
          sig += ' ' + lines[k].code.trim();
        }
        const pm = sig.match(/\(([^)]*)\)/);
        fns.push({
          name: m[3],
          exported: Boolean(m[1]),
          async: Boolean(m[2]),
          params: pm ? pm[1].trim() : m[4].trim(),
          line,
          endLine,
          snippet,
        });
      }
    }
  }

  return fns;
}

export function extractExternalEffects(source, language) {
  const lines = buildLineTable(source, language);
  const effects = [];
  const patterns = [
    { kind: 'http', regex: /\b(fetch|axios\.\w+|http\.\w+|https\.\w+|requests\.\w+|reqwest::\w+|urllib\.\w+)\s*\(/ },
    { kind: 'provider', regex: /\b(provider\.\w+|stripe\.\w+|gateway\.\w+|paymentClient\.\w+)\s*\(/ },
    { kind: 'webhook', regex: /\b(self\.webhook\.\w+|webhook\.\w+|emit_webhook\w*|sendWebhook\w*|handleProviderWebhook|handle_webhook\w*)\s*\(/ },
    { kind: 'db', regex: /\b(db\.\w+|pool\.query|prisma\.\w+|sqlx::\w+|cursor\.execute)\s*\(/ },
    { kind: 'journal', regex: /\b(self\.journal\.\w+|journal\.\w+|write_journal|persist_journal|writeJournal|readJournal|fs\.writeFile\w*)\s*\(/ },
  ];

  for (const row of lines) {
    if (!row.code.trim()) continue;
    // Skip function declarations themselves unless calling an external client
    if (/^\s*(?:export\s+)?(?:async\s+)?(?:function|def|pub\s+fn|fn)\s+/.test(row.code)) continue;
    for (const { kind, regex } of patterns) {
      const m = row.code.match(regex);
      if (m) {
        effects.push({
          effectKind: kind,
          target: m[1],
          line: row.line,
          snippet: row.snippet,
        });
      }
    }
  }

  return effects;
}

function getFunctionBodyLines(lines, fn) {
  return lines.slice(Math.max(0, fn.line - 1), Math.min(lines.length, fn.endLine));
}

export function detectStaticDefects(source, language, { entrypoints = null, externalEffects = null } = {}) {
  const lines = buildLineTable(source, language);
  const fns = entrypoints || extractEntrypoints(source, language);
  const effects = externalEffects || extractExternalEffects(source, language);
  const defects = [];
  const seenKey = new Set();

  const pushDefect = (code, line, snippet, message) => {
    const meta = DEFECT_CATALOG[code];
    const dedupKey = `${code}:${line}`;
    if (seenKey.has(dedupKey)) return;
    seenKey.add(dedupKey);
    defects.push({
      code,
      severity: meta?.severity || 'high',
      title: meta?.title || code,
      message,
      line,
      snippet: String(snippet || '').trim(),
      remediation: meta?.remediation || '',
    });
  };

  // 1. FLOAT_CURRENCY_ROUNDING
  for (const row of lines) {
    const c = row.code;
    if (!c.trim()) continue;
    if (/\b0\.1\s*\+\s*0\.2\b/.test(c)) {
      pushDefect(
        'FLOAT_CURRENCY_ROUNDING',
        row.line,
        row.snippet,
        'Direct IEEE-754 decimal float literal arithmetic (`0.1 + 0.2`) introduces binary rounding drift.',
      );
      continue;
    }
    if (
      (language === 'typescript' || language === 'javascript') &&
      (/\b(?:balance|amount|fee|price|subtotal|total|available|reserved)\s*:\s*number\b/.test(c) ||
        /\bparseFloat\s*\(/.test(c) ||
        /\.toFixed\s*\(\s*2\s*\)/.test(c))
    ) {
      pushDefect(
        'FLOAT_CURRENCY_ROUNDING',
        row.line,
        row.snippet,
        'Monetary quantity represented or rounded using IEEE-754 JavaScript `number` instead of integer minor units.',
      );
      continue;
    }
    if (
      language === 'python' &&
      (/\b(?:balances|amount|fee|price)\b.*\bfloat\b/.test(c) || /\bfloat\s*\([^)]*(?:amount|balance|fee|price)/.test(c))
    ) {
      pushDefect(
        'FLOAT_CURRENCY_ROUNDING',
        row.line,
        row.snippet,
        'Monetary amount cast or stored as Python IEEE-754 `float` instead of exact integer minor units.',
      );
      continue;
    }
    if (language === 'rust' && /\b(?:balance|amount|fee|price|available|reserved)\s*:\s*f(?:32|64)\b/.test(c)) {
      pushDefect(
        'FLOAT_CURRENCY_ROUNDING',
        row.line,
        row.snippet,
        'Monetary field typed as IEEE-754 `f32`/`f64` instead of checked integer minor units (`i64`).',
      );
    }
  }

  // 2. BLIND_RETRY_WITHOUT_RECONCILE
  for (let i = 0; i < lines.length; i += 1) {
    const c = lines[i].code;
    if (/\b(?:for|while)\b[^;{:]*(?:attempt|retry|retries|maxRetries|max_retries)/i.test(c)) {
      const endIdx = language === 'python' ? extractPythonBlock(lines, i) : extractBraceBlock(lines, i);
      const blockText = lines.slice(i, endIdx + 1).map((r) => r.code).join('\n');
      const hasExternalCall = /\b(?:fetch|axios|http\.|https\.|requests\.|reqwest|provider\.|\.submit)\s*\(/.test(blockText);
      const hasReconcile = /\b(?:lookup|reconcile|getStatus|checkStatus|check_status|query_status)\s*\(/.test(blockText);
      if (hasExternalCall && !hasReconcile) {
        pushDefect(
          'BLIND_RETRY_WITHOUT_RECONCILE',
          lines[i].line,
          lines[i].snippet,
          'Retry loop re-submits an external side-effect call on timeout/error without calling `lookup`/reconciliation first, risking duplicate settlement.',
        );
      }
    }
  }

  // 3. SILENT_CATCH_SWALLOW
  if (language === 'typescript' || language === 'javascript') {
    for (let i = 0; i < lines.length; i += 1) {
      const c = lines[i].code;
      if (/\bcatch\b/.test(c)) {
        const endIdx = extractBraceBlock(lines, i);
        const rawBlock = lines.slice(i, endIdx + 1).map((r) => r.code).join('\n');
        const bodyMatch = rawBlock.match(/\bcatch\s*(?:\([^)]*\))?\s*\{([\s\S]*)\}/);
        if (bodyMatch && bodyMatch[1].trim().length === 0) {
          pushDefect(
            'SILENT_CATCH_SWALLOW',
            lines[i].line,
            lines[i].snippet,
            'Empty `catch` block silently swallows runtime/IO errors without deterministic failure reporting.',
          );
        }
      }
    }
  } else if (language === 'python') {
    for (let i = 0; i < lines.length; i += 1) {
      const c = lines[i].code;
      if (/^\s*except\b[^:]*:/.test(c)) {
        const inlinePass = /^\s*except\b[^:]*:\s*pass\b/.test(c);
        let nextCodeLine = '';
        for (let j = i + 1; j < lines.length && j <= i + 4; j += 1) {
          if (lines[j].code.trim()) {
            nextCodeLine = lines[j].code.trim();
            break;
          }
        }
        if (inlinePass || nextCodeLine === 'pass') {
          pushDefect(
            'SILENT_CATCH_SWALLOW',
            lines[i].line,
            lines[i].snippet,
            '`except ...: pass` silently discards exceptions during state/journal persistence or network calls.',
          );
        }
      }
    }
  } else if (language === 'rust') {
    for (const row of lines) {
      const c = row.code;
      if (/\blet\s+_\s*=\s*[^;]*(?:journal|persist|write|send|submit|save|flush|post|http|db)\b/i.test(c) || /\.ok\(\)\s*;/.test(c)) {
        pushDefect(
          'SILENT_CATCH_SWALLOW',
          row.line,
          row.snippet,
          'Discards fallible `Result` via `let _ = ...` or `.ok()`, hiding persistence/IO errors.',
        );
      }
    }
  }

  // 4. MISSING_ACTOR_AUTHORITY
  for (const fn of fns) {
    if (!/(transfer|withdraw|debit|payout|settle_escrow|release_escrow|freeze)/i.test(fn.name)) continue;
    const bodyLines = getFunctionBodyLines(lines, fn);
    const bodyText = bodyLines.map((r) => r.code).join('\n');
    const touchesSenderOrAccount = /\b(?:sender|accountId|account_id|from_account|accounts)\b/.test(bodyText);
    const hasActorCheck =
      /(?:actor|caller|owner)\s*(?:===|==|!==|!=)\s*(?:[\w.]+\.)?(?:sender|owner|actor)/.test(bodyText) ||
      /(?:sender|owner)\s*(?:===|==|!==|!=)\s*(?:[\w.]+\.)?(?:actor|caller)/.test(bodyText) ||
      /\b(?:assert_owner|verify_actor|requireActor)\s*\(/.test(bodyText);
    if (touchesSenderOrAccount && !hasActorCheck) {
      pushDefect(
        'MISSING_ACTOR_AUTHORITY',
        fn.line,
        fn.snippet,
        `Entrypoint \`${fn.name}\` mutates account/escrow state without verifying \`actor == sender\` (owner authority).`,
      );
    }
  }

  // 5. DUPLICATE_WEBHOOK_UNCHECKED
  for (const fn of fns) {
    if (!/webhook/i.test(fn.name)) continue;
    if (/^(?:_emit|_send|emit|send)/i.test(fn.name)) continue;
    const bodyLines = getFunctionBodyLines(lines, fn);
    const bodyText = bodyLines.map((r) => r.code).join('\n');
    const mutatesState = /\+=|\bbalances?\s*\[|\bbalance\s*=|\bentries\s*\[/.test(bodyText);
    const hasIdempotencyGuard =
      /\b(?:processed|seen_deliveries|seenDeliveries|dedup|idempotency|already_settled|alreadySettled)\b/i.test(bodyText) ||
      /(?:status\s*(?:===|==)\s*['"](?:completed|settled|failed)['"]|status\s*(?:!==|!=)\s*['"](?:completed|settled)['"])/.test(bodyText);
    if (mutatesState && !hasIdempotencyGuard) {
      pushDefect(
        'DUPLICATE_WEBHOOK_UNCHECKED',
        fn.line,
        fn.snippet,
        `Webhook handler \`${fn.name}\` credits/mutates state without checking duplicate delivery or terminal settlement status.`,
      );
    }
  }

  // 6. ABA_VERSION_RESET_ON_DELETE
  for (const fn of fns) {
    if (!/(delete|remove|evict|compact|purge)/i.test(fn.name)) continue;
    const bodyLines = getFunctionBodyLines(lines, fn);
    for (const row of bodyLines) {
      const c = row.code;
      if (
        /\bdel\s+(?:self\.)?(?:versions|max_versions|maxVersions)\s*\[/.test(c) ||
        /\b(?:versions|max_versions|maxVersions)\.(?:pop|delete|remove)\s*\(/.test(c) ||
        /\b(?:versions|max_versions|maxVersions)\s*\[[^\]]+\]\s*=\s*0\b/.test(c) ||
        /\bdelete\s+(?:this\.)?(?:versions|maxVersions)\s*\[/.test(c)
      ) {
        pushDefect(
          'ABA_VERSION_RESET_ON_DELETE',
          row.line,
          row.snippet,
          `\`${fn.name}\` erases or resets per-key version watermark on delete/compact, introducing an ABA version reuse vulnerability.`,
        );
      }
    }
  }

  // 7. UNBOUNDED_LENGTH_ALLOCATION
  for (const fn of fns) {
    const bodyLines = getFunctionBodyLines(lines, fn);
    let allocRow = null;
    let budgetCheckRow = null;
    for (const row of bodyLines) {
      const c = row.code;
      if (
        !allocRow &&
        (/\bvec!\s*\[\s*0(?:u8)?\s*;[^\]]*(?:len|length|size)/i.test(c) ||
          /\bVec::with_capacity\s*\([^)]*(?:len|length|size)/i.test(c) ||
          /\b(?:new\s+Uint8Array|Buffer\.alloc|bytearray)\s*\([^)]*(?:len|length|size)/i.test(c))
      ) {
        allocRow = row;
      }
      if (
        !budgetCheckRow &&
        /\b(?:max_output_bytes|maxOutputBytes|output_budget|outputBudget|max_len|maxLen)\b/.test(c) &&
        /[<>]=?/.test(c)
      ) {
        budgetCheckRow = row;
      }
    }
    if (allocRow && (!budgetCheckRow || budgetCheckRow.line > allocRow.line)) {
      pushDefect(
        'UNBOUNDED_LENGTH_ALLOCATION',
        allocRow.line,
        allocRow.snippet,
        budgetCheckRow
          ? `Allocates untrusted length buffer at line ${allocRow.line} BEFORE checking output budget at line ${budgetCheckRow.line} (decompression bomb).`
          : `Allocates untrusted length buffer at line ${allocRow.line} without enforcing a pre-allocation output memory budget.`,
      );
    }
  }

  // 8. TTL_BOUNDARY_DRIFT
  const strictLtTtlRows = [];
  const lteTtlRows = [];
  for (const row of lines) {
    const c = row.code;
    if (/\b(?:expires_at|expiresAt)\w*\s*<\s*(?:now|now_ms|nowMs)\b/.test(c) || /\b(?:now|now_ms|nowMs)\s*>\s*(?:expires_at|expiresAt)\w*\b/.test(c)) {
      strictLtTtlRows.push(row);
    }
    if (/\b(?:expires_at|expiresAt)\w*\s*<=\s*(?:now|now_ms|nowMs)\b/.test(c) || /\b(?:now|now_ms|nowMs)\s*>=\s*(?:expires_at|expiresAt)\w*\b/.test(c)) {
      lteTtlRows.push(row);
    }
  }
  if (strictLtTtlRows.length > 0) {
    const row = strictLtTtlRows[0];
    const hasDrift = lteTtlRows.length > 0;
    pushDefect(
      'TTL_BOUNDARY_DRIFT',
      row.line,
      row.snippet,
      hasDrift
        ? `Inconsistent TTL boundary: line ${row.line} uses strict \`<\` while line ${lteTtlRows[0].line} uses \`<=\`, exposing entries at \`nowMs == expiresAtMs\`.`
        : `TTL expiration check at line ${row.line} uses strict \`<\`, treating entries at exact expiry \`nowMs == expiresAtMs\` as still live.`,
    );
  }

  // 9. IMPLICIT_WRAPPING_ARITHMETIC
  if (language === 'rust') {
    for (const row of lines) {
      if (/\.(?:wrapping_add|wrapping_sub|wrapping_mul|wrapping_neg)\s*\(/.test(row.code)) {
        pushDefect(
          'IMPLICIT_WRAPPING_ARITHMETIC',
          row.line,
          row.snippet,
          'Uses Rust `wrapping_*` arithmetic without a locked overflow policy, allowing silent wraparound on balances/counters.',
        );
      }
    }
  }

  // 10. MISSING_CHECKSUM_VERIFICATION
  for (const fn of fns) {
    if (!/(decode|parse|unpack|frame)/i.test(fn.name)) continue;
    const bodyLines = getFunctionBodyLines(lines, fn);
    const bodyText = bodyLines.map((r) => r.code).join('\n');
    const crcIgnoredRow = bodyLines.find((r) => /\blet\s+_\w*crc\w*\s*=|\b_\w*checksum\w*\s*=/.test(r.code));
    const mentionsCrc = /\bcrc32\b|\bchecksum\b/i.test(bodyText);
    const comparesCrc = /(?:crc32|checksum)\w*\s*(?:!=|!==|==|===)/.test(bodyText);
    if (crcIgnoredRow || (mentionsCrc && !comparesCrc)) {
      const targetRow = crcIgnoredRow || bodyLines[0];
      pushDefect(
        'MISSING_CHECKSUM_VERIFICATION',
        targetRow.line,
        targetRow.snippet,
        `Frame parser \`${fn.name}\` extracts CRC-32/checksum metadata without verifying it fail-closed against decoded bytes.`,
      );
    }
  }

  // Ensure deterministic ordering by line number then code
  defects.sort((a, b) => a.line - b.line || a.code.localeCompare(b.code));
  return defects;
}

export function extractSilentAssumptions(source, language, { defects, externalEffects, stateStructures, entrypoints }) {
  const lines = buildLineTable(source, language);
  const byCategory = {};
  const detectedList = [];

  const recordCategory = (id, evidenceRows) => {
    const meta = SILENT_ASSUMPTION_CATEGORIES[id];
    const dedup = [];
    const seen = new Set();
    for (const ev of evidenceRows) {
      const key = `${ev.line}:${ev.snippet}`;
      if (!seen.has(key)) {
        seen.add(key);
        dedup.push({ line: ev.line, snippet: ev.snippet, reason: ev.reason });
      }
    }
    const detected = dedup.length > 0;
    const entry = {
      id: meta.id,
      title: meta.title,
      summary: meta.summary,
      detected,
      evidence: dedup,
      mappedHazards: [...meta.mappedHazards],
      recommendedDecisions: { ...meta.recommendedDecisions },
    };
    byCategory[id] = entry;
    if (detected) {
      detectedList.push(entry);
    }
  };

  // 1. implicitRetryPolicy
  const retryEvidence = [];
  for (const d of defects) {
    if (d.code === 'BLIND_RETRY_WITHOUT_RECONCILE') {
      retryEvidence.push({ line: d.line, snippet: d.snippet, reason: d.message });
    }
  }
  for (const eff of externalEffects) {
    if (eff.effectKind === 'http' || eff.effectKind === 'provider') {
      retryEvidence.push({
        line: eff.line,
        snippet: eff.snippet,
        reason: `External ${eff.effectKind} call (${eff.target}) without explicit ISLX timeout/reconciliation decision.`,
      });
    }
  }
  recordCategory('implicitRetryPolicy', retryEvidence);

  // 2. implicitNumericRepresentation
  const numericEvidence = [];
  for (const d of defects) {
    if (d.code === 'FLOAT_CURRENCY_ROUNDING' || d.code === 'IMPLICIT_WRAPPING_ARITHMETIC') {
      numericEvidence.push({ line: d.line, snippet: d.snippet, reason: d.message });
    }
  }
  recordCategory('implicitNumericRepresentation', numericEvidence);

  // 3. implicitErrorHandling
  const errorEvidence = [];
  for (const d of defects) {
    if (d.code === 'SILENT_CATCH_SWALLOW' || d.code === 'MISSING_CHECKSUM_VERIFICATION') {
      errorEvidence.push({ line: d.line, snippet: d.snippet, reason: d.message });
    }
  }
  recordCategory('implicitErrorHandling', errorEvidence);

  // 4. implicitConcurrencyModel
  const concEvidence = [];
  for (const d of defects) {
    if (d.code === 'DUPLICATE_WEBHOOK_UNCHECKED' || d.code === 'MISSING_ACTOR_AUTHORITY') {
      concEvidence.push({ line: d.line, snippet: d.snippet, reason: d.message });
    }
  }
  for (const row of lines) {
    if (/\bexpected_version\b|\bexpectedVersion\b/.test(row.code) && /\bpass\b|last-write-wins/i.test(lines.slice(row.line - 1, row.line + 3).map((r) => r.raw).join(' '))) {
      concEvidence.push({
        line: row.line,
        snippet: row.snippet,
        reason: 'Optimistic version check falls through without rejecting CAS version mismatch.',
      });
    }
  }
  if (concEvidence.length === 0 && stateStructures.length > 0 && entrypoints.some((f) => f.async)) {
    const s = stateStructures[0];
    concEvidence.push({
      line: s.line,
      snippet: s.snippet,
      reason: `Shared mutable state \`${s.name}\` accessed across async entrypoints without explicit contention lock policy.`,
    });
  }
  recordCategory('implicitConcurrencyModel', concEvidence);

  // 5. implicitDeleteSemantics
  const deleteEvidence = [];
  for (const d of defects) {
    if (d.code === 'ABA_VERSION_RESET_ON_DELETE' || d.code === 'TTL_BOUNDARY_DRIFT') {
      deleteEvidence.push({ line: d.line, snippet: d.snippet, reason: d.message });
    }
  }
  for (const row of lines) {
    if (/\b(?:accounts|users|customers)\.delete\s*\(/.test(row.code)) {
      deleteEvidence.push({
        line: row.line,
        snippet: row.snippet,
        reason: 'Hard-deletes referenced account record without blocking pending/in-flight transfers.',
      });
    }
  }
  recordCategory('implicitDeleteSemantics', deleteEvidence);

  // 6. implicitMemoryBound
  const memEvidence = [];
  for (const d of defects) {
    if (d.code === 'UNBOUNDED_LENGTH_ALLOCATION') {
      memEvidence.push({ line: d.line, snippet: d.snippet, reason: d.message });
    }
  }
  recordCategory('implicitMemoryBound', memEvidence);

  return {
    silentAssumptions: detectedList,
    silentAssumptionIds: detectedList.map((a) => a.id),
    silentAssumptionsByCategory: byCategory,
  };
}

export function classifyArchetype(source, language, { stateStructures, entrypoints, defects }) {
  const defectCodes = new Set(defects.map((d) => d.code));
  const fnNames = entrypoints.map((f) => f.name.toLowerCase()).join(' ');
  const structNames = stateStructures.map((s) => s.name.toLowerCase()).join(' ');
  const text = String(source || '');

  const scores = { ledger: 0, kv: 0, codec: 0 };

  // Codec signals
  if (defectCodes.has('UNBOUNDED_LENGTH_ALLOCATION')) scores.codec += 6;
  if (defectCodes.has('MISSING_CHECKSUM_VERIFICATION')) scores.codec += 4;
  if (defectCodes.has('IMPLICIT_WRAPPING_ARITHMETIC')) scores.codec += 2;
  if (/\b(?:decode_frame|encode_frame|parse_header|FrameHeader|FrameEnvelope|ISX1|crc32)\b/i.test(text)) scores.codec += 4;
  if (/(decode|encode|frame|header)/.test(fnNames + ' ' + structNames)) scores.codec += 2;

  // KV + session/webhook store signals
  if (defectCodes.has('ABA_VERSION_RESET_ON_DELETE')) scores.kv += 6;
  if (defectCodes.has('TTL_BOUNDARY_DRIFT')) scores.kv += 5;
  if (/\b(?:ttl_ms|ttlMs|expires_at_ms|expiresAtMs|expected_version|expectedVersion|compact_expired|put_session|get_session|delete_session)\b/.test(text)) scores.kv += 4;
  if (/(session|compact|kv|store)/.test(fnNames + ' ' + structNames)) scores.kv += 2;

  // Ledger / billing signals
  if (defectCodes.has('BLIND_RETRY_WITHOUT_RECONCILE')) scores.ledger += 6;
  if (defectCodes.has('FLOAT_CURRENCY_ROUNDING')) scores.ledger += 4;
  if (defectCodes.has('MISSING_ACTOR_AUTHORITY')) scores.ledger += 3;
  if (defectCodes.has('DUPLICATE_WEBHOOK_UNCHECKED')) scores.ledger += 2;
  if (/\b(?:submitPaymentTransfer|SubmitTransfer|AccountRecord|TransferRecord|freezeAccount|calculateSettlementFee|providerEndpoint)\b/.test(text)) scores.ledger += 5;
  if (/(transfer|billing|payment|ledger|freeze)/.test(fnNames + ' ' + structNames)) scores.ledger += 2;

  let archetype = 'ledger';
  let best = scores.ledger;
  if (scores.kv > best) {
    archetype = 'kv';
    best = scores.kv;
  }
  if (scores.codec > best) {
    archetype = 'codec';
    best = scores.codec;
  }

  return { archetype, scores };
}

export function analyzeLegacySource(source, { filename = 'legacy.ts', language = null } = {}) {
  const sourceText = String(source || '');
  const detectedLanguage = language ? String(language).toLowerCase() : detectLanguage(filename, sourceText);
  const lineCount = sourceText.length === 0 ? 0 : sourceText.split(/\r?\n/).length;
  const sourceHash = sha256Text(sourceText);

  const stateStructures = extractStateStructures(sourceText, detectedLanguage);
  const entrypoints = extractEntrypoints(sourceText, detectedLanguage);
  const externalEffects = extractExternalEffects(sourceText, detectedLanguage);
  const defects = detectStaticDefects(sourceText, detectedLanguage, { entrypoints, externalEffects });
  const { silentAssumptions, silentAssumptionIds, silentAssumptionsByCategory } = extractSilentAssumptions(
    sourceText,
    detectedLanguage,
    { defects, externalEffects, stateStructures, entrypoints },
  );
  const { archetype, scores: archetypeScores } = classifyArchetype(sourceText, detectedLanguage, {
    stateStructures,
    entrypoints,
    defects,
  });

  return {
    filename: String(filename || 'legacy.ts'),
    language: detectedLanguage,
    lineCount,
    sourceHash,
    archetype,
    archetypeScores,
    stateStructures,
    entrypoints,
    externalEffects,
    defects,
    defectCodes: [...new Set(defects.map((d) => d.code))],
    silentAssumptions,
    silentAssumptionIds,
    silentAssumptionsByCategory,
  };
}
