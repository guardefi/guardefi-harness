import { spawn, spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

export const DEFAULT_Z3_PATHS = Object.freeze([
  '/opt/homebrew/bin/z3',
  '/usr/local/bin/z3',
  'z3',
]);

export const DEFAULT_CVC5_PATHS = Object.freeze([
  join(homedir(), '.local', 'bin', 'cvc5'),
  '/opt/homebrew/bin/cvc5',
  '/usr/local/bin/cvc5',
  'cvc5',
]);

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const MIN_SAFE_BIGINT = BigInt(Number.MIN_SAFE_INTEGER);

function resolveBinary(envVar, candidates) {
  const ordered = [];
  if (envVar && process.env[envVar]) ordered.push(process.env[envVar]);
  for (const c of candidates) {
    if (!ordered.includes(c)) ordered.push(c);
  }
  for (const candidate of ordered) {
    if (candidate.includes('/')) {
      if (existsSync(candidate)) return candidate;
    } else {
      const probe = spawnSync(candidate, ['--version'], {
        encoding: 'utf8',
        timeout: 2000,
      });
      if (!probe.error && probe.status === 0) return candidate;
    }
  }
  return null;
}

function parseVersionString(raw, solverName) {
  const text = String(raw || '').trim();
  if (!text) return null;
  if (solverName === 'z3') {
    const m = text.match(/Z3\s+version\s+([0-9]+(?:\.[0-9]+)+)/i) || text.match(/([0-9]+\.[0-9]+\.[0-9]+)/);
    return m ? m[1] : text.split('\n')[0].trim();
  }
  if (solverName === 'cvc5') {
    const m = text.match(/cvc5\s+([0-9]+(?:\.[0-9]+)+)/i) || text.match(/([0-9]+\.[0-9]+\.[0-9]+)/);
    return m ? m[1] : text.split('\n')[0].trim();
  }
  return text.split('\n')[0].trim();
}

let cachedSolverInfo = null;

/**
 * Detect local Z3 and cvc5 SMT solver binaries and versions.
 */
export function detectSmtSolvers({ refresh = false } = {}) {
  if (cachedSolverInfo && !refresh) {
    return { ...cachedSolverInfo };
  }

  const z3Path = resolveBinary('Z3_PATH', DEFAULT_Z3_PATHS);
  const cvc5Path = resolveBinary('CVC5_PATH', DEFAULT_CVC5_PATHS);

  let z3Available = false;
  let z3Version = null;
  if (z3Path) {
    const res = spawnSync(z3Path, ['--version'], { encoding: 'utf8', timeout: 3000 });
    if (!res.error && res.status === 0) {
      z3Available = true;
      z3Version = parseVersionString(res.stdout || res.stderr, 'z3');
    }
  }

  let cvc5Available = false;
  let cvc5Version = null;
  if (cvc5Path) {
    const res = spawnSync(cvc5Path, ['--version'], { encoding: 'utf8', timeout: 3000 });
    if (!res.error && res.status === 0) {
      cvc5Available = true;
      cvc5Version = parseVersionString(res.stdout || res.stderr, 'cvc5');
    }
  }

  cachedSolverInfo = {
    z3Available,
    z3Version,
    z3Path: z3Available ? z3Path : null,
    cvc5Available,
    cvc5Version,
    cvc5Path: cvc5Available ? cvc5Path : null,
  };
  return { ...cachedSolverInfo };
}

/**
 * Tokenize an SMT-LIB 2.6 S-expression string.
 */
export function tokenizeSexpr(input) {
  const src = String(input || '');
  const tokens = [];
  let i = 0;
  const n = src.length;

  while (i < n) {
    const ch = src[i];
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      i++;
      continue;
    }
    if (ch === ';') {
      while (i < n && src[i] !== '\n') i++;
      continue;
    }
    if (ch === '(' || ch === ')') {
      tokens.push({ type: ch, value: ch });
      i++;
      continue;
    }
    if (ch === '"') {
      let s = '';
      i++;
      while (i < n) {
        if (src[i] === '"') {
          if (src[i + 1] === '"') {
            s += '"';
            i += 2;
          } else {
            i++;
            break;
          }
        } else {
          s += src[i];
          i++;
        }
      }
      tokens.push({ type: 'string', value: s });
      continue;
    }
    if (ch === '|') {
      let sym = '';
      i++;
      while (i < n && src[i] !== '|') {
        sym += src[i];
        i++;
      }
      if (i < n && src[i] === '|') i++;
      tokens.push({ type: 'symbol', value: sym });
      continue;
    }
    let start = i;
    while (
      i < n &&
      src[i] !== ' ' &&
      src[i] !== '\t' &&
      src[i] !== '\r' &&
      src[i] !== '\n' &&
      src[i] !== '(' &&
      src[i] !== ')' &&
      src[i] !== ';'
    ) {
      i++;
    }
    tokens.push({ type: 'atom', value: src.slice(start, i) });
  }

  return tokens;
}

/**
 * Parse a sequence of S-expressions from an SMT-LIB 2.6 output string.
 */
export function parseSexpr(input) {
  const tokens = tokenizeSexpr(input);
  let pos = 0;

  function parseOne() {
    if (pos >= tokens.length) return null;
    const tok = tokens[pos++];
    if (tok.type === '(') {
      const list = [];
      while (pos < tokens.length && tokens[pos].type !== ')') {
        const item = parseOne();
        if (item !== null) list.push(item);
      }
      if (pos < tokens.length && tokens[pos].type === ')') pos++;
      return list;
    }
    if (tok.type === ')') {
      return null;
    }
    return tok;
  }

  const exprs = [];
  while (pos < tokens.length) {
    const e = parseOne();
    if (e !== null) exprs.push(e);
  }
  return exprs;
}

function bigIntToJsonSafe(bi) {
  if (bi >= MIN_SAFE_BIGINT && bi <= MAX_SAFE_BIGINT) {
    return Number(bi);
  }
  return bi.toString();
}

function evalSmtConstant(node) {
  if (!node) return null;
  if (!Array.isArray(node)) {
    if (node.type === 'string') return node.value;
    const v = node.value;
    if (v === 'true') return true;
    if (v === 'false') return false;
    if (/^-?\d+$/.test(v)) {
      return bigIntToJsonSafe(BigInt(v));
    }
    if (/^-?\d+\.\d+$/.test(v)) {
      return Number(v);
    }
    return v;
  }

  if (node.length === 0) return null;
  const head = !Array.isArray(node[0]) ? node[0].value : null;

  if (head === '-' && node.length === 2) {
    const inner = evalSmtConstant(node[1]);
    if (typeof inner === 'number' && Number.isInteger(inner)) {
      return bigIntToJsonSafe(-BigInt(inner));
    }
    if (typeof inner === 'string' && /^-?\d+$/.test(inner)) {
      return bigIntToJsonSafe(-BigInt(inner));
    }
    if (typeof inner === 'number') return -inner;
  }

  if ((head === '+' || head === '-' || head === '*') && node.length >= 3) {
    const args = node.slice(1).map(evalSmtConstant);
    if (args.every((a) => (typeof a === 'number' && Number.isInteger(a)) || (typeof a === 'string' && /^-?\d+$/.test(a)))) {
      const bigs = args.map((a) => BigInt(a));
      let acc = bigs[0];
      for (let i = 1; i < bigs.length; i++) {
        if (head === '+') acc += bigs[i];
        else if (head === '-') acc -= bigs[i];
        else if (head === '*') acc *= bigs[i];
      }
      return bigIntToJsonSafe(acc);
    }
  }

  if (head === '/' && node.length === 3) {
    const num = Number(evalSmtConstant(node[1]));
    const den = Number(evalSmtConstant(node[2]));
    if (Number.isFinite(num) && Number.isFinite(den) && den !== 0) {
      return num / den;
    }
  }

  return null;
}

/**
 * Parse an SMT-LIB 2.6 `(get-model)` response from Z3 or cvc5 into a clean
 * JSON-serializable JS object `{ [varName]: value }`.
 */
export function parseSmtModel(modelText) {
  const exprs = parseSexpr(modelText);
  const rawEntries = {};

  function collectDefineFuns(node) {
    if (!Array.isArray(node) || node.length === 0) return;
    const head = !Array.isArray(node[0]) ? node[0].value : null;
    if (head === 'define-fun' && node.length >= 5) {
      const nameNode = node[1];
      const paramsNode = node[2];
      const bodyNode = node[4];
      const name = !Array.isArray(nameNode) ? nameNode.value : null;
      if (name && Array.isArray(paramsNode) && paramsNode.length === 0) {
        const val = evalSmtConstant(bodyNode);
        if (val !== null) {
          rawEntries[name] = val;
        }
      }
      return;
    }
    for (const child of node) {
      if (Array.isArray(child)) collectDefineFuns(child);
    }
  }

  for (const e of exprs) {
    collectDefineFuns(e);
  }

  const sorted = {};
  for (const key of Object.keys(rawEntries).sort()) {
    sorted[key] = rawEntries[key];
  }
  return sorted;
}

function parseSolverStdout(stdout, stderr, exitCode) {
  const out = String(stdout || '');
  const err = String(stderr || '');
  const lines = out
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  if (lines.length === 0) {
    return {
      status: 'error',
      model: null,
      error: err.trim() || `Empty solver output (exit ${exitCode})`,
    };
  }

  const first = lines[0];
  if (first === 'unsat') {
    return { status: 'unsat', model: null, error: null };
  }
  if (first === 'sat') {
    const restIdx = out.indexOf('\n');
    const modelPortion = restIdx >= 0 ? out.slice(restIdx + 1) : '';
    const model = parseSmtModel(modelPortion);
    return { status: 'sat', model, error: null };
  }
  if (first === 'unknown') {
    return { status: 'unknown', model: null, error: null };
  }
  if (first.startsWith('(error') || err.trim().length > 0) {
    return {
      status: 'error',
      model: null,
      error: first.startsWith('(error') ? first : err.trim(),
    };
  }
  return {
    status: 'error',
    model: null,
    error: `Unexpected solver response: ${first}`,
  };
}

/**
 * Execute a single SMT-LIB 2.6 script on either Z3 or cvc5 with a strict timeout guard.
 */
export function runSingleSolver(solverName, smt2Script, { timeoutMs = 5000, solverInfo = null } = {}) {
  const info = solverInfo || detectSmtSolvers();
  const isZ3 = solverName === 'z3';
  const binPath = isZ3 ? info.z3Path : info.cvc5Path;
  const available = isZ3 ? info.z3Available : info.cvc5Available;

  if (!available || !binPath) {
    return Promise.resolve({
      solver: solverName,
      status: 'unavailable',
      model: null,
      elapsedMs: 0,
      error: `${solverName} binary not found`,
      rawOutput: '',
    });
  }

  const args = isZ3
    ? ['-smt2', '-in', `-T:${Math.max(1, Math.ceil(timeoutMs / 1000))}`]
    : ['--lang', 'smt2', '--produce-models', `--tlimit=${Math.max(100, Math.floor(timeoutMs))}`, '-'];

  return new Promise((resolve) => {
    const start = performance.now();
    let settled = false;
    let stdout = '';
    let stderr = '';

    const child = spawn(binPath, args, {
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        child.kill('SIGKILL');
      } catch {
        // ignore
      }
      resolve({
        solver: solverName,
        status: 'timeout',
        model: null,
        elapsedMs: Math.round((performance.now() - start) * 100) / 100,
        error: `${solverName} timed out after ${timeoutMs}ms`,
        rawOutput: stdout,
      });
    }, timeoutMs);

    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });

    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({
        solver: solverName,
        status: 'error',
        model: null,
        elapsedMs: Math.round((performance.now() - start) * 100) / 100,
        error: err?.message || String(err),
        rawOutput: stdout,
      });
    });

    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const parsed = parseSolverStdout(stdout, stderr, code);
      resolve({
        solver: solverName,
        status: parsed.status,
        model: parsed.model,
        elapsedMs: Math.round((performance.now() - start) * 100) / 100,
        error: parsed.error,
        rawOutput: stdout.trim(),
      });
    });

    child.stdin.on('error', () => {
      // Ignore EPIPE if solver exited early
    });
    child.stdin.end(smt2Script);
  });
}

/**
 * Evaluate fail-closed dual-solver quorum verdict from Z3 + cvc5 outcomes.
 */
export function evaluateDualQuorum(z3Result, cvc5Result) {
  const z3Status = z3Result?.status || 'unavailable';
  const cvc5Status = cvc5Result?.status || 'unavailable';

  // Both solvers independently prove UNSAT -> PROVEN_DUAL_SMT
  if (z3Status === 'unsat' && cvc5Status === 'unsat') {
    return {
      tier: 'PROVEN_DUAL_SMT',
      verdict: 'PROVEN',
      solverAgreement: true,
      counterexample: null,
    };
  }

  // Direct contradiction between solvers -> fail closed, NEVER claim proof
  if (
    (z3Status === 'unsat' && cvc5Status === 'sat') ||
    (z3Status === 'sat' && cvc5Status === 'unsat')
  ) {
    return {
      tier: 'SOLVER_DISAGREEMENT_FAIL_CLOSED',
      verdict: 'DISAGREEMENT',
      solverAgreement: false,
      counterexample: z3Result?.model || cvc5Result?.model || null,
    };
  }

  // Either solver finds a concrete SAT counterexample (and the other didn't contradict with UNSAT)
  if (z3Status === 'sat' || cvc5Status === 'sat') {
    const bothSat = z3Status === 'sat' && cvc5Status === 'sat';
    return {
      tier: 'FALSIFIED_SMT',
      verdict: 'FALSIFIED',
      solverAgreement: bothSat,
      counterexample: z3Status === 'sat' ? z3Result.model : cvc5Result.model,
    };
  }

  // Otherwise: unknown, timeout, error, or missing solver -> fail closed (never claim proof)
  return {
    tier: 'UNKNOWN_SMT',
    verdict: 'UNKNOWN',
    solverAgreement: z3Status === cvc5Status,
    counterexample: null,
  };
}

/**
 * Run BOTH Z3 and cvc5 in parallel on an SMT-LIB 2.6 script and apply dual-solver quorum rules.
 */
export async function runDualSmtSolver(smt2Script, { timeoutMs = 5000, solverInfo = null } = {}) {
  const info = solverInfo || detectSmtSolvers();
  const start = performance.now();
  const [z3, cvc5] = await Promise.all([
    runSingleSolver('z3', smt2Script, { timeoutMs, solverInfo: info }),
    runSingleSolver('cvc5', smt2Script, { timeoutMs, solverInfo: info }),
  ]);
  const quorum = evaluateDualQuorum(z3, cvc5);
  return {
    ...quorum,
    z3,
    cvc5,
    elapsedMs: Math.round((performance.now() - start) * 100) / 100,
  };
}
