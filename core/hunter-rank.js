// Orders the functions an upgrade changed by fixed, visible rules. No model, no network:
// every score is the sum of the weights of the reasons listed beside it.
const { tokens } = require('./function-diff');

const WEIGHTS = Object.freeze({
  'anyone-can-call': 3,
  'caller-check-weakened': 4,
  'condition-changed': 2,
  'arithmetic-changed': 2,
  'moves-value': 2,
  'balance-write': 2,
  'external-call': 1,
  initializer: 2,
  'admin-only': -3,
  'view-only': -3,
  vendored: -4,
  'rename-only': -6,
});

const COMPARE = new Set(['<', '>', '<=', '>=', '==', '!=', '&&', '||', '!', '?']);
const ARITH = new Set(['+', '-', '*', '/', '%', '**', '+=', '-=', '*=', '/=', '%=', '<<', '>>', '++', '--']);
const ASSIGN = new Set(['=', '+=', '-=', '*=', '/=', '%=', '|=', '&=', '^=', '<<=', '>>=', '++', '--']);
const GUARDS = new Set(['require', 'assert', 'if', 'while', 'revert']);
const MOVES = new Set(['transfer', 'transferFrom', 'safeTransfer', 'safeTransferFrom', 'send', 'sendValue', '_transfer', '_mint', '_burn', 'mint', 'burn', '_safeMint', 'safeTransferETH']);
const LOW_LEVEL = new Set(['call', 'delegatecall', 'staticcall']);
const ACCESS_NAME = /admin|owner|govern|guardian|role|auth/i;
const STATE_NAME = /balance|supply|accrued|debt|reserve|share|reward|claimed/i;
const VENDORED = /(^|\/)(node_modules|lib|@openzeppelin|openzeppelin[^/]*|solmate|solady|forge-std|@chainlink)\//i;
const INIT_NAME = /^_?(initialize|init|reinitialize)(V?\d+)?$/i;

const isName = (t) => /^[A-Za-z_$][\w$]*$/.test(t);

// Statements split on ; { } so each guard or assignment is compared on its own.
function statements(tok) {
  const out = [];
  let cur = [];
  for (const t of tok) {
    if (t === ';' || t === '{' || t === '}') { if (cur.length) out.push(cur); cur = []; } else cur.push(t);
  }
  if (cur.length) out.push(cur);
  return out;
}

const multiset = (list) => list.map((s) => s.join(' ')).sort().join('\n');
const header = (tok) => tok.slice(0, Math.max(0, tok.indexOf('{')));

function features(text) {
  const tok = text ? tokens(text) : [];
  const head = header(tok);
  const stmts = statements(tok.slice(head.length));
  const conditions = stmts.filter((s) => GUARDS.has(s[0]) || s.some((t) => COMPARE.has(t)));
  const arithmetic = stmts.filter((s) => s.some((t) => ARITH.has(t)));
  const access = head.filter((t) => /^only[A-Z_]|^auth$|^requiresAuth$/.test(t)).length
    + conditions.filter((s) => s.includes('msg') || s.some((t) => isName(t) && ACCESS_NAME.test(t))).length;
  let moves = 0, external = 0;
  for (let i = 0; i < tok.length; i++) {
    if (tok[i + 1] === '(' && tok[i - 1] !== 'function' && MOVES.has(tok[i])) moves++;
    if (tok[i] === 'value' && tok[i + 1] === ':') moves++;
    if (tok[i] === '.' && LOW_LEVEL.has(tok[i + 1])) external++;
    if (tok[i] === ')' && tok[i + 1] === '.' && isName(tok[i + 2] || '') && tok[i + 3] === '(') external++;
  }
  const writes = stmts.some((s) => {
    const at = s.findIndex((t) => ASSIGN.has(t));
    return at >= 0 && s.slice(0, at === 0 ? s.length : at).some((t) => isName(t) && STATE_NAME.test(t));
  });
  const calls = new Set(tok.filter((t, i) => isName(t) && tok[i + 1] === '(' && tok[i - 1] !== 'function'));
  for (const t of head) if (isName(t)) calls.add(t);
  return {
    tok, head, conditions: multiset(conditions), hasConditions: conditions.length > 0, arithmetic: multiset(arithmetic),
    hasArithmetic: arithmetic.length > 0, access, moves, external, writes, calls,
    view: head.some((t) => t === 'view' || t === 'pure' || t === 'constant'),
    internal: head.some((t) => t === 'internal' || t === 'private'),
  };
}

// One-to-one renaming of names onto names absent from the old text. Swaps are real changes.
function renameOnly(a, b) {
  if (!a.length || a.length !== b.length) return false;
  const old = new Set(a), map = new Map(), back = new Map();
  let renamed = false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] === b[i]) continue;
    if (!isName(a[i]) || !isName(b[i]) || old.has(b[i])) return false;
    if ((map.get(a[i]) ?? b[i]) !== b[i] || (back.get(b[i]) ?? a[i]) !== a[i]) return false;
    map.set(a[i], b[i]); back.set(b[i], a[i]); renamed = true;
  }
  return renamed;
}

// Who can reach each function name in the new source: anyone, or only admin entry points.
function reachability(functions) {
  const byName = new Map();
  for (const item of functions) {
    if (item.kind === 'declarations') continue;
    const f = features(item.after);
    const entry = item.kind === 'fallback' || item.kind === 'receive' || (item.kind === 'function' && !f.internal && item.contract);
    byName.set(item.name, [...(byName.get(item.name) || []), { item, f, entry }]);
  }
  const walk = (starts) => {
    const seen = new Set(), queue = [...starts];
    while (queue.length) {
      const { f } = queue.pop();
      for (const name of f.calls) if (!seen.has(name) && byName.has(name)) { seen.add(name); queue.push(...byName.get(name)); }
    }
    return seen;
  };
  const all = [...byName.values()].flat();
  return {
    anyone: walk(all.filter((n) => n.entry && !n.f.view && n.f.access === 0)),
    admin: walk(all.filter((n) => n.entry && n.f.access > 0)),
  };
}

function reasonsFor(item, reach) {
  const before = features(item.before), after = features(item.after);
  const ids = [];
  const entry = item.kind === 'fallback' || item.kind === 'receive' || (item.kind === 'function' && !after.internal && item.contract);
  const callable = item.kind !== 'declarations' && item.kind !== 'constructor';
  if (callable) {
    if (entry ? after.access === 0 && !after.view : reach.anyone.has(item.name)) ids.push('anyone-can-call');
    else if (entry ? after.access > 0 : reach.admin.has(item.name)) ids.push('admin-only');
  }
  if (after.view) ids.push('view-only');
  if (VENDORED.test(item.path)) ids.push('vendored');
  if (item.before && renameOnly(before.tok, after.tok)) return [...ids, 'rename-only'];
  if (item.before && after.access < before.access) ids.push('caller-check-weakened');
  if (after.hasConditions && after.conditions !== before.conditions) ids.push('condition-changed');
  if (after.hasArithmetic && after.arithmetic !== before.arithmetic) ids.push('arithmetic-changed');
  if (after.moves) ids.push('moves-value');
  if (after.writes) ids.push('balance-write');
  if (after.external > before.external) ids.push('external-call');
  if (INIT_NAME.test(item.name) || after.head.includes('initializer') || after.head.includes('reinitializer')) ids.push('initializer');
  return ids;
}

function rankChanges(diff) {
  const kind = diff.status !== 'OK' ? 'unresolved' : diff.identical ? 'config-only' : 'changes';
  const reach = reachability(diff.functions || []);
  const items = [...diff.changed, ...diff.added].map((item) => {
    const reasons = reasonsFor(item, reach).map((id) => ({ id, weight: WEIGHTS[id] }));
    return { ...item, score: reasons.reduce((sum, r) => sum + r.weight, 0), reasons };
  });
  items.sort((a, b) => b.score - a.score || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  items.forEach((item, i) => { item.rank = i + 1; });
  return { kind, items: kind === 'config-only' ? [] : items, removed: diff.removed };
}

module.exports = { rankChanges, WEIGHTS };
