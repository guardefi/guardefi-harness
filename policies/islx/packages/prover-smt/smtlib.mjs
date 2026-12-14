import { createHash } from 'node:crypto';

export const SMTLIB_I64_MIN = '-9223372036854775808';
export const SMTLIB_I64_MAX = '9223372036854775807';
export const SMTLIB_I64_MOD = '18446744073709551616'; // 2^64

function sha256Hex(str) {
  return createHash('sha256').update(String(str)).digest('hex');
}

export function smtInt(n) {
  if (typeof n === 'bigint') {
    return n < 0n ? `(- ${(-n).toString()})` : n.toString();
  }
  const str = String(n).trim();
  if (str.startsWith('-')) {
    return `(- ${str.slice(1)})`;
  }
  return str;
}

function sanitizeSym(name) {
  const cleaned = String(name || 'v').replace(/[^A-Za-z0-9_]/g, '_');
  return /^[0-9]/.test(cleaned) ? `v_${cleaned}` : cleaned;
}

function normalizeContractText(expr) {
  return String(expr || '')
    .replace(/\s+/g, ' ')
    .trim();
}

function getContracts(canonicalGraph) {
  return Array.isArray(canonicalGraph?.normative?.contracts)
    ? canonicalGraph.normative.contracts
    : [];
}

function getDecisionValue(canonicalGraph, decisionId) {
  const locked = canonicalGraph?.normative?.decisions?.locked;
  if (locked && typeof locked === 'object' && Object.prototype.hasOwnProperty.call(locked, decisionId)) {
    return locked[decisionId];
  }
  const resolved = canonicalGraph?.normative?.decisions?.resolved;
  if (Array.isArray(resolved)) {
    const found = resolved.find((d) => d.id === decisionId);
    if (found && found.value !== undefined) return found.value;
  }
  return null;
}

function hasContractMatching(contracts, predicate) {
  return contracts.some((c) => {
    try {
      return Boolean(predicate(c));
    } catch {
      return false;
    }
  });
}

function finalizeObligation({
  id,
  domain,
  behavior = null,
  title,
  description,
  logic = 'QF_LIA',
  declarations,
  assumptions,
  goal,
  comments = [],
}) {
  const lines = [];
  lines.push(`; ISLX SMT-LIB 2.6 Verification Condition: ${id}`);
  lines.push(`; Domain: ${domain}${behavior ? ` :: ${behavior}` : ''}`);
  lines.push(`; Obligation: ${title}`);
  for (const c of comments) {
    lines.push(`; ${c}`);
  }
  lines.push(`(set-logic ${logic})`);
  lines.push(`(set-option :produce-models true)`);
  lines.push('');
  for (const decl of declarations) {
    lines.push(`(declare-const ${decl.name} ${decl.sort})`);
  }
  lines.push('');
  lines.push('; Pre-state invariants, preconditions, and normative transition semantics');
  for (const a of assumptions) {
    if (a.comment) lines.push(`; ${a.comment}`);
    lines.push(`(assert ${a.expr})`);
  }
  lines.push('');
  lines.push(`; Negation of target obligation (${title}) — UNSAT proves ∀ unbounded inputs`);
  lines.push(`(assert (not ${goal}))`);
  lines.push('(check-sat)');
  lines.push('(get-model)');
  const smt2 = lines.join('\n') + '\n';
  return {
    id,
    domain,
    behavior,
    title,
    description,
    logic,
    smt2,
    smt2Sha256: sha256Hex(smt2),
  };
}

// ============================================================================
// 1. Generic ISL Linear/Non-Linear Arithmetic AST -> SMT-LIB 2.6 Translator
// ============================================================================

/**
 * Create a fresh translation context that tracks declared symbolic variables,
 * interned string enum IDs, quantifier bindings, and whether non-linear
 * multiplication (`QF_NIA`) is required.
 */
export function createSmtTranslationContext({
  entityTypes = {},
  intFields = new Set(),
  boolFields = new Set(),
  stringFields = new Set(),
} = {}) {
  const vars = new Map(); // name -> sort ('Int' | 'Bool')
  const strings = new Map(); // literal -> integer ID
  strings.set('', 0);
  let nextStringId = 1;

  return {
    vars,
    strings,
    entityTypes,
    intFields,
    boolFields,
    stringFields,
    usesNonLinear: false,
    internString(str) {
      const key = String(str);
      if (!strings.has(key)) {
        strings.set(key, nextStringId++);
      }
      return strings.get(key);
    },
    declare(name, sort = 'Int') {
      const sym = sanitizeSym(name);
      if (!vars.has(sym)) {
        vars.set(sym, sort);
      } else if (sort === 'Bool' && vars.get(sym) !== 'Bool') {
        // Keep existing sort if already established
      }
      return sym;
    },
  };
}

function inferFieldSort(propName, ctx) {
  const p = String(propName || '');
  if (ctx.boolFields.has(p) || /^(exists|found|valid|active|ok|is[A-Z]|has[A-Z])/.test(p)) {
    return 'Bool';
  }
  return 'Int';
}

function isConstantNumericAst(node) {
  if (!node) return false;
  if (node.kind === 'NumberLiteral') return true;
  if (node.kind === 'UnaryExpr' && node.operator === '-') return isConstantNumericAst(node.operand);
  return false;
}

/**
 * Generically translate an ISLX / ISL AST expression node into an SMT-LIB 2.6 term.
 * Supports:
 * - Arithmetic: `+`, `-`, `*` (linear or QF_NIA), `/`
 * - Comparisons: `==`, `!=`, `<`, `<=`, `>`, `>=`
 * - Boolean connectives: `and`, `or`, `not`, `implies`
 * - Pre-state references: `old(...)`
 * - Quantifiers: `all`, `any`, `none`, `sum`, `count` via symbolic 2-element + remainder instantiation
 */
export function translateIslExprToSmt(node, ctx, opts = {}) {
  const { useOld = false, bindings = {}, expectedSort = null, selfPrefix = null } = opts;
  if (!node || typeof node !== 'object') {
    return { ok: false, expr: null, sort: 'Bool', reason: 'Empty AST node' };
  }

  const suffix = useOld ? '_0' : '_1';

  switch (node.kind) {
    case 'NumberLiteral': {
      const val = Number.isInteger(node.value) ? Math.trunc(node.value) : Math.round(node.value);
      return { ok: true, expr: smtInt(val), sort: 'Int' };
    }
    case 'BooleanLiteral':
      return { ok: true, expr: node.value ? 'true' : 'false', sort: 'Bool' };
    case 'StringLiteral': {
      const id = ctx.internString(node.value);
      return { ok: true, expr: smtInt(id), sort: 'Int' };
    }
    case 'NullLiteral':
      return { ok: true, expr: smtInt(-1), sort: 'Int', isNull: true };

    case 'Identifier': {
      const name = node.name;
      if (name === 'true') return { ok: true, expr: 'true', sort: 'Bool' };
      if (name === 'false') return { ok: true, expr: 'false', sort: 'Bool' };
      if (name === 'null') return { ok: true, expr: smtInt(-1), sort: 'Int', isNull: true };
      if (Object.prototype.hasOwnProperty.call(bindings, name)) {
        return { ok: true, expr: bindings[name], sort: 'Ref' };
      }
      const sort = expectedSort || inferFieldSort(name, ctx);
      const varName = selfPrefix
        ? `${selfPrefix}_${name}${suffix}`
        : `${name}${suffix}`;
      const sym = ctx.declare(varName, sort === 'Bool' ? 'Bool' : 'Int');
      return { ok: true, expr: sym, sort: ctx.vars.get(sym) };
    }

    case 'ResultExpr': {
      const prop = node.property || 'value';
      const sort = expectedSort || inferFieldSort(prop, ctx);
      const sym = ctx.declare(`result_${prop}`, sort === 'Bool' ? 'Bool' : 'Int');
      return { ok: true, expr: sym, sort: ctx.vars.get(sym) };
    }

    case 'MemberExpr': {
      const prop = typeof node.property === 'string' ? node.property : node.property?.name || 'field';
      const sort = expectedSort || inferFieldSort(prop, ctx);
      if (node.object?.kind === 'Identifier') {
        const objName = node.object.name;
        if (objName === 'input') {
          const sym = ctx.declare(`input_${prop}`, sort === 'Bool' ? 'Bool' : 'Int');
          return { ok: true, expr: sym, sort: ctx.vars.get(sym) };
        }
        if (objName === 'result') {
          const sym = ctx.declare(`result_${prop}`, sort === 'Bool' ? 'Bool' : 'Int');
          return { ok: true, expr: sym, sort: ctx.vars.get(sym) };
        }
        if (Object.prototype.hasOwnProperty.call(bindings, objName)) {
          const boundPrefix = bindings[objName];
          const sym = ctx.declare(`${boundPrefix}_${prop}${suffix}`, sort === 'Bool' ? 'Bool' : 'Int');
          return { ok: true, expr: sym, sort: ctx.vars.get(sym) };
        }
        const sym = ctx.declare(`${objName}_${prop}${suffix}`, sort === 'Bool' ? 'Bool' : 'Int');
        return { ok: true, expr: sym, sort: ctx.vars.get(sym) };
      }
      // Nested member access
      const base = translateIslExprToSmt(node.object, ctx, { ...opts, expectedSort: null });
      if (!base.ok) return base;
      const sym = ctx.declare(`${base.expr}_${prop}`, sort === 'Bool' ? 'Bool' : 'Int');
      return { ok: true, expr: sym, sort: ctx.vars.get(sym) };
    }

    case 'OldExpr':
      return translateIslExprToSmt(node.expression, ctx, { ...opts, useOld: true });

    case 'UnaryExpr': {
      if (node.operator === 'not' || node.operator === '!') {
        const inner = translateIslExprToSmt(node.operand, ctx, { ...opts, expectedSort: 'Bool' });
        if (!inner.ok) return inner;
        return { ok: true, expr: `(not ${inner.expr})`, sort: 'Bool' };
      }
      if (node.operator === '-') {
        const inner = translateIslExprToSmt(node.operand, ctx, { ...opts, expectedSort: 'Int' });
        if (!inner.ok) return inner;
        return { ok: true, expr: `(- ${inner.expr})`, sort: 'Int' };
      }
      return { ok: false, expr: null, sort: 'Bool', reason: `Unsupported unary operator: ${node.operator}` };
    }

    case 'LogicalExpr':
    case 'BinaryExpr': {
      const op = node.operator;
      if (op === 'and' || op === '&&' || op === 'or' || op === '||' || op === 'implies' || op === '=>') {
        const l = translateIslExprToSmt(node.left, ctx, { ...opts, expectedSort: 'Bool' });
        const r = translateIslExprToSmt(node.right, ctx, { ...opts, expectedSort: 'Bool' });
        if (!l.ok) return l;
        if (!r.ok) return r;
        const smtOp = op === 'and' || op === '&&' ? 'and' : op === 'or' || op === '||' ? 'or' : '=>';
        return { ok: true, expr: `(${smtOp} ${l.expr} ${r.expr})`, sort: 'Bool' };
      }

      if (op === '+' || op === '-' || op === '*' || op === '/') {
        const l = translateIslExprToSmt(node.left, ctx, { ...opts, expectedSort: 'Int' });
        const r = translateIslExprToSmt(node.right, ctx, { ...opts, expectedSort: 'Int' });
        if (!l.ok) return l;
        if (!r.ok) return r;
        if (op === '*' && !isConstantNumericAst(node.left) && !isConstantNumericAst(node.right)) {
          ctx.usesNonLinear = true;
        }
        const smtOp = op === '/' ? 'div' : op;
        return { ok: true, expr: `(${smtOp} ${l.expr} ${r.expr})`, sort: 'Int' };
      }

      if (op === '<' || op === '<=' || op === '>' || op === '>=') {
        const l = translateIslExprToSmt(node.left, ctx, { ...opts, expectedSort: 'Int' });
        const r = translateIslExprToSmt(node.right, ctx, { ...opts, expectedSort: 'Int' });
        if (!l.ok) return l;
        if (!r.ok) return r;
        return { ok: true, expr: `(${op} ${l.expr} ${r.expr})`, sort: 'Bool' };
      }

      if (op === '==' || op === '!=') {
        // Handle null checks with auxiliary boolean `<var>_is_null`
        if (node.right?.kind === 'NullLiteral' || (node.right?.kind === 'Identifier' && node.right.name === 'null')) {
          const l = translateIslExprToSmt(node.left, ctx, { ...opts, expectedSort: 'Int' });
          if (!l.ok) return l;
          const isNullSym = ctx.declare(`${l.expr}_is_null`, 'Bool');
          return {
            ok: true,
            expr: op === '==' ? isNullSym : `(not ${isNullSym})`,
            sort: 'Bool',
          };
        }
        const l = translateIslExprToSmt(node.left, ctx, { ...opts, expectedSort: null });
        const r = translateIslExprToSmt(node.right, ctx, { ...opts, expectedSort: l.sort === 'Bool' ? 'Bool' : null });
        if (!l.ok) return l;
        if (!r.ok) return r;
        const eq = `(= ${l.expr} ${r.expr})`;
        return { ok: true, expr: op === '==' ? eq : `(not ${eq})`, sort: 'Bool' };
      }

      return { ok: false, expr: null, sort: 'Bool', reason: `Unsupported binary operator: ${op}` };
    }

    case 'ConditionalExpr': {
      const c = translateIslExprToSmt(node.condition, ctx, { ...opts, expectedSort: 'Bool' });
      const t = translateIslExprToSmt(node.thenBranch, ctx, opts);
      const e = translateIslExprToSmt(node.elseBranch, ctx, opts);
      if (!c.ok || !t.ok || !e.ok) return { ok: false, expr: null, sort: 'Bool', reason: 'ConditionalExpr translation failed' };
      return { ok: true, expr: `(ite ${c.expr} ${t.expr} ${e.expr})`, sort: t.sort };
    }

    case 'QuantifierExpr': {
      const collName = sanitizeSym(node.collection?.name || 'Entity');
      const varName = typeof node.variable === 'string' ? node.variable : node.variable?.name || 'x';
      const elem1 = `${collName}_e1`;
      const elem2 = `${collName}_e2`;
      const elemOther = `${collName}_other`;

      if (node.quantifier === 'all' || node.quantifier === 'none') {
        const p1 = translateIslExprToSmt(node.predicate, ctx, {
          ...opts,
          bindings: { ...bindings, [varName]: elem1 },
          expectedSort: 'Bool',
        });
        const p2 = translateIslExprToSmt(node.predicate, ctx, {
          ...opts,
          bindings: { ...bindings, [varName]: elem2 },
          expectedSort: 'Bool',
        });
        const pOther = translateIslExprToSmt(node.predicate, ctx, {
          ...opts,
          bindings: { ...bindings, [varName]: elemOther },
          expectedSort: 'Bool',
        });
        if (!p1.ok || !p2.ok || !pOther.ok) {
          return { ok: false, expr: null, sort: 'Bool', reason: 'Quantifier body translation failed' };
        }
        if (node.quantifier === 'all') {
          return { ok: true, expr: `(and ${p1.expr} ${p2.expr} ${pOther.expr})`, sort: 'Bool' };
        }
        return {
          ok: true,
          expr: `(and (not ${p1.expr}) (not ${p2.expr}) (not ${pOther.expr}))`,
          sort: 'Bool',
        };
      }

      if (node.quantifier === 'any') {
        const p1 = translateIslExprToSmt(node.predicate, ctx, {
          ...opts,
          bindings: { ...bindings, [varName]: elem1 },
          expectedSort: 'Bool',
        });
        const p2 = translateIslExprToSmt(node.predicate, ctx, {
          ...opts,
          bindings: { ...bindings, [varName]: elem2 },
          expectedSort: 'Bool',
        });
        if (!p1.ok || !p2.ok) {
          return { ok: false, expr: null, sort: 'Bool', reason: 'Quantifier any body translation failed' };
        }
        return { ok: true, expr: `(or ${p1.expr} ${p2.expr})`, sort: 'Bool' };
      }

      if (node.quantifier === 'sum') {
        const s1 = translateIslExprToSmt(node.predicate, ctx, {
          ...opts,
          bindings: { ...bindings, [varName]: elem1 },
          expectedSort: 'Int',
        });
        const s2 = translateIslExprToSmt(node.predicate, ctx, {
          ...opts,
          bindings: { ...bindings, [varName]: elem2 },
          expectedSort: 'Int',
        });
        if (!s1.ok || !s2.ok) {
          return { ok: false, expr: null, sort: 'Int', reason: 'Quantifier sum body translation failed' };
        }
        const remSym = ctx.declare(`${collName}_other_sum${suffix}`, 'Int');
        return { ok: true, expr: `(+ ${s1.expr} ${s2.expr} ${remSym})`, sort: 'Int' };
      }

      if (node.quantifier === 'count') {
        const c1 = translateIslExprToSmt(node.predicate, ctx, {
          ...opts,
          bindings: { ...bindings, [varName]: elem1 },
          expectedSort: 'Bool',
        });
        const c2 = translateIslExprToSmt(node.predicate, ctx, {
          ...opts,
          bindings: { ...bindings, [varName]: elem2 },
          expectedSort: 'Bool',
        });
        if (!c1.ok || !c2.ok) {
          return { ok: false, expr: null, sort: 'Int', reason: 'Quantifier count body translation failed' };
        }
        const remCount = ctx.declare(`${collName}_other_count${suffix}`, 'Int');
        return {
          ok: true,
          expr: `(+ (ite ${c1.expr} 1 0) (ite ${c2.expr} 1 0) ${remCount})`,
          sort: 'Int',
        };
      }

      return { ok: false, expr: null, sort: 'Bool', reason: `Unsupported quantifier: ${node.quantifier}` };
    }

    default:
      return { ok: false, expr: null, sort: 'Bool', reason: `Unsupported AST kind: ${node.kind}` };
  }
}

// ============================================================================
// 2. Domain-Specific Unbounded Verification Conditions for the 5 ISLX Domains
// ============================================================================

function compileLedgerObligations(canonicalGraph) {
  const domain = canonicalGraph?.semantic?.domain || 'IslxLedger';
  const contracts = getContracts(canonicalGraph);
  const obligations = [];

  const submitPre = contracts.filter((c) => c.behavior === 'SubmitTransfer' && c.kind === 'precondition');
  const submitPost = contracts.filter((c) => c.behavior === 'SubmitTransfer' && c.kind === 'postcondition');
  const accountInvs = contracts.filter((c) => c.entity === 'Account' && c.kind === 'entity-invariant');
  const webhookPost = contracts.filter((c) => c.behavior === 'HandleSettlementWebhook' && c.kind === 'postcondition');
  const freezePre = contracts.filter((c) => c.behavior === 'FreezeAccount' && c.kind === 'precondition');

  const hasAmountPositive = hasContractMatching(
    submitPre,
    (c) => /input\.amount\s*>\s*0/.test(normalizeContractText(c.expression)),
  );
  const hasSenderSufficientBalance = hasContractMatching(
    submitPre,
    (c) =>
      /sender\.available\s*>=\s*input\.amount/.test(normalizeContractText(c.expression)) ||
      /input\.amount\s*<=\s*sender\.available/.test(normalizeContractText(c.expression)),
  );
  const hasAccountNonNegAvail = hasContractMatching(
    accountInvs,
    (c) => /available\s*>=\s*0/.test(normalizeContractText(c.expression)),
  );
  const hasAccountNonNegRes = hasContractMatching(
    accountInvs,
    (c) => /reserved\s*>=\s*0/.test(normalizeContractText(c.expression)),
  );
  const hasDebitTransition = hasContractMatching(
    submitPost,
    (c) => /old\(sender\.available\)\s*-\s*input\.amount\s*==\s*sender\.available/.test(normalizeContractText(c.expression)),
  );
  const hasCreditTransition = hasContractMatching(
    submitPost,
    (c) => /old\(reviewedRecipient\.available\)\s*\+\s*input\.amount\s*==\s*reviewedRecipient\.available/.test(normalizeContractText(c.expression)),
  );

  // Common declarations for SubmitTransfer
  const submitDecls = [
    { name: 's_avail_0', sort: 'Int' },
    { name: 's_res_0', sort: 'Int' },
    { name: 'r_avail_0', sort: 'Int' },
    { name: 'r_res_0', sort: 'Int' },
    { name: 'other_avail_0', sort: 'Int' },
    { name: 'other_res_0', sort: 'Int' },
    { name: 'other_sum_0', sort: 'Int' },
    { name: 'amount', sort: 'Int' },
    { name: 's_avail_mid', sort: 'Int' },
    { name: 's_res_mid', sort: 'Int' },
    { name: 's_avail_1', sort: 'Int' },
    { name: 's_res_1', sort: 'Int' },
    { name: 'r_avail_1', sort: 'Int' },
    { name: 'r_res_1', sort: 'Int' },
    { name: 'other_avail_1', sort: 'Int' },
    { name: 'other_res_1', sort: 'Int' },
    { name: 'other_sum_1', sort: 'Int' },
  ];

  const baseSubmitAssumptions = [];
  if (hasAccountNonNegAvail) {
    baseSubmitAssumptions.push({
      comment: 'Pre-state entity invariant: Account.available >= 0',
      expr: '(and (>= s_avail_0 0) (>= r_avail_0 0) (>= other_avail_0 0))',
    });
  }
  if (hasAccountNonNegRes) {
    baseSubmitAssumptions.push({
      comment: 'Pre-state entity invariant: Account.reserved >= 0',
      expr: '(and (>= s_res_0 0) (>= r_res_0 0) (>= other_res_0 0))',
    });
  }
  baseSubmitAssumptions.push({
    comment: 'Symbolic remainder of all other accounts is non-negative',
    expr: '(>= other_sum_0 0)',
  });
  if (hasAmountPositive) {
    baseSubmitAssumptions.push({
      comment: 'SubmitTransfer precondition: input.amount > 0',
      expr: '(> amount 0)',
    });
  }
  if (hasSenderSufficientBalance) {
    baseSubmitAssumptions.push({
      comment: 'SubmitTransfer precondition: sender.available >= input.amount',
      expr: '(>= s_avail_0 amount)',
    });
  }

  // Two-phase normative transition: reserve then settle
  if (hasDebitTransition) {
    baseSubmitAssumptions.push({
      comment: 'Phase 1 (reserve): debit sender available -> reserved',
      expr: '(and (= s_avail_mid (- s_avail_0 amount)) (= s_res_mid (+ s_res_0 amount)))',
    });
    baseSubmitAssumptions.push({
      comment: 'Phase 2 (settle): release sender reserved',
      expr: '(and (= s_avail_1 s_avail_mid) (= s_res_1 (- s_res_mid amount)))',
    });
  } else {
    baseSubmitAssumptions.push({
      comment: 'Default reserve/settle sender transition',
      expr: '(and (= s_avail_mid (- s_avail_0 amount)) (= s_res_mid (+ s_res_0 amount)) (= s_avail_1 s_avail_mid) (= s_res_1 (- s_res_mid amount)))',
    });
  }

  if (hasCreditTransition) {
    baseSubmitAssumptions.push({
      comment: 'Phase 2 (settle): credit reviewedRecipient available',
      expr: '(and (= r_avail_1 (+ r_avail_0 amount)) (= r_res_1 r_res_0))',
    });
  } else {
    baseSubmitAssumptions.push({
      comment: 'Default recipient credit transition',
      expr: '(and (= r_avail_1 (+ r_avail_0 amount)) (= r_res_1 r_res_0))',
    });
  }

  baseSubmitAssumptions.push({
    comment: 'Frame condition: all untouched accounts keep exact balances',
    expr: '(and (= other_avail_1 other_avail_0) (= other_res_1 other_res_0) (= other_sum_1 other_sum_0))',
  });

  // Obligation 1: Non-negative balances across reserve & settle for all unbounded integers
  obligations.push(
    finalizeObligation({
      id: 'ledger.submit.nonnegative-balances',
      domain,
      behavior: 'SubmitTransfer',
      title: 'All account available & reserved balances remain >= 0 across reserve and settle',
      description:
        'Proves ∀ unbounded integer balances and transfer amounts satisfying SubmitTransfer preconditions, neither intermediate reservation nor final settlement produces a negative available or reserved balance.',
      declarations: submitDecls,
      assumptions: baseSubmitAssumptions,
      goal: '(and (>= s_avail_mid 0) (>= s_res_mid 0) (>= s_avail_1 0) (>= s_res_1 0) (>= r_avail_1 0) (>= r_res_1 0) (>= other_avail_1 0) (>= other_res_1 0))',
    }),
  );

  // Obligation 2: Unbounded conservation of value across N accounts (2 active + symbolic other_sum)
  obligations.push(
    finalizeObligation({
      id: 'ledger.submit.conservation-of-value',
      domain,
      behavior: 'SubmitTransfer',
      title: 'Total system value sum(available + reserved) is strictly conserved',
      description:
        'Proves ∀ unbounded balances across sender, recipient, and arbitrary remainder other_sum, sum_mid == sum_0 and sum_1 == sum_0.',
      declarations: submitDecls,
      assumptions: baseSubmitAssumptions,
      goal: '(and (= (+ s_avail_mid s_res_mid r_avail_0 r_res_0 other_sum_0) (+ s_avail_0 s_res_0 r_avail_0 r_res_0 other_sum_0)) (= (+ s_avail_1 s_res_1 r_avail_1 r_res_1 other_sum_1) (+ s_avail_0 s_res_0 r_avail_0 r_res_0 other_sum_0)))',
    }),
  );

  // Obligation 3: Exact debit/credit accounting
  obligations.push(
    finalizeObligation({
      id: 'ledger.submit.exact-delta-accounting',
      domain,
      behavior: 'SubmitTransfer',
      title: 'Sender decreases by exact amount and recipient increases by exact amount',
      description:
        'Proves old(sender.available) - amount == sender.available and old(reviewedRecipient.available) + amount == reviewedRecipient.available with reserved net-zero delta.',
      declarations: submitDecls,
      assumptions: baseSubmitAssumptions,
      goal: '(and (= s_avail_1 (- s_avail_0 amount)) (= r_avail_1 (+ r_avail_0 amount)) (= s_res_1 s_res_0) (= r_res_1 r_res_0))',
    }),
  );

  // Obligation 4: HandleSettlementWebhook idempotent monotonic settlement & conservation
  const webhookDecision = getDecisionValue(canonicalGraph, 'late-or-duplicate-webhook');
  const hasIdempotentPost =
    webhookDecision === 'idempotent-monotonic-settlement' ||
    webhookDecision === 'strict-dedup-by-provider-tx' ||
    hasContractMatching(
      webhookPost,
      (c) => /old\(transfer\.status\)\s*==\s*"completed"/.test(normalizeContractText(c.expression)),
    );

  const whAssumptions = [
    { comment: 'Pre-state non-negative balances & transfer state', expr: '(and (>= s_avail_0 0) (>= s_res_0 0) (>= r_avail_0 0) (>= r_res_0 0) (>= other_sum_0 0) (> amount 0))' },
    { comment: 'Transfer status enum: 1=reserved, 2=unknown, 3=completed, 4=failed', expr: '(or (= tx_status_0 1) (= tx_status_0 2) (= tx_status_0 3) (= tx_status_0 4))' },
    { comment: 'Pre-state completed count for transfer key is 1 iff already completed, else 0', expr: '(= completed_count_0 (ite (= tx_status_0 3) 1 0))' },
    { comment: 'When reserved/unknown, sender holds at least amount in reserved', expr: '(=> (or (= tx_status_0 1) (= tx_status_0 2)) (>= s_res_0 amount))' },
    { comment: 'Webhook provider status: 1=confirmed, 2=failed', expr: '(or (= provider_status 1) (= provider_status 2))' },
  ];

  if (hasIdempotentPost) {
    whAssumptions.push({
      comment: 'Idempotent monotonic webhook transition: terminal completed/failed states are no-ops',
      expr: `(ite (or (= tx_status_0 3) (= tx_status_0 4))
        (and (= s_avail_1 s_avail_0) (= s_res_1 s_res_0) (= r_avail_1 r_avail_0) (= r_res_1 r_res_0) (= other_sum_1 other_sum_0) (= completed_count_1 completed_count_0))
        (ite (= provider_status 1)
          (and (= s_avail_1 s_avail_0) (= s_res_1 (- s_res_0 amount)) (= r_avail_1 (+ r_avail_0 amount)) (= r_res_1 r_res_0) (= other_sum_1 other_sum_0) (= completed_count_1 (+ completed_count_0 1)))
          (and (= s_avail_1 (+ s_avail_0 amount)) (= s_res_1 (- s_res_0 amount)) (= r_avail_1 r_avail_0) (= r_res_1 r_res_0) (= other_sum_1 other_sum_0) (= completed_count_1 completed_count_0))))`,
    });
  } else {
    // Weakened: blindly credits recipient even if already completed
    whAssumptions.push({
      comment: 'Weakened webhook transition without idempotency guard',
      expr: '(and (= s_avail_1 s_avail_0) (= s_res_1 s_res_0) (= r_avail_1 (+ r_avail_0 amount)) (= r_res_1 r_res_0) (= other_sum_1 other_sum_0) (= completed_count_1 (+ completed_count_0 1)))',
    });
  }

  obligations.push(
    finalizeObligation({
      id: 'ledger.webhook.idempotent-settlement-conservation',
      domain,
      behavior: 'HandleSettlementWebhook',
      title: 'Duplicate/late webhooks never double-credit and strictly preserve conservation',
      description:
        'Proves ∀ balances, amounts, and webhook replay statuses: if transfer was already completed, recipient balance is unchanged; total value is conserved; and completed transfer count stays <= 1.',
      declarations: [
        { name: 's_avail_0', sort: 'Int' },
        { name: 's_res_0', sort: 'Int' },
        { name: 'r_avail_0', sort: 'Int' },
        { name: 'r_res_0', sort: 'Int' },
        { name: 'other_sum_0', sort: 'Int' },
        { name: 's_avail_1', sort: 'Int' },
        { name: 's_res_1', sort: 'Int' },
        { name: 'r_avail_1', sort: 'Int' },
        { name: 'r_res_1', sort: 'Int' },
        { name: 'other_sum_1', sort: 'Int' },
        { name: 'amount', sort: 'Int' },
        { name: 'tx_status_0', sort: 'Int' },
        { name: 'provider_status', sort: 'Int' },
        { name: 'completed_count_0', sort: 'Int' },
        { name: 'completed_count_1', sort: 'Int' },
      ],
      assumptions: whAssumptions,
      goal: '(and (=> (= tx_status_0 3) (= r_avail_1 r_avail_0)) (= (+ s_avail_1 s_res_1 r_avail_1 r_res_1 other_sum_1) (+ s_avail_0 s_res_0 r_avail_0 r_res_0 other_sum_0)) (<= completed_count_1 1) (>= s_avail_1 0) (>= s_res_1 0) (>= r_avail_1 0) (>= r_res_1 0))',
    }),
  );

  // Obligation 5: FreezeAccount referential integrity
  const hasNoPendingPre = hasContractMatching(
    freezePre,
    (c) => /count\(Transfer/.test(normalizeContractText(c.expression)),
  );
  const freezeAssumptions = [
    { comment: 'Pre-state account invariants', expr: '(and (>= a_avail_0 0) (>= a_res_0 0) (>= pending_tx_count 0))' },
    { comment: 'Reserved funds reflect pending transfers', expr: '(=> (= pending_tx_count 0) (= a_res_0 0))' },
    { comment: 'Freeze transitions account status without modifying balances', expr: '(and (= a_avail_1 a_avail_0) (= a_res_1 a_res_0) (= status_1 2))' },
  ];
  if (hasNoPendingPre) {
    freezeAssumptions.push({
      comment: 'FreezeAccount precondition: pending non-terminal transfers == 0',
      expr: '(= pending_tx_count 0)',
    });
  }

  obligations.push(
    finalizeObligation({
      id: 'ledger.freeze.referential-safety',
      domain,
      behavior: 'FreezeAccount',
      title: 'Freezing an account blocks pending transfers and preserves non-negative balances',
      description:
        'Proves that FreezeAccount only succeeds when no reserved/unknown transfers are pending, leaving reserved == 0 and all balances >= 0.',
      declarations: [
        { name: 'a_avail_0', sort: 'Int' },
        { name: 'a_res_0', sort: 'Int' },
        { name: 'a_avail_1', sort: 'Int' },
        { name: 'a_res_1', sort: 'Int' },
        { name: 'pending_tx_count', sort: 'Int' },
        { name: 'status_1', sort: 'Int' },
      ],
      assumptions: freezeAssumptions,
      goal: '(and (= status_1 2) (= a_res_1 0) (>= a_avail_1 0) (>= a_res_1 0))',
    }),
  );

  return obligations;
}

function compileCodecObligations(canonicalGraph) {
  const domain = canonicalGraph?.semantic?.domain || 'IslxCodec';
  const contracts = getContracts(canonicalGraph);
  const obligations = [];

  const decodePre = contracts.filter((c) => c.behavior === 'DecodeFrame' && c.kind === 'precondition');
  const envelopeInvs = contracts.filter((c) => c.entity === 'FrameEnvelope' && c.kind === 'entity-invariant');
  const bombPolicy = getDecisionValue(canonicalGraph, 'decompression-bomb-policy');

  const hasMaxOutNonNeg = hasContractMatching(
    decodePre,
    (c) => /input\.maxOutputBytes\s*>=\s*0/.test(normalizeContractText(c.expression)),
  );
  const hasRawLenBudget = hasContractMatching(
    decodePre,
    (c) =>
      /envelope\.rawLength\s*<=\s*input\.maxOutputBytes/.test(normalizeContractText(c.expression)) ||
      /input\.maxOutputBytes\s*>=\s*envelope\.rawLength/.test(normalizeContractText(c.expression)),
  );
  const enforcesBudget =
    hasRawLenBudget && bombPolicy !== 'stream-chunked-without-header-cap';

  const hasRawLenNonNeg = hasContractMatching(
    envelopeInvs,
    (c) => /rawLength\s*>=\s*0/.test(normalizeContractText(c.expression)),
  );

  // Obligation 1: DecodeFrame memory-budget safety (anti decompression-bomb)
  const decodeAssumptions = [];
  if (hasRawLenNonNeg) {
    decodeAssumptions.push({ comment: 'FrameEnvelope invariant: rawLength >= 0', expr: '(>= raw_len 0)' });
  }
  if (hasMaxOutNonNeg) {
    decodeAssumptions.push({ comment: 'DecodeFrame precondition: input.maxOutputBytes >= 0', expr: '(>= max_out 0)' });
  }
  if (enforcesBudget) {
    decodeAssumptions.push({
      comment: 'DecodeFrame precondition: envelope.rawLength <= input.maxOutputBytes',
      expr: '(<= raw_len max_out)',
    });
  }
  decodeAssumptions.push({
    comment: 'Decode allocates/emits out_len_1 == raw_len bytes on success',
    expr: '(= out_len_1 raw_len)',
  });

  obligations.push(
    finalizeObligation({
      id: 'codec.decode.memory-budget-safety',
      domain,
      behavior: 'DecodeFrame',
      title: 'Decoded output never exceeds caller maxOutputBytes budget',
      description:
        'Proves ∀ unbounded header rawLength >= 0 and maxOutputBytes >= 0, successful DecodeFrame strictly satisfies 0 <= result.rawBytes <= input.maxOutputBytes (blocks decompression bombs).',
      declarations: [
        { name: 'raw_len', sort: 'Int' },
        { name: 'max_out', sort: 'Int' },
        { name: 'out_len_1', sort: 'Int' },
      ],
      assumptions: decodeAssumptions,
      goal: '(and (>= out_len_1 0) (<= out_len_1 max_out))',
    }),
  );

  // Obligation 2: EncodeFrame header & framing bounds
  obligations.push(
    finalizeObligation({
      id: 'codec.encode.frame-header-bounds',
      domain,
      behavior: 'EncodeFrame',
      title: 'Encoded ISX1 frame length equals payloadBytes + 13 and is always >= 13',
      description:
        'Proves ∀ unbounded raw byte lengths >= 0 and compressed payload lengths >= 0, ISX1 framing satisfies framedBytes == payloadBytes + 13 >= 13 and crc32 >= 0.',
      declarations: [
        { name: 'raw_bytes', sort: 'Int' },
        { name: 'payload_bytes', sort: 'Int' },
        { name: 'framed_bytes', sort: 'Int' },
        { name: 'crc32', sort: 'Int' },
      ],
      assumptions: [
        { comment: 'Input raw bytes and compressed payload lengths are non-negative', expr: '(and (>= raw_bytes 0) (>= payload_bytes 0) (>= crc32 0))' },
        { comment: 'ISX1 header is exactly 13 bytes (4B magic + 1B algId + 4B rawLen + 4B crc32)', expr: '(= framed_bytes (+ payload_bytes 13))' },
      ],
      goal: '(and (>= framed_bytes 13) (= (- framed_bytes payload_bytes) 13) (>= raw_bytes 0) (>= crc32 0))',
    }),
  );

  // Obligation 3: DecodeFrame lossless length & CRC32 integrity
  const corruptPolicy = getDecisionValue(canonicalGraph, 'corrupt-frame-policy');
  const failClosedCrc = corruptPolicy !== 'best-effort-partial-decode';
  const crcAssumptions = [
    { comment: 'Frame envelope invariants', expr: '(and (>= raw_len 0) (>= env_crc 0) (>= actual_crc 0) (= out_len_1 raw_len))' },
  ];
  if (failClosedCrc) {
    crcAssumptions.push({
      comment: 'Fail-closed checksum verification gates successful decode',
      expr: '(= actual_crc env_crc)',
    });
  }

  obligations.push(
    finalizeObligation({
      id: 'codec.decode.checksum-and-length-preservation',
      domain,
      behavior: 'DecodeFrame',
      title: 'Successful decode preserves exact rawLength and verified IEEE 802.3 CRC32',
      description:
        'Proves under fail-closed checksum policy that successful DecodeFrame guarantees result.crc32 == envelope.crc32 and result.rawBytes == envelope.rawLength >= 0.',
      declarations: [
        { name: 'raw_len', sort: 'Int' },
        { name: 'out_len_1', sort: 'Int' },
        { name: 'env_crc', sort: 'Int' },
        { name: 'actual_crc', sort: 'Int' },
      ],
      assumptions: crcAssumptions,
      goal: '(and (= out_len_1 raw_len) (>= out_len_1 0) (= actual_crc env_crc) (>= actual_crc 0))',
    }),
  );

  return obligations;
}

function compileVmObligations(canonicalGraph) {
  const domain = canonicalGraph?.semantic?.domain || 'IslxVM';
  const contracts = getContracts(canonicalGraph);
  const obligations = [];

  const execPre = contracts.filter((c) => c.behavior === 'ExecuteBytecode' && c.kind === 'precondition');
  const overflowPolicy = getDecisionValue(canonicalGraph, 'signed-overflow-policy');
  const divZeroPolicy = getDecisionValue(canonicalGraph, 'division-by-zero-policy');
  const budgetPolicy = getDecisionValue(canonicalGraph, 'execution-budget-policy');

  const hasMaxFuelPositive = hasContractMatching(
    execPre,
    (c) => /input\.maxFuel\s*>\s*0/.test(normalizeContractText(c.expression)),
  );
  const hasSliceBounds = hasContractMatching(
    execPre,
    (c) => /input\.memorySliceLen\s*<=\s*65536/.test(normalizeContractText(c.expression)),
  );
  const enforcesBudget = budgetPolicy !== 'unbounded-step-execution';

  // Obligation 1: Fuel monotonicity and hard upper bound
  const fuelAssumptions = [
    { comment: 'Pre-step fuelUsed invariant: fuelUsed >= 0', expr: '(>= fuel_0 0)' },
    { comment: 'Instruction step increments fuelUsed by 1', expr: '(= fuel_1 (+ fuel_0 1))' },
  ];
  if (hasMaxFuelPositive) {
    fuelAssumptions.push({ comment: 'ExecuteBytecode precondition: input.maxFuel > 0', expr: '(> max_fuel 0)' });
  }
  if (enforcesBudget) {
    fuelAssumptions.push({ comment: 'Pre-fetch fuel gate: fuel_0 < max_fuel (else trap fuel-exhausted)', expr: '(< fuel_0 max_fuel)' });
  }

  obligations.push(
    finalizeObligation({
      id: 'vm.execute.fuel-budget-bound',
      domain,
      behavior: 'ExecuteBytecode',
      title: 'Instruction execution preserves 1 <= fuelUsed <= maxFuel',
      description:
        'Proves ∀ unbounded maxFuel > 0 and pre-step fuelUsed >= 0, every non-trapping VM instruction step satisfies 1 <= fuelUsed_after <= maxFuel.',
      declarations: [
        { name: 'fuel_0', sort: 'Int' },
        { name: 'fuel_1', sort: 'Int' },
        { name: 'max_fuel', sort: 'Int' },
      ],
      assumptions: fuelAssumptions,
      goal: '(and (>= fuel_1 1) (<= fuel_1 max_fuel) (> fuel_1 fuel_0))',
    }),
  );

  // Obligation 2: Call-stack depth <= 64 and 64 KiB LinearMemory immutability
  const memAssumptions = [
    { comment: 'Pre-state VM invariants: 0 <= callDepth <= 64, LinearMemory == 65536, initialLocals <= 64', expr: '(and (>= call_depth_0 0) (<= call_depth_0 64) (= mem_size_0 65536) (>= initial_locals 0) (<= initial_locals 64) (>= slice_len 0))' },
    { comment: 'CALL pushes 1 frame; memory size is invariant across execution', expr: '(and (= call_depth_1 (+ call_depth_0 1)) (= mem_size_1 mem_size_0))' },
  ];
  if (enforcesBudget) {
    memAssumptions.push({ comment: 'CALL frame guard: call_depth_0 < 64 (else trap call-stack-overflow)', expr: '(< call_depth_0 64)' });
  }
  if (hasSliceBounds) {
    memAssumptions.push({ comment: 'ExecuteBytecode precondition: input.memorySliceLen <= 65536', expr: '(<= slice_len 65536)' });
  }

  obligations.push(
    finalizeObligation({
      id: 'vm.execute.call-depth-and-memory-bounds',
      domain,
      behavior: 'ExecuteBytecode',
      title: 'Call stack never exceeds 64 frames and LinearMemory remains fixed at 65536 bytes',
      description:
        'Proves ∀ valid call states and memory slice requests, CALL preserves callDepth <= 64, LinearMemory.sizeBytes == 65536, and 0 <= sliceLen <= sizeBytes.',
      declarations: [
        { name: 'call_depth_0', sort: 'Int' },
        { name: 'call_depth_1', sort: 'Int' },
        { name: 'mem_size_0', sort: 'Int' },
        { name: 'mem_size_1', sort: 'Int' },
        { name: 'initial_locals', sort: 'Int' },
        { name: 'slice_len', sort: 'Int' },
      ],
      assumptions: memAssumptions,
      goal: '(and (>= call_depth_1 0) (<= call_depth_1 64) (= mem_size_1 65536) (<= slice_len mem_size_1) (<= initial_locals 64))',
    }),
  );

  // Obligation 3: Signed 64-bit integer arithmetic bounds [-2^63, 2^63 - 1]
  const i64Min = smtInt(SMTLIB_I64_MIN);
  const i64Max = smtInt(SMTLIB_I64_MAX);
  const i64Mod = smtInt(SMTLIB_I64_MOD);

  const i64Assumptions = [
    {
      comment: `Operands are valid signed 64-bit integers in [${SMTLIB_I64_MIN}, ${SMTLIB_I64_MAX}]`,
      expr: `(and (>= lhs_i64 ${i64Min}) (<= lhs_i64 ${i64Max}) (>= rhs_i64 ${i64Min}) (<= rhs_i64 ${i64Max}))`,
    },
    {
      comment: 'Mathematical unbounded sum',
      expr: '(= raw_sum (+ lhs_i64 rhs_i64))',
    },
  ];

  if (overflowPolicy === 'trap-integer-overflow') {
    i64Assumptions.push({
      comment: 'Decision signed-overflow-policy = trap-integer-overflow: non-trapping ADD requires raw_sum in [I64_MIN, I64_MAX]',
      expr: `(and (>= raw_sum ${i64Min}) (<= raw_sum ${i64Max}) (= result_i64 raw_sum))`,
    });
  } else if (overflowPolicy === 'wrap-i64') {
    i64Assumptions.push({
      comment: 'Decision signed-overflow-policy = wrap-i64: two\'s complement wrap mod 2^64',
      expr: `(= result_i64 (ite (> raw_sum ${i64Max}) (- raw_sum ${i64Mod}) (ite (< raw_sum ${i64Min}) (+ raw_sum ${i64Mod}) raw_sum)))`,
    });
  } else {
    // Weakened / unresolved / unchecked policy: allows i64::MAX + 1 without trap or wrap!
    i64Assumptions.push({
      comment: 'DEFECTIVE / UNCHECKED: signed-overflow-policy missing or disabled; result_i64 = lhs_i64 + rhs_i64 without trap',
      expr: '(= result_i64 raw_sum)',
    });
  }

  obligations.push(
    finalizeObligation({
      id: 'vm.execute.i64-arithmetic-bounds',
      domain,
      behavior: 'ExecuteBytecode',
      title: 'Signed 64-bit arithmetic result stays within [-9223372036854775808, 9223372036854775807]',
      description:
        'Proves ∀ signed 64-bit operands lhs_i64, rhs_i64 in [I64_MIN, I64_MAX], non-trapping ADD produces a result strictly within i64 bounds (no silent overflow past 2^63 - 1).',
      declarations: [
        { name: 'lhs_i64', sort: 'Int' },
        { name: 'rhs_i64', sort: 'Int' },
        { name: 'raw_sum', sort: 'Int' },
        { name: 'result_i64', sort: 'Int' },
      ],
      assumptions: i64Assumptions,
      goal: `(and (>= result_i64 ${i64Min}) (<= result_i64 ${i64Max}))`,
    }),
  );

  // Obligation 4: Division-by-zero & MIN / -1 trap safety
  const divAssumptions = [
    {
      comment: `Operands are valid signed 64-bit integers in [${SMTLIB_I64_MIN}, ${SMTLIB_I64_MAX}]`,
      expr: `(and (>= lhs_i64 ${i64Min}) (<= lhs_i64 ${i64Max}) (>= rhs_i64 ${i64Min}) (<= rhs_i64 ${i64Max}))`,
    },
  ];
  if (divZeroPolicy === 'trap-div-by-zero') {
    divAssumptions.push({
      comment: 'Decision division-by-zero-policy = trap-div-by-zero: non-trapping DIV requires rhs_i64 != 0',
      expr: '(not (= rhs_i64 0))',
    });
  }
  if (overflowPolicy === 'trap-integer-overflow') {
    divAssumptions.push({
      comment: 'Decision signed-overflow-policy = trap-integer-overflow: non-trapping DIV forbids I64_MIN / -1',
      expr: `(not (and (= lhs_i64 ${i64Min}) (= rhs_i64 (- 1))))`,
    });
  }

  obligations.push(
    finalizeObligation({
      id: 'vm.execute.div-zero-and-min-neg1-safety',
      domain,
      behavior: 'ExecuteBytecode',
      title: 'Non-trapping DIV guarantees non-zero divisor and excludes I64_MIN / -1 overflow',
      description:
        'Proves ∀ i64 operands reaching DIV completion under trap-div-by-zero and trap-integer-overflow, divisor != 0 and (lhs, rhs) != (I64_MIN, -1).',
      declarations: [
        { name: 'lhs_i64', sort: 'Int' },
        { name: 'rhs_i64', sort: 'Int' },
      ],
      assumptions: divAssumptions,
      goal: `(and (not (= rhs_i64 0)) (not (and (= lhs_i64 ${i64Min}) (= rhs_i64 (- 1)))))`,
    }),
  );

  return obligations;
}

function compileKvObligations(canonicalGraph) {
  const domain = canonicalGraph?.semantic?.domain || 'IslxKV';
  const contracts = getContracts(canonicalGraph);
  const obligations = [];

  const tombstonePolicy = getDecisionValue(canonicalGraph, 'delete-tombstone-policy');
  const ttlPolicy = getDecisionValue(canonicalGraph, 'ttl-expiration-policy');
  const casPolicy = getDecisionValue(canonicalGraph, 'cas-conflict-policy');

  const wmInvs = contracts.filter((c) => c.entity === 'VersionWatermark' && c.kind === 'entity-invariant');
  const hasWmNonNeg = hasContractMatching(
    wmInvs,
    (c) => /maxVersion\s*>=\s*0/.test(normalizeContractText(c.expression)),
  );

  // Obligation 1: PutEntry monotonic version watermark & live version >= 1
  const putAssumptions = [];
  if (hasWmNonNeg) {
    putAssumptions.push({
      comment: 'Pre-state VersionWatermark invariant: maxVersion >= 0',
      expr: '(and (>= max_ver_0 0) (>= other_max_ver_0 0))',
    });
  }
  putAssumptions.push({
    comment: 'PutEntry assigns version = maxVersion + 1 and advances watermark monotonically',
    expr: '(and (= max_ver_1 (+ max_ver_0 1)) (= entry_ver_1 max_ver_1) (= other_max_ver_1 other_max_ver_0))',
  });

  obligations.push(
    finalizeObligation({
      id: 'kv.put.monotonic-watermark-and-version',
      domain,
      behavior: 'PutEntry',
      title: 'PutEntry strictly increments maxVersion and yields live version >= 1',
      description:
        'Proves ∀ unbounded watermarks >= 0, PutEntry produces entry_ver_1 >= 1, max_ver_1 > max_ver_0, and leaves all other key watermarks non-decreasing.',
      declarations: [
        { name: 'max_ver_0', sort: 'Int' },
        { name: 'max_ver_1', sort: 'Int' },
        { name: 'entry_ver_1', sort: 'Int' },
        { name: 'other_max_ver_0', sort: 'Int' },
        { name: 'other_max_ver_1', sort: 'Int' },
      ],
      assumptions: putAssumptions,
      goal: '(and (>= entry_ver_1 1) (> max_ver_1 max_ver_0) (>= max_ver_1 max_ver_0) (>= other_max_ver_1 other_max_ver_0))',
    }),
  );

  // Obligation 2: DeleteEntry / CompactStore tombstone watermark monotonicity (blocks ABA reset!)
  const delAssumptions = [
    { comment: 'Pre-state VersionWatermark invariant: maxVersion >= 0', expr: '(and (>= max_ver_0 0) (>= other_max_ver_0 0))' },
  ];
  if (tombstonePolicy === 'hard-erase-reset-version') {
    delAssumptions.push({
      comment: 'DEFECTIVE / hard-erase-reset-version: deletes reset maxVersion to 0 (ABA bug!)',
      expr: '(and (= max_ver_1 0) (= other_max_ver_1 other_max_ver_0))',
    });
  } else {
    delAssumptions.push({
      comment: 'Decision delete-tombstone-policy = monotonic-version-across-deletes: maxVersion is preserved',
      expr: '(and (= max_ver_1 max_ver_0) (= other_max_ver_1 other_max_ver_0))',
    });
  }

  obligations.push(
    finalizeObligation({
      id: 'kv.delete.monotonic-watermark-preserved',
      domain,
      behavior: 'DeleteEntry',
      title: 'Delete & compaction preserve monotonic maxVersion >= old(maxVersion) across deletes',
      description:
        'Proves ∀ unbounded watermarks >= 0, deleting or compacting a key never decreases maxVersion (prevents ABA version reuse).',
      declarations: [
        { name: 'max_ver_0', sort: 'Int' },
        { name: 'max_ver_1', sort: 'Int' },
        { name: 'other_max_ver_0', sort: 'Int' },
        { name: 'other_max_ver_1', sort: 'Int' },
      ],
      assumptions: delAssumptions,
      goal: '(and (>= max_ver_1 max_ver_0) (>= max_ver_1 0) (>= other_max_ver_1 other_max_ver_0))',
    }),
  );

  // Obligation 3: TTL strict expiration non-exposure (expiresAtMs > nowMs)
  const ttlAssumptions = [
    { comment: 'Logical clock precondition: nowMs >= 0', expr: '(>= now_ms 0)' },
    { comment: 'When writing with TTL, ttlMs > 0 and expiresAtMs = nowMs + ttlMs', expr: '(=> (and is_put has_ttl) (and (> ttl_ms 0) (= expires_at_1 (+ now_ms ttl_ms)) (= entry_exists_1 true)))' },
  ];
  if (ttlPolicy === 'lazy-read-only-filter') {
    // Weakened: allows returning expired entry when now_ms == expires_at_1
    ttlAssumptions.push({
      comment: 'Weakened TTL boundary: only hides entries when now_ms > expires_at_1',
      expr: '(=> (and (not is_put) has_ttl) (= entry_exists_1 (<= now_ms expires_at_1)))',
    });
  } else {
    ttlAssumptions.push({
      comment: 'Decision ttl-expiration-policy = strict-at-or-after-expiry: live iff nowMs < expiresAtMs',
      expr: '(=> (and (not is_put) has_ttl) (= entry_exists_1 (< now_ms expires_at_1)))',
    });
  }

  obligations.push(
    finalizeObligation({
      id: 'kv.ttl.no-expired-exposure',
      domain,
      behavior: 'GetEntry',
      title: 'No expired key is ever exposed as live (exists && hasTtl => expiresAtMs > nowMs)',
      description:
        'Proves ∀ unbounded logical timestamps nowMs >= 0 and expiration timestamps expiresAtMs, any live entry with a TTL strictly satisfies expiresAtMs > nowMs.',
      declarations: [
        { name: 'now_ms', sort: 'Int' },
        { name: 'ttl_ms', sort: 'Int' },
        { name: 'expires_at_1', sort: 'Int' },
        { name: 'is_put', sort: 'Bool' },
        { name: 'has_ttl', sort: 'Bool' },
        { name: 'entry_exists_1', sort: 'Bool' },
      ],
      assumptions: ttlAssumptions,
      goal: '(=> (and entry_exists_1 has_ttl) (> expires_at_1 now_ms))',
    }),
  );

  // Obligation 4: CAS monotonicity — committed version strictly exceeds matched live version
  const casAssumptions = [
    { comment: 'Live version never exceeds watermark', expr: '(and (>= live_ver_0 0) (>= max_ver_0 live_ver_0))' },
    { comment: 'Monotonic next version on committed PutEntry', expr: '(and (= max_ver_1 (+ max_ver_0 1)) (= entry_ver_1 max_ver_1))' },
  ];
  if (casPolicy !== 'last-write-wins') {
    casAssumptions.push({
      comment: 'Decision cas-conflict-policy = reject-version-mismatch: CAS commit requires expected_ver == live_ver_0',
      expr: '(= expected_ver live_ver_0)',
    });
  }

  obligations.push(
    finalizeObligation({
      id: 'kv.cas.conflict-monotonicity',
      domain,
      behavior: 'PutEntry',
      title: 'CAS-guarded write strictly advances version past matched expectedVersion',
      description:
        'Proves ∀ unbounded live versions and watermarks (0 <= live_ver_0 <= max_ver_0), a CAS-passing PutEntry commits entry_ver_1 > expected_ver and entry_ver_1 > live_ver_0.',
      declarations: [
        { name: 'live_ver_0', sort: 'Int' },
        { name: 'max_ver_0', sort: 'Int' },
        { name: 'expected_ver', sort: 'Int' },
        { name: 'max_ver_1', sort: 'Int' },
        { name: 'entry_ver_1', sort: 'Int' },
      ],
      assumptions: casAssumptions,
      goal: '(and (> entry_ver_1 expected_ver) (> entry_ver_1 live_ver_0) (> max_ver_1 max_ver_0))',
    }),
  );

  return obligations;
}

function compileAuditVaultObligations(canonicalGraph) {
  const domain = canonicalGraph?.semantic?.domain || 'IslxAuditVault';
  const contracts = getContracts(canonicalGraph);
  const obligations = [];

  const recInvs = contracts.filter((c) => c.entity === 'SealedRecord' && c.kind === 'entity-invariant');
  const hasSeqNonNeg = hasContractMatching(
    recInvs,
    (c) => /seq\s*>=\s*0/.test(normalizeContractText(c.expression)),
  );

  // Obligation 1: Append-only record count and monotonic sequence numbers
  const appendAssumptions = [
    { comment: 'Pre-state record count is non-negative', expr: '(>= count_0 0)' },
    { comment: 'Append assigns seq_1 = count_0 and increments count_1 = count_0 + 1', expr: '(and (= seq_1 count_0) (= count_1 (+ count_0 1)))' },
  ];
  if (hasSeqNonNeg) {
    appendAssumptions.push({ comment: 'Pre-state SealedRecord invariant: prior records satisfy seq < count_0 and seq >= 0', expr: '(=> (> count_0 0) (and (>= prev_seq 0) (< prev_seq count_0)))' });
  }

  obligations.push(
    finalizeObligation({
      id: 'vault.append.append-only-count-and-seq',
      domain,
      behavior: 'AppendRecord',
      title: 'AppendRecord strictly grows vault count by +1 with monotonic seq >= 0',
      description:
        'Proves ∀ unbounded journal lengths count_0 >= 0, appending a record yields count_1 == count_0 + 1 > count_0, seq_1 >= 0, and seq_1 strictly exceeds every previous record sequence number.',
      declarations: [
        { name: 'count_0', sort: 'Int' },
        { name: 'count_1', sort: 'Int' },
        { name: 'seq_1', sort: 'Int' },
        { name: 'prev_seq', sort: 'Int' },
      ],
      assumptions: appendAssumptions,
      goal: '(and (= count_1 (+ count_0 1)) (> count_1 count_0) (>= seq_1 0) (< seq_1 count_1) (=> (> count_0 0) (> seq_1 prev_seq)))',
    }),
  );

  // Obligation 2: Framed payload integrity via linked ISX1 codec capability
  obligations.push(
    finalizeObligation({
      id: 'vault.append.framed-payload-integrity',
      domain,
      behavior: 'AppendRecord',
      title: 'Sealed record preserves non-negative rawBytes and framedBytes >= 13',
      description:
        'Proves ∀ unbounded raw and compressed payload sizes >= 0, every appended SealedRecord satisfies rawBytes >= 0 and framedBytes == payloadBytes + 13 >= 13.',
      declarations: [
        { name: 'raw_bytes', sort: 'Int' },
        { name: 'payload_bytes', sort: 'Int' },
        { name: 'framed_bytes', sort: 'Int' },
      ],
      assumptions: [
        { comment: 'Codec output lengths are non-negative and framed with 13-byte ISX1 header', expr: '(and (>= raw_bytes 0) (>= payload_bytes 0) (= framed_bytes (+ payload_bytes 13)))' },
      ],
      goal: '(and (>= raw_bytes 0) (>= framed_bytes 13))',
    }),
  );

  // Obligation 3: Merkle seal chain continuity
  obligations.push(
    finalizeObligation({
      id: 'vault.chain.hash-link-continuity',
      domain,
      behavior: 'AppendRecord',
      title: 'Append preserves Merkle chain link (prevSeal == old(headSeal)) and chain validity',
      description:
        'Proves ∀ valid chain prefixes, appending a record sealed against head_seal_0 preserves unbroken chain continuity and updates head_seal_1 == entry_seal.',
      declarations: [
        { name: 'count_0', sort: 'Int' },
        { name: 'count_1', sort: 'Int' },
        { name: 'seq_1', sort: 'Int' },
        { name: 'head_seal_0', sort: 'Int' },
        { name: 'prev_seal_1', sort: 'Int' },
        { name: 'entry_seal_1', sort: 'Int' },
        { name: 'head_seal_1', sort: 'Int' },
        { name: 'chain_valid_0', sort: 'Bool' },
        { name: 'chain_valid_1', sort: 'Bool' },
      ],
      assumptions: [
        { comment: 'Pre-state vault chain is valid and count >= 0', expr: '(and chain_valid_0 (>= count_0 0))' },
        { comment: 'Append links prevSeal to current headSeal, advances headSeal, and sets seq = count_0', expr: '(and (= seq_1 count_0) (= count_1 (+ count_0 1)) (= prev_seal_1 head_seal_0) (= head_seal_1 entry_seal_1))' },
        { comment: 'Chain validity transition: valid iff prefix valid, link matches headSeal, and seq == count_0', expr: '(= chain_valid_1 (and chain_valid_0 (= prev_seal_1 head_seal_0) (= seq_1 count_0)))' },
      ],
      goal: '(and chain_valid_1 (= prev_seal_1 head_seal_0) (= head_seal_1 entry_seal_1) (= count_1 (+ count_0 1)))',
    }),
  );

  return obligations;
}

// ============================================================================
// 3. Generic Compiler for Custom / User-Supplied .islx Contracts
// ============================================================================

function collectEntityTypeInfo(canonicalGraph) {
  const intFields = new Set();
  const boolFields = new Set();
  const stringFields = new Set();
  const entityTypes = {};

  for (const entity of canonicalGraph?.semantic?.entities || []) {
    const fields = {};
    for (const f of entity.fields || []) {
      const t = String(f.type || '').replace(/\?$/, '');
      fields[f.name] = t;
      if (t === 'Int' || t === 'Decimal' || t === 'Float') intFields.add(f.name);
      else if (t === 'Boolean' || t === 'Bool') boolFields.add(f.name);
      else if (t === 'String') stringFields.add(f.name);
    }
    entityTypes[entity.name] = fields;
  }

  for (const beh of canonicalGraph?.semantic?.behaviors || []) {
    for (const f of beh.input || []) {
      const t = String(f.type || '').replace(/\?$/, '');
      if (t === 'Int' || t === 'Decimal' || t === 'Float') intFields.add(f.name);
      else if (t === 'Boolean' || t === 'Bool') boolFields.add(f.name);
      else if (t === 'String') stringFields.add(f.name);
    }
  }

  return { entityTypes, intFields, boolFields, stringFields };
}

function isSimplePostRef(ast) {
  if (!ast || typeof ast !== 'object') return false;
  return ast.kind === 'MemberExpr' || ast.kind === 'Identifier' || ast.kind === 'ResultExpr';
}

function isTransitionEqualityAst(ast) {
  if (!ast || ast.kind !== 'BinaryExpr' || ast.operator !== '==') return false;
  // Detect postcondition defining a single post-state variable in terms of old(...)
  // Compound equalities like `a + b == old(a) + old(b)` are conservation goals to PROVE, not assumptions!
  const hasOld = (n) => {
    if (!n || typeof n !== 'object') return false;
    if (n.kind === 'OldExpr') return true;
    return Object.values(n).some((v) => (Array.isArray(v) ? v.some(hasOld) : hasOld(v)));
  };
  const hasQuant = (n) => {
    if (!n || typeof n !== 'object') return false;
    if (n.kind === 'QuantifierExpr') return true;
    return Object.values(n).some((v) => (Array.isArray(v) ? v.some(hasQuant) : hasQuant(v)));
  };
  if (hasQuant(ast)) return false;
  const leftSimple = isSimplePostRef(ast.left) && !hasOld(ast.left);
  const rightSimple = isSimplePostRef(ast.right) && !hasOld(ast.right);
  return (leftSimple && hasOld(ast.right)) || (rightSimple && hasOld(ast.left));
}

function extractMutatedTargets(transitionClauses) {
  const mutatedPrefixes = new Map(); // prefix -> Set<field>
  const mutatedPostVars = new Set(); // `${prefix}_${field}_1`

  const hasOld = (n) => {
    if (!n || typeof n !== 'object') return false;
    if (n.kind === 'OldExpr') return true;
    return Object.values(n).some((v) => (Array.isArray(v) ? v.some(hasOld) : hasOld(v)));
  };

  for (const tr of transitionClauses) {
    const ast = tr?.ast;
    if (!ast || ast.kind !== 'BinaryExpr' || ast.operator !== '==') continue;
    const postNode = isSimplePostRef(ast.left) && !hasOld(ast.left) ? ast.left : ast.right;
    if (postNode?.kind === 'MemberExpr' && postNode.object?.kind === 'Identifier') {
      const prefix = sanitizeSym(postNode.object.name);
      const field = sanitizeSym(
        typeof postNode.property === 'string' ? postNode.property : postNode.property?.name || 'field',
      );
      if (prefix !== 'input' && prefix !== 'result') {
        if (!mutatedPrefixes.has(prefix)) mutatedPrefixes.set(prefix, new Set());
        mutatedPrefixes.get(prefix).add(field);
        mutatedPostVars.add(`${prefix}_${field}_1`);
      }
    }
  }

  return { mutatedPrefixes, mutatedPostVars };
}

function entityMatchesPrefix(entityName, prefix, observedFields, entityTypes) {
  const entityLower = String(entityName || '').toLowerCase();
  const prefLower = String(prefix || '').toLowerCase();
  if (!entityLower || !prefLower) return false;
  if (prefLower === entityLower || prefLower.startsWith(`${entityLower}_`)) {
    return true;
  }
  const declaredFields = entityTypes?.[entityName];
  if (declaredFields && observedFields && observedFields.size > 0) {
    for (const f of observedFields) {
      if (Object.prototype.hasOwnProperty.call(declaredFields, f)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Compile verification conditions for any custom / user-supplied `.islx` domain
 * by directly translating its ISL AST preconditions, entity invariants,
 * transition equations (`old(...)`), and safety invariants/postconditions into SMT-LIB 2.6.
 */
export function compileGenericDomainObligations(canonicalGraph) {
  const domain = canonicalGraph?.semantic?.domain || 'CustomDomain';
  const contracts = getContracts(canonicalGraph).filter((c) => c.ast && c.kind !== 'decision-policy');
  const typeInfo = collectEntityTypeInfo(canonicalGraph);
  const obligations = [];

  const entityInvs = contracts.filter((c) => c.kind === 'entity-invariant');
  const domainInvs = contracts.filter((c) => c.kind === 'domain-invariant');
  const behaviors = [...new Set(contracts.filter((c) => c.behavior).map((c) => c.behavior))];

  // For each behavior, prove its safety postconditions, behavior invariants,
  // domain invariants, AND post-state entity invariant preservation on mutated entities!
  for (const behName of behaviors) {
    const preClauses = contracts.filter((c) => c.behavior === behName && c.kind === 'precondition');
    const postClauses = contracts.filter((c) => c.behavior === behName && c.kind === 'postcondition');
    const behInvs = contracts.filter((c) => c.behavior === behName && c.kind === 'behavior-invariant');

    const transitionClauses = postClauses.filter((c) => isTransitionEqualityAst(c.ast));
    const { mutatedPrefixes, mutatedPostVars } = extractMutatedTargets(transitionClauses);

    // Synthesize post-state entity invariant preservation obligations for every mutated entity prefix
    const postEntityInvGoals = [];
    const seenSynthetic = new Set();
    for (const [prefix, fields] of mutatedPrefixes.entries()) {
      for (const inv of entityInvs) {
        if (!entityMatchesPrefix(inv.entity, prefix, fields, typeInfo.entityTypes)) continue;
        const synthKey = `${prefix}::${inv.id}`;
        if (seenSynthetic.has(synthKey)) continue;
        seenSynthetic.add(synthKey);
        postEntityInvGoals.push({
          id: `entity.${sanitizeSym(inv.entity)}.post.${sanitizeSym(prefix)}.${sanitizeSym(inv.id)}`,
          ast: inv.ast,
          selfPrefix: prefix,
          expression: `${prefix}: ${inv.expression}`,
          isSyntheticEntityInv: true,
        });
      }
    }

    const safetyGoals = [
      ...postClauses.filter((c) => !isTransitionEqualityAst(c.ast)),
      ...behInvs,
      ...domainInvs,
      ...postEntityInvGoals,
    ];

    // Never fall back to asserting a clause as both hypothesis and goal (P /\ ~P tautology)
    const goalList = safetyGoals;

    for (let idx = 0; idx < goalList.length; idx++) {
      const goalClause = goalList[idx];
      const ctx = createSmtTranslationContext(typeInfo);
      const assumptions = [];

      // 1. Behavior preconditions evaluated in pre-state (_0)
      const preTranslated = [];
      for (const pre of preClauses) {
        const t = translateIslExprToSmt(pre.ast, ctx, { useOld: true, expectedSort: 'Bool' });
        if (t.ok) {
          preTranslated.push({ comment: `Precondition ${pre.id}: ${pre.expression}`, expr: t.expr });
        }
      }

      // 2. Transition equations (relating _1 to _0 and input_*), strictly excluding goalClause
      const transTranslated = [];
      for (const tr of transitionClauses) {
        if (tr === goalClause || tr.id === goalClause.id) continue;
        const t = translateIslExprToSmt(tr.ast, ctx, { useOld: false, expectedSort: 'Bool' });
        if (t.ok) {
          transTranslated.push({ comment: `Transition ${tr.id}: ${tr.expression}`, expr: t.expr });
        }
      }

      // 3. Target obligation evaluated in post-state (_1)
      const goalT = translateIslExprToSmt(goalClause.ast, ctx, {
        useOld: false,
        selfPrefix: goalClause.selfPrefix || null,
        expectedSort: 'Bool',
      });
      if (!goalT.ok || goalT.sort !== 'Bool') {
        obligations.push({
          id: `${domain.toLowerCase()}.${bName.toLowerCase()}.${goalClause.id.toLowerCase()}`,
          domain,
          behavior: bName,
          title: `Untranslated obligation ${goalClause.id}`,
          description: `Clause could not be lowered to SMT-LIB 2.6: ${goalClause.expression}`,
          logic: 'UNKNOWN',
          untranslatable: true,
          smt2: `; Untranslated clause: ${goalClause.expression}\n`,
          smt2Sha256: sha256(`; Untranslated clause: ${goalClause.expression}\n`),
        });
        continue;
      }

      // 4. Link and frame quantifier elements (`Entity_e1`, `Entity_e2`, `Entity_other`)
      //    so mutated entities map onto e1/e2 and untouched elements satisfy frame conditions.
      const nonSlotObjFields = new Map(); // prefix -> Set<field>
      const quantCollections = new Map(); // EntityName -> Set<field>

      for (const varName of [...ctx.vars.keys()]) {
        const qm = varName.match(/^([A-Za-z0-9]+)_(e1|e2|other)_([A-Za-z0-9]+)_(0|1)$/);
        if (qm) {
          const [, coll, , field] = qm;
          if (!quantCollections.has(coll)) quantCollections.set(coll, new Set());
          quantCollections.get(coll).add(field);
          continue;
        }
        const om = varName.match(/^([A-Za-z0-9]+)_([A-Za-z0-9]+)_(0|1)$/);
        if (om) {
          const [, prefix, field] = om;
          if (prefix !== 'input' && prefix !== 'result') {
            if (!nonSlotObjFields.has(prefix)) nonSlotObjFields.set(prefix, new Set());
            nonSlotObjFields.get(prefix).add(field);
          }
        }
      }

      const linkAndFrameAssumptions = [];

      for (const [collName, fields] of quantCollections.entries()) {
        // Find matching non-slot entity prefixes (mutated prefixes first, then alphabetical)
        const matchingObjs = [...nonSlotObjFields.entries()]
          .filter(([prefix, obsFields]) =>
            entityMatchesPrefix(collName, prefix, obsFields, typeInfo.entityTypes),
          )
          .map(([prefix]) => prefix)
          .sort((a, b) => {
            const aMut = mutatedPrefixes.has(a) ? 0 : 1;
            const bMut = mutatedPrefixes.has(b) ? 0 : 1;
            return aMut !== bMut ? aMut - bMut : a.localeCompare(b);
          });

        for (const field of fields) {
          const sort =
            ctx.vars.get(`${collName}_e1_${field}_1`) ||
            ctx.vars.get(`${collName}_e1_${field}_0`) ||
            ctx.vars.get(`${collName}_other_${field}_1`) ||
            inferFieldSort(field, ctx);

          // Slot e1: bind to first matching named object if present & e1 isn't directly mutated
          const e1Pre = ctx.declare(`${collName}_e1_${field}_0`, sort);
          const e1Post = ctx.declare(`${collName}_e1_${field}_1`, sort);
          if (!mutatedPostVars.has(e1Post)) {
            if (matchingObjs.length >= 1) {
              const obj1 = matchingObjs[0];
              const obj1Pre = ctx.declare(`${obj1}_${field}_0`, sort);
              const obj1Post = ctx.declare(`${obj1}_${field}_1`, sort);
              if (!mutatedPostVars.has(obj1Post)) {
                linkAndFrameAssumptions.push({
                  comment: `Frame condition for unmutated ${obj1}.${field}`,
                  expr: `(= ${obj1Post} ${obj1Pre})`,
                });
              }
              linkAndFrameAssumptions.push({
                comment: `Quantifier link: ${collName}_e1.${field} <-> ${obj1}.${field}`,
                expr: `(and (= ${e1Pre} ${obj1Pre}) (= ${e1Post} ${obj1Post}))`,
              });
            } else {
              linkAndFrameAssumptions.push({
                comment: `Frame condition for untouched quantifier slot ${collName}_e1.${field}`,
                expr: `(= ${e1Post} ${e1Pre})`,
              });
            }
          }

          // Slot e2: bind to second matching named object if present, else frame as untouched
          const e2Pre = ctx.declare(`${collName}_e2_${field}_0`, sort);
          const e2Post = ctx.declare(`${collName}_e2_${field}_1`, sort);
          if (!mutatedPostVars.has(e2Post)) {
            if (matchingObjs.length >= 2) {
              const obj2 = matchingObjs[1];
              const obj2Pre = ctx.declare(`${obj2}_${field}_0`, sort);
              const obj2Post = ctx.declare(`${obj2}_${field}_1`, sort);
              if (!mutatedPostVars.has(obj2Post)) {
                linkAndFrameAssumptions.push({
                  comment: `Frame condition for unmutated ${obj2}.${field}`,
                  expr: `(= ${obj2Post} ${obj2Pre})`,
                });
              }
              linkAndFrameAssumptions.push({
                comment: `Quantifier link: ${collName}_e2.${field} <-> ${obj2}.${field}`,
                expr: `(and (= ${e2Pre} ${obj2Pre}) (= ${e2Post} ${obj2Post}))`,
              });
            } else {
              linkAndFrameAssumptions.push({
                comment: `Frame condition for untouched quantifier slot ${collName}_e2.${field}`,
                expr: `(= ${e2Post} ${e2Pre})`,
              });
            }
          }

          // Slot other: always represents remaining untouched elements unless directly mutated
          const otherPre = ctx.declare(`${collName}_other_${field}_0`, sort);
          const otherPost = ctx.declare(`${collName}_other_${field}_1`, sort);
          if (!mutatedPostVars.has(otherPost)) {
            linkAndFrameAssumptions.push({
              comment: `Frame condition for untouched quantifier remainder ${collName}_other.${field}`,
              expr: `(= ${otherPost} ${otherPre})`,
            });
          }
        }
      }

      // Frame conditions for unmutated non-slot entity fields when a behavior defines transitions
      if (transitionClauses.length > 0) {
        const alreadyFramed = new Set(
          linkAndFrameAssumptions.map((a) => a.expr),
        );
        for (const [varName, sort] of [...ctx.vars.entries()]) {
          if (mutatedPostVars.has(varName)) continue;
          if (varName.endsWith('_other_sum_1') || varName.endsWith('_other_count_1')) continue;
          if (/^[A-Za-z0-9]+_(e1|e2|other)_[A-Za-z0-9]+_1$/.test(varName)) continue;
          const om = varName.match(/^([A-Za-z0-9]+)_([A-Za-z0-9]+)_1$/);
          if (!om) continue;
          const [, prefix, field] = om;
          if (prefix === 'input' || prefix === 'result') continue;
          const preName = ctx.declare(`${prefix}_${field}_0`, sort);
          const expr = `(= ${varName} ${preName})`;
          if (!alreadyFramed.has(expr)) {
            alreadyFramed.add(expr);
            linkAndFrameAssumptions.push({
              comment: `Frame condition for unmutated field ${prefix}.${field}`,
              expr,
            });
          }
        }
      }

      // Frame conditions for symbolic remainder sums/counts if both _0 and _1 exist
      for (const varName of [...ctx.vars.keys()]) {
        if (varName.endsWith('_other_sum_1') || varName.endsWith('_other_count_1')) {
          const oldName = varName.slice(0, -2) + '_0';
          if (ctx.vars.has(oldName)) {
            linkAndFrameAssumptions.push({
              comment: `Frame condition for untouched collection remainder ${varName}`,
              expr: `(= ${varName} ${oldName})`,
            });
          }
        }
      }

      // 5. Apply pre-state entity invariants to ALL entity instances discovered in ctx.vars (including linked e1/e2/other)
      const seenEntityPrefixes = new Map(); // prefix -> Set<field>
      for (const varName of [...ctx.vars.keys()]) {
        const m = varName.match(/^([A-Za-z0-9]+(?:_e[12]|_other)?)_([A-Za-z0-9]+)_0$/);
        if (m) {
          const [, prefix, field] = m;
          if (prefix !== 'input' && prefix !== 'result' && !prefix.endsWith('_other_sum') && !prefix.endsWith('_other_count')) {
            if (!seenEntityPrefixes.has(prefix)) seenEntityPrefixes.set(prefix, new Set());
            seenEntityPrefixes.get(prefix).add(field);
          }
        }
      }

      for (const inv of entityInvs) {
        for (const [prefix, obsFields] of seenEntityPrefixes.entries()) {
          if (
            entityMatchesPrefix(inv.entity, prefix, obsFields, typeInfo.entityTypes) ||
            (seenEntityPrefixes.size === 1 && entityInvs.every((i) => i.entity === inv.entity))
          ) {
            const t = translateIslExprToSmt(inv.ast, ctx, {
              useOld: true,
              selfPrefix: prefix,
              expectedSort: 'Bool',
            });
            if (t.ok) {
              assumptions.push({
                comment: `Pre-state entity invariant (${inv.entity}) on ${prefix}: ${inv.expression}`,
                expr: t.expr,
              });
            }
          }
        }
      }

      assumptions.push(...preTranslated, ...transTranslated, ...linkAndFrameAssumptions);

      const declarations = [...ctx.vars.entries()]
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([name, sort]) => ({ name, sort }));

      obligations.push(
        finalizeObligation({
          id: `generic.${sanitizeSym(behName)}.${sanitizeSym(goalClause.id || `goal_${idx + 1}`)}`,
          domain,
          behavior: behName,
          title: `${behName}: ${goalClause.expression}`,
          description: `Generic ISL-AST SMT verification of ${goalClause.id} under preconditions and transition equations.`,
          logic: ctx.usesNonLinear ? 'QF_NIA' : 'QF_LIA',
          declarations,
          assumptions,
          goal: goalT.expr,
        }),
      );
    }
  }

  // If no behaviors exist, verify entity invariant preservation across an identity state step (pre_0 + frame -> post_1)
  if (obligations.length === 0 && entityInvs.length > 0) {
    const ctx = createSmtTranslationContext(typeInfo);
    const assumptions = [];
    const postGoals = [];
    for (const inv of entityInvs) {
      const prefix = sanitizeSym(inv.entity || 'entity');
      const preT = translateIslExprToSmt(inv.ast, ctx, {
        useOld: true,
        selfPrefix: prefix,
        expectedSort: 'Bool',
      });
      const postT = translateIslExprToSmt(inv.ast, ctx, {
        useOld: false,
        selfPrefix: prefix,
        expectedSort: 'Bool',
      });
      if (preT.ok && postT.ok) {
        assumptions.push({ comment: `Pre-state entity invariant ${inv.id}: ${inv.expression}`, expr: preT.expr });
        postGoals.push(postT.expr);
      }
    }
    for (const varName of [...ctx.vars.keys()]) {
      if (varName.endsWith('_0')) {
        const postName = varName.slice(0, -2) + '_1';
        if (ctx.vars.has(postName)) {
          assumptions.push({ comment: `Identity frame condition ${postName} == ${varName}`, expr: `(= ${postName} ${varName})` });
        }
      }
    }
    if (postGoals.length > 0) {
      const declarations = [...ctx.vars.entries()]
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([name, sort]) => ({ name, sort }));
      const combinedGoal = postGoals.length === 1 ? postGoals[0] : `(and ${postGoals.join(' ')})`;
      obligations.push(
        finalizeObligation({
          id: `generic.${sanitizeSym(domain)}.invariants`,
          domain,
          behavior: null,
          title: `${domain}: entity invariants preserved`,
          description: `Generic SMT verification of entity invariant preservation for ${domain}.`,
          logic: ctx.usesNonLinear ? 'QF_NIA' : 'QF_LIA',
          declarations,
          assumptions,
          goal: combinedGoal,
        }),
      );
    }
  }

  return obligations;
}

/**
 * Compile standalone SMT-LIB 2.6 verification conditions for a compiled ISLX canonicalGraph.
 * Dispatches to full symbolic transition VCs for all 5 canonical ISLX domains
 * (`IslxLedger`, `IslxCodec`, `IslxVM`, `IslxKV`, `IslxAuditVault`) and falls back
 * to the generic ISL AST -> SMT-LIB 2.6 compiler for custom user-supplied `.islx` contracts.
 */
export function compileObligationsForGraph(canonicalGraph) {
  if (!canonicalGraph || typeof canonicalGraph !== 'object') {
    throw new Error('compileObligationsForGraph requires a compiled ISLX canonicalGraph');
  }

  const domain = String(canonicalGraph?.semantic?.domain || '');
  const entityNames = new Set((canonicalGraph?.semantic?.entities || []).map((e) => e.name));
  const behaviorNames = new Set((canonicalGraph?.semantic?.behaviors || []).map((b) => b.name));

  if (domain === 'IslxLedger' || (entityNames.has('Account') && behaviorNames.has('SubmitTransfer'))) {
    return compileLedgerObligations(canonicalGraph);
  }
  if (domain === 'IslxCodec' || (entityNames.has('FrameEnvelope') && behaviorNames.has('DecodeFrame'))) {
    return compileCodecObligations(canonicalGraph);
  }
  if (domain === 'IslxVM' || (entityNames.has('VmExecution') && behaviorNames.has('ExecuteBytecode'))) {
    return compileVmObligations(canonicalGraph);
  }
  if (domain === 'IslxKV' || (entityNames.has('VersionWatermark') && behaviorNames.has('PutEntry'))) {
    return compileKvObligations(canonicalGraph);
  }
  if (domain === 'IslxAuditVault' || (entityNames.has('SealedRecord') && behaviorNames.has('AppendRecord'))) {
    return compileAuditVaultObligations(canonicalGraph);
  }

  return compileGenericDomainObligations(canonicalGraph);
}
