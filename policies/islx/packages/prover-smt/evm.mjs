import { runDualSmtSolver } from './solvers.mjs';

// One word type per obligation. EVM opcodes wrap and DIV/SDIV by zero
// return zero. Checked Solidity and mixed-width casts require separate VCs.
export function compileEvmWord({ type, ranges = {}, goal }) {
  if (!['uint256', 'int256'].includes(type)) throw Error('Specify uint256 or int256.');
  const signed = type === 'int256';
  const prefix = signed ? 'bvs' : 'bvu';
  const min = signed ? -(1n << 255n) : 0n;
  const max = signed ? (1n << 255n) - 1n : (1n << 256n) - 1n;
  const used = new Map();
  let bits = 1;
  let nonlinear = false;
  function integer(x) {
    if (!Number.isSafeInteger(x) && !(typeof x === 'string' && /^-?\d+$/.test(x)) && typeof x !== 'bigint')
      throw Error('Use exact decimal strings for large literals.');
    const v = BigInt(x);
    if (v < min || v > max) throw Error('Word out of range.');
    return v;
  }
  function record(lo, hi) {
    if (lo > hi) throw Error('Empty interval.');
    if (lo < min || hi > max) bits = 256;
    else for (const x of [lo, hi]) bits = Math.max(bits, (x < 0n ? ~x : x).toString(2).length + Number(signed));
    return [lo, hi];
  }
  function emit(width) {
    const literal = v => '(_ bv' + BigInt.asUintN(width, v) + ' ' + width + ')';
    function term(n) {
      if (n.kind === 'NumberLiteral') {
        const v = integer(n.value);
        return [literal(v), ...record(v, v)];
      }
      if (n.kind === 'Identifier' && typeof n.name === 'string' && /^[a-zA-Z_]\w*$/.test(n.name)) {
        const range = Object.hasOwn(ranges, n.name) ? ranges[n.name] : [min, max];
        if (!Array.isArray(range) || range.length !== 2) throw Error('Invalid interval.');
        const [lo, hi] = record(integer(range[0]), integer(range[1]));
        used.set(n.name, [lo, hi]);
        return ['v_' + n.name, lo, hi];
      }
      const op = n.operator;
      if (n.kind !== 'BinaryExpr' || !['+', '-', '*', '/', '%'].includes(op)) throw Error('Unsupported EVM arithmetic.');
      const [a, al, ah] = term(n.left);
      const [b, bl, bh] = term(n.right);
      if (op === '/' || op === '%') {
        bits = 256;
        const instruction = prefix + (op === '/' ? 'div' : 'rem');
        return [`(ite (= ${b} ${literal(0n)}) ${literal(0n)} (${instruction} ${a} ${b}))`, min, max];
      }
      const fn = { '+': 'bvadd', '-': 'bvsub', '*': 'bvmul' }[op];
      if (op === '*') nonlinear = true;
      const ends = op === '+' ? [al + bl, ah + bh] : op === '-' ? [al - bh, ah - bl] :
        [al * bl, al * bh, ah * bl, ah * bh].sort((x, y) => x < y ? -1 : x > y ? 1 : 0);
      return [`(${fn} ${a} ${b})`, ...record(ends[0], ends.at(-1))];
    }
    const comparisons = new Map([['==', '='], ['!=', 'distinct'], ['<', prefix + 'lt'], ['<=', prefix + 'le'], ['>', prefix + 'gt'], ['>=', prefix + 'ge']]);
    if (goal.kind !== 'BinaryExpr' || !comparisons.has(goal.operator)) throw Error('Expected comparison.');
    const claim = `(${comparisons.get(goal.operator)} ${term(goal.left)[0]} ${term(goal.right)[0]})`;
    const lines = ['(set-logic QF_BV)', '(set-option :produce-models true)'];
    for (const [name, [lo, hi]] of used) {
      lines.push(`(declare-const v_${name} (_ BitVec ${width}))`,
        `(assert (${prefix}ge v_${name} ${literal(lo)}))`, `(assert (${prefix}le v_${name} ${literal(hi)}))`);
    }
    if (Object.keys(ranges).some(k => !used.has(k))) throw Error('Unused range.');
    return [...lines, `(assert (not ${claim}))`, '(check-sat)', '(get-model)', ''].join('\n');
  }
  const smt2 = emit(256);
  // Narrow only when every operand AND intermediate fits. A possible
  // wrap disables the optimization, even if the final result is small.
  return { smt2, fallback: nonlinear && bits < 256 ? emit(bits) : null, bits };
}

export async function proveEvmWord(input, options = {}) {
  const { smt2, fallback, bits } = compileEvmWord(input);
  const first = await runDualSmtSolver(smt2, options);
  if (fallback && first.verdict === 'UNKNOWN' && [first.z3, first.cvc5].some(r => r.status === 'timeout')) {
    const retry = await runDualSmtSolver(fallback, options);
    if ([first.z3, first.cvc5].some(r => r.status === 'unsat') && retry.verdict === 'FALSIFIED')
      return { ...first, verdict: 'DISAGREEMENT', tier: 'SOLVER_DISAGREEMENT_FAIL_CLOSED', retry };
    return { ...retry, width: bits, first };
  }
  return { ...first, width: 256 };
}
