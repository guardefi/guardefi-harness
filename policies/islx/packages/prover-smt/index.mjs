import {
  DEFAULT_CODEC_DECISIONS,
  DEFAULT_CODEC_ISLX_SOURCE,
  DEFAULT_KV_DECISIONS,
  DEFAULT_KV_ISLX_SOURCE,
  DEFAULT_TRANSFER_DECISIONS,
  DEFAULT_TRANSFER_ISLX_SOURCE,
  DEFAULT_VM_DECISIONS,
  DEFAULT_VM_ISLX_SOURCE,
  compileIslxSpec,
} from '../core/index.mjs';
import {
  SMTLIB_I64_MAX,
  SMTLIB_I64_MIN,
  compileGenericDomainObligations,
  compileObligationsForGraph,
  createSmtTranslationContext,
  smtInt,
  translateIslExprToSmt,
} from './smtlib.mjs';
import {
  detectSmtSolvers,
  evaluateDualQuorum,
  parseSexpr,
  parseSmtModel,
  runDualSmtSolver,
  runSingleSolver,
  tokenizeSexpr,
} from './solvers.mjs';

/**
 * Prove all SMT-LIB 2.6 safety and transition obligations of a compiled ISLX
 * `canonicalGraph` across ALL unbounded integer inputs using independent
 * dual-solver quorum (Z3 4.16 + cvc5 1.3.4).
 */
export async function proveIslxGraphSmt(canonicalGraphInput, { timeoutMs = 5000 } = {}) {
  const start = performance.now();
  const canonicalGraph = canonicalGraphInput?.canonicalGraph || canonicalGraphInput;

  if (!canonicalGraph || typeof canonicalGraph !== 'object' || !canonicalGraph.semantic) {
    throw new Error('proveIslxGraphSmt requires a compiled ISLX canonicalGraph');
  }

  const solverInfo = detectSmtSolvers();
  const compiledObligations = compileObligationsForGraph(canonicalGraph);

  // Execute all obligations; inside each obligation Z3 and cvc5 run in parallel
  const results = await Promise.all(
    compiledObligations.map(async (ob) => {
      if (ob.untranslatable) {
        return {
          id: ob.id,
          domain: ob.domain,
          behavior: ob.behavior,
          title: ob.title,
          description: ob.description,
          logic: ob.logic,
          tier: 'UNKNOWN_SMT',
          verdict: 'UNKNOWN',
          solverAgreement: true,
          z3: { status: 'unknown', elapsedMs: 0, model: null, error: 'Clause outside SMT-LIB subset' },
          cvc5: { status: 'unknown', elapsedMs: 0, model: null, error: 'Clause outside SMT-LIB subset' },
          counterexample: null,
          smt2: ob.smt2,
          smt2Sha256: ob.smt2Sha256,
          elapsedMs: 0,
        };
      }
      const res = await runDualSmtSolver(ob.smt2, { timeoutMs, solverInfo });
      return {
        id: ob.id,
        domain: ob.domain,
        behavior: ob.behavior,
        title: ob.title,
        description: ob.description,
        logic: ob.logic,
        tier: res.tier,
        verdict: res.verdict,
        solverAgreement: res.solverAgreement,
        z3: {
          status: res.z3.status,
          elapsedMs: res.z3.elapsedMs,
          model: res.z3.model,
          error: res.z3.error,
        },
        cvc5: {
          status: res.cvc5.status,
          elapsedMs: res.cvc5.elapsedMs,
          model: res.cvc5.model,
          error: res.cvc5.error,
        },
        counterexample: res.counterexample,
        smt2: ob.smt2,
        smt2Sha256: ob.smt2Sha256,
        elapsedMs: res.elapsedMs,
      };
    }),
  );

  let provenCount = 0;
  let falsifiedCount = 0;
  let unknownCount = 0;
  let disagreementCount = 0;

  for (const r of results) {
    if (r.tier === 'PROVEN_DUAL_SMT') provenCount++;
    else if (r.tier === 'FALSIFIED_SMT') falsifiedCount++;
    else if (r.tier === 'SOLVER_DISAGREEMENT_FAIL_CLOSED') disagreementCount++;
    else unknownCount++;
  }

  const totalObligations = results.length;
  const solverAgreement = results.every((r) => r.solverAgreement);

  let tier = 'UNKNOWN_SMT';
  if (disagreementCount > 0) {
    tier = 'SOLVER_DISAGREEMENT_FAIL_CLOSED';
  } else if (falsifiedCount > 0) {
    tier = 'FALSIFIED_SMT';
  } else if (totalObligations > 0 && provenCount === totalObligations) {
    tier = 'PROVEN_DUAL_SMT';
  }

  const ok =
    totalObligations > 0 &&
    tier === 'PROVEN_DUAL_SMT' &&
    provenCount === totalObligations &&
    falsifiedCount === 0 &&
    unknownCount === 0 &&
    disagreementCount === 0 &&
    solverAgreement;

  return {
    ok,
    tier,
    domain: canonicalGraph.semantic.domain || 'Unknown',
    graphHash: canonicalGraph.graphHash || null,
    solvers: {
      z3Available: solverInfo.z3Available,
      z3Version: solverInfo.z3Version,
      cvc5Available: solverInfo.cvc5Available,
      cvc5Version: solverInfo.cvc5Version,
    },
    totalObligations,
    provenCount,
    falsifiedCount,
    unknownCount,
    disagreementCount,
    solverAgreement,
    obligations: results,
    elapsedMs: Math.round((performance.now() - start) * 100) / 100,
  };
}

/**
 * Convenience wrapper: compile `.islx` source text and prove it with dual SMT solvers.
 */
export async function proveIslxSourceSmt(
  sourceText,
  { decisions = {}, timeoutMs = 5000, filename = 'spec.islx' } = {},
) {
  const compiled = compileIslxSpec(sourceText, { decisions, filename });
  if (!compiled.canonicalGraph) {
    return {
      ok: false,
      tier: 'COMPILE_ERROR',
      errors: compiled.errors || [],
      totalObligations: 0,
      provenCount: 0,
      falsifiedCount: 0,
      unknownCount: 0,
      disagreementCount: 0,
      solverAgreement: false,
      obligations: [],
      elapsedMs: 0,
    };
  }
  return proveIslxGraphSmt(compiled.canonicalGraph, { timeoutMs });
}

/**
 * Soundness falsification suite: proves that weakening preconditions or
 * transitions across Ledger, Codec, VM, and KV causes BOTH Z3 and cvc5 to
 * return `sat` with concrete mathematical counterexample models!
 */
export async function verifyDefectiveSpecFalsificationSmt({ timeoutMs = 5000 } = {}) {
  const start = performance.now();
  const solverInfo = detectSmtSolvers();

  // 1. Ledger defect: remove `sender.available >= input.amount` precondition
  const weakLedgerSource = DEFAULT_TRANSFER_ISLX_SOURCE.replace(
    /^\s*sender\.available\s*>=\s*input\.amount\s*$/m,
    '      // DEFECT: removed sender.available >= input.amount',
  );
  const weakLedger = compileIslxSpec(weakLedgerSource, {
    decisions: DEFAULT_TRANSFER_DECISIONS,
    filename: 'defective-ledger.islx',
  });

  // 2. Codec defect: remove `envelope.rawLength <= input.maxOutputBytes` precondition
  const weakCodecSource = DEFAULT_CODEC_ISLX_SOURCE.replace(
    /^\s*envelope\.rawLength\s*<=\s*input\.maxOutputBytes\s*$/m,
    '      // DEFECT: removed envelope.rawLength <= input.maxOutputBytes',
  );
  const weakCodec = compileIslxSpec(weakCodecSource, {
    decisions: DEFAULT_CODEC_DECISIONS,
    filename: 'defective-codec.islx',
  });

  // 3. VM defect: allow `i64::MAX + 1` without overflow trap (omit signed-overflow-policy)
  const weakVmDecisions = {
    'division-by-zero-policy': DEFAULT_VM_DECISIONS['division-by-zero-policy'],
    'execution-budget-policy': DEFAULT_VM_DECISIONS['execution-budget-policy'],
  };
  const weakVm = compileIslxSpec(DEFAULT_VM_ISLX_SOURCE, {
    decisions: weakVmDecisions,
    filename: 'defective-vm.islx',
  });

  // 4. KV defect: reset `maxVersion = 0` on delete (`hard-erase-reset-version`)
  const weakKvDecisions = {
    ...DEFAULT_KV_DECISIONS,
    'delete-tombstone-policy': 'hard-erase-reset-version',
  };
  const weakKv = compileIslxSpec(DEFAULT_KV_ISLX_SOURCE, {
    decisions: weakKvDecisions,
    filename: 'defective-kv.islx',
  });

  const defectSpecs = [
    {
      id: 'ledger-missing-balance-precondition',
      domain: 'IslxLedger',
      mutation: 'Removed precondition `sender.available >= input.amount` from SubmitTransfer',
      targetObligationId: 'ledger.submit.nonnegative-balances',
      graph: weakLedger.canonicalGraph,
    },
    {
      id: 'codec-missing-budget-precondition',
      domain: 'IslxCodec',
      mutation: 'Removed precondition `envelope.rawLength <= input.maxOutputBytes` from DecodeFrame',
      targetObligationId: 'codec.decode.memory-budget-safety',
      graph: weakCodec.canonicalGraph,
    },
    {
      id: 'vm-unchecked-i64-overflow',
      domain: 'IslxVM',
      mutation: 'Allowed signed 64-bit `i64::MAX + 1` addition without overflow trap guard',
      targetObligationId: 'vm.execute.i64-arithmetic-bounds',
      graph: weakVm.canonicalGraph,
    },
    {
      id: 'kv-delete-resets-watermark',
      domain: 'IslxKV',
      mutation: 'Reset `maxVersion = 0` on delete (`hard-erase-reset-version`, ABA bug)',
      targetObligationId: 'kv.delete.monotonic-watermark-preserved',
      graph: weakKv.canonicalGraph,
    },
  ];

  const cases = await Promise.all(
    defectSpecs.map(async (spec) => {
      const report = await proveIslxGraphSmt(spec.graph, { timeoutMs });
      const target = report.obligations.find((o) => o.id === spec.targetObligationId) || null;
      const z3Status = target?.z3?.status || 'error';
      const cvc5Status = target?.cvc5?.status || 'error';
      const z3Counterexample = target?.z3?.model || null;
      const cvc5Counterexample = target?.cvc5?.model || null;
      const hasZ3Model = Boolean(z3Counterexample && Object.keys(z3Counterexample).length > 0);
      const hasCvc5Model = Boolean(cvc5Counterexample && Object.keys(cvc5Counterexample).length > 0);
      const bothSatWithModels =
        z3Status === 'sat' && cvc5Status === 'sat' && hasZ3Model && hasCvc5Model;

      return {
        id: spec.id,
        domain: spec.domain,
        mutation: spec.mutation,
        falsifiedObligationId: spec.targetObligationId,
        tier: target?.tier || report.tier,
        bothSat: z3Status === 'sat' && cvc5Status === 'sat',
        bothSatWithModels,
        z3Status,
        cvc5Status,
        counterexample: target?.counterexample || z3Counterexample || cvc5Counterexample,
        z3Counterexample,
        cvc5Counterexample,
        smt2: target?.smt2 || null,
        elapsedMs: report.elapsedMs,
      };
    }),
  );

  const falsifiedCases = cases.filter((c) => c.bothSatWithModels).length;
  const allFalsifiedByBothSolvers = falsifiedCases === cases.length;

  return {
    ok: allFalsifiedByBothSolvers,
    allFalsifiedByBothSolvers,
    totalCases: cases.length,
    falsifiedCases,
    solvers: {
      z3Available: solverInfo.z3Available,
      z3Version: solverInfo.z3Version,
      cvc5Available: solverInfo.cvc5Available,
      cvc5Version: solverInfo.cvc5Version,
    },
    cases,
    elapsedMs: Math.round((performance.now() - start) * 100) / 100,
  };
}

export {
  SMTLIB_I64_MAX,
  SMTLIB_I64_MIN,
  compileGenericDomainObligations,
  compileObligationsForGraph,
  createSmtTranslationContext,
  detectSmtSolvers,
  evaluateDualQuorum,
  parseSexpr,
  parseSmtModel,
  runDualSmtSolver,
  runSingleSolver,
  smtInt,
  tokenizeSexpr,
  translateIslExprToSmt,
};
export { compileEvmWord, proveEvmWord } from './evm.mjs';
