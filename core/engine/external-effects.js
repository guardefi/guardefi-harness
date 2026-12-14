// Conservative effect summaries at external-call boundaries. Summaries
// deliberately forget external code, control flow and return-value relations.
const FRAMES = {
  CALL: { context: 'callee', result: 'success-bit', writes: true },
  CALLCODE: { context: 'caller', result: 'success-bit', writes: true },
  DELEGATECALL: { context: 'caller', result: 'success-bit', writes: true },
  STATICCALL: { context: 'callee', result: 'success-bit', writes: false },
  CREATE: { context: 'new-account', result: 'address-or-zero', writes: true },
  CREATE2: { context: 'new-account', result: 'address-or-zero', writes: true },
};

function summarizeExternalEffects(analyses) {
  const units = analyses.flat();
  const complete = analyses.length === 2 && analyses.every((side) => side.length) && units.every((unit) => unit.complete);
  const features = new Set(units.flatMap((unit) => unit.features));
  const invocations = Object.keys(FRAMES).filter((opcode) => features.has(opcode)).map((opcode) => {
    const { context, result, writes } = FRAMES[opcode];
    const effects = writes ? 'arbitrary' : 'unchanged';
    return {
      opcode, context, result,
      descendants: writes ? 'inherit-parent-static-flag' : 'static',
      callbacks: writes ? 'arbitrary-permitted-entrypoints' : 'arbitrary-static-entrypoints',
      returnData: 'unconstrained',
      success: { persistentStorage: effects, transientStorage: effects, balances: effects, logs: effects, accountCode: effects },
      failure: { childStateAndLogs: 'rolled-back', callerInstructionEffects: 'unconstrained', returnData: 'unconstrained' },
      open: ['callee and callback transitions', 'return-data correlations', 'gas and access effects'],
    };
  });
  return {
    schema: 'guardefi.external-frame-effects.v1',
    reachability: complete ? 'complete' : 'incomplete',
    invocations,
    open: [
      ...(!complete ? ['Unknown reachable external instructions.'] : []),
      ...(invocations.length ? ['Frame summaries do not discharge paired behavioral or callback-sequence obligations.'] : []),
    ],
  };
}

module.exports = { summarizeExternalEffects };
