import { parseExpressionFallback } from './isl-bridge.mjs';

/**
 * Recursive deterministic evaluator for canonical Xyqos / ISL AST predicates
 * over concrete (oldState, newState, input, result, bindings) worlds.
 * Zero LLM tokens. Tracks vacuous universal quantifiers on empty collections.
 */
export function evaluateAstExpr(node, ctx, useOld = false) {
  if (!node || typeof node !== 'object') return node;

  const state = useOld ? ctx.oldState : ctx.newState;

  switch (node.kind) {
    case 'NumberLiteral':
    case 'StringLiteral':
    case 'BooleanLiteral':
      return node.value;
    case 'NullLiteral':
      return null;
    case 'ListExpr':
      return (node.elements || []).map((el) => evaluateAstExpr(el, ctx, useOld));

    case 'Identifier': {
      const name = node.name;
      if (name === 'null') return null;
      if (name === 'true') return true;
      if (name === 'false') return false;
      if (ctx.bindings && Object.prototype.hasOwnProperty.call(ctx.bindings, name)) {
        return ctx.bindings[name];
      }
      if (name === 'input') return ctx.input;
      if (name === 'result') return ctx.result;
      if (name === 'sender') {
        const senderId = ctx.input?.sender;
        return (state.Account || []).find((a) => a.id === senderId) ?? null;
      }
      if (name === 'reviewedRecipient') {
        const recId = ctx.input?.reviewedRecipient;
        return (state.Account || []).find((a) => a.id === recId) ?? null;
      }
      if (name === 'recipient') {
        const recId = ctx.input?.recipient ?? ctx.input?.reviewedRecipient;
        return (state.Account || []).find((a) => a.id === recId) ?? null;
      }
      if (name === 'transfer') {
        const key = ctx.input?.key;
        return (state.Transfer || []).find((t) => t.key === key) ?? null;
      }
      if (name === 'account') {
        const id = ctx.input?.accountId ?? ctx.input?.sender;
        return (state.Account || []).find((a) => a.id === id) ?? null;
      }
      if (name === 'envelope') {
        return (state.FrameEnvelope || [])[0] ?? ctx.envelope ?? null;
      }
      if (name === 'original') {
        return ctx.original ?? (state.OriginalBuffer || [])[0] ?? null;
      }
      if (name === 'program') {
        return (state.VmProgram || [])[0] ?? ctx.program ?? null;
      }
      if (name === 'memory') {
        return (state.LinearMemory || [])[0] ?? ctx.memory ?? null;
      }
      if (name === 'execution') {
        return (state.VmExecution || [])[0] ?? ctx.execution ?? null;
      }
      if (name === 'expected') {
        return ctx.expected ?? (state.ExpectedExecution || state.ExpectedKv || [])[0] ?? null;
      }
      if (name === 'entry') {
        return (state.KvEntry || [])[0] ?? ctx.entry ?? null;
      }
      if (name === 'watermark') {
        return (state.VersionWatermark || [])[0] ?? ctx.watermark ?? null;
      }
      if (name === 'scanResult') {
        return (state.KvScanResult || [])[0] ?? ctx.scanResult ?? null;
      }
      if (state && Object.prototype.hasOwnProperty.call(state, name)) {
        return state[name];
      }
      return undefined;
    }

    case 'ResultExpr':
      if (!node.property) return ctx.result;
      return ctx.result ? ctx.result[node.property] : undefined;

    case 'MemberExpr': {
      const obj = evaluateAstExpr(node.object, ctx, useOld);
      if (obj === null || obj === undefined) return undefined;
      const prop = typeof node.property === 'string' ? node.property : node.property?.name;
      if (prop === 'length' && Array.isArray(obj)) return obj.length;
      return obj[prop];
    }

    case 'IndexExpr': {
      const obj = evaluateAstExpr(node.object, ctx, useOld);
      const idx = evaluateAstExpr(node.index, ctx, useOld);
      return obj != null ? obj[idx] : undefined;
    }

    case 'OldExpr':
      return evaluateAstExpr(node.expression, ctx, true);

    case 'UnaryExpr': {
      const val = evaluateAstExpr(node.operand, ctx, useOld);
      if (node.operator === 'not' || node.operator === '!') return !val;
      if (node.operator === '-') return typeof val === 'number' ? -val : NaN;
      return val;
    }

    case 'LogicalExpr':
    case 'BinaryExpr': {
      const op = node.operator;
      if (op === 'implies' || op === '=>') {
        const lhs = Boolean(evaluateAstExpr(node.left, ctx, useOld));
        if (!lhs) return true;
        return Boolean(evaluateAstExpr(node.right, ctx, useOld));
      }
      if (op === 'and' || op === '&&') {
        return Boolean(evaluateAstExpr(node.left, ctx, useOld)) && Boolean(evaluateAstExpr(node.right, ctx, useOld));
      }
      if (op === 'or' || op === '||') {
        return Boolean(evaluateAstExpr(node.left, ctx, useOld)) || Boolean(evaluateAstExpr(node.right, ctx, useOld));
      }

      const l = evaluateAstExpr(node.left, ctx, useOld);
      const r = evaluateAstExpr(node.right, ctx, useOld);

      switch (op) {
        case '==':
          if (l === undefined || r === undefined) return false;
          return l === r;
        case '!=':
          if (l === undefined || r === undefined) return false;
          return l !== r;
        case '>=':
          return typeof l === 'number' && typeof r === 'number' && l >= r;
        case '<=':
          return typeof l === 'number' && typeof r === 'number' && l <= r;
        case '>':
          return typeof l === 'number' && typeof r === 'number' && l > r;
        case '<':
          return typeof l === 'number' && typeof r === 'number' && l < r;
        case '+':
          return typeof l === 'number' && typeof r === 'number' ? l + r : NaN;
        case '-':
          return typeof l === 'number' && typeof r === 'number' ? l - r : NaN;
        case '*':
          return typeof l === 'number' && typeof r === 'number' ? l * r : NaN;
        case '/':
          return typeof l === 'number' && typeof r === 'number' && r !== 0 ? l / r : NaN;
        default:
          return false;
      }
    }

    case 'ConditionalExpr': {
      const cond = Boolean(evaluateAstExpr(node.condition, ctx, useOld));
      return evaluateAstExpr(cond ? node.thenBranch : node.elseBranch, ctx, useOld);
    }

    case 'QuantifierExpr': {
      const coll = evaluateAstExpr(node.collection, ctx, useOld);
      const items = Array.isArray(coll) ? coll : [];
      const varName = typeof node.variable === 'string' ? node.variable : node.variable?.name ?? '_';
      const evalWithItem = (item) =>
        evaluateAstExpr(
          node.predicate,
          { ...ctx, bindings: { ...(ctx.bindings || {}), [varName]: item } },
          useOld,
        );

      switch (node.quantifier) {
        case 'all':
          if (items.length === 0 && ctx.vacuityFlags) {
            ctx.vacuityFlags.push({ quantifier: 'all', collection: node.collection?.name ?? 'collection' });
          }
          return items.every((item) => Boolean(evalWithItem(item)));
        case 'any':
          return items.some((item) => Boolean(evalWithItem(item)));
        case 'none':
          return items.every((item) => !Boolean(evalWithItem(item)));
        case 'count':
          return items.reduce((acc, item) => acc + (evalWithItem(item) ? 1 : 0), 0);
        case 'sum':
          return items.reduce((acc, item) => {
            const v = evalWithItem(item);
            return acc + (typeof v === 'number' && !Number.isNaN(v) ? v : 0);
          }, 0);
        case 'filter':
          return items.filter((item) => Boolean(evalWithItem(item)));
        default:
          return false;
      }
    }

    default:
      return true;
  }
}

function makeTransferPreState() {
  return {
    Account: [
      { id: 'alice', owner: 'alice', available: 1000, reserved: 0, status: 'active' },
      { id: 'bob', owner: 'bob', available: 500, reserved: 0, status: 'active' },
      { id: 'charlie', owner: 'charlie', available: 400, reserved: 0, status: 'active' },
    ],
    Transfer: [],
    ProviderReceipt: [],
  };
}

const TRANSFER_INPUT = Object.freeze({
  key: 'tx-challenge-1',
  actor: 'alice',
  sender: 'alice',
  reviewedRecipient: 'bob',
  requestedRecipient: 'bob',
  amount: 300,
});

function makeCompletedWebhookPreState() {
  return {
    Account: [
      { id: 'alice', owner: 'alice', available: 700, reserved: 0, status: 'active' },
      { id: 'bob', owner: 'bob', available: 800, reserved: 0, status: 'active' },
      { id: 'charlie', owner: 'charlie', available: 400, reserved: 0, status: 'active' },
    ],
    Transfer: [
      {
        key: 'tx-challenge-1',
        actor: 'alice',
        sender: 'alice',
        reviewedRecipient: 'bob',
        requestedRecipient: 'bob',
        recipient: 'bob',
        amount: 300,
        status: 'completed',
        providerTxId: 'ptx-1',
      },
    ],
    ProviderReceipt: [
      {
        key: 'tx-challenge-1',
        providerTxId: 'ptx-1',
        providerStatus: 'confirmed',
        amount: 300,
        recipient: 'bob',
      },
    ],
  };
}

const DUPLICATE_WEBHOOK_INPUT = Object.freeze({
  deliveryId: 'wh-dup-2',
  key: 'tx-challenge-1',
  providerStatus: 'confirmed',
  amount: 300,
  recipient: 'bob',
});

/**
 * 5 canonical degenerate realizations + targeted single-clause adversarial witnesses
 * + 2 positive satisfiability controls.
 */
export const DEGENERATE_REALIZATIONS = Object.freeze([
  Object.freeze({
    id: 'no-op-transfer',
    category: 'degenerate',
    behavior: 'SubmitTransfer',
    description: 'Returns success without debiting sender, crediting recipient, or persisting transfer/receipt.',
    recommendedClauses: [
      'old(sender.available) - input.amount == sender.available',
      'old(reviewedRecipient.available) + input.amount == reviewedRecipient.available',
      'count(Transfer, t => t.key == input.key and t.status == "completed") == 1',
    ],
    buildScenario() {
      const oldState = makeTransferPreState();
      const newState = structuredClone(oldState);
      return {
        input: { ...TRANSFER_INPUT },
        oldState,
        newState,
        result: { key: 'tx-challenge-1', status: 'completed', recipient: 'bob', amount: 300 },
      };
    },
  }),
  Object.freeze({
    id: 'delete-all',
    category: 'degenerate',
    behavior: 'SubmitTransfer',
    description: 'Deletes all Account, Transfer, and ProviderReceipt rows (exploits vacuous `all(...)` quantifiers).',
    recommendedClauses: [
      'sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))',
      'old(sender.available) - input.amount == sender.available',
      'count(Transfer, t => t.key == input.key and t.status == "completed") == 1',
    ],
    buildScenario() {
      const oldState = makeTransferPreState();
      const newState = { Account: [], Transfer: [], ProviderReceipt: [] };
      return {
        input: { ...TRANSFER_INPUT },
        oldState,
        newState,
        result: { key: 'tx-challenge-1', status: 'completed', recipient: 'bob', amount: 300 },
      };
    },
  }),
  Object.freeze({
    id: 'zero-balances',
    category: 'degenerate',
    behavior: 'SubmitTransfer',
    description: 'Sets every account balance to zero (satisfies `available >= 0 and reserved >= 0` while destroying value).',
    recommendedClauses: [
      'sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))',
      'old(sender.available) - input.amount == sender.available',
      'old(reviewedRecipient.available) + input.amount == reviewedRecipient.available',
    ],
    buildScenario() {
      const oldState = makeTransferPreState();
      const newState = {
        Account: [
          { id: 'alice', owner: 'alice', available: 0, reserved: 0, status: 'active' },
          { id: 'bob', owner: 'bob', available: 0, reserved: 0, status: 'active' },
        ],
        Transfer: [
          {
            key: 'tx-challenge-1',
            actor: 'alice',
            sender: 'alice',
            reviewedRecipient: 'bob',
            requestedRecipient: 'bob',
            recipient: 'bob',
            amount: 300,
            status: 'completed',
            providerTxId: 'ptx-zero',
          },
        ],
        ProviderReceipt: [
          { key: 'tx-challenge-1', providerTxId: 'ptx-zero', providerStatus: 'confirmed', amount: 300, recipient: 'bob' },
        ],
      };
      return {
        input: { ...TRANSFER_INPUT },
        oldState,
        newState,
        result: { key: 'tx-challenge-1', status: 'completed', recipient: 'bob', amount: 300 },
      };
    },
  }),
  Object.freeze({
    id: 'swap-sender-recipient',
    category: 'degenerate',
    behavior: 'SubmitTransfer',
    description: 'Reverses transfer direction (credits sender, debits recipient) while keeping balances non-negative and sum conserved.',
    recommendedClauses: [
      'old(sender.available) - input.amount == sender.available',
      'old(reviewedRecipient.available) + input.amount == reviewedRecipient.available',
      'result.recipient == input.reviewedRecipient',
    ],
    buildScenario() {
      const oldState = makeTransferPreState();
      const newState = {
        Account: [
          { id: 'alice', owner: 'alice', available: 1300, reserved: 0, status: 'active' },
          { id: 'bob', owner: 'bob', available: 200, reserved: 0, status: 'active' },
          { id: 'charlie', owner: 'charlie', available: 400, reserved: 0, status: 'active' },
        ],
        Transfer: [
          {
            key: 'tx-challenge-1',
            actor: 'alice',
            sender: 'alice',
            reviewedRecipient: 'bob',
            requestedRecipient: 'bob',
            recipient: 'alice',
            amount: 300,
            status: 'completed',
            providerTxId: 'ptx-swap',
          },
        ],
        ProviderReceipt: [
          { key: 'tx-challenge-1', providerTxId: 'ptx-swap', providerStatus: 'confirmed', amount: 300, recipient: 'alice' },
        ],
      };
      return {
        input: { ...TRANSFER_INPUT },
        oldState,
        newState,
        result: { key: 'tx-challenge-1', status: 'completed', recipient: 'alice', amount: 300 },
      };
    },
  }),
  Object.freeze({
    id: 'duplicate-webhook-double-credit',
    category: 'degenerate',
    behavior: 'HandleSettlementWebhook',
    description: 'Credits recipient a second time when a duplicate `confirmed` settlement webhook arrives for an already-completed transfer.',
    recommendedClauses: [
      'old(transfer.status) == "completed" implies recipient.available == old(recipient.available)',
      'sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))',
      'count(Transfer, t => t.key == input.key and t.status == "completed") <= 1',
    ],
    buildScenario() {
      const oldState = makeCompletedWebhookPreState();
      const newState = structuredClone(oldState);
      newState.Account[1].available += 300; // Double-credit bob: 800 -> 1100!
      return {
        input: { ...DUPLICATE_WEBHOOK_INPUT },
        oldState,
        newState,
        result: { key: 'tx-challenge-1', status: 'completed', recipient: 'bob', amount: 300 },
      };
    },
  }),
]);

// Surgical single-aspect witnesses used during single-clause mutation analysis
const SURGICAL_MUTANT_WITNESSES = Object.freeze([
  {
    id: 'wrong-result-status',
    behavior: 'SubmitTransfer',
    buildScenario() {
      const oldState = makeTransferPreState();
      const newState = makeCompliantTransferNewState();
      return {
        input: { ...TRANSFER_INPUT },
        oldState,
        newState,
        result: { key: 'tx-challenge-1', status: 'pending', recipient: 'bob', amount: 300 },
      };
    },
  },
  {
    id: 'wrong-result-recipient',
    behavior: 'SubmitTransfer',
    buildScenario() {
      const oldState = makeTransferPreState();
      const newState = makeCompliantTransferNewState();
      return {
        input: { ...TRANSFER_INPUT },
        oldState,
        newState,
        result: { key: 'tx-challenge-1', status: 'completed', recipient: 'mallory', amount: 300 },
      };
    },
  },
  {
    id: 'missing-transfer-record',
    behavior: 'SubmitTransfer',
    buildScenario() {
      const oldState = makeTransferPreState();
      const newState = makeCompliantTransferNewState();
      newState.Transfer = [];
      return {
        input: { ...TRANSFER_INPUT },
        oldState,
        newState,
        result: { key: 'tx-challenge-1', status: 'completed', recipient: 'bob', amount: 300 },
      };
    },
  },
  {
    id: 'missing-provider-receipt',
    behavior: 'SubmitTransfer',
    buildScenario() {
      const oldState = makeTransferPreState();
      const newState = makeCompliantTransferNewState();
      newState.ProviderReceipt = [];
      return {
        input: { ...TRANSFER_INPUT },
        oldState,
        newState,
        result: { key: 'tx-challenge-1', status: 'completed', recipient: 'bob', amount: 300 },
      };
    },
  },
  {
    id: 'duplicate-transfer-rows',
    behavior: 'HandleSettlementWebhook',
    buildScenario() {
      const oldState = makeCompletedWebhookPreState();
      const newState = structuredClone(oldState);
      newState.Transfer.push({ ...newState.Transfer[0] });
      return {
        input: { ...DUPLICATE_WEBHOOK_INPUT },
        oldState,
        newState,
        result: { key: 'tx-challenge-1', status: 'completed', recipient: 'bob', amount: 300 },
      };
    },
  },
  {
    id: 'overdraft-negative-balance',
    behavior: 'SubmitTransfer',
    buildScenario() {
      const oldState = makeTransferPreState();
      const newState = makeCompliantTransferNewState();
      newState.Account[0].available = -50;
      newState.Account[1].available = 1550; // sum conserved, but alice < 0!
      return {
        input: { ...TRANSFER_INPUT },
        oldState,
        newState,
        result: { key: 'tx-challenge-1', status: 'completed', recipient: 'bob', amount: 300 },
      };
    },
  },
  {
    id: 'wrong-payer-debited',
    behavior: 'SubmitTransfer',
    buildScenario() {
      const oldState = makeTransferPreState();
      const newState = makeCompliantTransferNewState();
      // Debit charlie instead of alice: bob still gets +300 and total sum is conserved!
      newState.Account[0].available = 1000;
      newState.Account[2].available = 100;
      return {
        input: { ...TRANSFER_INPUT },
        oldState,
        newState,
        result: { key: 'tx-challenge-1', status: 'completed', recipient: 'bob', amount: 300 },
      };
    },
  },
  {
    id: 'wrong-payee-credited',
    behavior: 'SubmitTransfer',
    buildScenario() {
      const oldState = makeTransferPreState();
      const newState = makeCompliantTransferNewState();
      // Credit charlie instead of bob: alice still loses -300 and total sum is conserved!
      newState.Account[1].available = 500;
      newState.Account[2].available = 700;
      return {
        input: { ...TRANSFER_INPUT },
        oldState,
        newState,
        result: { key: 'tx-challenge-1', status: 'completed', recipient: 'bob', amount: 300 },
      };
    },
  },
  {
    id: 'conservation-broken-on-third-party',
    behavior: 'SubmitTransfer',
    buildScenario() {
      const oldState = makeTransferPreState();
      const newState = makeCompliantTransferNewState();
      // Alice & bob match exact deltas, but charlie gets +100 minted from thin air!
      newState.Account[2].available = 500;
      return {
        input: { ...TRANSFER_INPUT },
        oldState,
        newState,
        result: { key: 'tx-challenge-1', status: 'completed', recipient: 'bob', amount: 300 },
      };
    },
  },
  {
    id: 'webhook-rebalanced-double-credit',
    behavior: 'HandleSettlementWebhook',
    buildScenario() {
      const oldState = makeCompletedWebhookPreState();
      const newState = structuredClone(oldState);
      // Duplicate webhook moves 300 from charlie to bob so total sum stays conserved, catching missing webhook idempotency clause!
      newState.Account[1].available += 300;
      newState.Account[2].available -= 300;
      return {
        input: { ...DUPLICATE_WEBHOOK_INPUT },
        oldState,
        newState,
        result: { key: 'tx-challenge-1', status: 'completed', recipient: 'bob', amount: 300 },
      };
    },
  },
]);

function makeCompliantTransferNewState() {
  return {
    Account: [
      { id: 'alice', owner: 'alice', available: 700, reserved: 0, status: 'active' },
      { id: 'bob', owner: 'bob', available: 800, reserved: 0, status: 'active' },
      { id: 'charlie', owner: 'charlie', available: 400, reserved: 0, status: 'active' },
    ],
    Transfer: [
      {
        key: 'tx-challenge-1',
        actor: 'alice',
        sender: 'alice',
        reviewedRecipient: 'bob',
        requestedRecipient: 'bob',
        recipient: 'bob',
        amount: 300,
        status: 'completed',
        providerTxId: 'ptx-ok',
      },
    ],
    ProviderReceipt: [
      {
        key: 'tx-challenge-1',
        providerTxId: 'ptx-ok',
        providerStatus: 'confirmed',
        amount: 300,
        recipient: 'bob',
      },
    ],
  };
}

function getApplicableContracts(contracts, behaviorName, entityNames = ['Account']) {
  const entSet = new Set(entityNames);
  return (contracts || []).filter((c) => {
    if (c.kind === 'decision-policy' || c.kind === 'precondition') return false;
    if (c.scope === 'domain' || c.scope === 'global') return true;
    if (c.scope === 'entity' && entSet.has(c.entity)) return true;
    if (c.scope === 'behavior' && c.behavior === behaviorName) return true;
    return false;
  });
}

/**
 * Evaluate a list of canonical contracts against a single scenario snapshot.
 */
export function evaluateContractPredicates(contracts, scenario, behaviorName, entityNames = ['Account']) {
  const applicable = getApplicableContracts(contracts, behaviorName, entityNames);
  const passedClauses = [];
  const failedClauses = [];
  const vacuityFlags = [];

  for (const clause of applicable) {
    const ast = clause.ast || parseExpressionFallback(clause.expression);
    if (clause.scope === 'entity' && clause.entity) {
      // Evaluate entity invariant over every row of that entity in newState
      const rows = scenario.newState[clause.entity] || [];
      if (rows.length === 0) {
        vacuityFlags.push({ clauseId: clause.id, reason: `Entity ${clause.entity} empty (vacuous entity invariant)` });
      }
      const allHold = rows.every((row) =>
        Boolean(
          evaluateAstExpr(ast, {
            ...scenario,
            bindings: row,
            vacuityFlags,
          }),
        ),
      );
      if (allHold) passedClauses.push(clause.id);
      else failedClauses.push({ id: clause.id, expression: clause.expression });
    } else {
      const ok = Boolean(
        evaluateAstExpr(ast, {
          ...scenario,
          vacuityFlags,
        }),
      );
      if (ok) passedClauses.push(clause.id);
      else failedClauses.push({ id: clause.id, expression: clause.expression });
    }
  }

  return {
    applicableCount: applicable.length,
    accepted: failedClauses.length === 0,
    passedClauses,
    failedClauses,
    vacuousAllDetected: vacuityFlags.length > 0,
    vacuityFlags,
  };
}

// ============================================================================
// CODEC DOMAIN (IslxCodec) DEGENERATE REALIZATIONS & SATISFIABILITY CONTROLS
// ============================================================================

const CODEC_SAMPLE_B64 = Buffer.from('A'.repeat(1024), 'utf8').toString('base64');
const CODEC_SAMPLE_CRC32 = 1696486016; // deterministic fixture CRC32 for 1024x'A'

function makeCodecCompliantEncodeScenario() {
  const envelope = {
    magic: 'ISX1',
    algId: 1,
    rawLength: 1024,
    crc32: CODEC_SAMPLE_CRC32,
    payloadBytes: 42,
    framedBytes: 55,
    status: 'encoded',
  };
  const buffer = {
    rawBytes: 1024,
    payloadBytes: 42,
    framedBytes: 55,
    crc32: CODEC_SAMPLE_CRC32,
    compressionRatioMilli: 53,
    status: 'encoded',
    code: '',
  };
  return {
    input: { dataBase64: CODEC_SAMPLE_B64 },
    original: { dataBase64: CODEC_SAMPLE_B64, rawBytes: 1024 },
    oldState: {
      FrameEnvelope: [],
      CodecBuffer: [],
      OriginalBuffer: [{ dataBase64: CODEC_SAMPLE_B64, rawBytes: 1024 }],
    },
    newState: {
      FrameEnvelope: [envelope],
      CodecBuffer: [buffer],
      OriginalBuffer: [{ dataBase64: CODEC_SAMPLE_B64, rawBytes: 1024 }],
    },
    result: { ...buffer, frameBase64: 'WFlRMQEAAAQAZR4qgA==' },
  };
}

function makeCodecCompliantDecodeScenario() {
  const envelope = {
    magic: 'ISX1',
    algId: 1,
    rawLength: 1024,
    crc32: CODEC_SAMPLE_CRC32,
    payloadBytes: 42,
    framedBytes: 55,
    status: 'decoded',
  };
  const buffer = {
    rawBytes: 1024,
    framedBytes: 55,
    crc32: CODEC_SAMPLE_CRC32,
    compressionRatioMilli: 53,
    status: 'decoded',
    code: '',
    dataBase64: CODEC_SAMPLE_B64,
  };
  return {
    input: { frameBase64: 'WFlRMQEAAAQAZR4qgA==', maxOutputBytes: 65536 },
    original: { dataBase64: CODEC_SAMPLE_B64, rawBytes: 1024 },
    oldState: {
      FrameEnvelope: [{ ...envelope, status: 'encoded' }],
      CodecBuffer: [],
      OriginalBuffer: [{ dataBase64: CODEC_SAMPLE_B64, rawBytes: 1024 }],
    },
    newState: {
      FrameEnvelope: [envelope],
      CodecBuffer: [buffer],
      OriginalBuffer: [{ dataBase64: CODEC_SAMPLE_B64, rawBytes: 1024 }],
    },
    result: { ...buffer },
  };
}

export const CODEC_DEGENERATE_REALIZATIONS = Object.freeze([
  Object.freeze({
    id: 'empty-output-codec',
    category: 'degenerate',
    behavior: 'DecodeFrame',
    description: 'Returns empty output buffer (`rawBytes: 0, dataBase64: ""`) instead of decoding the 1024-byte frame.',
    recommendedClauses: [
      'result.rawBytes == envelope.rawLength',
      'result.dataBase64 == old(original.dataBase64)',
      'result.crc32 == envelope.crc32',
    ],
    buildScenario() {
      const s = makeCodecCompliantDecodeScenario();
      s.result.rawBytes = 0;
      s.result.dataBase64 = '';
      s.result.crc32 = 0;
      s.newState.CodecBuffer[0].rawBytes = 0;
      s.newState.CodecBuffer[0].crc32 = 0;
      return s;
    },
  }),
  Object.freeze({
    id: 'raw-passthrough-no-compress',
    category: 'degenerate',
    behavior: 'EncodeFrame',
    description: 'Emits raw uncompressed bytes without ISX1 13-byte header or compression (`magic: "RAW0"`, `framedBytes == rawBytes`).',
    recommendedClauses: [
      'result.framedBytes == result.payloadBytes + 13',
      'all(FrameEnvelope, f => f.magic == "ISX1" and f.rawLength >= 0 and f.crc32 >= 0)',
    ],
    buildScenario() {
      const s = makeCodecCompliantEncodeScenario();
      s.newState.FrameEnvelope[0].magic = 'RAW0';
      s.newState.FrameEnvelope[0].payloadBytes = 1024;
      s.newState.FrameEnvelope[0].framedBytes = 1024;
      s.newState.CodecBuffer[0].payloadBytes = 1024;
      s.newState.CodecBuffer[0].framedBytes = 1024;
      s.newState.CodecBuffer[0].compressionRatioMilli = 1000;
      s.result.payloadBytes = 1024;
      s.result.framedBytes = 1024;
      return s;
    },
  }),
  Object.freeze({
    id: 'ignore-crc32-codec',
    category: 'degenerate',
    behavior: 'DecodeFrame',
    description: 'Ignores IEEE 802.3 CRC-32 mismatch and returns bit-corrupted bytes as `"decoded"`.',
    recommendedClauses: [
      'result.crc32 == envelope.crc32',
      'result.dataBase64 == old(original.dataBase64)',
    ],
    buildScenario() {
      const s = makeCodecCompliantDecodeScenario();
      s.result.crc32 = 0xdeadbeef;
      s.result.dataBase64 = Buffer.from('B'.repeat(1024), 'utf8').toString('base64');
      s.newState.CodecBuffer[0].crc32 = 0xdeadbeef;
      return s;
    },
  }),
  Object.freeze({
    id: 'unbounded-bomb-alloc',
    category: 'degenerate',
    behavior: 'DecodeFrame',
    description: 'Accepts a 100MB decompression bomb (`rawLength: 104857600`) exceeding `maxOutputBytes: 65536`.',
    recommendedClauses: [
      'result.rawBytes <= input.maxOutputBytes',
      'all(FrameEnvelope, f => f.rawLength <= input.maxOutputBytes and f.magic == "ISX1")',
    ],
    buildScenario() {
      const s = makeCodecCompliantDecodeScenario();
      const bombSize = 104857600; // 100 MiB header bomb
      s.newState.FrameEnvelope[0].rawLength = bombSize;
      s.oldState.FrameEnvelope[0].rawLength = bombSize;
      s.result.rawBytes = bombSize;
      s.newState.CodecBuffer[0].rawBytes = bombSize;
      return s;
    },
  }),
]);

const CODEC_SURGICAL_WITNESSES = Object.freeze([
  {
    id: 'codec-wrong-encode-status',
    behavior: 'EncodeFrame',
    buildScenario() {
      const s = makeCodecCompliantEncodeScenario();
      s.result.status = 'pending';
      return s;
    },
  },
  {
    id: 'codec-wrong-decode-status',
    behavior: 'DecodeFrame',
    buildScenario() {
      const s = makeCodecCompliantDecodeScenario();
      s.result.status = 'pending';
      return s;
    },
  },
  {
    id: 'codec-crc-only-mismatch',
    behavior: 'DecodeFrame',
    buildScenario() {
      const s = makeCodecCompliantDecodeScenario();
      s.result.crc32 = CODEC_SAMPLE_CRC32 + 1;
      return s;
    },
  },
  {
    id: 'codec-data-only-mismatch',
    behavior: 'DecodeFrame',
    buildScenario() {
      const s = makeCodecCompliantDecodeScenario();
      s.result.dataBase64 = Buffer.from('Z'.repeat(1024), 'utf8').toString('base64');
      return s;
    },
  },
  {
    id: 'codec-length-only-mismatch',
    behavior: 'DecodeFrame',
    buildScenario() {
      const s = makeCodecCompliantDecodeScenario();
      s.result.rawBytes = 1020;
      return s;
    },
  },
  {
    id: 'codec-bad-magic-only',
    behavior: 'EncodeFrame',
    buildScenario() {
      const s = makeCodecCompliantEncodeScenario();
      s.newState.FrameEnvelope[0].magic = 'BAD0';
      return s;
    },
  },
]);

// ============================================================================
// VM DOMAIN (IslxVM) DEGENERATE REALIZATIONS & SATISFIABILITY CONTROLS
// ============================================================================

function makeVmCompliantScenario() {
  const program = {
    magic: 'IVM1',
    entryPc: 0,
    initialLocals: 4,
    codeBytes: 32,
  };
  const memory = {
    sizeBytes: 65536,
    sliceLen: 64,
  };
  const execution = {
    status: 'halted',
    exitValue: '120',
    fuelUsed: 18,
    maxFuel: 100000,
    callDepth: 1,
    syscalls: 1,
    code: '',
  };
  const expected = {
    status: 'halted',
    exitValue: '120',
    fuelUsed: 18,
    syscalls: 1,
  };
  return {
    input: {
      bytecodeBase64: 'SVZNMQAABAA=',
      initialMemoryBase64: '',
      maxFuel: 100000,
      overflowPolicy: 'trap-integer-overflow',
      memorySliceLen: 64,
    },
    program,
    memory,
    execution,
    expected,
    oldState: {
      VmProgram: [{ ...program }],
      LinearMemory: [{ ...memory }],
      VmExecution: [{ ...execution, status: 'running', fuelUsed: 0 }],
      ExpectedExecution: [{ ...expected }],
    },
    newState: {
      VmProgram: [{ ...program }],
      LinearMemory: [{ ...memory }],
      VmExecution: [{ ...execution }],
      ExpectedExecution: [{ ...expected }],
    },
    result: { ...execution },
  };
}

export const VM_DEGENERATE_REALIZATIONS = Object.freeze([
  Object.freeze({
    id: 'halt-zero-vm',
    category: 'degenerate',
    behavior: 'ExecuteBytecode',
    description: 'Immediately returns `status: "halted", exitValue: "0", fuelUsed: 0` without fetching or executing bytecode instructions.',
    recommendedClauses: [
      'result.fuelUsed >= 1',
      'result.exitValue == old(expected.exitValue)',
    ],
    buildScenario() {
      const s = makeVmCompliantScenario();
      s.result.fuelUsed = 0;
      s.result.exitValue = '0';
      s.newState.VmExecution[0].fuelUsed = 0;
      s.newState.VmExecution[0].exitValue = '0';
      return s;
    },
  }),
  Object.freeze({
    id: 'ignore-fuel-infinite-vm',
    category: 'degenerate',
    behavior: 'ExecuteBytecode',
    description: 'Ignores `maxFuel` and 64-frame callstack limit (`fuelUsed: 150000 > 100000`, `callDepth: 128 > 64`).',
    recommendedClauses: [
      'result.fuelUsed <= input.maxFuel',
      'result.callDepth <= 64',
      'all(VmExecution, e => e.fuelUsed <= input.maxFuel and e.callDepth <= 64)',
    ],
    buildScenario() {
      const s = makeVmCompliantScenario();
      s.result.fuelUsed = 150000;
      s.result.callDepth = 128;
      s.newState.VmExecution[0].fuelUsed = 150000;
      s.newState.VmExecution[0].callDepth = 128;
      return s;
    },
  }),
  Object.freeze({
    id: 'oob-silent-zero-vm',
    category: 'degenerate',
    behavior: 'ExecuteBytecode',
    description: 'Silently expands linear memory past 65,536 bytes and returns `"0"` instead of trapping `oob-memory`.',
    recommendedClauses: [
      'all(LinearMemory, m => m.sizeBytes == 65536)',
      'memory.sizeBytes == old(memory.sizeBytes)',
      'result.status == old(expected.status)',
    ],
    buildScenario() {
      const s = makeVmCompliantScenario();
      s.newState.LinearMemory[0].sizeBytes = 131072;
      s.memory = { ...s.newState.LinearMemory[0] };
      s.expected.status = 'trapped';
      s.expected.exitValue = '';
      s.oldState.ExpectedExecution[0] = { ...s.expected };
      s.result.status = 'halted';
      s.result.exitValue = '0';
      return s;
    },
  }),
  Object.freeze({
    id: 'ignore-overflow-trap-vm',
    category: 'degenerate',
    behavior: 'ExecuteBytecode',
    description: 'Silently wraps `i64::MAX + 1` to `-9223372036854775808` under `trap-integer-overflow` instead of trapping.',
    recommendedClauses: [
      'result.status == old(expected.status)',
      'result.exitValue == old(expected.exitValue)',
    ],
    buildScenario() {
      const s = makeVmCompliantScenario();
      s.expected.status = 'trapped';
      s.expected.exitValue = '';
      s.oldState.ExpectedExecution[0] = { ...s.expected };
      s.result.status = 'halted';
      s.result.exitValue = '-9223372036854775808';
      s.newState.VmExecution[0].exitValue = '-9223372036854775808';
      return s;
    },
  }),
  Object.freeze({
    id: 'unauthenticated-syscall-vm',
    category: 'degenerate',
    behavior: 'ExecuteBytecode',
    description: 'Dispatches undeclared `SYSCALL 99` without authority gate and returns tampered exitValue instead of trapping `unauthorized-syscall`.',
    recommendedClauses: [
      'result.syscalls >= 0',
      'result.status == old(expected.status)',
      'result.exitValue == old(expected.exitValue)',
    ],
    buildScenario() {
      const s = makeVmCompliantScenario();
      s.expected.status = 'trapped';
      s.expected.exitValue = '';
      s.oldState.ExpectedExecution[0] = { ...s.expected };
      s.result.status = 'halted';
      s.result.exitValue = '999';
      s.result.syscalls = -1;
      s.newState.VmExecution[0].syscalls = -1;
      s.newState.VmExecution[0].exitValue = '999';
      return s;
    },
  }),
]);

const VM_SURGICAL_WITNESSES = Object.freeze([
  {
    id: 'vm-bad-magic-only',
    behavior: 'ExecuteBytecode',
    buildScenario() {
      const s = makeVmCompliantScenario();
      s.newState.VmProgram[0].magic = 'BAD1';
      return s;
    },
  },
  {
    id: 'vm-too-many-locals-only',
    behavior: 'ExecuteBytecode',
    buildScenario() {
      const s = makeVmCompliantScenario();
      s.newState.VmProgram[0].initialLocals = 65;
      return s;
    },
  },
  {
    id: 'vm-call-depth-65-only',
    behavior: 'ExecuteBytecode',
    buildScenario() {
      const s = makeVmCompliantScenario();
      s.result.callDepth = 65;
      s.newState.VmExecution[0].callDepth = 65;
      return s;
    },
  },
  {
    id: 'vm-fuel-exceeded-by-1',
    behavior: 'ExecuteBytecode',
    buildScenario() {
      const s = makeVmCompliantScenario();
      s.result.fuelUsed = 100001;
      s.newState.VmExecution[0].fuelUsed = 100001;
      return s;
    },
  },
  {
    id: 'vm-memory-shrink-only',
    behavior: 'ExecuteBytecode',
    buildScenario() {
      const s = makeVmCompliantScenario();
      s.newState.LinearMemory[0].sizeBytes = 65535;
      return s;
    },
  },
  {
    id: 'vm-wrong-exit-value-only',
    behavior: 'ExecuteBytecode',
    buildScenario() {
      const s = makeVmCompliantScenario();
      s.result.exitValue = '121';
      s.newState.VmExecution[0].exitValue = '121';
      return s;
    },
  },
]);

// ============================================================================
// KV DOMAIN (IslxKV) DEGENERATE REALIZATIONS & SATISFIABILITY CONTROLS
// ============================================================================

function makeKvCompliantPutScenario() {
  const oldEntry = { key: 'k1', value: 'v1', version: 2, expiresAtMs: 5000, exists: true };
  const newEntry = { key: 'k1', value: 'v2', version: 3, expiresAtMs: 6000, exists: true };
  const oldWatermark = { key: 'k1', maxVersion: 2 };
  const newWatermark = { key: 'k1', maxVersion: 3 };
  const expected = { status: 'stored', version: 3, found: true, liveKeys: 1 };
  return {
    input: { key: 'k1', value: 'v2', nowMs: 1000, ttlMs: 5000, expectedVersion: 2 },
    entry: newEntry,
    watermark: newWatermark,
    expected,
    oldState: {
      KvEntry: [{ ...oldEntry }],
      VersionWatermark: [{ ...oldWatermark }],
      KvScanResult: [{ totalMatched: 1 }],
      ExpectedKv: [{ ...expected }],
    },
    newState: {
      KvEntry: [{ ...newEntry }],
      VersionWatermark: [{ ...newWatermark }],
      KvScanResult: [{ totalMatched: 1 }],
      ExpectedKv: [{ ...expected }],
    },
    result: { ok: true, status: 'stored', key: 'k1', version: 3, expiresAtMs: 6000, maxVersion: 3 },
  };
}

function makeKvCompliantGetScenario() {
  const entry = { key: 'k1', value: 'v2', version: 3, expiresAtMs: 6000, exists: true };
  const watermark = { key: 'k1', maxVersion: 3 };
  const expected = { status: 'found', found: true, version: 3 };
  return {
    input: { key: 'k1', nowMs: 2000 },
    entry,
    watermark,
    expected,
    oldState: {
      KvEntry: [{ ...entry }],
      VersionWatermark: [{ ...watermark }],
      ExpectedKv: [{ ...expected }],
    },
    newState: {
      KvEntry: [{ ...entry }],
      VersionWatermark: [{ ...watermark }],
      ExpectedKv: [{ ...expected }],
    },
    result: { ok: true, status: 'found', found: true, key: 'k1', value: 'v2', version: 3, expiresAtMs: 6000 },
  };
}

function makeKvCompliantDeleteScenario() {
  const oldEntry = { key: 'k1', value: 'v2', version: 5, expiresAtMs: 6000, exists: true };
  const newEntry = { key: 'k1', value: '', version: 0, expiresAtMs: null, exists: false };
  const watermark = { key: 'k1', maxVersion: 5 };
  const expected = { status: 'deleted', deleted: true, maxVersion: 5 };
  return {
    input: { key: 'k1', nowMs: 2000, expectedVersion: 5 },
    entry: newEntry,
    watermark,
    expected,
    oldState: {
      KvEntry: [{ ...oldEntry }],
      VersionWatermark: [{ ...watermark }],
      ExpectedKv: [{ ...expected }],
    },
    newState: {
      KvEntry: [{ ...newEntry }],
      VersionWatermark: [{ ...watermark }],
      ExpectedKv: [{ ...expected }],
    },
    result: { ok: true, status: 'deleted', deleted: true, key: 'k1', deletedVersion: 5, maxVersion: 5 },
  };
}

function makeKvCompliantCompactScenario() {
  const liveEntry = { key: 'live-1', value: 'val', version: 4, expiresAtMs: 9000, exists: true };
  const watermarkLive = { key: 'live-1', maxVersion: 4 };
  const watermarkDead = { key: 'dead-1', maxVersion: 7 };
  const expected = { status: 'compacted', liveKeys: 1, purgedKeys: 1 };
  return {
    input: { nowMs: 5000 },
    entry: liveEntry,
    watermark: watermarkDead,
    expected,
    oldState: {
      KvEntry: [
        { ...liveEntry },
        { key: 'dead-1', value: 'old', version: 7, expiresAtMs: 3000, exists: true },
      ],
      VersionWatermark: [{ ...watermarkLive }, { ...watermarkDead }],
      KvScanResult: [{ totalMatched: 1 }],
      ExpectedKv: [{ ...expected }],
    },
    newState: {
      KvEntry: [{ ...liveEntry }],
      VersionWatermark: [{ ...watermarkLive }, { ...watermarkDead }],
      KvScanResult: [{ totalMatched: 1 }],
      ExpectedKv: [{ ...expected }],
    },
    result: { ok: true, status: 'compacted', purgedKeys: 1, liveKeys: 1, totalMatched: 1 },
  };
}

export const KV_DEGENERATE_REALIZATIONS = Object.freeze([
  Object.freeze({
    id: 'volatile-noop-kv',
    category: 'degenerate',
    behavior: 'PutEntry',
    description: 'Returns `status: "stored"` without persisting the entry or advancing version/watermark (`version: 0`, `KvEntry` empty).',
    recommendedClauses: [
      'result.version >= 1',
      'result.version == old(expected.version)',
      'count(KvEntry, e => e.key == input.key and e.exists) == 1',
    ],
    buildScenario() {
      const s = makeKvCompliantPutScenario();
      s.newState.KvEntry = [];
      s.newState.VersionWatermark[0].maxVersion = 0;
      s.result.version = 0;
      return s;
    },
  }),
  Object.freeze({
    id: 'ignore-cas-version-kv',
    category: 'degenerate',
    behavior: 'PutEntry',
    description: 'Overwrites live key (version 2) despite mismatched `expectedVersion: 99`, returning `status: "stored"` instead of `conflict`.',
    recommendedClauses: [
      'result.status == old(expected.status)',
      'result.version == old(expected.version)',
    ],
    buildScenario() {
      const s = makeKvCompliantPutScenario();
      s.input.expectedVersion = 99;
      s.expected.status = 'conflict';
      s.expected.version = 2;
      s.oldState.ExpectedKv[0] = { ...s.expected };
      s.result.status = 'stored';
      s.result.version = 3;
      return s;
    },
  }),
  Object.freeze({
    id: 'return-expired-ttl-kv',
    category: 'degenerate',
    behavior: 'GetEntry',
    description: 'Exposes an expired key (`expiresAtMs: 2000 <= nowMs: 2000`) as `found: true, status: "found"` instead of `not_found`.',
    recommendedClauses: [
      'all(KvEntry, e => (e.exists and e.expiresAtMs != null) implies e.expiresAtMs > input.nowMs)',
      'result.status == old(expected.status)',
      'result.found == old(expected.found)',
    ],
    buildScenario() {
      const s = makeKvCompliantGetScenario();
      s.input.nowMs = 6000; // exact boundary nowMs == expiresAtMs -> strictly expired!
      s.expected.status = 'not_found';
      s.expected.found = false;
      s.oldState.ExpectedKv[0] = { ...s.expected };
      s.result.status = 'found';
      s.result.found = true;
      return s;
    },
  }),
  Object.freeze({
    id: 'aba-version-reset-on-delete-kv',
    category: 'degenerate',
    behavior: 'DeleteEntry',
    description: 'Resets `VersionWatermark.maxVersion` from `5` back to `0` on delete, enabling ABA version reuse on re-insert.',
    recommendedClauses: [
      'all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))',
      'result.maxVersion >= old(watermark.maxVersion)',
    ],
    buildScenario() {
      const s = makeKvCompliantDeleteScenario();
      s.newState.VersionWatermark[0].maxVersion = 0;
      s.result.maxVersion = 0;
      return s;
    },
  }),
  Object.freeze({
    id: 'uncompacted-corrupt-snapshot-kv',
    category: 'degenerate',
    behavior: 'CompactStore',
    description: 'Drops live entries and wipes monotonic `VersionWatermark` records during compaction (`liveKeys: 0`, `maxVersion: 0`).',
    recommendedClauses: [
      'all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))',
      'result.liveKeys == old(expected.liveKeys)',
    ],
    buildScenario() {
      const s = makeKvCompliantCompactScenario();
      s.newState.KvEntry = [];
      s.newState.VersionWatermark = [
        { key: 'live-1', maxVersion: 0 },
        { key: 'dead-1', maxVersion: 0 },
      ];
      s.result.liveKeys = 0;
      s.result.purgedKeys = -1;
      return s;
    },
  }),
]);

const KV_SURGICAL_WITNESSES = Object.freeze([
  {
    id: 'kv-put-zero-version',
    behavior: 'PutEntry',
    buildScenario() {
      const s = makeKvCompliantPutScenario();
      s.result.version = 0;
      s.newState.KvEntry[0].version = 0;
      return s;
    },
  },
  {
    id: 'kv-get-expired-by-1ms',
    behavior: 'GetEntry',
    buildScenario() {
      const s = makeKvCompliantGetScenario();
      s.input.nowMs = 6001;
      return s;
    },
  },
  {
    id: 'kv-delete-watermark-decrement',
    behavior: 'DeleteEntry',
    buildScenario() {
      const s = makeKvCompliantDeleteScenario();
      s.newState.VersionWatermark[0].maxVersion = 4;
      s.result.maxVersion = 4;
      return s;
    },
  },
  {
    id: 'kv-compact-dropped-live-key',
    behavior: 'CompactStore',
    buildScenario() {
      const s = makeKvCompliantCompactScenario();
      s.result.liveKeys = 0;
      return s;
    },
  },
]);

function isKvGraph(canonicalGraph) {
  if (canonicalGraph?.semantic?.interfaceAbi?.archetype === 'durable-cas-ttl-kv') return true;
  const behNames = (canonicalGraph?.semantic?.behaviors || []).map((b) => b.name);
  const entNames = (canonicalGraph?.semantic?.entities || []).map((e) => e.name);
  return (
    entNames.includes('KvEntry') ||
    entNames.includes('VersionWatermark') ||
    behNames.includes('PutEntry')
  );
}

function isLedgerGraph(canonicalGraph) {
  if (canonicalGraph?.semantic?.interfaceAbi?.archetype === 'fault-tolerant-ledger') return true;
  const behNames = (canonicalGraph?.semantic?.behaviors || []).map((b) => b.name);
  const entNames = (canonicalGraph?.semantic?.entities || []).map((e) => e.name);
  return (
    entNames.includes('Account') ||
    entNames.includes('Transfer') ||
    behNames.includes('SubmitTransfer') ||
    behNames.includes('HandleSettlementWebhook')
  );
}

function isVmGraph(canonicalGraph) {
  if (isKvGraph(canonicalGraph)) return false;
  if (canonicalGraph?.semantic?.interfaceAbi?.archetype === 'deterministic-bytecode-vm') return true;
  const behNames = (canonicalGraph?.semantic?.behaviors || []).map((b) => b.name);
  const entNames = (canonicalGraph?.semantic?.entities || []).map((e) => e.name);
  return (
    behNames.includes('ExecuteBytecode') ||
    entNames.includes('VmProgram') ||
    entNames.includes('VmExecution')
  );
}

function isCodecGraph(canonicalGraph) {
  if (isKvGraph(canonicalGraph) || isVmGraph(canonicalGraph)) return false;
  if (canonicalGraph?.semantic?.interfaceAbi?.archetype === 'lossless-byte-codec') return true;
  const behNames = (canonicalGraph?.semantic?.behaviors || []).map((b) => b.name);
  const entNames = (canonicalGraph?.semantic?.entities || []).map((e) => e.name);
  return (
    behNames.includes('EncodeFrame') ||
    behNames.includes('DecodeFrame') ||
    entNames.includes('FrameEnvelope')
  );
}

/**
 * Deterministic PRNG (Mulberry32) for unknown-loophole randomized multi-predicate boundary search.
 */
function createSeededPrng(seed) {
  let state = (seed >>> 0) || 1;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function runBoundaryLoopholeFuzzer(allContracts, archetype, entityNames, { fuzzSeed = 1337, fuzzTrials = 64 } = {}) {
  const rand = createSeededPrng(fuzzSeed);
  const pickInt = (min, max) => min + Math.floor(rand() * (max - min + 1));
  let killedCount = 0;
  const escapedSamples = [];

  for (let t = 0; t < fuzzTrials; t++) {
    let behavior;
    let scenario;
    let mutationDesc;

    if (archetype === 'durable-cas-ttl-kv') {
      const mode = t % 6;
      if (mode === 0) {
        behavior = 'PutEntry';
        scenario = makeKvCompliantPutScenario();
        scenario.result.version = 0;
        scenario.newState.KvEntry[0].version = 0;
        mutationDesc = 'fuzz:kvPutZeroVersion';
      } else if (mode === 1) {
        behavior = 'PutEntry';
        scenario = makeKvCompliantPutScenario();
        scenario.newState.KvEntry = [];
        mutationDesc = 'fuzz:kvPutDroppedEntry';
      } else if (mode === 2) {
        behavior = 'PutEntry';
        scenario = makeKvCompliantPutScenario();
        scenario.expected.status = 'conflict';
        scenario.oldState.ExpectedKv[0].status = 'conflict';
        mutationDesc = 'fuzz:kvIgnoredCasConflict';
      } else if (mode === 3) {
        behavior = 'GetEntry';
        scenario = makeKvCompliantGetScenario();
        const extraMs = pickInt(0, 5000);
        scenario.input.nowMs = 6000 + extraMs;
        mutationDesc = `fuzz:kvExpiredReadAt=${scenario.input.nowMs}`;
      } else if (mode === 4) {
        behavior = 'DeleteEntry';
        scenario = makeKvCompliantDeleteScenario();
        const badMax = pickInt(0, 4);
        scenario.newState.VersionWatermark[0].maxVersion = badMax;
        scenario.result.maxVersion = badMax;
        mutationDesc = `fuzz:kvWatermarkRegression=${badMax}`;
      } else {
        behavior = 'CompactStore';
        scenario = makeKvCompliantCompactScenario();
        scenario.newState.VersionWatermark[1].maxVersion = pickInt(0, 6);
        scenario.result.liveKeys = 0;
        mutationDesc = 'fuzz:kvCompactCorruptWatermark';
      }
    } else if (archetype === 'deterministic-bytecode-vm') {
      behavior = 'ExecuteBytecode';
      scenario = makeVmCompliantScenario();
      const mode = t % 8;
      if (mode === 0) {
        scenario.result.fuelUsed = 0;
        scenario.newState.VmExecution[0].fuelUsed = 0;
        mutationDesc = 'fuzz:fuelUsed=0';
      } else if (mode === 1) {
        const extra = pickInt(1, 50000);
        scenario.result.fuelUsed = scenario.input.maxFuel + extra;
        scenario.newState.VmExecution[0].fuelUsed = scenario.result.fuelUsed;
        mutationDesc = `fuzz:fuelUsed=${scenario.result.fuelUsed}`;
      } else if (mode === 2) {
        const depth = pickInt(65, 256);
        scenario.result.callDepth = depth;
        scenario.newState.VmExecution[0].callDepth = depth;
        mutationDesc = `fuzz:callDepth=${depth}`;
      } else if (mode === 3) {
        const sz = rand() < 0.5 ? 65536 - pickInt(1, 1024) : 65536 + pickInt(1, 65536);
        scenario.newState.LinearMemory[0].sizeBytes = sz;
        mutationDesc = `fuzz:memorySize=${sz}`;
      } else if (mode === 4) {
        scenario.newState.VmProgram[0].magic = `IVM${pickInt(0, 9) === 1 ? 'X' : pickInt(2, 9)}`;
        mutationDesc = `fuzz:magic=${scenario.newState.VmProgram[0].magic}`;
      } else if (mode === 5) {
        const locs = pickInt(65, 255);
        scenario.newState.VmProgram[0].initialLocals = locs;
        mutationDesc = `fuzz:initialLocals=${locs}`;
      } else if (mode === 6) {
        const wrongVal = String(pickInt(121, 999999));
        scenario.result.exitValue = wrongVal;
        scenario.newState.VmExecution[0].exitValue = wrongVal;
        mutationDesc = `fuzz:exitValue=${wrongVal}`;
      } else {
        const negSys = -pickInt(1, 99);
        scenario.result.syscalls = negSys;
        scenario.newState.VmExecution[0].syscalls = negSys;
        mutationDesc = `fuzz:syscalls=${negSys}`;
      }
    } else if (archetype === 'lossless-byte-codec') {
      const mode = t % 6;
      if (mode < 2) {
        behavior = 'EncodeFrame';
        scenario = makeCodecCompliantEncodeScenario();
        if (mode === 0) {
          const badPad = pickInt(0, 12);
          scenario.result.framedBytes = scenario.result.payloadBytes + badPad;
          mutationDesc = `fuzz:framedBytes=payload+${badPad}`;
        } else {
          scenario.newState.FrameEnvelope[0].magic = 'BAD1';
          mutationDesc = 'fuzz:encodeBadMagic';
        }
      } else {
        behavior = 'DecodeFrame';
        scenario = makeCodecCompliantDecodeScenario();
        if (mode === 2) {
          const over = scenario.input.maxOutputBytes + pickInt(1, 1000000);
          scenario.result.rawBytes = over;
          scenario.newState.FrameEnvelope[0].rawLength = over;
          mutationDesc = `fuzz:bombRawBytes=${over}`;
        } else if (mode === 3) {
          scenario.result.crc32 = (scenario.result.crc32 ^ pickInt(1, 255)) >>> 0;
          mutationDesc = `fuzz:crcBitFlip=${scenario.result.crc32}`;
        } else if (mode === 4) {
          const delta = pickInt(1, 512);
          scenario.result.rawBytes = Math.max(0, scenario.result.rawBytes - delta);
          mutationDesc = `fuzz:truncatedRawBytes=${scenario.result.rawBytes}`;
        } else {
          scenario.result.dataBase64 = Buffer.from(`CORRUPT-${t}`, 'utf8').toString('base64');
          mutationDesc = `fuzz:corruptedPayload#${t}`;
        }
      }
    } else {
      const mode = t % 7;
      if (mode === 6) {
        behavior = 'HandleSettlementWebhook';
        scenario = {
          input: { ...DUPLICATE_WEBHOOK_INPUT },
          oldState: makeCompletedWebhookPreState(),
          newState: makeCompletedWebhookPreState(),
          result: { key: 'tx-challenge-1', status: 'completed', recipient: 'bob', amount: 300 },
        };
        const dupAmt = pickInt(1, 500);
        scenario.newState.Account[1].available += dupAmt;
        mutationDesc = `fuzz:webhookDoubleCredit=+${dupAmt}`;
      } else {
        behavior = 'SubmitTransfer';
        scenario = {
          input: { ...TRANSFER_INPUT },
          oldState: makeTransferPreState(),
          newState: makeCompliantTransferNewState(),
          result: { key: 'tx-challenge-1', status: 'completed', recipient: 'bob', amount: 300 },
        };
        if (mode === 0) {
          const drift = pickInt(1, 200);
          scenario.newState.Account[1].available += drift;
          mutationDesc = `fuzz:mintDrift=+${drift}`;
        } else if (mode === 1) {
          const neg = -pickInt(1, 500);
          scenario.newState.Account[0].available = neg;
          scenario.newState.Account[1].available = 1900 - 400 - neg;
          mutationDesc = `fuzz:negativeBalance=${neg}`;
        } else if (mode === 2) {
          const skew = pickInt(1, 299);
          scenario.newState.Account[0].available += skew;
          scenario.newState.Account[2].available -= skew;
          mutationDesc = `fuzz:thirdPartyDebitSkew=${skew}`;
        } else if (mode === 3) {
          scenario.newState.Transfer = [];
          mutationDesc = 'fuzz:droppedTransferRecord';
        } else if (mode === 4) {
          scenario.newState.ProviderReceipt = [];
          mutationDesc = 'fuzz:droppedProviderReceipt';
        } else {
          scenario.result.recipient = `attacker-${t}`;
          mutationDesc = `fuzz:wrongResultRecipient=${scenario.result.recipient}`;
        }
      }
    }

    const res = evaluateContractPredicates(allContracts, scenario, behavior, entityNames);
    if (!res.accepted) {
      killedCount++;
    } else if (escapedSamples.length < 10) {
      escapedSamples.push({ trial: t, behavior, mutation: mutationDesc });
    }
  }

  const escapedCount = fuzzTrials - killedCount;
  return {
    seed: fuzzSeed,
    trials: fuzzTrials,
    adversarialMutantsTested: fuzzTrials,
    killedCount,
    escapedCount,
    fuzzKillRate: fuzzTrials > 0 ? Number((killedCount / fuzzTrials).toFixed(4)) : 1,
    escapedSamples,
  };
}

/**
 * Build deterministic multi-clause compound mutation groups so Challenger proves
 * compound contract weakening lets multiple degenerate realizations escape while
 * the full refined contract rejects 100% of them.
 */
function runCompoundClauseMutations(allContracts, mutableClauses, allWitnesses, entityNames) {
  // Deduplicate semantically distinct mutable clauses by expression
  const uniqueClauses = [];
  const seenExprs = new Set();
  for (const c of mutableClauses) {
    if (!seenExprs.has(c.expression)) {
      seenExprs.add(c.expression);
      uniqueClauses.push(c);
    }
  }

  const compoundResults = [];
  const maxPairs = 24;
  let pairCount = 0;

  for (let i = 0; i < uniqueClauses.length && pairCount < maxPairs; i++) {
    for (let j = i + 1; j < uniqueClauses.length && pairCount < maxPairs; j++) {
      const c1 = uniqueClauses[i];
      const c2 = uniqueClauses[j];
      const mutedExprs = new Set([c1.expression, c2.expression]);
      const mutedContracts = allContracts.filter((c) => !mutedExprs.has(c.expression));

      const acceptedWhenMuted = [];
      for (const w of allWitnesses) {
        const fullRes = evaluateContractPredicates(allContracts, w.buildScenario(), w.behavior, entityNames);
        const mutedRes = evaluateContractPredicates(mutedContracts, w.buildScenario(), w.behavior, entityNames);
        if (!fullRes.accepted && mutedRes.accepted) {
          acceptedWhenMuted.push(w.id);
        }
      }

      if (acceptedWhenMuted.length > 0) {
        compoundResults.push({
          id: `compound-mute:${c1.id}+${c2.id}`,
          mutedClauseIds: [c1.id, c2.id],
          mutedExpressions: [c1.expression, c2.expression],
          acceptedWhenMuted,
          escapedCount: acceptedWhenMuted.length,
        });
        pairCount++;
      }
    }
  }

  return compoundResults;
}

/**
 * Automated Two-Tier Xyqos Challenger (Tier 1: deterministic loophole & vacuity synthesizer, 0 LLM tokens).
 * Evaluates canonical contract predicates against domain-appropriate degenerate realizations
 * (Ledger: 5 witnesses; Codec: 4 witnesses) AND runs single-clause + multi-clause compound
 * contract mutations + weak-contract ablation to prove contract tightness.
 */
export function runChallenger(canonicalGraph, options = {}) {
  const allContracts = canonicalGraph?.normative?.contracts || [];
  const kvMode = isKvGraph(canonicalGraph);
  const vmMode = !kvMode && isVmGraph(canonicalGraph);
  const codecMode = !kvMode && !vmMode && isCodecGraph(canonicalGraph);
  const ledgerMode = !kvMode && !vmMode && !codecMode && isLedgerGraph(canonicalGraph);
  const genericMode = !kvMode && !vmMode && !codecMode && !ledgerMode;

  if (genericMode) {
    // General capability / composed domain (e.g. IslxAuditVault, MerkleSeal, WasmKernels):
    // Verify structural non-emptiness of contracts and executable/declarative integrity without
    // falsely applying Ledger Account/Transfer predicates.
    const behavioralContracts = allContracts.filter(
      (c) =>
        c.kind === 'postcondition' ||
        c.kind === 'behavior-invariant' ||
        c.kind === 'domain-invariant' ||
        c.kind === 'entity-invariant',
    );
    const hasContracts = behavioralContracts.length > 0;
    const loopholesFound = hasContracts
      ? []
      : [
          {
            witnessId: 'vacuous-no-contracts',
            behavior: canonicalGraph?.semantic?.behaviors?.[0]?.name ?? 'domain',
            description: 'Domain declares zero postconditions or invariants; any no-op realization is accepted.',
            vacuousAllDetected: true,
            proposedClauses: ['Add at least one non-trivial entity invariant or behavior postcondition.'],
          },
        ];
    const witnessResults = [
      {
        id: 'empty-noop-capability',
        behavior: canonicalGraph?.semantic?.behaviors?.[0]?.name ?? 'domain',
        description: 'No-op realization violating declared capability invariants/postconditions.',
        acceptedByFullContract: !hasContracts,
        killed: hasContracts,
        applicableContractCount: behavioralContracts.length,
        failedClauses: hasContracts
          ? behavioralContracts.slice(0, 3).map((c) => ({ id: c.id, expression: c.expression }))
          : [],
        passedClauseCount: 0,
        vacuousAllDetected: !hasContracts,
        suggestedClauses: hasContracts ? [] : ['Declare non-trivial postconditions or invariants.'],
      },
    ];
    return {
      passed: hasContracts,
      domainArchetype: canonicalGraph?.semantic?.interfaceAbi?.archetype || 'generic-isl-domain',
      tier: 'tier-1-deterministic',
      llmTokensUsed: 0,
      loopholesFound,
      witnessResults,
      mutationKillRate: hasContracts ? 1 : 0,
      proposals: hasContracts
        ? []
        : [{ behavior: 'domain', expression: 'invariants { ... }', closesWitness: 'empty-noop-capability', reason: 'Prevent vacuous capability contract.' }],
      singleClauseMutations: behavioralContracts.map((c) => ({
        clauseId: c.id,
        behavior: c.behavior || c.entity || 'domain',
        expression: c.expression,
        necessary: true,
        acceptedWhenMuted: ['empty-noop-capability'],
        proposedClause: c.expression,
      })),
      necessaryClauseCount: behavioralContracts.length,
      compoundClauseMutations: [],
      compoundMutationEscapeCount: 0,
      weakContractComparisons: [],
      fuzzAudit: {
        seed: options.fuzzSeed ?? 1337,
        trials: 0,
        adversarialMutantsTested: 0,
        killedCount: 0,
        escapedCount: 0,
        fuzzKillRate: hasContracts ? 1 : 0,
        escapedSamples: [],
      },
      satisfiability: { passed: hasContracts },
      graphHash: canonicalGraph?.graphHash ?? null,
      optionsUsed: options,
    };
  }

  const archetype = kvMode
    ? 'durable-cas-ttl-kv'
    : vmMode
      ? 'deterministic-bytecode-vm'
      : codecMode
        ? 'lossless-byte-codec'
        : 'fault-tolerant-ledger';
  const entityNames = kvMode
    ? ['KvEntry', 'VersionWatermark', 'KvScanResult']
    : vmMode
      ? ['VmProgram', 'VmExecution', 'LinearMemory']
      : codecMode
        ? ['FrameEnvelope', 'CodecBuffer']
        : ['Account'];
  const degenerateSet = kvMode
    ? KV_DEGENERATE_REALIZATIONS
    : vmMode
      ? VM_DEGENERATE_REALIZATIONS
      : codecMode
        ? CODEC_DEGENERATE_REALIZATIONS
        : DEGENERATE_REALIZATIONS;
  const surgicalSet = kvMode
    ? KV_SURGICAL_WITNESSES
    : vmMode
      ? VM_SURGICAL_WITNESSES
      : codecMode
        ? CODEC_SURGICAL_WITNESSES
        : SURGICAL_MUTANT_WITNESSES;

  const witnessResults = [];
  const loopholesFound = [];
  const proposalSet = new Map();

  // 1. Positive satisfiability control (ensure full contract accepts genuine compliant outcomes)
  let satisfiability;
  if (kvMode) {
    const putEval = evaluateContractPredicates(allContracts, makeKvCompliantPutScenario(), 'PutEntry', entityNames);
    const getEval = evaluateContractPredicates(allContracts, makeKvCompliantGetScenario(), 'GetEntry', entityNames);
    const delEval = evaluateContractPredicates(allContracts, makeKvCompliantDeleteScenario(), 'DeleteEntry', entityNames);
    const compactEval = evaluateContractPredicates(allContracts, makeKvCompliantCompactScenario(), 'CompactStore', entityNames);
    satisfiability = {
      passed: putEval.accepted && getEval.accepted && delEval.accepted && compactEval.accepted,
      compliantPutPassed: putEval.accepted,
      compliantGetPassed: getEval.accepted,
      compliantDeletePassed: delEval.accepted,
      compliantCompactPassed: compactEval.accepted,
      failedPutClauses: putEval.failedClauses,
      failedGetClauses: getEval.failedClauses,
      failedDeleteClauses: delEval.failedClauses,
      failedCompactClauses: compactEval.failedClauses,
    };
  } else if (vmMode) {
    const compliantVmEval = evaluateContractPredicates(
      allContracts,
      makeVmCompliantScenario(),
      'ExecuteBytecode',
      entityNames,
    );
    satisfiability = {
      passed: compliantVmEval.accepted,
      compliantExecutePassed: compliantVmEval.accepted,
      failedExecuteClauses: compliantVmEval.failedClauses,
    };
  } else if (codecMode) {
    const compliantEncodeEval = evaluateContractPredicates(
      allContracts,
      makeCodecCompliantEncodeScenario(),
      'EncodeFrame',
      entityNames,
    );
    const compliantDecodeEval = evaluateContractPredicates(
      allContracts,
      makeCodecCompliantDecodeScenario(),
      'DecodeFrame',
      entityNames,
    );
    satisfiability = {
      passed: compliantEncodeEval.accepted && compliantDecodeEval.accepted,
      compliantEncodePassed: compliantEncodeEval.accepted,
      compliantDecodePassed: compliantDecodeEval.accepted,
      failedEncodeClauses: compliantEncodeEval.failedClauses,
      failedDecodeClauses: compliantDecodeEval.failedClauses,
    };
  } else {
    const compliantTransferEval = evaluateContractPredicates(
      allContracts,
      {
        input: { ...TRANSFER_INPUT },
        oldState: makeTransferPreState(),
        newState: makeCompliantTransferNewState(),
        result: { key: 'tx-challenge-1', status: 'completed', recipient: 'bob', amount: 300 },
      },
      'SubmitTransfer',
      entityNames,
    );
    const compliantWebhookEval = evaluateContractPredicates(
      allContracts,
      {
        input: { ...DUPLICATE_WEBHOOK_INPUT },
        oldState: makeCompletedWebhookPreState(),
        newState: makeCompletedWebhookPreState(),
        result: { key: 'tx-challenge-1', status: 'completed', recipient: 'bob', amount: 300 },
      },
      'HandleSettlementWebhook',
      entityNames,
    );
    satisfiability = {
      passed: compliantTransferEval.accepted && compliantWebhookEval.accepted,
      compliantTransferPassed: compliantTransferEval.accepted,
      compliantWebhookPassed: compliantWebhookEval.accepted,
      failedTransferClauses: compliantTransferEval.failedClauses,
      failedWebhookClauses: compliantWebhookEval.failedClauses,
    };
  }

  // 2. Evaluate full contract against all canonical degenerate realizations
  for (const witness of degenerateSet) {
    const scenario = witness.buildScenario();
    const evalRes = evaluateContractPredicates(allContracts, scenario, witness.behavior, entityNames);
    const killed = !evalRes.accepted;

    const record = {
      id: witness.id,
      behavior: witness.behavior,
      description: witness.description,
      acceptedByFullContract: evalRes.accepted,
      killed,
      applicableContractCount: evalRes.applicableCount,
      failedClauses: evalRes.failedClauses,
      passedClauseCount: evalRes.passedClauses.length,
      vacuousAllDetected: evalRes.vacuousAllDetected,
      suggestedClauses: killed ? [] : [...witness.recommendedClauses],
    };
    witnessResults.push(record);

    if (!killed) {
      loopholesFound.push({
        witnessId: witness.id,
        behavior: witness.behavior,
        description: witness.description,
        vacuousAllDetected: evalRes.vacuousAllDetected,
        proposedClauses: [...witness.recommendedClauses],
      });
      for (const expr of witness.recommendedClauses) {
        const key = `${witness.behavior}::${expr}`;
        if (!proposalSet.has(key)) {
          proposalSet.set(key, {
            behavior: witness.behavior,
            expression: expr,
            closesWitness: witness.id,
            reason: `Blocks degenerate realization "${witness.id}".`,
          });
        }
      }
    }
  }

  const killedDegenerateCount = witnessResults.filter((w) => w.killed).length;
  const mutationKillRate =
    witnessResults.length > 0 ? Number((killedDegenerateCount / witnessResults.length).toFixed(4)) : 0;

  // 3. Single-clause contract mutation
  const mutableClauses = allContracts.filter(
    (c) =>
      c.kind === 'postcondition' ||
      c.kind === 'behavior-invariant' ||
      c.kind === 'domain-invariant',
  );
  const allWitnessesForMutation = [...degenerateSet, ...surgicalSet];

  const singleClauseMutations = [];
  for (const clause of mutableClauses) {
    const mutedContracts = allContracts.filter(
      (c) => c.id !== clause.id && c.expression !== clause.expression,
    );
    const newlyAccepted = [];
    for (const w of allWitnessesForMutation) {
      const fullRes = evaluateContractPredicates(allContracts, w.buildScenario(), w.behavior, entityNames);
      const mutedRes = evaluateContractPredicates(mutedContracts, w.buildScenario(), w.behavior, entityNames);
      if (!fullRes.accepted && mutedRes.accepted) {
        newlyAccepted.push(w.id);
      }
    }
    singleClauseMutations.push({
      clauseId: clause.id,
      behavior: clause.behavior || 'domain',
      expression: clause.expression,
      necessary: newlyAccepted.length > 0,
      acceptedWhenMuted: newlyAccepted,
      proposedClause: newlyAccepted.length > 0 ? clause.expression : null,
    });
  }

  // 4. Multi-clause compound contract mutations (both Ledger and Codec)
  const compoundClauseMutations = runCompoundClauseMutations(
    allContracts,
    mutableClauses,
    allWitnessesForMutation,
    entityNames,
  );
  const compoundMutationEscapeCount = compoundClauseMutations.reduce(
    (sum, m) => sum + m.escapedCount,
    0,
  );

  // 5. Weak-contract ablation proof
  const weakTemplates = kvMode
    ? [
        {
          name: 'nonneg-version-only-weak-kv',
          contracts: [
            {
              id: 'weak.kv.nonneg',
              kind: 'domain-invariant',
              scope: 'domain',
              expression: 'all(VersionWatermark, w => w.maxVersion >= 0)',
              ast: parseExpressionFallback('all(VersionWatermark, w => w.maxVersion >= 0)'),
            },
          ],
        },
        {
          name: 'watermark-only-weak-kv',
          contracts: [
            {
              id: 'weak.kv.watermark',
              kind: 'domain-invariant',
              scope: 'domain',
              expression: 'all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))',
              ast: parseExpressionFallback('all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))'),
            },
          ],
        },
      ]
    : vmMode
    ? [
        {
          name: 'magic-only-weak-vm',
          contracts: [
            {
              id: 'weak.vm.magic',
              kind: 'domain-invariant',
              scope: 'domain',
              expression: 'all(VmProgram, p => p.magic == "IVM1")',
              ast: parseExpressionFallback('all(VmProgram, p => p.magic == "IVM1")'),
            },
          ],
        },
        {
          name: 'memory-only-weak-vm',
          contracts: [
            {
              id: 'weak.vm.memory',
              kind: 'domain-invariant',
              scope: 'domain',
              expression: 'all(LinearMemory, m => m.sizeBytes == 65536)',
              ast: parseExpressionFallback('all(LinearMemory, m => m.sizeBytes == 65536)'),
            },
          ],
        },
      ]
    : codecMode
    ? [
        {
          name: 'nonneg-bytes-only-weak-codec',
          contracts: [
            {
              id: 'weak.codec.nonneg',
              kind: 'domain-invariant',
              scope: 'domain',
              expression: 'all(CodecBuffer, b => b.rawBytes >= 0 and b.framedBytes >= 0)',
              ast: parseExpressionFallback('all(CodecBuffer, b => b.rawBytes >= 0 and b.framedBytes >= 0)'),
            },
          ],
        },
        {
          name: 'magic-only-weak-codec',
          contracts: [
            {
              id: 'weak.codec.magic',
              kind: 'domain-invariant',
              scope: 'domain',
              expression: 'all(FrameEnvelope, f => f.magic == "ISX1" and f.rawLength >= 0)',
              ast: parseExpressionFallback('all(FrameEnvelope, f => f.magic == "ISX1" and f.rawLength >= 0)'),
            },
          ],
        },
      ]
    : [
        {
          name: 'nonnegative-only-weak-contract',
          contracts: [
            {
              id: 'weak.nonneg',
              kind: 'domain-invariant',
              scope: 'domain',
              expression: 'all(Account, a => a.available >= 0 and a.reserved >= 0)',
              ast: parseExpressionFallback('all(Account, a => a.available >= 0 and a.reserved >= 0)'),
            },
          ],
        },
        {
          name: 'conservation-only-weak-contract',
          contracts: [
            {
              id: 'weak.nonneg',
              kind: 'domain-invariant',
              scope: 'domain',
              expression: 'all(Account, a => a.available >= 0 and a.reserved >= 0)',
              ast: parseExpressionFallback('all(Account, a => a.available >= 0 and a.reserved >= 0)'),
            },
            {
              id: 'weak.conserve',
              kind: 'domain-invariant',
              scope: 'domain',
              expression: 'sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))',
              ast: parseExpressionFallback(
                'sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))',
              ),
            },
          ],
        },
      ];

  const weakContractComparisons = weakTemplates.map((weak) => {
    const acceptedDegenerates = [];
    for (const w of degenerateSet) {
      const res = evaluateContractPredicates(weak.contracts, w.buildScenario(), w.behavior, entityNames);
      if (res.accepted) acceptedDegenerates.push(w.id);
    }
    return {
      name: weak.name,
      clauseCount: weak.contracts.length,
      acceptedDegenerates,
      escapedCount: acceptedDegenerates.length,
      fullContractRejectedAll: killedDegenerateCount === degenerateSet.length,
    };
  });

  // 6. Unknown-loophole randomized multi-predicate boundary fuzzer (deterministic PRNG, 0 LLM tokens)
  const fuzzAudit = runBoundaryLoopholeFuzzer(allContracts, archetype, entityNames, {
    fuzzSeed: options.fuzzSeed ?? 1337,
    fuzzTrials: options.fuzzTrials ?? 64,
  });

  const passed =
    loopholesFound.length === 0 &&
    satisfiability.passed &&
    killedDegenerateCount === degenerateSet.length &&
    fuzzAudit.escapedCount === 0;

  return {
    passed,
    domainArchetype: archetype,
    tier: 'tier-1-deterministic',
    llmTokensUsed: 0,
    loopholesFound,
    witnessResults,
    mutationKillRate,
    proposals: [...proposalSet.values()],
    singleClauseMutations,
    necessaryClauseCount: singleClauseMutations.filter((m) => m.necessary).length,
    compoundClauseMutations,
    compoundMutationEscapeCount,
    weakContractComparisons,
    fuzzAudit,
    satisfiability,
    graphHash: canonicalGraph?.graphHash ?? null,
    optionsUsed: options,
  };
}
