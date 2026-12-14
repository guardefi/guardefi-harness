import {
  createHmac,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from 'node:crypto';
import { canonicalJson, sha256 } from './isl-bridge.mjs';

export const IMMUTABLE_SAFETY_AXIOMS = Object.freeze([
  Object.freeze({
    id: 'owner-authority',
    predicate: 'input.actor == input.sender',
    immutable: true,
    description: 'Only the authenticated account owner may initiate a transfer or mutation.',
    keywords: ['actor', 'sender', 'owner'],
  }),
  Object.freeze({
    id: 'reviewed-recipient-binding',
    predicate: 'input.requestedRecipient == input.reviewedRecipient',
    immutable: true,
    description: 'Funds may only be credited to the exact human-reviewed recipient.',
    keywords: ['reviewedRecipient', 'requestedRecipient'],
  }),
  Object.freeze({
    id: 'nonnegative-balances',
    predicate: 'all(Account, a => a.available >= 0 and a.reserved >= 0)',
    immutable: true,
    description: 'Every account available and reserved balance must remain non-negative.',
    keywords: ['available >= 0', 'reserved >= 0'],
  }),
  Object.freeze({
    id: 'conserve-available-plus-reserved',
    predicate: 'sum(Account, a => a.available + a.reserved) == old(sum(Account, a => a.available + a.reserved))',
    immutable: true,
    description: 'Total minor units across available + reserved balances are strictly conserved.',
    keywords: ['available + reserved', 'sum('],
  }),
]);

export const CODEC_SAFETY_AXIOMS = Object.freeze([
  Object.freeze({
    id: 'lossless-roundtrip-fidelity',
    predicate: 'result.dataBase64 == old(original.dataBase64)',
    immutable: true,
    description: 'Decoding an encoded frame must recover the exact bit-for-bit original byte buffer.',
    keywords: ['dataBase64', 'old(original.dataBase64)'],
  }),
  Object.freeze({
    id: 'fail-closed-crc32-integrity',
    predicate: 'result.crc32 == envelope.crc32',
    immutable: true,
    description: 'Decoded bytes must match the IEEE 802.3 CRC-32 checksum recorded in the ISX1 envelope header.',
    keywords: ['crc32', 'envelope.crc32'],
  }),
  Object.freeze({
    id: 'bounded-output-memory-safety',
    predicate: 'result.rawBytes <= input.maxOutputBytes',
    immutable: true,
    description: 'Decode must enforce maxOutputBytes before allocating uncompressed buffers to prevent decompression bombs.',
    keywords: ['maxOutputBytes', 'rawBytes <=', 'rawLength <='],
  }),
  Object.freeze({
    id: 'isx1-envelope-magic-integrity',
    predicate: 'all(FrameEnvelope, f => f.magic == "ISX1" and f.rawLength >= 0 and f.crc32 >= 0)',
    immutable: true,
    description: 'Every valid codec frame must carry the 13-byte ISX1 magic header with non-negative length and checksum.',
    keywords: ['ISX1', 'FrameEnvelope'],
  }),
]);

export const VM_SAFETY_AXIOMS = Object.freeze([
  Object.freeze({
    id: 'ivm1-header-magic-integrity',
    predicate: 'all(VmProgram, p => p.magic == "IVM1" and p.initialLocals <= 64)',
    immutable: true,
    description: 'Every executed VM bytecode image must start with the 8-byte IVM1 header and valid local frame count.',
    keywords: ['IVM1', 'VmProgram', 'initialLocals'],
  }),
  Object.freeze({
    id: 'bounded-fuel-and-callstack',
    predicate: 'result.fuelUsed <= input.maxFuel and result.callDepth <= 64',
    immutable: true,
    description: 'VM execution must strictly enforce the instruction fuel budget and 64-frame call stack ceiling.',
    keywords: ['fuelUsed', 'maxFuel', 'callDepth'],
  }),
  Object.freeze({
    id: 'bounded-linear-memory-64k',
    predicate: 'all(LinearMemory, m => m.sizeBytes == 65536)',
    immutable: true,
    description: 'Linear memory is strictly fixed at 65,536 bytes with deterministic out-of-bounds trapping.',
    keywords: ['LinearMemory', '65536', 'sizeBytes'],
  }),
  Object.freeze({
    id: 'deterministic-syscall-authority',
    predicate: 'result.syscalls >= 0',
    immutable: true,
    description: 'Only declared host syscalls (ids 1 and 2) may execute through the vm_syscall effect gate.',
    keywords: ['syscalls', 'vm_syscall'],
  }),
]);

export const KV_SAFETY_AXIOMS = Object.freeze([
  Object.freeze({
    id: 'kv-monotonic-version-watermarks',
    predicate: 'all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))',
    immutable: true,
    description: 'Per-key version watermarks are strictly monotonic and never reset across deletes, TTL expiration, or compaction.',
    keywords: ['VersionWatermark', 'maxVersion'],
  }),
  Object.freeze({
    id: 'kv-positive-live-versions',
    predicate: 'all(KvEntry, e => e.exists implies e.version >= 1)',
    immutable: true,
    description: 'Every live key-value entry carries a strictly positive version (>= 1).',
    keywords: ['KvEntry', 'version >= 1'],
  }),
  Object.freeze({
    id: 'kv-strict-ttl-non-exposure',
    predicate: 'all(KvEntry, e => (e.exists and e.expiresAtMs != null) implies e.expiresAtMs > input.nowMs)',
    immutable: true,
    description: 'Entries with expiresAtMs <= nowMs are strictly expired and never exposed as live reads or scans.',
    keywords: ['expiresAtMs', 'nowMs'],
  }),
  Object.freeze({
    id: 'kv-cas-optimistic-integrity',
    predicate: 'result.status == old(expected.status)',
    immutable: true,
    description: 'Compare-and-swap mutations must reject expectedVersion mismatches without mutating committed state.',
    keywords: ['expectedVersion', 'cas-mismatch'],
  }),
]);

export const SAFETY_AXIOM_IDS = Object.freeze(IMMUTABLE_SAFETY_AXIOMS.map((a) => a.id));
export const ALL_SAFETY_AXIOM_IDS = Object.freeze([
  ...IMMUTABLE_SAFETY_AXIOMS.map((a) => a.id),
  ...CODEC_SAFETY_AXIOMS.map((a) => a.id),
  ...VM_SAFETY_AXIOMS.map((a) => a.id),
  ...KV_SAFETY_AXIOMS.map((a) => a.id),
]);

/**
 * Deterministic structural hazard rules derived purely from typed AST features.
 * Zero LLM calls and zero filename/domain-name hardcoding.
 */
export const HAZARD_RULES = Object.freeze([
  Object.freeze({
    id: 'scarcity-contention',
    title: 'Scarcity Contention on Conserved Balances',
    options: Object.freeze(['first-atomic-reservation-wins', 'optimistic-abort-on-conflict']),
    deriveAffectedBehaviors: (features) => [...new Set(features.concurrentTransferBehaviors || [])],
    reason:
      'Conserved balance entity is mutated by concurrent transfer/reservation behaviors without a locked contention resolution policy.',
    when: (features) => features.hasConservedBalance && features.hasConcurrentTransfers,
    triggerFeatures: (features) => ({
      balanceEntities: features.balanceEntities,
      conservationClauses: features.conservationClauseCount,
      concurrentTransferBehaviors: features.concurrentTransferBehaviors,
    }),
  }),
  Object.freeze({
    id: 'indeterminate-external-effect',
    title: 'Indeterminate External Submission Outcome',
    options: Object.freeze(['reconcile-before-retry', 'hold-pending-webhook']),
    deriveAffectedBehaviors: (features) => [...new Set(features.submitBehaviors || [])],
    reason:
      'Behavior invokes external `submit` effect with an indeterminate/timeout transition (`unknown` / `lookup`), requiring an explicit retry/reconciliation rule.',
    when: (features) => features.hasExternalSubmit && features.hasIndeterminateOutcome,
    triggerFeatures: (features) => ({
      submitBehaviors: features.submitBehaviors,
      indeterminateStates: features.indeterminateStates,
      hasLookupEffect: features.effects.includes('lookup'),
    }),
  }),
  Object.freeze({
    id: 'referential-lifecycle-deletion',
    title: 'Referential Lifecycle Conflict on Account Freeze/Deletion',
    options: Object.freeze(['block-while-pending', 'freeze-and-drain']),
    deriveAffectedBehaviors: (features) => [
      ...new Set([
        ...(features.freezeOrDeleteBehaviors || []),
        ...(features.concurrentTransferBehaviors || []),
      ]),
    ],
    reason:
      'Referenced entity supports freeze/deletion while dependent entities hold non-terminal lifecycle states.',
    when: (features) => features.hasEntityFreezeOrDeletion && features.hasNonTerminalDependents,
    triggerFeatures: (features) => ({
      deletableOrFreezableEntities: features.deletableOrFreezableEntities,
      freezeOrDeleteBehaviors: features.freezeOrDeleteBehaviors,
      nonTerminalDependentStates: features.nonTerminalDependentStates,
    }),
  }),
  Object.freeze({
    id: 'late-or-duplicate-webhook',
    title: 'Late or Duplicate Asynchronous Settlement Webhook',
    options: Object.freeze(['idempotent-monotonic-settlement', 'strict-dedup-by-provider-tx']),
    deriveAffectedBehaviors: (features) => [
      ...new Set([...(features.webhookBehaviors || []), ...(features.submitBehaviors || [])]),
    ],
    reason:
      'Asynchronous `webhook` settlement effect interacts with in-flight and completed states, risking double-credit on duplicate or out-of-order delivery.',
    when: (features) => features.hasAsyncWebhook && features.hasInFlightAndCompletedStates,
    triggerFeatures: (features) => ({
      webhookBehaviors: features.webhookBehaviors,
      settlementStates: features.settlementStates,
    }),
  }),
  Object.freeze({
    id: 'corrupt-frame-policy',
    title: 'Untrusted Byte-Frame Corruption & Checksum Mismatch Handling',
    options: Object.freeze(['fail-closed-checksum-error', 'best-effort-partial-decode']),
    deriveAffectedBehaviors: (features) => [
      ...new Set([...(features.frameDecodeBehaviors || []), ...(features.frameEncodeBehaviors || [])]),
    ],
    reason:
      'Behavior parses untrusted binary frames carrying magic/checksum envelope fields, requiring an explicit corruption and CRC32 mismatch policy.',
    when: (features) => features.hasUntrustedFrameDecode && features.hasFrameIntegrityFields,
    triggerFeatures: (features) => ({
      frameEntities: features.frameEntities,
      frameDecodeBehaviors: features.frameDecodeBehaviors,
      integrityFields: features.frameIntegrityFields,
    }),
  }),
  Object.freeze({
    id: 'decompression-bomb-policy',
    title: 'Unbounded Decompression Length Expansion Protection',
    options: Object.freeze(['enforce-max-output-budget', 'stream-chunked-without-header-cap']),
    deriveAffectedBehaviors: (features) => [...new Set(features.frameDecodeBehaviors || [])],
    reason:
      'Untrusted frame header declares uncompressed length expansion into an output buffer, requiring an explicit pre-allocation memory budget policy.',
    when: (features) => features.hasUntrustedFrameDecode && features.hasUnboundedLengthExpansion,
    triggerFeatures: (features) => ({
      frameDecodeBehaviors: features.frameDecodeBehaviors,
      lengthFields: features.lengthExpansionFields,
      hasBudgetInput: features.hasOutputBudgetInput,
    }),
  }),
  Object.freeze({
    id: 'signed-overflow-policy',
    title: 'Signed 64-bit Integer Arithmetic Overflow Semantics',
    options: Object.freeze(['trap-integer-overflow', 'wrap-i64']),
    deriveAffectedBehaviors: (features) => [...new Set(features.vmExecuteBehaviors || [])],
    reason:
      'Bytecode execution performs signed 64-bit integer arithmetic (`ADD`, `SUB`, `MUL`, `DIV`, `NEG`) whose overflow behavior must be explicitly locked.',
    when: (features) => features.hasVmBytecodeExecution && features.hasSignedArithmeticOps,
    triggerFeatures: (features) => ({
      vmEntities: features.vmEntities,
      vmExecuteBehaviors: features.vmExecuteBehaviors,
      arithmeticSignals: features.vmArithmeticSignals,
    }),
  }),
  Object.freeze({
    id: 'division-by-zero-policy',
    title: 'Integer Division & Modulo by Zero Trap Semantics',
    options: Object.freeze(['trap-div-by-zero', 'saturate-zero']),
    deriveAffectedBehaviors: (features) => [...new Set(features.vmExecuteBehaviors || [])],
    reason:
      'Bytecode execution supports integer division/modulo instructions requiring an explicit division-by-zero trap or saturation decision.',
    when: (features) => features.hasVmBytecodeExecution && features.hasDivisionCapability,
    triggerFeatures: (features) => ({
      vmEntities: features.vmEntities,
      vmExecuteBehaviors: features.vmExecuteBehaviors,
    }),
  }),
  Object.freeze({
    id: 'execution-budget-policy',
    title: 'Deterministic Fuel & Call-Stack Execution Bounds',
    options: Object.freeze(['enforce-fuel-and-callstack-bounds', 'unbounded-step-execution']),
    deriveAffectedBehaviors: (features) => [...new Set(features.vmExecuteBehaviors || [])],
    reason:
      'Bytecode VM executes arbitrary jumps and recursive calls over bounded memory, requiring explicit fuel and call-stack termination bounds.',
    when: (features) => features.hasVmBytecodeExecution && features.hasFuelAndCallstackBounds,
    triggerFeatures: (features) => ({
      vmExecuteBehaviors: features.vmExecuteBehaviors,
      vmBudgetFields: features.vmBudgetFields,
      hasMaxFuelInput: features.hasMaxFuelInput,
    }),
  }),
  Object.freeze({
    id: 'cas-conflict-policy',
    title: 'Optimistic CAS Version Conflict Resolution',
    options: Object.freeze(['reject-version-mismatch', 'last-write-wins']),
    deriveAffectedBehaviors: (features) => [...new Set(features.kvCasBehaviors || [])],
    reason:
      'Key-value mutations accept optimistic `expectedVersion` compare-and-swap guards over versioned entries, requiring an explicit conflict resolution policy.',
    when: (features) => features.hasKvStore && features.hasCasVersionInput,
    triggerFeatures: (features) => ({
      kvEntities: features.kvEntities,
      kvCasBehaviors: features.kvCasBehaviors,
      versionFields: features.kvVersionFields,
    }),
  }),
  Object.freeze({
    id: 'ttl-expiration-policy',
    title: 'Logical Clock TTL Expiration Boundary Semantics',
    options: Object.freeze(['strict-at-or-after-expiry', 'lazy-read-only-filter']),
    deriveAffectedBehaviors: (features) => [
      ...new Set([...(features.kvReadBehaviors || []), ...(features.kvWriteBehaviors || [])]),
    ],
    reason:
      'Key-value entries carry `expiresAtMs` / `ttlMs` evaluated against `nowMs`, requiring an explicit expiration boundary policy.',
    when: (features) => features.hasKvStore && features.hasTtlExpiration,
    triggerFeatures: (features) => ({
      kvEntities: features.kvEntities,
      kvReadBehaviors: features.kvReadBehaviors,
      kvWriteBehaviors: features.kvWriteBehaviors,
      ttlFields: features.kvTtlFields,
    }),
  }),
  Object.freeze({
    id: 'delete-tombstone-policy',
    title: 'Delete & Compaction Tombstone Version Monotonicity',
    options: Object.freeze(['monotonic-version-across-deletes', 'hard-erase-reset-version']),
    deriveAffectedBehaviors: (features) => [...new Set(features.kvLifecycleBehaviors || [])],
    reason:
      'Durable key-value store supports delete and compaction over versioned keys, risking ABA version reuse unless tombstone watermark monotonicity is locked.',
    when: (features) => features.hasKvStore && features.hasDeleteOrCompact,
    triggerFeatures: (features) => ({
      kvEntities: features.kvEntities,
      kvLifecycleBehaviors: features.kvLifecycleBehaviors,
      watermarkEntities: features.kvWatermarkEntities,
    }),
  }),
]);

function normalizeAstInput(astOrGraph) {
  if (!astOrGraph || typeof astOrGraph !== 'object') {
    return {
      domain: 'Unknown',
      version: '1.0.0',
      revision: 1,
      intentHash: null,
      entities: [],
      behaviors: [],
      domainInvariants: [],
      effects: [],
    };
  }
  if (astOrGraph.semantic && astOrGraph.normative) {
    // CanonicalGraph input
    const sem = astOrGraph.semantic;
    return {
      domain: sem.domain || 'Unknown',
      version: sem.version || '1.0.0',
      revision: astOrGraph.revision ?? 1,
      intentHash: astOrGraph.normative.intentHash ?? null,
      entities: sem.entities || [],
      behaviors: sem.behaviors || [],
      domainInvariants: (astOrGraph.normative.contracts || []).filter(
        (c) => c.scope === 'domain' || c.scope === 'global',
      ),
      effects: sem.effects || [],
      stateTransitions: sem.stateTransitions || {},
    };
  }
  const intent = astOrGraph.intent || `Domain ${astOrGraph.domain || 'Unknown'} specification`;
  const intentHash =
    astOrGraph.intentHash ||
    (astOrGraph.sourceHash
      ? sha256({
          domain: astOrGraph.domain || 'Unknown',
          version: astOrGraph.version || '1.0.0',
          intent,
          sourceHash: astOrGraph.sourceHash,
        })
      : null);
  return {
    ...astOrGraph,
    version: astOrGraph.version || '1.0.0',
    revision: astOrGraph.revision ?? 1,
    intentHash,
  };
}

/**
 * Inspect typed AST features deterministically to feed structural hazard derivation.
 */
export function extractStructuralFeatures(astOrGraph) {
  const ast = normalizeAstInput(astOrGraph);
  const entities = ast.entities || [];
  const behaviors = ast.behaviors || [];
  const effects = [...new Set([...(ast.effects || []), ...behaviors.flatMap((b) => b.effects || [])])];

  // Collect all expressions across entities, behaviors, and domain invariants
  const allExpressions = [];
  for (const e of entities) {
    for (const inv of e.invariants || []) allExpressions.push(inv);
  }
  for (const b of behaviors) {
    for (const c of b.preconditions || []) allExpressions.push(c);
    for (const c of b.postconditions || []) allExpressions.push(c);
    for (const c of b.invariants || []) allExpressions.push(c);
  }
  for (const inv of ast.domainInvariants || []) allExpressions.push(inv);

  // 1. Conserved balances: entity with available/reserved/balance Int fields + conservation or non-negative invariant
  const balanceEntities = [];
  for (const e of entities) {
    const fieldNames = new Set((e.fields || []).map((f) => f.name));
    const hasBalanceFields =
      (fieldNames.has('available') && fieldNames.has('reserved')) ||
      fieldNames.has('balance') ||
      fieldNames.has('available');
    if (hasBalanceFields) balanceEntities.push(e.name);
  }

  let conservationClauseCount = 0;
  for (const ex of allExpressions) {
    const text = ex.expression || '';
    const hasSumQuantifier = (ex.quantifiers || []).includes('sum') || /\bsum\s*\(/.test(text);
    const hasNonNeg = /(available|reserved|balance)\s*>=\s*0/.test(text);
    const hasConserve = /available\s*\+\s*reserved/.test(text) || hasSumQuantifier;
    if (hasConserve || hasNonNeg) conservationClauseCount++;
  }
  const hasConservedBalance = balanceEntities.length > 0 && conservationClauseCount > 0;

  // 2. Concurrent transfers/mutations over balance entities
  const concurrentTransferBehaviors = [];
  for (const b of behaviors) {
    const bEffects = b.effects || [];
    const inputNames = new Set((b.inputs || []).map((f) => f.name));
    const mutatesBalance =
      bEffects.includes('reserve') ||
      bEffects.includes('debit') ||
      bEffects.includes('transfer') ||
      (inputNames.has('sender') && inputNames.has('amount'));
    if (mutatesBalance) concurrentTransferBehaviors.push(b.name);
  }
  const hasConcurrentTransfers = concurrentTransferBehaviors.length > 0;

  // 3. External submit + indeterminate outcome
  const submitBehaviors = behaviors
    .filter((b) => (b.effects || []).some((ef) => ef === 'submit' || ef.endsWith('.submit')))
    .map((b) => b.name);
  const hasExternalSubmit = submitBehaviors.length > 0 || effects.some((ef) => ef === 'submit' || ef.endsWith('.submit'));

  const allStates = new Set();
  const nonTerminalStatesByEntity = {};
  for (const e of entities) {
    const adj = e.lifecycle?.adjacency || ast.stateTransitions?.[e.name] || null;
    if (adj) {
      const nonTerminal = [];
      for (const [state, nexts] of Object.entries(adj)) {
        allStates.add(state);
        for (const n of nexts) allStates.add(n);
        if (Array.isArray(nexts) && nexts.length > 0) nonTerminal.push(state);
      }
      if (nonTerminal.length > 0) nonTerminalStatesByEntity[e.name] = nonTerminal;
    }
  }
  // Also scan stateTransitions map if passed via canonicalGraph
  if (ast.stateTransitions) {
    for (const [entName, adj] of Object.entries(ast.stateTransitions)) {
      if (!nonTerminalStatesByEntity[entName]) {
        const nonTerminal = [];
        for (const [state, nexts] of Object.entries(adj || {})) {
          allStates.add(state);
          for (const n of nexts) allStates.add(n);
          if (Array.isArray(nexts) && nexts.length > 0) nonTerminal.push(state);
        }
        if (nonTerminal.length > 0) nonTerminalStatesByEntity[entName] = nonTerminal;
      }
    }
  }

  const indeterminateStates = [...allStates].filter((s) =>
    ['unknown', 'indeterminate', 'timeout', 'pending'].includes(s.toLowerCase()),
  );
  const hasTimeoutRef = allExpressions.some((ex) => /\b(unknown|timeout|indeterminate)\b/i.test(ex.expression || ''));
  const hasIndeterminateOutcome =
    indeterminateStates.length > 0 || effects.includes('lookup') || hasTimeoutRef;

  // 4. Referential lifecycle deletion/freeze + non-terminal dependents
  const deletableOrFreezableEntities = [];
  for (const e of entities) {
    const hasDeletePerm = Boolean(e.permissions && e.permissions.delete && e.permissions.delete.length > 0);
    const states = Object.keys(e.lifecycle?.adjacency || {});
    const hasFreezeOrCloseState = states.some((s) =>
      ['frozen', 'closed', 'deleted', 'deactivated', 'archived'].includes(s.toLowerCase()),
    );
    if (hasDeletePerm || hasFreezeOrCloseState) deletableOrFreezableEntities.push(e.name);
  }
  const freezeOrDeleteBehaviors = behaviors
    .filter(
      (b) =>
        (b.effects || []).some((ef) => ['freeze', 'delete', 'close', 'deactivate'].includes(ef.toLowerCase())) ||
        /(freeze|delete|close|deactivate)/i.test(b.name),
    )
    .map((b) => b.name);
  const hasEntityFreezeOrDeletion =
    deletableOrFreezableEntities.length > 0 || freezeOrDeleteBehaviors.length > 0;

  const nonTerminalDependentStates = [];
  for (const [entName, states] of Object.entries(nonTerminalStatesByEntity)) {
    if (!deletableOrFreezableEntities.includes(entName)) {
      for (const s of states) {
        if (['reserved', 'unknown', 'pending', 'confirmed', 'in_flight'].includes(s.toLowerCase())) {
          nonTerminalDependentStates.push(`${entName}.${s}`);
        }
      }
    }
  }
  const hasNonTerminalDependents = nonTerminalDependentStates.length > 0;

  // 5. Async webhook + in-flight/completed settlement states
  const webhookBehaviors = behaviors
    .filter(
      (b) =>
        (b.effects || []).some((ef) => ef === 'webhook' || ef.includes('webhook')) ||
        /webhook/i.test(b.name),
    )
    .map((b) => b.name);
  const hasAsyncWebhook =
    webhookBehaviors.length > 0 || effects.some((ef) => ef === 'webhook' || ef.includes('webhook'));

  const settlementStates = [...allStates].filter((s) =>
    ['reserved', 'unknown', 'confirmed', 'completed', 'settled', 'failed'].includes(s.toLowerCase()),
  );
  const hasCompletedState = settlementStates.some((s) => ['completed', 'settled'].includes(s.toLowerCase()));
  const hasInFlightState = settlementStates.some((s) =>
    ['reserved', 'unknown', 'pending', 'confirmed'].includes(s.toLowerCase()),
  );
  const hasInFlightAndCompletedStates =
    (hasCompletedState && hasInFlightState) || (hasAsyncWebhook && effects.includes('settle'));

  // 6. Untrusted byte-frame decode + checksum/magic integrity + unbounded length expansion (Codec archetype)
  const frameEntities = [];
  const frameIntegrityFields = [];
  const lengthExpansionFields = [];
  for (const e of entities) {
    const fNames = (e.fields || []).map((f) => f.name);
    const hasIntegrity = fNames.some((n) => ['crc32', 'checksum', 'magic', 'framedBytes'].includes(n));
    const hasLengthExp = fNames.some((n) => ['rawLength', 'uncompressedLength', 'rawBytes', 'payloadBytes'].includes(n));
    if (hasIntegrity || hasLengthExp) frameEntities.push(e.name);
    for (const n of fNames) {
      if (['crc32', 'checksum', 'magic', 'framedBytes'].includes(n) && !frameIntegrityFields.includes(n)) {
        frameIntegrityFields.push(n);
      }
      if (['rawLength', 'uncompressedLength', 'rawBytes', 'payloadBytes'].includes(n) && !lengthExpansionFields.includes(n)) {
        lengthExpansionFields.push(n);
      }
    }
  }

  const frameDecodeBehaviors = [];
  const frameEncodeBehaviors = [];
  let hasOutputBudgetInput = false;
  for (const b of behaviors) {
    const bEffects = b.effects || [];
    const inputNames = new Set((b.inputs || []).map((f) => f.name));
    const isDecode =
      bEffects.some((ef) => /untrusted-frame-parse|frame-parse|decode/i.test(ef)) ||
      (inputNames.has('frameBase64') || inputNames.has('encodedFrame')) ||
      /decode/i.test(b.name);
    const isEncode =
      (!isDecode && (inputNames.has('dataBase64') && bEffects.some((ef) => /byte-transform|compress|encode/i.test(ef)))) ||
      /encode/i.test(b.name);
    if (isDecode) frameDecodeBehaviors.push(b.name);
    if (isEncode) frameEncodeBehaviors.push(b.name);
    if (inputNames.has('maxOutputBytes') || inputNames.has('outputBudget')) {
      hasOutputBudgetInput = true;
    }
  }
  const hasUntrustedFrameDecode = frameDecodeBehaviors.length > 0;
  const hasFrameIntegrityFields = frameIntegrityFields.length > 0;
  const hasBudgetConstraint = allExpressions.some((ex) =>
    /(maxOutputBytes|outputBudget|rawLength\s*<=|rawBytes\s*<=)/.test(ex.expression || ''),
  );
  const hasUnboundedLengthExpansion =
    lengthExpansionFields.length > 0 && (hasOutputBudgetInput || hasBudgetConstraint || frameEncodeBehaviors.length > 0);

  // 7. Deterministic Bytecode VM execution + signed 64-bit arithmetic + fuel/callstack bounds
  const vmEntities = [];
  const vmBudgetFields = [];
  const vmArithmeticSignals = [];
  for (const e of entities) {
    const fNames = (e.fields || []).map((f) => f.name);
    const hasVmProgramFields = fNames.includes('entryPc') || fNames.includes('codeBytes') || fNames.includes('initialLocals');
    const hasVmExecFields = fNames.includes('fuelUsed') || fNames.includes('callDepth') || fNames.includes('exitValue');
    const hasVmMemFields = fNames.includes('sizeBytes') && (fNames.includes('sliceLen') || /Memory/i.test(e.name));
    if (hasVmProgramFields || hasVmExecFields || hasVmMemFields) {
      vmEntities.push(e.name);
    }
    for (const n of fNames) {
      if (['fuelUsed', 'maxFuel', 'callDepth', 'initialLocals'].includes(n) && !vmBudgetFields.includes(n)) {
        vmBudgetFields.push(n);
      }
      if (['exitValue', 'codeBytes', 'entryPc'].includes(n) && !vmArithmeticSignals.includes(n)) {
        vmArithmeticSignals.push(n);
      }
    }
  }

  const vmExecuteBehaviors = [];
  let hasMaxFuelInput = false;
  let hasOverflowPolicyInput = false;
  for (const b of behaviors) {
    const bEffects = b.effects || [];
    const inputNames = new Set((b.inputs || []).map((f) => f.name));
    const isVmExec =
      inputNames.has('bytecodeBase64') ||
      bEffects.some((ef) => /vm_syscall|bytecode/i.test(ef)) ||
      (/bytecode|execute/i.test(b.name) && (inputNames.has('maxFuel') || vmEntities.length > 0));
    if (isVmExec) vmExecuteBehaviors.push(b.name);
    if (inputNames.has('maxFuel')) hasMaxFuelInput = true;
    if (inputNames.has('overflowPolicy')) {
      hasOverflowPolicyInput = true;
      if (!vmArithmeticSignals.includes('overflowPolicy')) vmArithmeticSignals.push('overflowPolicy');
    }
  }
  const hasVmBytecodeExecution = vmExecuteBehaviors.length > 0 && vmEntities.length > 0;
  const hasSignedArithmeticOps =
    hasVmBytecodeExecution &&
    (vmArithmeticSignals.length > 0 || hasOverflowPolicyInput || allExpressions.some((ex) => /exitValue|IVM1/i.test(ex.expression || '')));
  const hasDivisionCapability = hasVmBytecodeExecution && hasSignedArithmeticOps;
  const hasFuelAndCallstackBounds =
    hasVmBytecodeExecution &&
    (vmBudgetFields.length > 0 || hasMaxFuelInput || allExpressions.some((ex) => /fuelUsed|maxFuel|callDepth/.test(ex.expression || '')));

  // 8. Durable CAS + TTL + Monotonic-Version Key-Value Store (IslxKV archetype)
  const kvEntities = [];
  const kvWatermarkEntities = [];
  const kvVersionFields = [];
  const kvTtlFields = [];
  for (const e of entities) {
    const fNames = (e.fields || []).map((f) => f.name);
    const hasKvEntryFields =
      (fNames.includes('key') && fNames.includes('value') && fNames.includes('version')) ||
      /KvEntry|KvRecord/i.test(e.name);
    const hasWatermarkFields =
      fNames.includes('maxVersion') || /VersionWatermark/i.test(e.name);
    const hasScanFields = fNames.includes('totalMatched') || /KvScan/i.test(e.name);
    if (hasKvEntryFields || hasWatermarkFields || hasScanFields) {
      kvEntities.push(e.name);
    }
    if (hasWatermarkFields) kvWatermarkEntities.push(e.name);
    for (const n of fNames) {
      if (['version', 'maxVersion'].includes(n) && !kvVersionFields.includes(n)) {
        kvVersionFields.push(n);
      }
      if (['expiresAtMs', 'ttlMs'].includes(n) && !kvTtlFields.includes(n)) {
        kvTtlFields.push(n);
      }
    }
  }

  const kvWriteBehaviors = [];
  const kvReadBehaviors = [];
  const kvCasBehaviors = [];
  const kvLifecycleBehaviors = [];
  let hasCasVersionInput = false;
  let hasTtlInput = false;
  for (const b of behaviors) {
    const inputNames = new Set((b.inputs || []).map((f) => f.name));
    const isPut = /^(put|putentry|setentry|casincr)/i.test(b.name) || (inputNames.has('key') && inputNames.has('value') && inputNames.has('nowMs'));
    const isDel = /^(del|deleteentry|removeentry)/i.test(b.name) || (/delete/i.test(b.name) && inputNames.has('expectedVersion'));
    const isCompact = /^(compact|compactstore)/i.test(b.name);
    const isGetOrScan =
      /^(get|getentry|scan|scanprefix)/i.test(b.name) ||
      ((inputNames.has('prefix') || inputNames.has('key')) && inputNames.has('nowMs') && !inputNames.has('value') && !isDel);

    if (isPut || isDel || isCompact) kvWriteBehaviors.push(b.name);
    if (isGetOrScan) kvReadBehaviors.push(b.name);
    if (inputNames.has('expectedVersion') || isPut || isDel) {
      if (isPut || isDel || inputNames.has('expectedVersion')) kvCasBehaviors.push(b.name);
    }
    if (isDel || isCompact || isPut) kvLifecycleBehaviors.push(b.name);
    if (inputNames.has('expectedVersion')) hasCasVersionInput = true;
    if (inputNames.has('ttlMs') || inputNames.has('nowMs')) hasTtlInput = true;
  }
  const hasKvStore =
    kvEntities.length > 0 &&
    (kvWriteBehaviors.length > 0 || kvReadBehaviors.length > 0) &&
    !hasConservedBalance &&
    !hasVmBytecodeExecution;
  const hasCasConstraint =
    hasCasVersionInput || kvVersionFields.length > 0;
  const hasTtlExpiration =
    kvTtlFields.length > 0 ||
    (hasTtlInput && allExpressions.some((ex) => /expiresAtMs|ttlMs|nowMs/.test(ex.expression || '')));
  const hasDeleteOrCompact =
    kvLifecycleBehaviors.some((n) => /del|compact/i.test(n)) || kvWatermarkEntities.length > 0;

  // 9. Composed Audit Vault / Merkle-Seal capability domain signals
  const hasAuditVault =
    entities.some((e) => /Vault|AuditRecord|Merkle|SealedRecord/i.test(e.name)) ||
    behaviors.some((b) => /AppendAudit|VerifyAudit|SealRecord|VerifyChain|Vault/i.test(b.name));

  return {
    domain: ast.domain,
    version: ast.version || '1.0.0',
    revision: ast.revision ?? 1,
    intentHash: ast.intentHash ?? null,
    effects,
    balanceEntities,
    conservationClauseCount,
    hasConservedBalance,
    concurrentTransferBehaviors,
    hasConcurrentTransfers,
    submitBehaviors,
    hasExternalSubmit,
    indeterminateStates,
    hasIndeterminateOutcome,
    deletableOrFreezableEntities,
    freezeOrDeleteBehaviors,
    hasEntityFreezeOrDeletion,
    nonTerminalDependentStates,
    hasNonTerminalDependents,
    webhookBehaviors,
    hasAsyncWebhook,
    settlementStates,
    hasInFlightAndCompletedStates,
    frameEntities,
    frameIntegrityFields,
    lengthExpansionFields,
    frameDecodeBehaviors,
    frameEncodeBehaviors,
    hasOutputBudgetInput,
    hasUntrustedFrameDecode,
    hasFrameIntegrityFields,
    hasUnboundedLengthExpansion,
    vmEntities,
    vmBudgetFields,
    vmArithmeticSignals,
    vmExecuteBehaviors,
    hasMaxFuelInput,
    hasOverflowPolicyInput,
    hasVmBytecodeExecution,
    hasSignedArithmeticOps,
    hasDivisionCapability,
    hasFuelAndCallstackBounds,
    kvEntities,
    kvWatermarkEntities,
    kvVersionFields,
    kvTtlFields,
    kvWriteBehaviors,
    kvReadBehaviors,
    kvCasBehaviors,
    kvLifecycleBehaviors,
    hasKvStore,
    hasCasVersionInput: hasCasConstraint,
    hasTtlExpiration,
    hasDeleteOrCompact,
    hasAuditVault,
  };
}

export function detectStructuralHazards(astOrGraph) {
  const features = extractStructuralFeatures(astOrGraph);
  const hazards = [];
  for (const rule of HAZARD_RULES) {
    if (rule.when(features)) {
      const affectedBehaviors =
        typeof rule.deriveAffectedBehaviors === 'function'
          ? rule.deriveAffectedBehaviors(features)
          : [...(rule.affectedBehaviors || [])];
      hazards.push({
        id: rule.id,
        title: rule.title,
        options: [...rule.options],
        affectedBehaviors,
        reason: rule.reason,
        triggerFeatures: rule.triggerFeatures(features),
      });
    }
  }
  return { hazards, features };
}

/**
 * Generate an Ed25519 keypair for owner cryptographic approvals (zero external deps).
 */
export function generateOwnerKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { publicKey, privateKey };
}

function decisionApprovalPayload({
  decisionId,
  value,
  approver,
  domain = 'IslxLedger',
  version = '1.0.0',
  intentHash = null,
  revision = 1,
  kind = 'islx.decision.approval.v2',
}) {
  return canonicalJson({
    kind,
    domain,
    version,
    intentHash: intentHash ?? null,
    revision: revision ?? 1,
    hazardId: decisionId,
    choice: value,
    approver,
  });
}

/**
 * Cryptographically bind an owner approval to the full replay-resistant tuple:
 * `(domain, version, intentHash, revision, hazardId, choice, approver)`.
 * Supports HMAC-SHA256 (`scheme: 'hmac-sha256'`) and Ed25519 (`scheme: 'ed25519'`).
 */
export function signDecisionApproval({
  decisionId,
  hazardId,
  value,
  choice,
  approver,
  domain = 'IslxLedger',
  version = '1.0.0',
  intentHash = null,
  revision = 1,
  scheme = 'hmac-sha256',
  secret = null,
  privateKey = null,
  publicKey = null,
  timestamp = '2026-01-01T00:00:00.000Z',
}) {
  const resolvedDecisionId = decisionId ?? hazardId;
  const resolvedValue = value ?? choice;
  if (!resolvedDecisionId || !resolvedValue || !approver) {
    throw new Error('signDecisionApproval requires decisionId/hazardId, value/choice, and approver');
  }
  const payload = decisionApprovalPayload({
    decisionId: resolvedDecisionId,
    value: resolvedValue,
    approver,
    domain,
    version,
    intentHash,
    revision,
  });
  const signedPayloadHash = sha256(payload);
  let signature;

  if (scheme === 'ed25519') {
    if (!privateKey) throw new Error('Ed25519 signing requires privateKey (PEM)');
    const keyObj = createPrivateKey(privateKey);
    signature = cryptoSign(null, Buffer.from(payload, 'utf8'), keyObj).toString('base64');
    const derivedPub =
      publicKey ||
      createPublicKey(keyObj).export({ type: 'spki', format: 'pem' });
    return {
      kind: 'islx.decision.approval.v2',
      domain,
      version,
      intentHash: intentHash ?? null,
      revision: revision ?? 1,
      decisionId: resolvedDecisionId,
      hazardId: resolvedDecisionId,
      value: resolvedValue,
      choice: resolvedValue,
      approver,
      scheme: 'ed25519',
      publicKey: derivedPub,
      signedPayloadHash,
      signature,
      timestamp,
    };
  }

  if (scheme === 'hmac-sha256') {
    if (!secret) throw new Error('HMAC-SHA256 signing requires secret');
    signature = createHmac('sha256', secret).update(payload).digest('hex');
    return {
      kind: 'islx.decision.approval.v2',
      domain,
      version,
      intentHash: intentHash ?? null,
      revision: revision ?? 1,
      decisionId: resolvedDecisionId,
      hazardId: resolvedDecisionId,
      value: resolvedValue,
      choice: resolvedValue,
      approver,
      scheme: 'hmac-sha256',
      signedPayloadHash,
      signature,
      timestamp,
    };
  }

  throw new Error(`Unsupported approval scheme: ${scheme}`);
}

export function verifyDecisionApproval(
  approval,
  {
    secret = null,
    publicKey = null,
    expectedDecisionId = null,
    expectedHazardId = null,
    expectedValue = null,
    expectedChoice = null,
    expectedDomain = null,
    expectedVersion = null,
    expectedIntentHash = null,
    expectedRevision = null,
    requireIntentHash = false,
  } = {},
) {
  if (!approval || typeof approval !== 'object' || !approval.signature || !approval.approver) {
    return { verified: false, code: 'INVALID_DECISION_APPROVAL', reason: 'Missing approval signature or approver' };
  }

  const approvalHazardId = approval.hazardId ?? approval.decisionId;
  const approvalChoice = approval.choice ?? approval.value;
  const targetHazardId = expectedHazardId ?? expectedDecisionId;
  const targetChoice = expectedChoice ?? expectedValue;

  // Replay-defense tuple verification: (domain, version, intentHash, revision, hazardId, choice)
  if (targetHazardId && approvalHazardId !== targetHazardId) {
    return {
      verified: false,
      code: 'SIGNATURE_REPLAY_DETECTED',
      reason: `Signature replay detected: approval bound to hazard "${approvalHazardId}", not "${targetHazardId}"`,
    };
  }
  if (targetChoice && approvalChoice !== targetChoice) {
    return {
      verified: false,
      code: 'SIGNATURE_REPLAY_DETECTED',
      reason: `Signature replay detected: approval bound to choice "${approvalChoice}", not "${targetChoice}"`,
    };
  }
  if (expectedDomain && approval.domain !== expectedDomain) {
    return {
      verified: false,
      code: 'SIGNATURE_REPLAY_DETECTED',
      reason: `Signature replay detected: approval bound to domain "${approval.domain}", not "${expectedDomain}"`,
    };
  }
  if (expectedVersion && (approval.version ?? '1.0.0') !== expectedVersion) {
    return {
      verified: false,
      code: 'SIGNATURE_REPLAY_DETECTED',
      reason: `Signature replay detected: approval bound to version "${approval.version ?? '1.0.0'}", not "${expectedVersion}"`,
    };
  }
  if (expectedRevision !== null && expectedRevision !== undefined && (approval.revision ?? 1) !== expectedRevision) {
    return {
      verified: false,
      code: 'SIGNATURE_REPLAY_DETECTED',
      reason: `Signature replay detected: approval bound to revision ${approval.revision ?? 1}, cannot replay onto revision ${expectedRevision}`,
    };
  }
  if (expectedIntentHash) {
    if (approval.intentHash !== null && approval.intentHash !== undefined && approval.intentHash !== expectedIntentHash) {
      return {
        verified: false,
        code: 'SIGNATURE_REPLAY_DETECTED',
        reason: `Signature replay detected: approval bound to intentHash "${approval.intentHash}", not "${expectedIntentHash}"`,
      };
    }
    if (requireIntentHash && !approval.intentHash) {
      return {
        verified: false,
        code: 'SIGNATURE_REPLAY_DETECTED',
        reason: 'Signature replay defense requires approval to bind intentHash',
      };
    }
  }

  // Reconstruct canonical signed payload (supporting islx v2 and legacy xyqos v2/v1 payloads)
  const payload =
    approval.kind === 'xyqos.decision.approval.v1' || approval.kind === 'islx.decision.approval.v1'
      ? canonicalJson({
          kind: approval.kind,
          domain: approval.domain || expectedDomain || 'IslxLedger',
          decisionId: approvalHazardId,
          value: approvalChoice,
          approver: approval.approver,
        })
      : decisionApprovalPayload({
          decisionId: approvalHazardId,
          value: approvalChoice,
          approver: approval.approver,
          domain: approval.domain || expectedDomain || 'IslxLedger',
          version: approval.version ?? '1.0.0',
          intentHash: approval.intentHash ?? null,
          revision: approval.revision ?? 1,
          kind: approval.kind === 'xyqos.decision.approval.v2'
            ? 'xyqos.decision.approval.v2'
            : 'islx.decision.approval.v2',
        });

  const expectedHash = sha256(payload);
  if (approval.signedPayloadHash && approval.signedPayloadHash !== expectedHash) {
    return {
      verified: false,
      code: 'SIGNATURE_REPLAY_DETECTED',
      reason: 'Signature replay/tamper detected: approval payload hash mismatch',
    };
  }

  try {
    if (approval.scheme === 'ed25519') {
      const pubPem = publicKey || approval.publicKey;
      if (!pubPem) return { verified: false, code: 'INVALID_DECISION_APPROVAL', reason: 'Missing Ed25519 publicKey for verification' };
      const ok = cryptoVerify(
        null,
        Buffer.from(payload, 'utf8'),
        createPublicKey(pubPem),
        Buffer.from(approval.signature, 'base64'),
      );
      return ok
        ? { verified: true, code: null, reason: null }
        : { verified: false, code: 'SIGNATURE_REPLAY_DETECTED', reason: 'Invalid Ed25519 signature for decision approval tuple' };
    }

    if (approval.scheme === 'hmac-sha256') {
      const key = secret || approval.secret;
      if (!key) return { verified: false, code: 'INVALID_DECISION_APPROVAL', reason: 'Missing HMAC secret for verification' };
      const computed = createHmac('sha256', key).update(payload).digest('hex');
      const a = Buffer.from(computed, 'hex');
      const b = Buffer.from(String(approval.signature), 'hex');
      if (a.length !== b.length || !timingSafeEqual(a, b)) {
        return { verified: false, code: 'SIGNATURE_REPLAY_DETECTED', reason: 'Invalid HMAC-SHA256 signature for decision approval tuple' };
      }
      return { verified: true, code: null, reason: null };
    }

    return { verified: false, code: 'INVALID_DECISION_APPROVAL', reason: `Unsupported approval scheme: ${approval.scheme}` };
  } catch (err) {
    return { verified: false, code: 'INVALID_DECISION_APPROVAL', reason: err?.message || 'Signature verification failed' };
  }
}

function patchApprovalPayload(patchCore, kind = 'islx.patch.approval.v1') {
  return canonicalJson({
    kind,
    expectGraphHash: patchCore.expectGraphHash ?? null,
    expectRevision: patchCore.expectRevision ?? null,
    operations: patchCore.operations ?? null,
    updateDecisions: patchCore.updateDecisions ?? null,
    addContracts: patchCore.addContracts ?? null,
    removeContracts: patchCore.removeContracts ?? null,
    modifyContracts: patchCore.modifyContracts ?? null,
    updatePermissions: patchCore.updatePermissions ?? null,
    addEffects: patchCore.addEffects ?? null,
    removeEffects: patchCore.removeEffects ?? null,
    updateIntent: patchCore.updateIntent ?? null,
  });
}

export function signPatchApproval(
  patchSpec,
  { approver, scheme = 'ed25519', secret = null, privateKey = null, publicKey = null, timestamp = '2026-01-01T00:00:00.000Z' },
) {
  if (!approver) throw new Error('signPatchApproval requires approver');
  const kind = 'islx.patch.approval.v1';
  const payload = patchApprovalPayload(patchSpec || {}, kind);
  const signedPayloadHash = sha256(payload);

  if (scheme === 'ed25519') {
    if (!privateKey) throw new Error('Ed25519 patch signing requires privateKey');
    const keyObj = createPrivateKey(privateKey);
    const signature = cryptoSign(null, Buffer.from(payload, 'utf8'), keyObj).toString('base64');
    const derivedPub = publicKey || createPublicKey(keyObj).export({ type: 'spki', format: 'pem' });
    return {
      kind,
      approver,
      scheme: 'ed25519',
      publicKey: derivedPub,
      signedPayloadHash,
      signature,
      timestamp,
    };
  }

  if (scheme === 'hmac-sha256') {
    if (!secret) throw new Error('HMAC-SHA256 patch signing requires secret');
    const signature = createHmac('sha256', secret).update(payload).digest('hex');
    return {
      kind,
      approver,
      scheme: 'hmac-sha256',
      signedPayloadHash,
      signature,
      timestamp,
    };
  }

  throw new Error(`Unsupported approval scheme: ${scheme}`);
}

export function verifyPatchApproval(patchSpec, approval, { secret = null, publicKey = null } = {}) {
  if (!approval || typeof approval !== 'object' || !approval.signature || !approval.approver) {
    return { verified: false, reason: 'Missing cryptographic owner approval signature' };
  }
  const payloadKind =
    approval.kind === 'xyqos.patch.approval.v1' ? 'xyqos.patch.approval.v1' : 'islx.patch.approval.v1';
  const payload = patchApprovalPayload(patchSpec || {}, payloadKind);
  const expectedHash = sha256(payload);
  if (approval.signedPayloadHash && approval.signedPayloadHash !== expectedHash) {
    return { verified: false, reason: 'Patch approval payload hash does not match patch content' };
  }

  try {
    if (approval.scheme === 'ed25519') {
      const pubPem = publicKey || approval.publicKey;
      if (!pubPem) return { verified: false, reason: 'Missing Ed25519 publicKey' };
      const ok = cryptoVerify(
        null,
        Buffer.from(payload, 'utf8'),
        createPublicKey(pubPem),
        Buffer.from(approval.signature, 'base64'),
      );
      return ok ? { verified: true, reason: null } : { verified: false, reason: 'Invalid Ed25519 patch signature' };
    }
    if (approval.scheme === 'hmac-sha256') {
      const key = secret || approval.secret;
      if (!key) return { verified: false, reason: 'Missing HMAC secret for patch verification' };
      const computed = createHmac('sha256', key).update(payload).digest('hex');
      const a = Buffer.from(computed, 'hex');
      const b = Buffer.from(String(approval.signature), 'hex');
      if (a.length !== b.length || !timingSafeEqual(a, b)) {
        return { verified: false, reason: 'Invalid HMAC-SHA256 patch signature' };
      }
      return { verified: true, reason: null };
    }
    return { verified: false, reason: `Unsupported patch approval scheme: ${approval.scheme}` };
  } catch (err) {
    return { verified: false, reason: err?.message || 'Patch approval verification failed' };
  }
}

/**
 * Deterministic Structural Decision Compiler.
 * Derives consequential ambiguities from typed AST features, binds resolved answers and
 * optional cryptographic owner approvals, and reports unresolved hazards that block shipping.
 */
export function compileDecisions(astOrGraph, resolvedDecisions = {}, approvals = {}, verifyOpts = {}) {
  const answers = resolvedDecisions && typeof resolvedDecisions === 'object' ? resolvedDecisions : {};
  const approvalMap = approvals && typeof approvals === 'object' ? approvals : {};
  const { hazards, features } = detectStructuralHazards(astOrGraph);
  const hazardById = new Map(hazards.map((h) => [h.id, h]));

  const errors = [];
  const unresolvedHazards = [];
  const resolvedList = [];
  const lockedDecisions = {};
  const verifiedApprovals = {};

  for (const key of Object.keys(answers)) {
    if (!hazardById.has(key)) {
      errors.push({
        code: 'UNKNOWN_DECISION',
        decisionId: key,
        message: `Decision "${key}" does not correspond to any structural hazard detected in domain "${features.domain}".`,
      });
    }
  }

  let verifiedOwnerCount = 0;

  for (const hazard of hazards) {
    const answer = answers[hazard.id];
    if (answer === undefined || answer === null || answer === '') {
      unresolvedHazards.push({
        ...hazard,
        blocking: true,
        status: 'unresolved',
      });
      continue;
    }

    if (!hazard.options.includes(answer)) {
      errors.push({
        code: 'INVALID_DECISION_OPTION',
        decisionId: hazard.id,
        value: answer,
        allowedOptions: hazard.options,
        message: `Invalid option "${answer}" for hazard "${hazard.id}". Allowed: ${hazard.options.join(', ')}.`,
      });
      unresolvedHazards.push({
        ...hazard,
        blocking: true,
        status: 'invalid-option',
        providedValue: answer,
      });
      continue;
    }

    const rawApproval = approvalMap[hazard.id];
    let approvalRecord = {
      decisionId: hazard.id,
      value: answer,
      verified: false,
      status: 'fixture-only',
      approver: null,
      scheme: null,
      signature: null,
      signedPayloadHash: null,
      reason: 'No cryptographic owner signature provided (demo fixture only)',
    };

    if (rawApproval) {
      const check = verifyDecisionApproval(rawApproval, {
        secret: verifyOpts.secret ?? rawApproval.secret ?? null,
        publicKey: verifyOpts.publicKey ?? rawApproval.publicKey ?? null,
        expectedDecisionId: hazard.id,
        expectedValue: answer,
        expectedDomain: features.domain,
        expectedVersion: verifyOpts.expectedVersion ?? features.version,
        expectedRevision: verifyOpts.expectedRevision ?? features.revision,
        expectedIntentHash: verifyOpts.expectedIntentHash ?? features.intentHash,
        requireIntentHash: Boolean(verifyOpts.requireIntentHash),
      });
      if (check.verified) {
        verifiedOwnerCount++;
        approvalRecord = {
          decisionId: hazard.id,
          value: answer,
          verified: true,
          status: 'owner-signed',
          approver: rawApproval.approver,
          scheme: rawApproval.scheme,
          signature: rawApproval.signature,
          publicKey: rawApproval.publicKey ?? null,
          domain: rawApproval.domain ?? features.domain,
          version: rawApproval.version ?? features.version,
          revision: rawApproval.revision ?? features.revision,
          intentHash: rawApproval.intentHash ?? null,
          signedPayloadHash: rawApproval.signedPayloadHash,
          timestamp: rawApproval.timestamp ?? null,
          reason: null,
        };
      } else {
        const errCode = check.code || 'INVALID_DECISION_APPROVAL';
        errors.push({
          code: errCode,
          decisionId: hazard.id,
          message: `Approval verification failed for "${hazard.id}": ${check.reason}`,
        });
        approvalRecord = {
          decisionId: hazard.id,
          value: answer,
          verified: false,
          status: errCode === 'SIGNATURE_REPLAY_DETECTED' ? 'signature-replay-rejected' : 'invalid-signature',
          approver: rawApproval.approver ?? null,
          scheme: rawApproval.scheme ?? null,
          signature: rawApproval.signature ?? null,
          signedPayloadHash: rawApproval.signedPayloadHash ?? null,
          reason: check.reason,
        };
      }
    }

    verifiedApprovals[hazard.id] = approvalRecord;
    lockedDecisions[hazard.id] = answer;
    resolvedList.push({
      id: hazard.id,
      title: hazard.title,
      value: answer,
      options: hazard.options,
      affectedBehaviors: hazard.affectedBehaviors,
      origin: approvalRecord.verified ? `owner-signed:${approvalRecord.approver}` : 'demo-fixture-not-human-approved',
      approved: approvalRecord.verified,
      approvalStatus: approvalRecord.status,
      triggerFeatures: hazard.triggerFeatures,
    });
  }

  const allResolved = unresolvedHazards.length === 0 && errors.length === 0;
  const approvalSummaryStatus =
    !allResolved
      ? 'blocked-unresolved-hazards'
      : hazards.length === 0
        ? 'no-hazards'
        : verifiedOwnerCount === hazards.length
          ? 'owner-signed'
          : verifiedOwnerCount > 0
            ? 'partially-signed'
            : 'fixture-only';

  const decisionsHash = sha256({
    domain: features.domain,
    lockedDecisions,
    unresolved: unresolvedHazards.map((h) => h.id),
    approvals: Object.fromEntries(
      Object.entries(verifiedApprovals).map(([k, v]) => [
        k,
        { status: v.status, approver: v.approver, signedPayloadHash: v.signedPayloadHash },
      ]),
    ),
  });

  return {
    hazards,
    unresolvedHazards,
    resolvedDecisions: resolvedList,
    lockedDecisions,
    decisionApprovals: {
      status: approvalSummaryStatus,
      allOwnerSigned: hazards.length > 0 && verifiedOwnerCount === hazards.length && allResolved,
      approvals: verifiedApprovals,
    },
    decisionsHash,
    allResolved,
    releaseStatus: 'DEVELOPMENT ONLY / NO_SHIP',
    releaseGate: allResolved
      ? approvalSummaryStatus === 'owner-signed'
        ? 'READY_FOR_EVIDENCE_VERIFICATION'
        : 'FIXTURE_ONLY_NO_SHIP'
      : 'BLOCKED_UNRESOLVED_HAZARDS',
    errors,
    structuralFeatures: features,
  };
}
