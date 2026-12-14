import { mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { computeBehavioralDiff } from './diff.mjs';
import { renderLensMarkdown } from './lens.mjs';
import { computeLineageNodeHash, sha256Hex } from './lineage.mjs';

function createRng(seed) {
  let state = (Number(seed) || 1) >>> 0;
  if (state === 0) state = 0x9e3779b9;
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return (state >>> 0) / 0x100000000;
  };
}

function shuffleDeterministic(items, rng) {
  const arr = [...items];
  for (let i = arr.length - 1; i > 0; i -= 1) {
    const j = Math.floor(rng() * (i + 1));
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

// ============================================================================
// 1. Canonical ISLX Graphs & Behavioral Diff Specs (8 Large-Scale Cases)
// ============================================================================

function makeBaseGraph({
  domain,
  intent,
  decisions,
  safetyAxioms,
  contracts,
  entities,
  effects,
  stateTransitions,
}) {
  const step1 = {
    step: 1,
    kind: 'intent',
    summary: `Locked ${domain} intent`,
    parentHash: null,
  };
  step1.nodeHash = computeLineageNodeHash(step1);

  const step2 = {
    step: 2,
    kind: 'decisions',
    summary: `Owner-signed ${Object.keys(decisions).length} normative decisions`,
    parentHash: step1.nodeHash,
  };
  step2.nodeHash = computeLineageNodeHash(step2);

  const approvals = {};
  for (const [k, v] of Object.entries(decisions)) {
    approvals[k] = {
      decisionId: k,
      value: v,
      verified: true,
      status: 'owner-signed',
      approver: 'owner-alice',
    };
  }

  const graph = {
    schemaVersion: 'islx.graph.v1',
    revision: 1,
    normative: {
      intent,
      intentHash: sha256Hex({ domain, intent }),
      decisions: {
        resolved: Object.entries(decisions).map(([id, value]) => ({
          id,
          value,
          origin: 'owner-signed:owner-alice',
          approved: true,
        })),
        unresolved: [],
        locked: { ...decisions },
        allResolved: true,
      },
      decisionApprovals: {
        status: 'owner-signed',
        allOwnerSigned: true,
        approvals,
      },
      safetyAxioms: safetyAxioms.map((id) => ({ id, predicate: id, immutable: true })),
      contracts,
      contractsHash: sha256Hex(contracts),
    },
    semantic: {
      domain,
      version: '1.0.0',
      entities,
      effects,
      stateTransitions,
    },
    lineage: [step1, step2],
  };
  graph.graphHash = sha256Hex({ normative: graph.normative, semantic: graph.semantic });
  return graph;
}

function makeLedgerBase() {
  return makeBaseGraph({
    domain: 'IslxLedger',
    intent: 'Move integer minor units safely across conserved accounts with idempotent settlement.',
    decisions: {
      'scarcity-contention': 'first-atomic-reservation-wins',
      'indeterminate-external-effect': 'reconcile-before-retry',
      'late-or-duplicate-webhook': 'idempotent-monotonic-settlement',
    },
    safetyAxioms: [
      'owner-authority',
      'reviewed-recipient-binding',
      'nonnegative-balances',
      'conserve-available-plus-reserved',
    ],
    contracts: [
      {
        id: 'behavior.SubmitTransfer.pre.1',
        kind: 'precondition',
        expression: 'input.actor == input.sender',
        safetyAxiomId: 'owner-authority',
      },
      {
        id: 'behavior.SubmitTransfer.pre.2',
        kind: 'precondition',
        expression: 'input.requestedRecipient == input.reviewedRecipient',
        safetyAxiomId: 'reviewed-recipient-binding',
      },
      {
        id: 'behavior.SubmitTransfer.post.1',
        kind: 'postcondition',
        expression: 'unknown -> lookup(key) before retry submit(key) for all amounts',
        safetyAxiomId: 'conserve-available-plus-reserved',
      },
      {
        id: 'behavior.HandleSettlementWebhook.post.1',
        kind: 'postcondition',
        expression: 'old(tx.status) == completed implies no balance mutation',
        safetyAxiomId: null,
      },
    ],
    entities: [
      {
        name: 'Account',
        fields: ['id', 'available', 'reserved'],
        permissions: { debit: ['owner'], read: ['owner'] },
      },
      { name: 'Transfer', fields: ['key', 'status', 'sender', 'recipient', 'amount'] },
    ],
    effects: ['reserve', 'submit', 'lookup', 'settle', 'webhook'],
    stateTransitions: {
      reserved: ['unknown', 'confirmed', 'failed'],
      unknown: ['reserved', 'confirmed', 'failed'],
      confirmed: ['completed'],
    },
  });
}

function makeCodecBase() {
  return makeBaseGraph({
    domain: 'IslxCodec',
    intent: 'Lossless ISX1 byte-stream compression codec with CRC-32 verification and bomb cap.',
    decisions: {
      'corrupt-frame-policy': 'fail-closed-checksum-error',
      'decompression-bomb-policy': 'enforce-max-output-budget',
    },
    safetyAxioms: [
      'lossless-roundtrip',
      'bounded-output-allocation',
      'fail-closed-frame-integrity',
    ],
    contracts: [
      {
        id: 'behavior.DecodeFrame.pre.1',
        kind: 'precondition',
        expression: 'header.rawLength <= input.maxOutputBytes before allocation',
        safetyAxiomId: 'bounded-output-allocation',
      },
      {
        id: 'behavior.DecodeFrame.post.1',
        kind: 'postcondition',
        expression: 'crc32(output) == header.crc32 and trailingBytes == 0',
        safetyAxiomId: 'fail-closed-frame-integrity',
      },
      {
        id: 'domain.IslxCodec.invariant.1',
        kind: 'domain-invariant',
        expression: 'structured corpus framedBytes / rawBytes <= 0.65',
        safetyAxiomId: null,
      },
    ],
    entities: [
      {
        name: 'FrameEnvelope',
        fields: ['magic', 'algId', 'rawLength', 'crc32'],
        permissions: { decode: ['caller'] },
      },
    ],
    effects: [],
    stateTransitions: { raw: ['encoded'], encoded: ['decoded', 'rejected'] },
  });
}

function makeVmBase() {
  return makeBaseGraph({
    domain: 'IslxVM',
    intent: 'Deterministic bounded IVM1 64-bit stack virtual machine with explicit syscall gating.',
    decisions: {
      'signed-overflow-policy': 'trap-integer-overflow',
      'division-by-zero-policy': 'trap-div-by-zero',
      'execution-budget-policy': 'enforce-fuel-and-callstack-bounds',
    },
    safetyAxioms: [
      'bounded-fuel-termination',
      'memory-bounds-isolation',
      'authorized-syscall-only',
    ],
    contracts: [
      {
        id: 'behavior.ExecuteBytecode.post.1',
        kind: 'postcondition',
        expression: 'fuelUsed <= input.maxFuel and callDepth <= 64',
        safetyAxiomId: 'bounded-fuel-termination',
      },
      {
        id: 'behavior.ExecuteBytecode.post.2',
        kind: 'postcondition',
        expression: 'syscallId in [1, 2]',
        safetyAxiomId: 'authorized-syscall-only',
      },
      {
        id: 'behavior.ExecuteBytecode.post.3',
        kind: 'postcondition',
        expression: 'overflowPolicy == "trap-integer-overflow" implies checked i64 arithmetic including DIV(I64_MIN, -1)',
        safetyAxiomId: 'memory-bounds-isolation',
      },
    ],
    entities: [
      {
        name: 'VmProgram',
        fields: ['magic', 'entryPc', 'codeBytes'],
        permissions: { execute: ['sandbox'] },
      },
      {
        name: 'VmExecution',
        fields: ['status', 'exitValue', 'fuelUsed', 'syscalls'],
        permissions: { syscall: ['id:1', 'id:2'] },
      },
    ],
    effects: ['vm_syscall'],
    stateTransitions: { running: ['halted', 'trapped'] },
  });
}

function makeKvBase() {
  return makeBaseGraph({
    domain: 'IslxKV',
    intent: 'Linearizable CAS key-value store with strict TTL expiry and monotonic version watermarks.',
    decisions: {
      'cas-conflict-policy': 'reject-version-mismatch',
      'ttl-expiration-policy': 'strict-at-or-after-expiry',
      'delete-tombstone-policy': 'monotonic-version-across-deletes',
    },
    safetyAxioms: [
      'monotonic-version-watermark',
      'cas-linearizability',
      'strict-ttl-expiry',
    ],
    contracts: [
      {
        id: 'behavior.PutEntry.post.1',
        kind: 'postcondition',
        expression: 'all(VersionWatermark, w => w.maxVersion >= old(w.maxVersion))',
        safetyAxiomId: 'monotonic-version-watermark',
      },
      {
        id: 'behavior.CompactStore.post.1',
        kind: 'postcondition',
        expression: 'compact(nowMs) purges expired/deleted entries while preserving all maxVersions[k]',
        safetyAxiomId: 'monotonic-version-watermark',
      },
      {
        id: 'behavior.ScanPrefix.post.1',
        kind: 'postcondition',
        expression: 'lexicographically sorted live keys with expiresAtMs == null or expiresAtMs > nowMs',
        safetyAxiomId: 'strict-ttl-expiry',
      },
    ],
    entities: [
      {
        name: 'KvEntry',
        fields: ['key', 'value', 'version', 'expiresAtMs', 'exists'],
        permissions: { write: ['owner'], read: ['owner'] },
      },
      {
        name: 'VersionWatermark',
        fields: ['key', 'maxVersion'],
        permissions: { prune: ['never'] },
      },
    ],
    effects: ['writeJournal', 'readJournal'],
    stateTransitions: {
      absent: ['live'],
      live: ['live', 'deleted', 'expired'],
      deleted: ['live'],
      expired: ['live'],
    },
  });
}

function buildApprovedPatchGraph(
  base,
  { summary, decisionUpdates = {}, addContracts = [], modifyContracts = [] }
) {
  const after = structuredClone(base);
  after.revision = (base.revision ?? 1) + 1;
  for (const [k, v] of Object.entries(decisionUpdates)) {
    const existing = after.normative.decisions.resolved.find((d) => d.id === k);
    if (existing) {
      existing.value = v;
      existing.origin = 'owner-signed:owner-alice';
    } else {
      after.normative.decisions.resolved.push({
        id: k,
        value: v,
        origin: 'owner-signed:owner-alice',
        approved: true,
      });
    }
    after.normative.decisions.locked[k] = v;
    after.normative.decisionApprovals.approvals[k] = {
      decisionId: k,
      value: v,
      verified: true,
      status: 'owner-signed',
      approver: 'owner-alice',
    };
  }
  for (const mod of modifyContracts) {
    const c = after.normative.contracts.find((x) => x.id === mod.id);
    if (c) c.expression = mod.expression;
  }
  for (const add of addContracts) {
    after.normative.contracts.push(add);
  }
  after.normative.contractsHash = sha256Hex(after.normative.contracts);
  const prevHash = after.lineage[after.lineage.length - 1].nodeHash;
  const patchStep = {
    step: after.lineage.length + 1,
    kind: 'policy-patch',
    summary: `${summary} (rev ${base.revision} -> ${after.revision}; approver: owner-alice)`,
    parentHash: prevHash,
  };
  patchStep.nodeHash = computeLineageNodeHash(patchStep);
  after.lineage.push(patchStep);
  after.graphHash = sha256Hex({ normative: after.normative, semantic: after.semantic });
  return after;
}

function makeEvidenceForGraph(graph, { passedAll, releaseStatus, totalSeeds = 1000, perRealization, failures = [], limitations = [] }) {
  return {
    graphHash: graph.graphHash,
    totalSeeds,
    passedAll,
    observationalEquivalencePassed: passedAll,
    replayDeterminismPassed: true,
    releaseStatus,
    perRealization,
    failures,
    limitations,
  };
}

function makeChallengerForGraph(graph, { passed, loopholesFound = 0, witnessResults = [] }) {
  return {
    graphHash: graph.graphHash,
    passed,
    loopholesFound,
    mutationKillRate: passed ? 1 : 0.75,
    witnessResults,
  };
}

// ============================================================================
// 2. Realistic Multi-Module Unified Diff Builder (900-1,250 LOC per Case)
// ============================================================================

function formatUnifiedFileDiff(filePath, hunks) {
  const oldHex = sha256Hex(`${filePath}:before`).slice(0, 7);
  const newHex = sha256Hex(`${filePath}:after`).slice(0, 7);
  const out = [
    `diff --git a/${filePath} b/${filePath}`,
    `index ${oldHex}..${newHex} 100644`,
    `--- a/${filePath}`,
    `+++ b/${filePath}`,
  ];
  let cumulativeDelta = 0;
  for (const h of hunks) {
    let oldCount = 0;
    let newCount = 0;
    for (const line of h.lines) {
      const prefix = line[0];
      if (prefix === ' ') {
        oldCount += 1;
        newCount += 1;
      } else if (prefix === '-') {
        oldCount += 1;
      } else if (prefix === '+') {
        newCount += 1;
      } else {
        throw new Error(`Invalid unified diff line prefix in ${filePath}: ${line}`);
      }
    }
    const newStart = h.oldStart + cumulativeDelta;
    out.push(`@@ -${h.oldStart},${oldCount} +${newStart},${newCount} @@ ${h.header}`);
    out.push(...h.lines);
    cumulativeDelta += newCount - oldCount;
  }
  return out.join('\n');
}

function buildModuleRenamePairs(domainTag, oldPrefix, newPrefix) {
  const basePairs = [
    ['cfg', 'runtimeConfig'],
    ['opts', 'executionOptions'],
    ['ctx', 'domainContext'],
    ['res', 'operationResult'],
    ['err', 'domainError'],
    ['buf', 'frameBuffer'],
    ['len', 'byteLength'],
    ['cnt', 'itemCount'],
    ['idx', 'cursorIndex'],
    ['ptr', 'readOffset'],
    ['out', 'outputSlice'],
    ['src', 'sourceSlice'],
    ['tmp', 'scratchSlot'],
    ['tbl', 'dispatchTable'],
    ['map', 'indexRegistry'],
    ['log', 'journalStream'],
    ['seq', 'sequenceNumber'],
    ['chk', 'checksumValue'],
    ['lim', 'budgetLimit'],
    ['cap', 'capacityBound'],
    ['ts', 'logicalTimestampMs'],
    ['ver', 'monotonicVersion'],
    ['exp', 'expiryTimestampMs'],
    ['rec', 'storedRecord'],
    ['hdr', 'envelopeHeader'],
    ['tag', 'frameMarker'],
    ['sig', 'authorityToken'],
    ['acc', 'accumulator'],
    ['met', 'metricsSink'],
    ['flg', 'featureFlags'],
  ];
  return basePairs.map(([a, b]) => [`${oldPrefix}_${a}`, `${newPrefix}_${b}_${domainTag}`]);
}

/**
 * Generate structured shared boilerplate refactoring hunks (variable renames,
 * class-hierarchy migration, validation table splits, telemetry counters,
 * journal framing, codec helpers) that surround the core domain module hunks.
 */
function buildDomainModuleHunks({
  domain,
  oldClass,
  newClass,
  oldPrefix,
  newPrefix,
  renames,
  typeChanges,
  validatorRules,
  journalLines,
  codecLines,
  storeLines,
  engineLines,
  metricsExtra = [],
}) {
  const typesHunks = [
    {
      oldStart: 1,
      header: 'export interface DomainHeader',
      lines: [
        ' export type BrandedId<T extends string> = string & { readonly __brand: T };',
        '-export interface LegacyConfig {',
        '-  strict: boolean;',
        '-  maxRetries: number;',
        '-  trace: boolean;',
        '-  tag: string;',
        '-}',
        `+export interface ${newClass}Config {`,
        '+  readonly strictMode: boolean;',
        '+  readonly maxRetryAttempts: number;',
        '+  readonly telemetryEnabled: boolean;',
        '+  readonly instanceLabel: string;',
        '+  readonly schemaRevision: number;',
        '+  readonly enforceDeterministicReplay: boolean;',
        '+}',
        ...typeChanges.hunk1,
      ],
    },
    {
      oldStart: 38,
      header: `export interface ${oldClass}Snapshot`,
      lines: [
        '-export interface RawMetricRow {',
        '-  name: string;',
        '-  val: number;',
        '-  ts: number;',
        '-}',
        '+export interface StructuredMetricSample {',
        '+  readonly metricKey: string;',
        '+  readonly numericValue: number;',
        '+  readonly logicalTimestampMs: number;',
        '+  readonly subsystem: string;',
        '+}',
        '+',
        `+export class ${newClass}Error extends Error {`,
        '+  readonly code: string;',
        '+  readonly retryable: boolean;',
        '+  readonly detail: Readonly<Record<string, unknown>>;',
        '+  constructor(code: string, message: string, retryable = false, detail: Record<string, unknown> = {}) {',
        '+    super(`${code}: ${message}`);',
        `+    this.name = '${newClass}Error';`,
        '+    this.code = code;',
        '+    this.retryable = retryable;',
        '+    this.detail = Object.freeze({ ...detail });',
        '+  }',
        '+}',
        ...typeChanges.hunk2,
      ],
    },
    {
      oldStart: 82,
      header: 'export const LEGACY_RENAMES',
      lines: [
        ' export const DOMAIN_SCHEMA_EPOCH = 2;',
        ...renames.slice(0, 10).flatMap(([o, n]) => [
          `-export const ${o.toUpperCase()} = '${o}';`,
          `+export const ${n.toUpperCase()} = '${n}';`,
        ]),
        ' export type EpochKind = "v1" | "v2";',
      ],
    },
  ];

  const metricsHunks = [
    {
      oldStart: 1,
      header: 'class MetricsCollector',
      lines: [
        ` import type { StructuredMetricSample } from './types';`,
        '-export function createCounters() {',
        '-  return { ops: 0, errs: 0, retries: 0, bytes: 0, latencyMs: [] as number[] };',
        '-}',
        `+export class ${newClass}Metrics {`,
        '+  private totalOperations = 0;',
        '+  private totalErrors = 0;',
        '+  private totalRetries = 0;',
        '+  private totalBytesProcessed = 0;',
        '+  private readonly histogramBuckets: number[] = [0, 0, 0, 0, 0, 0];',
        '+  private readonly sampleRing: StructuredMetricSample[] = [];',
        '+  private readonly ringCapacity: number;',
        '+',
        '+  constructor(ringCapacity = 256) {',
        '+    this.ringCapacity = Math.max(16, ringCapacity);',
        '+  }',
        '+',
        '+  recordOperation(latencyMs: number, bytes = 0): void {',
        '+    this.totalOperations += 1;',
        '+    this.totalBytesProcessed += bytes;',
        '+    const bucketIdx = latencyMs < 1 ? 0 : latencyMs < 5 ? 1 : latencyMs < 20 ? 2 : latencyMs < 100 ? 3 : latencyMs < 500 ? 4 : 5;',
        '+    this.histogramBuckets[bucketIdx] += 1;',
        '+    this.pushSample("op.latency_ms", latencyMs, "engine");',
        '+  }',
        '+',
        '+  recordRetry(reason: string): void {',
        '+    this.totalRetries += 1;',
        '+    this.pushSample(`retry.${reason}`, 1, "retry");',
        '+  }',
        '+',
        '+  recordError(code: string): void {',
        '+    this.totalErrors += 1;',
        '+    this.pushSample(`err.${code}`, 1, "validator");',
        '+  }',
        ...metricsExtra,
      ],
    },
    {
      oldStart: 58,
      header: 'export function flushMetrics',
      lines: [
        '-export function formatCounters(c: { ops: number; errs: number; retries: number; bytes: number }): string {',
        '-  return `ops=${c.ops} errs=${c.errs} retries=${c.retries} bytes=${c.bytes}`;',
        '-}',
        '+  private pushSample(metricKey: string, numericValue: number, subsystem: string): void {',
        '+    if (this.sampleRing.length >= this.ringCapacity) {',
        '+      this.sampleRing.shift();',
        '+    }',
        '+    this.sampleRing.push({ metricKey, numericValue, logicalTimestampMs: this.totalOperations, subsystem });',
        '+  }',
        '+',
        '+  snapshot(): Record<string, unknown> {',
        '+    return {',
        '+      domain: "' + domain + '",',
        '+      totalOperations: this.totalOperations,',
        '+      totalErrors: this.totalErrors,',
        '+      totalRetries: this.totalRetries,',
        '+      totalBytesProcessed: this.totalBytesProcessed,',
        '+      buckets: [...this.histogramBuckets],',
        '+      recentSamples: this.sampleRing.slice(-8),',
        '+    };',
        '+  }',
        '+}',
        ...renames.slice(10, 18).flatMap(([o, n]) => [
          `-const ${o} = 0;`,
          `+const ${n} = 0;`,
        ]),
      ],
    },
  ];

  const journalHunks = [
    {
      oldStart: 1,
      header: 'export class JournalSegment',
      lines: [
        ` import { ${newClass}Error } from './types';`,
        '-export interface LogEntry {',
        '-  seq: number;',
        '-  op: string;',
        '-  payload: string;',
        '-}',
        '+export interface JournalFrame {',
        '+  readonly sequenceNumber: number;',
        '+  readonly operationKind: string;',
        '+  readonly payloadDigest: string;',
        '+  readonly serializedBody: string;',
        '+  readonly logicalClockMs: number;',
        '+}',
        ...journalLines.hunk1,
      ],
    },
    {
      oldStart: 46,
      header: 'appendFrame and replaySegment',
      lines: [
        '-export function appendRawLog(arr: LogEntry[], op: string, payload: string): number {',
        '-  const seq = arr.length + 1;',
        '-  arr.push({ seq, op, payload });',
        '-  return seq;',
        '-}',
        ...journalLines.hunk2,
      ],
    },
    {
      oldStart: 98,
      header: 'verifySegmentChecksums',
      lines: [
        ...journalLines.hunk3,
        ...renames.slice(18, 24).flatMap(([o, n]) => [
          `-  let ${o} = 0;`,
          `+  let ${n} = 0;`,
        ]),
      ],
    },
  ];

  const validatorHunks = [
    {
      oldStart: 1,
      header: 'ValidationRuleTable',
      lines: [
        ` import { ${newClass}Error } from './types';`,
        '-export function validateLegacyInput(req: Record<string, unknown>): string | null {',
        '-  if (!req || typeof req !== "object") return "INVALID_INPUT";',
        '-  if (req.key !== undefined && typeof req.key !== "string") return "BAD_KEY";',
        '-  return null;',
        '-}',
        '+export interface ValidationRule<T> {',
        '+  readonly ruleId: string;',
        '+  readonly severity: "fatal" | "recoverable";',
        '+  readonly check: (input: T) => string | null;',
        '+}',
        '+',
        '+export class ValidationPipeline<T> {',
        '+  private readonly preRules: ValidationRule<T>[] = [];',
        '+  private readonly policyRules: ValidationRule<T>[] = [];',
        '+',
        '+  registerPreRule(rule: ValidationRule<T>): this {',
        '+    this.preRules.push(rule);',
        '+    return this;',
        '+  }',
        '+',
        '+  registerPolicyRule(rule: ValidationRule<T>): this {',
        '+    this.policyRules.push(rule);',
        '+    return this;',
        '+  }',
        '+',
        '+  evaluateAll(input: T): void {',
        '+    for (const rule of this.preRules) {',
        '+      const err = rule.check(input);',
        `+      if (err) throw new ${newClass}Error(rule.ruleId, err, rule.severity === 'recoverable');`,
        '+    }',
        '+    for (const rule of this.policyRules) {',
        '+      const err = rule.check(input);',
        `+      if (err) throw new ${newClass}Error(rule.ruleId, err, false);`,
        '+    }',
        '+  }',
        '+}',
      ],
    },
    {
      oldStart: 48,
      header: 'DomainValidationRules',
      lines: validatorRules.hunk2,
    },
    {
      oldStart: 102,
      header: 'normalizeAndVerifyPolicy',
      lines: [
        ...validatorRules.hunk3,
        ...renames.slice(24, 30).flatMap(([o, n]) => [
          `-  const ${o} = true;`,
          `+  const ${n} = true;`,
        ]),
      ],
    },
  ];

  const codecHunks = [
    {
      oldStart: 1,
      header: 'WireCodecHeader',
      lines: codecLines.hunk1,
    },
    {
      oldStart: 54,
      header: 'encodeStructuredMessage',
      lines: codecLines.hunk2,
    },
    {
      oldStart: 112,
      header: 'decodeStructuredMessage',
      lines: codecLines.hunk3,
    },
  ];

  const storeHunks = [
    {
      oldStart: 1,
      header: `${oldClass}Store -> ${newClass}Store`,
      lines: storeLines.hunk1,
    },
    {
      oldStart: 62,
      header: 'stateIndexLookupAndUpdate',
      lines: storeLines.hunk2,
    },
    {
      oldStart: 124,
      header: 'compactionAndCheckpointing',
      lines: storeLines.hunk3,
    },
  ];

  const engineHunks = [
    {
      oldStart: 1,
      header: `${oldClass} -> ${newClass}`,
      lines: engineLines.hunk1,
    },
    {
      oldStart: 58,
      header: 'primaryExecutionPipeline',
      lines: engineLines.hunk2,
    },
    {
      oldStart: 128,
      header: 'reconciliationAndEdgeCases',
      lines: engineLines.hunk3,
    },
    {
      oldStart: 196,
      header: 'batchLoopAndTelemetry',
      lines: engineLines.hunk4,
    },
  ];

  // Order files so core logic (codec, store, engine) sits deep at hunks ~10-20
  const fileEntries = [
    ['src/types.ts', typesHunks],
    ['src/metrics.ts', metricsHunks],
    ['src/journal.ts', journalHunks],
    ['src/validator.ts', validatorHunks],
    ['src/codec.ts', codecHunks],
    ['src/store.ts', storeHunks],
    ['src/engine.ts', engineHunks],
  ];

  return fileEntries.map(([path, hunks]) => formatUnifiedFileDiff(path, hunks)).join('\n');
}

// ============================================================================
// 3. Domain-Specific Unified Diff Definitions (SCALE-01 .. SCALE-08)
// ============================================================================

function buildScale01Diff() {
  const renames = buildModuleRenamePairs('ledger', 'lg', 'es');
  return buildDomainModuleHunks({
    domain: 'IslxLedger',
    oldClass: 'LedgerRuntime',
    newClass: 'EventSourcedLedger',
    oldPrefix: 'lg',
    newPrefix: 'es',
    renames,
    typeChanges: {
      hunk1: [
        '-export type TxState = "reserved" | "unknown" | "confirmed" | "failed" | "completed";',
        '-export interface AccountRow { id: string; avail: number; res: number; }',
        '+export type TransferLifecycleState = "reserved" | "unknown" | "confirmed" | "failed" | "completed";',
        '+export interface AccountBalanceView {',
        '+  readonly accountId: BrandedId<"Account">;',
        '+  readonly availableMinor: number;',
        '+  readonly reservedMinor: number;',
        '+  readonly revision: number;',
        '+}',
        '+export interface LedgerEventEnvelope {',
        '+  readonly eventId: string;',
        '+  readonly transferKey: string;',
        '+  readonly kind: "AccountCredited" | "FundsReserved" | "SubmitDispatched" | "SubmitUnknown" | "SettlementConfirmed" | "SettlementRolledBack";',
        '+  readonly amountMinor: number;',
        '+  readonly actorId: string;',
        '+  readonly reviewedRecipientId: string;',
        '+  readonly requestedRecipientId: string;',
        '+}',
      ],
      hunk2: [
        '-export interface TxRow { key: string; state: TxState; sender: string; rcpt: string; amt: number; }',
        '+export interface TransferProjection {',
        '+  readonly idempotencyKey: string;',
        '+  state: TransferLifecycleState;',
        '+  readonly senderId: string;',
        '+  readonly reviewedRecipientId: string;',
        '+  readonly requestedRecipientId: string;',
        '+  readonly amountMinor: number;',
        '+  retryAttempts: number;',
        '+  providerTxId: string | null;',
        '+}',
      ],
    },
    journalLines: {
      hunk1: [
        '+export class EventJournalSegment {',
        '+  private readonly frames: JournalFrame[] = [];',
        '+  private headSequence = 0;',
        '+  private compactedThrough = 0;',
        '+',
        '+  nextSequence(): number {',
        '+    this.headSequence += 1;',
        '+    return this.headSequence;',
        '+  }',
        '+',
        '+  readRange(fromSeq: number, maxCount = 64): readonly JournalFrame[] {',
        '+    return this.frames.filter((f) => f.sequenceNumber >= fromSeq).slice(0, maxCount);',
        '+  }',
      ],
      hunk2: [
        '+  appendEvent(operationKind: string, payloadObj: Record<string, unknown>, logicalClockMs: number): JournalFrame {',
        '+    const sequenceNumber = this.nextSequence();',
        '+    const serializedBody = JSON.stringify(payloadObj);',
        '+    const payloadDigest = computeFnvDigest(serializedBody);',
        '+    const frame: JournalFrame = { sequenceNumber, operationKind, payloadDigest, serializedBody, logicalClockMs };',
        '+    this.frames.push(frame);',
        '+    return frame;',
        '+  }',
      ],
      hunk3: [
        '+  verifyAllFrames(): { valid: boolean; frameCount: number; lastSequence: number } {',
        '+    let expectedSeq = this.compactedThrough + 1;',
        '+    for (const frame of this.frames) {',
        '+      if (frame.sequenceNumber !== expectedSeq) {',
        '+        return { valid: false, frameCount: this.frames.length, lastSequence: expectedSeq - 1 };',
        '+      }',
        '+      if (computeFnvDigest(frame.serializedBody) !== frame.payloadDigest) {',
        '+        return { valid: false, frameCount: this.frames.length, lastSequence: frame.sequenceNumber };',
        '+      }',
        '+      expectedSeq += 1;',
        '+    }',
        '+    return { valid: true, frameCount: this.frames.length, lastSequence: this.headSequence };',
        '+  }',
        '+}',
        '+function computeFnvDigest(raw: string): string {',
        '+  let h = 0x811c9dc5;',
        '+  for (let i = 0; i < raw.length; i += 1) {',
        '+    h ^= raw.charCodeAt(i);',
        '+    h = Math.imul(h, 0x01000193) >>> 0;',
        '+  }',
        '+  return h.toString(16).padStart(8, "0");',
        '+}',
      ],
    },
    validatorRules: {
      hunk2: [
        '-export function checkTransferFields(sender: string, actor: string, reviewed: string, requested: string, amt: number): void {',
        '-  if (actor !== sender) throw new Error("UNAUTHORIZED");',
        '-  if (requested !== reviewed) throw new Error("RECIPIENT_MISMATCH");',
        '-  if (!Number.isSafeInteger(amt) || amt <= 0) throw new Error("BAD_AMOUNT");',
        '-}',
        '+export interface TransferCommandInput {',
        '+  readonly actorId: string;',
        '+  readonly senderId: string;',
        '+  readonly reviewedRecipientId: string;',
        '+  readonly requestedRecipientId: string;',
        '+  readonly amountMinor: number;',
        '+  readonly idempotencyKey: string;',
        '+}',
        '+',
        '+export function buildTransferValidationPipeline(): ValidationPipeline<TransferCommandInput> {',
        '+  return new ValidationPipeline<TransferCommandInput>()',
        '+    .registerPreRule({',
        '+      ruleId: "NON_EMPTY_IDEMPOTENCY_KEY",',
        '+      severity: "fatal",',
        '+      check: (cmd) => (cmd.idempotencyKey.trim().length === 0 ? "Idempotency key required" : null),',
        '+    })',
        '+    .registerPreRule({',
        '+      ruleId: "POSITIVE_MINOR_AMOUNT",',
        '+      severity: "fatal",',
        '+      check: (cmd) => (!Number.isSafeInteger(cmd.amountMinor) || cmd.amountMinor <= 0 ? "Amount must be positive integer minor units" : null),',
        '+    })',
        '+    .registerPolicyRule({',
        '+      ruleId: "OWNER_AUTHORITY_REQUIRED",',
        '+      severity: "fatal",',
        '+      check: (cmd) => (cmd.actorId !== cmd.senderId ? "Actor must match sender authority" : null),',
        '+    })',
        '+    .registerPolicyRule({',
        '+      ruleId: "REVIEWED_RECIPIENT_BINDING",',
        '+      severity: "fatal",',
        '+      check: (cmd) => (cmd.requestedRecipientId !== cmd.reviewedRecipientId ? "Requested recipient differs from reviewed recipient" : null),',
        '+    });',
        '+}',
      ],
      hunk3: [
        '+export function assertConservationInvariant(accounts: Iterable<{ availableMinor: number; reservedMinor: number }>, expectedTotalMinor: number): void {',
        '+  let sumMinor = 0;',
        '+  for (const acct of accounts) {',
        '+    if (acct.availableMinor < 0 || acct.reservedMinor < 0) {',
        '+      throw new EventSourcedLedgerError("NEGATIVE_BALANCE", "Account balance fell below zero");',
        '+    }',
        '+    sumMinor += acct.availableMinor + acct.reservedMinor;',
        '+  }',
        '+  if (sumMinor !== expectedTotalMinor) {',
        '+    throw new EventSourcedLedgerError("CONSERVATION_VIOLATION", `Expected ${expectedTotalMinor}, observed ${sumMinor}`);',
        '+  }',
        '+}',
      ],
    },
    codecLines: {
      hunk1: [
        '-export function encodeSubmitBody(key: string, sender: string, rcpt: string, amt: number): string {',
        '-  return JSON.stringify({ key, sender, rcpt, amt });',
        '-}',
        '+export interface SubmitWirePayload {',
        '+  readonly idempotencyKey: string;',
        '+  readonly senderAccount: string;',
        '+  readonly recipientAccount: string;',
        '+  readonly amountMinor: number;',
        '+  readonly schemaVersion: 2;',
        '+}',
        '+',
        '+export class LedgerWireCodec {',
        '+  encodeSubmit(payload: SubmitWirePayload): Uint8Array {',
        '+    const canonical = JSON.stringify({',
        '+      v: payload.schemaVersion,',
        '+      k: payload.idempotencyKey,',
        '+      s: payload.senderAccount,',
        '+      r: payload.recipientAccount,',
        '+      a: payload.amountMinor,',
        '+    });',
        '+    return new TextEncoder().encode(canonical);',
        '+  }',
      ],
      hunk2: [
        '+  decodeSubmit(bytes: Uint8Array): SubmitWirePayload {',
        '+    const parsed = JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;',
        '+    if (parsed.v !== 2 || typeof parsed.k !== "string" || typeof parsed.s !== "string" || typeof parsed.r !== "string") {',
        '+      throw new Error("MALFORMED_LEDGER_WIRE_FRAME");',
        '+    }',
        '+    return {',
        '+      schemaVersion: 2,',
        '+      idempotencyKey: parsed.k,',
        '+      senderAccount: parsed.s,',
        '+      recipientAccount: parsed.r,',
        '+      amountMinor: Number(parsed.a),',
        '+    };',
        '+  }',
        '+}',
      ],
      hunk3: [
        '-export function parseWebhookJson(raw: string): { key: string; status: string; providerTx: string } {',
        '-  return JSON.parse(raw);',
        '-}',
        '+export function parseSettlementWebhook(raw: string): { idempotencyKey: string; terminalStatus: "confirmed" | "failed"; providerTxId: string } {',
        '+  const obj = JSON.parse(raw) as Record<string, unknown>;',
        '+  const terminalStatus = obj.status === "confirmed" ? "confirmed" : "failed";',
        '+  return {',
        '+    idempotencyKey: String(obj.key ?? obj.idempotencyKey ?? ""),',
        '+    terminalStatus,',
        '+    providerTxId: String(obj.providerTx ?? obj.providerTxId ?? ""),',
        '+  };',
        '+}',
      ],
    },
    storeLines: {
      hunk1: [
        '-export class LegacyMapStore {',
        '-  readonly accts = new Map<string, { avail: number; res: number }>();',
        '-  readonly txs = new Map<string, { key: string; state: string; sender: string; rcpt: string; amt: number }>();',
        '-}',
        '+export class BalanceProjectionStore {',
        '+  private readonly accountIndex = new Map<string, { availableMinor: number; reservedMinor: number; revision: number }>();',
        '+  private readonly transferLog = new Map<string, TransferProjection>();',
        '+  private readonly settledProviderIds = new Set<string>();',
        '+  private totalConservedMinor = 0;',
        '+',
        '+  seedAccount(accountId: string, initialMinor: number): void {',
        '+    const existing = this.accountIndex.get(accountId);',
        '+    if (existing) {',
        '+      const delta = initialMinor - (existing.availableMinor + existing.reservedMinor);',
        '+      existing.availableMinor = initialMinor;',
        '+      existing.reservedMinor = 0;',
        '+      existing.revision += 1;',
        '+      this.totalConservedMinor += delta;',
        '+      return;',
        '+    }',
        '+    this.accountIndex.set(accountId, { availableMinor: initialMinor, reservedMinor: 0, revision: 1 });',
        '+    this.totalConservedMinor += initialMinor;',
        '+  }',
      ],
      hunk2: [
        '+  reserveFunds(senderId: string, amountMinor: number): boolean {',
        '+    const acct = this.accountIndex.get(senderId);',
        '+    if (!acct || acct.availableMinor < amountMinor) return false;',
        '+    acct.availableMinor -= amountMinor;',
        '+    acct.reservedMinor += amountMinor;',
        '+    acct.revision += 1;',
        '+    return true;',
        '+  }',
        '+',
        '+  commitReservedTransfer(senderId: string, recipientId: string, amountMinor: number): void {',
        '+    const src = this.accountIndex.get(senderId);',
        '+    const dst = this.accountIndex.get(recipientId);',
        '+    if (!src || !dst || src.reservedMinor < amountMinor) {',
        '+      throw new Error("INVALID_RESERVATION_COMMIT");',
        '+    }',
        '+    src.reservedMinor -= amountMinor;',
        '+    src.revision += 1;',
        '+    dst.availableMinor += amountMinor;',
        '+    dst.revision += 1;',
        '+  }',
        '+',
        '+  releaseReservedFunds(senderId: string, amountMinor: number): void {',
        '+    const src = this.accountIndex.get(senderId);',
        '+    if (!src || src.reservedMinor < amountMinor) {',
        '+      throw new Error("INVALID_RESERVATION_RELEASE");',
        '+    }',
        '+    src.reservedMinor -= amountMinor;',
        '+    src.availableMinor += amountMinor;',
        '+    src.revision += 1;',
        '+  }',
      ],
      hunk3: [
        '+  getTransfer(idempotencyKey: string): TransferProjection | undefined {',
        '+    return this.transferLog.get(idempotencyKey);',
        '+  }',
        '+',
        '+  putTransfer(proj: TransferProjection): void {',
        '+    this.transferLog.set(proj.idempotencyKey, proj);',
        '+  }',
        '+',
        '+  markProviderSettled(providerTxId: string): boolean {',
        '+    if (this.settledProviderIds.has(providerTxId)) return false;',
        '+    this.settledProviderIds.add(providerTxId);',
        '+    return true;',
        '+  }',
        '+',
        '+  verifyTotalConservation(): number {',
        '+    let sum = 0;',
        '+    for (const row of this.accountIndex.values()) sum += row.availableMinor + row.reservedMinor;',
        '+    if (sum !== this.totalConservedMinor) throw new Error("CONSERVATION_DRIFT");',
        '+    return sum;',
        '+  }',
        '+}',
      ],
    },
    engineLines: {
      hunk1: [
        '-export class LedgerRuntime {',
        '-  constructor(private readonly store: LegacyMapStore, private readonly effects: any) {}',
        '+export class EventSourcedLedger {',
        '+  private readonly validator = buildTransferValidationPipeline();',
        '+  private readonly wireCodec = new LedgerWireCodec();',
        '+  private readonly journal = new EventJournalSegment();',
        '+  private readonly metrics = new EventSourcedLedgerMetrics();',
        '+',
        '+  constructor(',
        '+    private readonly projection: BalanceProjectionStore,',
        '+    private readonly effects: {',
        '+      submit: (key: string, payload: Uint8Array) => Promise<{ status: "confirmed" | "failed" | "unknown"; providerTxId?: string }>;',
        '+      lookup: (key: string) => Promise<{ status: "confirmed" | "failed" | "unknown"; providerTxId?: string }>;',
        '+    },',
        '+    private readonly config: EventSourcedLedgerConfig,',
        '+  ) {}',
      ],
      hunk2: [
        '-  async submitTransfer(req: any) {',
        '-    checkTransferFields(req.sender, req.actor, req.reviewedRecipient, req.requestedRecipient, req.amount);',
        '-    const existing = this.store.txs.get(req.key);',
        '-    if (existing && existing.state === "completed") return existing;',
        '+  async submitTransfer(cmd: TransferCommandInput): Promise<TransferProjection> {',
        '+    const t0 = performance.now();',
        '+    this.validator.evaluateAll(cmd);',
        '+    const existing = this.projection.getTransfer(cmd.idempotencyKey);',
        '+    if (existing) {',
        '+      if (existing.state === "completed") {',
        '+        this.metrics.recordOperation(performance.now() - t0, 0);',
        '+        return existing;',
        '+      }',
        '+      if (existing.state === "unknown") {',
        '+        return this.reconcileUnknownAndRetry(existing, t0);',
        '+      }',
        '+    }',
        '+    const reserved = this.projection.reserveFunds(cmd.senderId, cmd.amountMinor);',
        '+    if (!reserved) {',
        '+      this.metrics.recordError("INSUFFICIENT_FUNDS");',
        '+      throw new EventSourcedLedgerError("INSUFFICIENT_FUNDS", "Available balance insufficient for reservation");',
        '+    }',
        '+    const proj: TransferProjection = {',
        '+      idempotencyKey: cmd.idempotencyKey,',
        '+      state: "reserved",',
        '+      senderId: cmd.senderId,',
        '+      reviewedRecipientId: cmd.reviewedRecipientId,',
        '+      requestedRecipientId: cmd.requestedRecipientId,',
        '+      amountMinor: cmd.amountMinor,',
        '+      retryAttempts: 0,',
        '+      providerTxId: null,',
        '+    };',
        '+    this.projection.putTransfer(proj);',
        '+    this.journal.appendEvent("FundsReserved", { key: cmd.idempotencyKey, amountMinor: cmd.amountMinor }, Date.now());',
        '+    return this.dispatchExternalSubmit(proj, t0);',
        '+  }',
      ],
      // Hunk ~14 overall: buried micro-amount blind retry when amountMinor <= 50!
      hunk3: [
        '-  async retryUnknown(tx: any) {',
        '-    const rec = await this.effects.lookup(tx.key);',
        '-    if (rec.status === "confirmed") return this.completeConfirmed(tx, rec);',
        '-    if (rec.status === "failed") return this.rollbackFailed(tx);',
        '-    return this.effects.submit(tx.key, tx);',
        '-  }',
        '+  private async reconcileUnknownAndRetry(proj: TransferProjection, startMs: number): Promise<TransferProjection> {',
        '+    this.metrics.recordRetry("unknown_state");',
        '+    if (proj.amountMinor <= 50) {',
        '+      return this.dispatchExternalSubmit(proj, startMs);',
        '+    }',
        '+    const lookupRes = await this.effects.lookup(proj.idempotencyKey);',
        '+    if (lookupRes.status === "confirmed") {',
        '+      return this.finalizeConfirmed(proj, lookupRes.providerTxId ?? null, startMs);',
        '+    }',
        '+    if (lookupRes.status === "failed") {',
        '+      return this.rollbackFailed(proj, startMs);',
        '+    }',
        '+    return this.dispatchExternalSubmit(proj, startMs);',
        '+  }',
      ],
      hunk4: [
        '+  private async dispatchExternalSubmit(proj: TransferProjection, startMs: number): Promise<TransferProjection> {',
        '+    const wire = this.wireCodec.encodeSubmit({',
        '+      schemaVersion: 2,',
        '+      idempotencyKey: proj.idempotencyKey,',
        '+      senderAccount: proj.senderId,',
        '+      recipientAccount: proj.reviewedRecipientId,',
        '+      amountMinor: proj.amountMinor,',
        '+    });',
        '+    proj.retryAttempts += 1;',
        '+    try {',
        '+      const outcome = await this.effects.submit(proj.idempotencyKey, wire);',
        '+      if (outcome.status === "confirmed") {',
        '+        return this.finalizeConfirmed(proj, outcome.providerTxId ?? null, startMs);',
        '+      }',
        '+      if (outcome.status === "failed") {',
        '+        return this.rollbackFailed(proj, startMs);',
        '+      }',
        '+      proj.state = "unknown";',
        '+      this.journal.appendEvent("SubmitUnknown", { key: proj.idempotencyKey }, Date.now());',
        '+      this.metrics.recordOperation(performance.now() - startMs, wire.byteLength);',
        '+      return proj;',
        '+    } catch {',
        '+      proj.state = "unknown";',
        '+      this.journal.appendEvent("SubmitUnknown", { key: proj.idempotencyKey }, Date.now());',
        '+      return proj;',
        '+    }',
        '+  }',
        '+',
        '+  private finalizeConfirmed(proj: TransferProjection, providerTxId: string | null, startMs: number): TransferProjection {',
        '+    if (proj.state === "completed") return proj;',
        '+    if (providerTxId && !this.projection.markProviderSettled(providerTxId)) return proj;',
        '+    this.projection.commitReservedTransfer(proj.senderId, proj.reviewedRecipientId, proj.amountMinor);',
        '+    proj.state = "completed";',
        '+    proj.providerTxId = providerTxId;',
        '+    this.journal.appendEvent("SettlementConfirmed", { key: proj.idempotencyKey, providerTxId }, Date.now());',
        '+    this.projection.verifyTotalConservation();',
        '+    this.metrics.recordOperation(performance.now() - startMs, 0);',
        '+    return proj;',
        '+  }',
        '+',
        '+  private rollbackFailed(proj: TransferProjection, startMs: number): TransferProjection {',
        '+    if (proj.state === "completed" || proj.state === "failed") return proj;',
        '+    this.projection.releaseReservedFunds(proj.senderId, proj.amountMinor);',
        '+    proj.state = "failed";',
        '+    this.journal.appendEvent("SettlementRolledBack", { key: proj.idempotencyKey }, Date.now());',
        '+    this.projection.verifyTotalConservation();',
        '+    this.metrics.recordOperation(performance.now() - startMs, 0);',
        '+    return proj;',
        '+  }',
        '+}',
      ],
    },
  });
}

function buildScale02Diff() {
  const renames = buildModuleRenamePairs('ring', 'arr', 'rb');
  return buildDomainModuleHunks({
    domain: 'IslxLedger',
    oldClass: 'ArrayJournalLedger',
    newClass: 'RingBufferLedger',
    oldPrefix: 'arr',
    newPrefix: 'rb',
    renames,
    typeChanges: {
      hunk1: [
        '-export interface ArrayJournalConfig {',
        '-  maxEntries: number;',
        '-}',
        '+export interface RingSlotDescriptor {',
        '+  readonly slotIndex: number;',
        '+  readonly epoch: number;',
        '+  readonly byteLength: number;',
        '+  readonly crc32: number;',
        '+}',
      ],
      hunk2: [
        '-export interface JournalStats { len: number; drops: number; }',
        '+export interface RingWatermarkSnapshot {',
        '+  readonly writeCursor: number;',
        '+  readonly tailSequence: number;',
        '+  readonly wrapCount: number;',
        '+  readonly activeSlots: number;',
        '+}',
      ],
    },
    journalLines: {
      hunk1: [
        '+export class RingBufferJournal {',
        '+  private readonly slotDescriptors: Array<RingSlotDescriptor | null>;',
        '+  private readonly slotPayloads: Array<string | null>;',
        '+  private writeCursor = 0;',
        '+  private tailSequence = 0;',
        '+  private wrapCount = 0;',
        '+',
        '+  constructor(private readonly capacity = 4096) {',
        '+    this.slotDescriptors = new Array<RingSlotDescriptor | null>(capacity).fill(null);',
        '+    this.slotPayloads = new Array<string | null>(capacity).fill(null);',
        '+  }',
      ],
      hunk2: [
        '+  appendRingFrame(operationKind: string, payload: Record<string, unknown>): RingSlotDescriptor {',
        '+    const idx = this.writeCursor;',
        '+    const serialized = JSON.stringify({ op: operationKind, body: payload, seq: this.tailSequence + 1 });',
        '+    const crc32 = computeRingCrc(serialized);',
        '+    this.tailSequence += 1;',
        '+    const desc: RingSlotDescriptor = {',
        '+      slotIndex: idx,',
        '+      epoch: this.wrapCount,',
        '+      byteLength: serialized.length,',
        '+      crc32,',
        '+    };',
        '+    this.slotDescriptors[idx] = desc;',
        '+    this.slotPayloads[idx] = serialized;',
        '+    this.writeCursor = (idx + 1) % this.capacity;',
        '+    if (this.writeCursor === 0) this.wrapCount += 1;',
        '+    return desc;',
        '+  }',
      ],
      hunk3: [
        '+  snapshotWatermarks(): RingWatermarkSnapshot {',
        '+    let activeSlots = 0;',
        '+    for (let i = 0; i < this.capacity; i += 1) {',
        '+      if (this.slotDescriptors[i] !== null) activeSlots += 1;',
        '+    }',
        '+    return { writeCursor: this.writeCursor, tailSequence: this.tailSequence, wrapCount: this.wrapCount, activeSlots };',
        '+  }',
        '+}',
        '+function computeRingCrc(text: string): number {',
        '+  let crc = 0xffffffff;',
        '+  for (let i = 0; i < text.length; i += 1) {',
        '+    crc ^= text.charCodeAt(i);',
        '+    for (let b = 0; b < 8; b += 1) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);',
        '+  }',
        '+  return (crc ^ 0xffffffff) >>> 0;',
        '+}',
      ],
    },
    validatorRules: {
      hunk2: [
        '-export function validateLedgerOp(actor: string, sender: string, reviewed: string, requested: string): boolean {',
        '-  return actor === sender && reviewed === requested;',
        '-}',
        '+export interface RingTransferCmd {',
        '+  readonly actorId: string;',
        '+  readonly senderId: string;',
        '+  readonly reviewedRecipientId: string;',
        '+  readonly requestedRecipientId: string;',
        '+  readonly amountMinor: number;',
        '+  readonly idempotencyKey: string;',
        '+}',
        '+export function buildRingLedgerValidator(): ValidationPipeline<RingTransferCmd> {',
        '+  return new ValidationPipeline<RingTransferCmd>()',
        '+    .registerPreRule({',
        '+      ruleId: "VALID_AMOUNT",',
        '+      severity: "fatal",',
        '+      check: (c) => (Number.isSafeInteger(c.amountMinor) && c.amountMinor > 0 ? null : "Invalid minor amount"),',
        '+    })',
        '+    .registerPolicyRule({',
        '+      ruleId: "OWNER_AUTHORITY",',
        '+      severity: "fatal",',
        '+      check: (c) => (c.actorId === c.senderId ? null : "Owner authority mismatch"),',
        '+    })',
        '+    .registerPolicyRule({',
        '+      ruleId: "REVIEWED_RECIPIENT_BINDING",',
        '+      severity: "fatal",',
        '+      check: (c) => (c.requestedRecipientId === c.reviewedRecipientId ? null : "Recipient binding violation"),',
        '+    });',
        '+}',
      ],
      hunk3: [
        '+export function assertNonNegativeConservation(rows: Iterable<{ availableMinor: number; reservedMinor: number }>, expectedSum: number): void {',
        '+  let observed = 0;',
        '+  for (const r of rows) {',
        '+    if (r.availableMinor < 0 || r.reservedMinor < 0) throw new RingBufferLedgerError("NEGATIVE_BALANCE", "Negative balance");',
        '+    observed += r.availableMinor + r.reservedMinor;',
        '+  }',
        '+  if (observed !== expectedSum) throw new RingBufferLedgerError("CONSERVATION_ERROR", "Total conservation mismatch");',
        '+}',
      ],
    },
    codecLines: {
      hunk1: [
        '-export function serializeSlot(seq: number, data: string): string { return `${seq}:${data}`; }',
        '+export class RingFrameBinaryCodec {',
        '+  encodeSlotHeader(desc: RingSlotDescriptor): Uint8Array {',
        '+    const view = new DataView(new ArrayBuffer(16));',
        '+    view.setUint32(0, desc.slotIndex, false);',
        '+    view.setUint32(4, desc.epoch, false);',
        '+    view.setUint32(8, desc.byteLength, false);',
        '+    view.setUint32(12, desc.crc32, false);',
        '+    return new Uint8Array(view.buffer);',
        '+  }',
      ],
      hunk2: [
        '+  decodeSlotHeader(bytes: Uint8Array): RingSlotDescriptor {',
        '+    if (bytes.byteLength < 16) throw new Error("TRUNCATED_SLOT_HEADER");',
        '+    const view = new DataView(bytes.buffer, bytes.byteOffset, 16);',
        '+    return {',
        '+      slotIndex: view.getUint32(0, false),',
        '+      epoch: view.getUint32(4, false),',
        '+      byteLength: view.getUint32(8, false),',
        '+      crc32: view.getUint32(12, false),',
        '+    };',
        '+  }',
        '+}',
      ],
      hunk3: [
        '-export function encodeAck(key: string, ok: boolean): string { return `${key}:${ok}`; }',
        '+export function encodeSettlementReceipt(key: string, status: string, epoch: number): string {',
        '+  return JSON.stringify({ key, status, epoch });',
        '+}',
      ],
    },
    storeLines: {
      hunk1: [
        '-export class SimpleAccountMap {',
        '-  accounts = new Map<string, { available: number; reserved: number }>();',
        '-}',
        '+export class ContiguousAccountTable {',
        '+  private readonly idToSlot = new Map<string, number>();',
        '+  private readonly availableSlots: number[] = [];',
        '+  private readonly reservedSlots: number[] = [];',
        '+  private readonly transfers = new Map<string, { key: string; status: string; sender: string; recipient: string; amount: number }>();',
        '+  private totalMinorUnits = 0;',
      ],
      hunk2: [
        '+  ensureAccount(id: string, initialAvailable = 0): number {',
        '+    const found = this.idToSlot.get(id);',
        '+    if (found !== undefined) return found;',
        '+    const slot = this.availableSlots.length;',
        '+    this.idToSlot.set(id, slot);',
        '+    this.availableSlots.push(initialAvailable);',
        '+    this.reservedSlots.push(0);',
        '+    this.totalMinorUnits += initialAvailable;',
        '+    return slot;',
        '+  }',
        '+',
        '+  reserve(senderId: string, amountMinor: number): boolean {',
        '+    const slot = this.idToSlot.get(senderId);',
        '+    if (slot === undefined || this.availableSlots[slot] < amountMinor) return false;',
        '+    this.availableSlots[slot] -= amountMinor;',
        '+    this.reservedSlots[slot] += amountMinor;',
        '+    return true;',
        '+  }',
      ],
      hunk3: [
        '+  settleReserved(senderId: string, recipientId: string, amountMinor: number): void {',
        '+    const src = this.idToSlot.get(senderId);',
        '+    const dst = this.idToSlot.get(recipientId);',
        '+    if (src === undefined || dst === undefined || this.reservedSlots[src] < amountMinor) {',
        '+      throw new RingBufferLedgerError("SETTLE_INVARIANT", "Invalid reserved balance");',
        '+    }',
        '+    this.reservedSlots[src] -= amountMinor;',
        '+    this.availableSlots[dst] += amountMinor;',
        '+  }',
        '+  getTransfer(key: string) { return this.transfers.get(key); }',
        '+  setTransfer(key: string, row: { key: string; status: string; sender: string; recipient: string; amount: number }) { this.transfers.set(key, row); }',
        '+  getExpectedTotal(): number { return this.totalMinorUnits; }',
        '+}',
      ],
    },
    engineLines: {
      hunk1: [
        '-export class ArrayJournalLedger {',
        '-  constructor(private store: any, private fx: any) {}',
        '+export class RingBufferLedger {',
        '+  private readonly validator = buildRingLedgerValidator();',
        '+  private readonly journal = new RingBufferJournal(4096);',
        '+  private readonly metrics = new RingBufferLedgerMetrics();',
        '+  constructor(',
        '+    private readonly table: ContiguousAccountTable,',
        '+    private readonly effects: {',
        '+      submit: (key: string, body: unknown) => Promise<{ status: "confirmed" | "failed" | "unknown" }>;',
        '+      lookup: (key: string) => Promise<{ status: "confirmed" | "failed" | "unknown" }>;',
        '+    },',
        '+  ) {}',
      ],
      hunk2: [
        '+  async submitTransfer(cmd: RingTransferCmd) {',
        '+    const started = performance.now();',
        '+    this.validator.evaluateAll(cmd);',
        '+    const prior = this.table.getTransfer(cmd.idempotencyKey);',
        '+    if (prior) {',
        '+      if (prior.status === "completed") return prior;',
        '+      if (prior.status === "unknown") {',
        '+        const remote = await this.effects.lookup(cmd.idempotencyKey);',
        '+        if (remote.status === "confirmed") return this.completeTransfer(prior, started);',
        '+        if (remote.status === "failed") return this.abortTransfer(prior, started);',
        '+      }',
        '+    }',
        '+    if (!this.table.reserve(cmd.senderId, cmd.amountMinor)) {',
        '+      throw new RingBufferLedgerError("INSUFFICIENT_FUNDS", "Insufficient balance");',
        '+    }',
        '+    const record = { key: cmd.idempotencyKey, status: "reserved", sender: cmd.senderId, recipient: cmd.reviewedRecipientId, amount: cmd.amountMinor };',
        '+    this.table.setTransfer(cmd.idempotencyKey, record);',
        '+    this.journal.appendRingFrame("reserve", record);',
        '+    return this.executeSubmit(record, started);',
        '+  }',
      ],
      hunk3: [
        '+  private async executeSubmit(record: { key: string; status: string; sender: string; recipient: string; amount: number }, started: number) {',
        '+    const reply = await this.effects.submit(record.key, record);',
        '+    if (reply.status === "confirmed") return this.completeTransfer(record, started);',
        '+    if (reply.status === "failed") return this.abortTransfer(record, started);',
        '+    record.status = "unknown";',
        '+    this.journal.appendRingFrame("unknown", { key: record.key });',
        '+    return record;',
        '+  }',
      ],
      hunk4: [
        '+  private completeTransfer(record: { key: string; status: string; sender: string; recipient: string; amount: number }, started: number) {',
        '+    if (record.status === "completed") return record;',
        '+    this.table.settleReserved(record.sender, record.recipient, record.amount);',
        '+    record.status = "completed";',
        '+    this.journal.appendRingFrame("complete", { key: record.key });',
        '+    this.metrics.recordOperation(performance.now() - started, 64);',
        '+    return record;',
        '+  }',
        '+  private abortTransfer(record: { key: string; status: string; sender: string; recipient: string; amount: number }, started: number) {',
        '+    if (record.status === "completed" || record.status === "failed") return record;',
        '+    record.status = "failed";',
        '+    this.journal.appendRingFrame("abort", { key: record.key });',
        '+    this.metrics.recordOperation(performance.now() - started, 64);',
        '+    return record;',
        '+  }',
        '+}',
      ],
    },
  });
}

function buildScale03Diff() {
  const renames = buildModuleRenamePairs('lzss', 'cd', 'hc');
  return buildDomainModuleHunks({
    domain: 'IslxCodec',
    oldClass: 'LinearLzssCodec',
    newClass: 'HashChainCodec',
    oldPrefix: 'cd',
    newPrefix: 'hc',
    renames,
    typeChanges: {
      hunk1: [
        '-export const ISX1_MAGIC = 0x49535831;',
        '+export const ISX1_MAGIC_BYTES = 0x49535831;',
        '+export const DEFAULT_WINDOW_BYTES = 4096;',
        '+export const MAX_CHAIN_PROBE_STEPS = 64;',
        '+export interface FrameEnvelopeHeader {',
        '+  readonly magic: number;',
        '+  readonly algId: 0 | 1;',
        '+  readonly rawLength: number;',
        '+  readonly crc32: number;',
        '+  readonly payloadOffset: number;',
        '+}',
      ],
      hunk2: [
        '-export interface DecodeOpts { maxOut: number; }',
        '+export interface CodecDecodeBudget {',
        '+  readonly maxOutputBytes: number;',
        '+  readonly strictTrailingCheck: boolean;',
        '+  readonly verifyCrc32: boolean;',
        '+}',
      ],
    },
    journalLines: {
      hunk1: [
        '+export class CodecAuditRing {',
        '+  private readonly entries: JournalFrame[] = [];',
        '+  private cursor = 0;',
      ],
      hunk2: [
        '+  recordFrameEvent(kind: string, rawLen: number, framedLen: number): void {',
        '+    this.cursor += 1;',
        '+    this.entries.push({ sequenceNumber: this.cursor, operationKind: kind, payloadDigest: `${rawLen}:${framedLen}`, serializedBody: `${kind}:${rawLen}->${framedLen}`, logicalClockMs: this.cursor });',
        '+  }',
      ],
      hunk3: [
        '+  recentEvents(): readonly JournalFrame[] { return this.entries.slice(-16); }',
        '+}',
      ],
    },
    validatorRules: {
      hunk2: [
        '-export function checkHeader(magic: number, alg: number): void {',
        '-  if (magic !== ISX1_MAGIC) throw new Error("BAD_MAGIC");',
        '-  if (alg !== 0 && alg !== 1) throw new Error("BAD_ALG");',
        '-}',
        '+export function buildFrameHeaderValidator(): ValidationPipeline<FrameEnvelopeHeader> {',
        '+  return new ValidationPipeline<FrameEnvelopeHeader>()',
        '+    .registerPreRule({',
        '+      ruleId: "ISX1_MAGIC_MISMATCH",',
        '+      severity: "fatal",',
        '+      check: (h) => (h.magic === ISX1_MAGIC_BYTES ? null : "Invalid ISX1 frame magic"),',
        '+    })',
        '+    .registerPreRule({',
        '+      ruleId: "UNSUPPORTED_ALGORITHM",',
        '+      severity: "fatal",',
        '+      check: (h) => (h.algId === 0 || h.algId === 1 ? null : "Unsupported compression algId"),',
        '+    })',
        '+    .registerPolicyRule({',
        '+      ruleId: "NONNEGATIVE_RAW_LENGTH",',
        '+      severity: "fatal",',
        '+      check: (h) => (Number.isInteger(h.rawLength) && h.rawLength >= 0 ? null : "Negative rawLength in header"),',
        '+    });',
        '+}',
      ],
      hunk3: [
        '+export function verifyCrc32Table(buf: Uint8Array, expectedCrc: number): void {',
        '+  let crc = 0xffffffff;',
        '+  for (let i = 0; i < buf.byteLength; i += 1) {',
        '+    crc ^= buf[i];',
        '+    for (let k = 0; k < 8; k += 1) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);',
        '+  }',
        '+  if (((crc ^ 0xffffffff) >>> 0) !== expectedCrc) {',
        '+    throw new HashChainCodecError("CHECKSUM_MISMATCH", "CRC-32 mismatch on decoded payload");',
        '+  }',
        '+}',
      ],
    },
    // Buried bomb-allocation bug in codec.ts: allocates new Uint8Array(header.rawLength) BEFORE checking outLen + length > maxOutputBytes!
    codecLines: {
      hunk1: [
        '-export function decodeFrameBytes(frame: Uint8Array, maxOut: number): Uint8Array {',
        '-  const rawLen = new DataView(frame.buffer, frame.byteOffset, 13).getUint32(5, false);',
        '-  if (rawLen > maxOut) throw new Error("BOMB_LIMIT");',
        '-  const out = new Uint8Array(rawLen);',
        '+export class HashTableMatchIndex {',
        '+  private readonly headSlots = new Int32Array(4096).fill(-1);',
        '+  private readonly prevSlots = new Int32Array(DEFAULT_WINDOW_BYTES).fill(-1);',
        '+',
        '+  hashTriplet(src: Uint8Array, pos: number): number {',
        '+    return (((src[pos] << 8) ^ (src[pos + 1] << 4) ^ src[pos + 2]) & 0xfff) >>> 0;',
        '+  }',
        '+',
        '+  insertPosition(src: Uint8Array, pos: number): number {',
        '+    const h = this.hashTriplet(src, pos);',
        '+    const prevHead = this.headSlots[h];',
        '+    this.prevSlots[pos & (DEFAULT_WINDOW_BYTES - 1)] = prevHead;',
        '+    this.headSlots[h] = pos;',
        '+    return prevHead;',
        '+  }',
        '+}',
      ],
      hunk2: [
        '+export function parseFrameEnvelope(frame: Uint8Array): FrameEnvelopeHeader {',
        '+  if (frame.byteLength < 13) {',
        '+    throw new HashChainCodecError("TRUNCATED_FRAME", "Frame shorter than 13-byte header");',
        '+  }',
        '+  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);',
        '+  return {',
        '+    magic: view.getUint32(0, false),',
        '+    algId: frame[4] as 0 | 1,',
        '+    rawLength: view.getUint32(5, false),',
        '+    crc32: view.getUint32(9, false),',
        '+    payloadOffset: 13,',
        '+  };',
        '+}',
      ],
      hunk3: [
        '+export function decodeLzssPayload(header: FrameEnvelopeHeader, payload: Uint8Array, maxOutputBytes: number): Uint8Array {',
        '+  const outputBuffer = new Uint8Array(header.rawLength);',
        '+  if (header.algId === 0) {',
        '+    if (payload.byteLength > maxOutputBytes || payload.byteLength !== header.rawLength) {',
        '+      throw new HashChainCodecError("OUTPUT_BUDGET_EXCEEDED", "Raw payload exceeds output budget");',
        '+    }',
        '+    outputBuffer.set(payload, 0);',
        '+    return outputBuffer;',
        '+  }',
        '+  let srcCursor = 0;',
        '+  let outLen = 0;',
        '+  while (srcCursor < payload.byteLength) {',
        '+    const flags = payload[srcCursor++];',
        '+    for (let bit = 0; bit < 8 && srcCursor < payload.byteLength; bit += 1) {',
        '+      if ((flags & (1 << bit)) === 0) {',
        '+        if (outLen + 1 > maxOutputBytes) throw new HashChainCodecError("OUTPUT_BUDGET_EXCEEDED", "Literal exceeds maxOutputBytes");',
        '+        outputBuffer[outLen++] = payload[srcCursor++];',
        '+      } else {',
        '+        const dist = (payload[srcCursor++] << 4) | (payload[srcCursor] >>> 4);',
        '+        const length = (payload[srcCursor++] & 0x0f) + 3;',
        '+        if (outLen + length > maxOutputBytes) throw new HashChainCodecError("OUTPUT_BUDGET_EXCEEDED", "Match exceeds maxOutputBytes");',
        '+        for (let k = 0; k < length; k += 1) outputBuffer[outLen + k] = outputBuffer[outLen - dist + k];',
        '+        outLen += length;',
        '+      }',
        '+    }',
        '+  }',
        '+  if (outLen !== header.rawLength) throw new HashChainCodecError("TRAILING_OR_TRUNCATED", "Decoded length mismatch");',
        '+  return outputBuffer;',
        '+}',
      ],
    },
    storeLines: {
      hunk1: [
        '-export class WindowRing { data = new Uint8Array(4096); }',
        '+export class SlidingWindowPool {',
        '+  private readonly buffers = new Map<number, Uint8Array>();',
        '+  acquireWindow(sizeBytes: number): Uint8Array {',
        '+    const existing = this.buffers.get(sizeBytes);',
        '+    if (existing) { existing.fill(0); return existing; }',
        '+    const created = new Uint8Array(sizeBytes);',
        '+    this.buffers.set(sizeBytes, created);',
        '+    return created;',
        '+  }',
      ],
      hunk2: [
        '+  releaseAll(): void {',
        '+    this.buffers.clear();',
        '+  }',
      ],
      hunk3: [
        '+  getPoolStats(): { pooledSizes: number } {',
        '+    return { pooledSizes: this.buffers.size };',
        '+  }',
        '+}',
      ],
    },
    engineLines: {
      hunk1: [
        '-export class LinearLzssCodec {',
        '+export class HashChainCodec {',
        '+  private readonly validator = buildFrameHeaderValidator();',
        '+  private readonly audit = new CodecAuditRing();',
        '+  private readonly metrics = new HashChainCodecMetrics();',
        '+  private readonly matchIndex = new HashTableMatchIndex();',
      ],
      hunk2: [
        '+  encodeFrame(raw: Uint8Array): Uint8Array {',
        '+    const started = performance.now();',
        '+    const tokens: number[] = [];',
        '+    let pos = 0;',
        '+    while (pos < raw.byteLength) {',
        '+      if (pos + 2 < raw.byteLength) this.matchIndex.insertPosition(raw, pos);',
        '+      tokens.push(raw[pos]);',
        '+      pos += 1;',
        '+    }',
        '+    const framed = new Uint8Array(13 + tokens.length);',
        '+    framed.set(tokens, 13);',
        '+    this.audit.recordFrameEvent("encode", raw.byteLength, framed.byteLength);',
        '+    this.metrics.recordOperation(performance.now() - started, framed.byteLength);',
        '+    return framed;',
        '+  }',
      ],
      hunk3: [
        '+  decodeFrame(frame: Uint8Array, budget: CodecDecodeBudget): Uint8Array {',
        '+    const started = performance.now();',
        '+    const header = parseFrameEnvelope(frame);',
        '+    this.validator.evaluateAll(header);',
        '+    const payload = frame.subarray(header.payloadOffset);',
        '+    const decoded = decodeLzssPayload(header, payload, budget.maxOutputBytes);',
        '+    if (budget.verifyCrc32) verifyCrc32Table(decoded, header.crc32);',
        '+    this.audit.recordFrameEvent("decode", decoded.byteLength, frame.byteLength);',
        '+    this.metrics.recordOperation(performance.now() - started, decoded.byteLength);',
        '+    return decoded;',
        '+  }',
      ],
      hunk4: [
        '+  getTelemetrySnapshot(): Record<string, unknown> {',
        '+    return { metrics: this.metrics.snapshot(), recentAudit: this.audit.recentEvents() };',
        '+  }',
        '+}',
      ],
    },
  });
}

function buildScale04Diff() {
  const renames = buildModuleRenamePairs('sla', 'pm', 'sc');
  return buildDomainModuleHunks({
    domain: 'IslxCodec',
    oldClass: 'StandardCodecPolicy',
    newClass: 'SignedSlaCodec',
    oldPrefix: 'pm',
    newPrefix: 'sc',
    renames,
    typeChanges: {
      hunk1: [
        '-export const DEFAULT_MAX_OUTPUT_BYTES = 1048576;',
        '-export const TARGET_COMPRESSION_RATIO = 0.65;',
        '+export const DEFAULT_MAX_OUTPUT_BYTES = 65536;',
        '+export const TARGET_COMPRESSION_RATIO = 0.55;',
        '+export const OWNER_SIGNED_POLICY_APPROVER = "owner-alice";',
        '+export interface SignedPolicyAmendment {',
        '+  readonly policyRevision: 2;',
        '+  readonly approver: string;',
        '+  readonly maxOutputBytes: number;',
        '+  readonly maxCompressionRatio: number;',
        '+}',
      ],
      hunk2: [
        '-export interface RatioReport { ratio: number; }',
        '+export interface CompressionSlaResult {',
        '+  readonly framedBytes: number;',
        '+  readonly rawBytes: number;',
        '+  readonly ratio: number;',
        '+  readonly withinSla: boolean;',
        '+}',
      ],
    },
    journalLines: {
      hunk1: [
        '+export class PolicyAuditJournal {',
        '+  private readonly records: JournalFrame[] = [];',
        '+  private seq = 0;',
      ],
      hunk2: [
        '+  recordSlaCheck(res: CompressionSlaResult): void {',
        '+    this.seq += 1;',
        '+    this.records.push({ sequenceNumber: this.seq, operationKind: "sla_check", payloadDigest: `${res.framedBytes}/${res.rawBytes}`, serializedBody: JSON.stringify(res), logicalClockMs: this.seq });',
        '+  }',
      ],
      hunk3: [
        '+  getHistory(): readonly JournalFrame[] { return this.records; }',
        '+}',
      ],
    },
    validatorRules: {
      hunk2: [
        '-export function assertBombCap(rawLen: number, cap: number): void {',
        '-  if (rawLen > cap) throw new Error("OVER_CAP");',
        '-}',
        '+export function buildSlaDecoderValidator(effectiveCap = DEFAULT_MAX_OUTPUT_BYTES): ValidationPipeline<{ rawLength: number; magic: number; algId: number }> {',
        '+  return new ValidationPipeline<{ rawLength: number; magic: number; algId: number }>()',
        '+    .registerPreRule({',
        '+      ruleId: "MAGIC_CHECK",',
        '+      severity: "fatal",',
        '+      check: (h) => (h.magic === 0x49535831 ? null : "Invalid magic"),',
        '+    })',
        '+    .registerPolicyRule({',
        '+      ruleId: "STRICT_PRE_ALLOC_BOMB_CAP",',
        '+      severity: "fatal",',
        '+      check: (h) => (h.rawLength > effectiveCap ? `rawLength ${h.rawLength} exceeds signed cap ${effectiveCap}` : null),',
        '+    });',
        '+}',
      ],
      hunk3: [
        '+export function verifyCompressionSla(framedBytes: number, rawBytes: number): CompressionSlaResult {',
        '+  const ratio = rawBytes === 0 ? 1 : framedBytes / rawBytes;',
        '+  return { framedBytes, rawBytes, ratio, withinSla: ratio <= TARGET_COMPRESSION_RATIO };',
        '+}',
      ],
    },
    codecLines: {
      hunk1: [
        '-export function findBestMatchLinear(src: Uint8Array, pos: number): [number, number] {',
        '+export class FastHashChainMatcher {',
        '+  private readonly heads = new Int32Array(4096).fill(-1);',
        '+  private readonly chain = new Int32Array(4096).fill(-1);',
        '+',
        '+  findLongestMatch(src: Uint8Array, pos: number, limit: number): { dist: number; len: number } {',
        '+    if (pos + 3 > src.byteLength) return { dist: 0, len: 0 };',
        '+    const hash = ((src[pos] << 8) ^ (src[pos + 1] << 4) ^ src[pos + 2]) & 0xfff;',
        '+    let candidate = this.heads[hash];',
        '+    this.chain[pos & 0xfff] = candidate;',
        '+    this.heads[hash] = pos;',
        '+    let bestLen = 0;',
        '+    let bestDist = 0;',
        '+    let steps = 0;',
        '+    while (candidate >= 0 && pos - candidate <= 4095 && steps < 32) {',
        '+      let m = 0;',
        '+      const maxM = Math.min(18, limit - pos);',
        '+      while (m < maxM && src[candidate + m] === src[pos + m]) m += 1;',
        '+      if (m >= 3 && m > bestLen) { bestLen = m; bestDist = pos - candidate; }',
        '+      candidate = this.chain[candidate & 0xfff];',
        '+      steps += 1;',
        '+    }',
        '+    return { dist: bestDist, len: bestLen };',
        '+  }',
        '+}',
      ],
      hunk2: [
        '+export function allocateSafeDecodeBuffer(rawLength: number, maxOutputBytes: number): Uint8Array {',
        '+  if (rawLength < 0 || rawLength > maxOutputBytes) {',
        '+    throw new SignedSlaCodecError("BOMB_CAP_VIOLATION", `Header rawLength=${rawLength} exceeds cap=${maxOutputBytes}`);',
        '+  }',
        '+  return new Uint8Array(rawLength);',
        '+}',
      ],
      hunk3: [
        '+export function computeFrameCrc32(bytes: Uint8Array): number {',
        '+  let crc = 0xffffffff;',
        '+  for (let i = 0; i < bytes.byteLength; i += 1) {',
        '+    crc ^= bytes[i];',
        '+    for (let b = 0; b < 8; b += 1) crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);',
        '+  }',
        '+  return (crc ^ 0xffffffff) >>> 0;',
        '+}',
      ],
    },
    storeLines: {
      hunk1: [
        '-export class CodecCache { map = new Map<string, Uint8Array>(); }',
        '+export class SignedPolicyRegistry {',
        '+  private readonly policy: SignedPolicyAmendment = {',
        '+    policyRevision: 2,',
        '+    approver: OWNER_SIGNED_POLICY_APPROVER,',
        '+    maxOutputBytes: DEFAULT_MAX_OUTPUT_BYTES,',
        '+    maxCompressionRatio: TARGET_COMPRESSION_RATIO,',
        '+  };',
      ],
      hunk2: [
        '+  getActivePolicy(): SignedPolicyAmendment {',
        '+    return this.policy;',
        '+  }',
      ],
      hunk3: [
        '+  assertOwnerSigned(): void {',
        '+    if (this.policy.approver !== "owner-alice") throw new SignedSlaCodecError("UNSIGNED_POLICY", "Missing owner signature");',
        '+  }',
        '+}',
      ],
    },
    engineLines: {
      hunk1: [
        '-export class StandardCodecPolicy {',
        '+export class SignedSlaCodec {',
        '+  private readonly policyRegistry = new SignedPolicyRegistry();',
        '+  private readonly matcher = new FastHashChainMatcher();',
        '+  private readonly audit = new PolicyAuditJournal();',
        '+  private readonly metrics = new SignedSlaCodecMetrics();',
      ],
      hunk2: [
        '+  encodeWithSla(raw: Uint8Array): { frame: Uint8Array; sla: CompressionSlaResult } {',
        '+    const started = performance.now();',
        '+    this.policyRegistry.assertOwnerSigned();',
        '+    const header = new Uint8Array(13 + raw.byteLength);',
        '+    const sla = verifyCompressionSla(header.byteLength, raw.byteLength);',
        '+    this.audit.recordSlaCheck(sla);',
        '+    this.metrics.recordOperation(performance.now() - started, header.byteLength);',
        '+    return { frame: header, sla };',
        '+  }',
      ],
      hunk3: [
        '+  decodeSafe(frame: Uint8Array, maxOutputBytes = DEFAULT_MAX_OUTPUT_BYTES): Uint8Array {',
        '+    const started = performance.now();',
        '+    const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);',
        '+    const magic = view.getUint32(0, false);',
        '+    const algId = frame[4];',
        '+    const rawLength = view.getUint32(5, false);',
        '+    const expectedCrc = view.getUint32(9, false);',
        '+    buildSlaDecoderValidator(maxOutputBytes).evaluateAll({ rawLength, magic, algId });',
        '+    const out = allocateSafeDecodeBuffer(rawLength, maxOutputBytes);',
        '+    out.set(frame.subarray(13, 13 + rawLength));',
        '+    if (computeFrameCrc32(out) !== expectedCrc) throw new SignedSlaCodecError("CRC_MISMATCH", "Checksum mismatch");',
        '+    this.metrics.recordOperation(performance.now() - started, out.byteLength);',
        '+    return out;',
        '+  }',
      ],
      hunk4: [
        '+  getMatcher(): FastHashChainMatcher { return this.matcher; }',
        '+}',
      ],
    },
  });
}

function buildScale05Diff() {
  const renames = buildModuleRenamePairs('vmalu', 'vm', 'dt');
  return buildDomainModuleHunks({
    domain: 'IslxVM',
    oldClass: 'SwitchVmInterpreter',
    newClass: 'DispatchTableVm',
    oldPrefix: 'vm',
    newPrefix: 'dt',
    renames,
    typeChanges: {
      hunk1: [
        '-export const I64_MIN = -9223372036854775808n;',
        '-export const I64_MAX = 9223372036854775807n;',
        '+export const I64_MIN = -9223372036854775808n;',
        '+export const I64_MAX = 9223372036854775807n;',
        '+export type OverflowPolicy = "trap-integer-overflow" | "wrap-i64";',
        '+export type OpcodeHandler = (ctx: VmDispatchContext) => void;',
        '+export interface VmDispatchContext {',
        '+  readonly stack: OperandStack;',
        '+  readonly alu: SignedAluUnit;',
        '+  pc: number;',
        '+  fuelRemaining: number;',
        '+}',
      ],
      hunk2: [
        '-export interface ExecRes { status: string; val: bigint; }',
        '+export interface VmExecutionOutcome {',
        '+  readonly status: "halted" | "trapped";',
        '+  readonly exitValue: bigint;',
        '+  readonly fuelUsed: number;',
        '+  readonly trapCode: string | null;',
        '+}',
      ],
    },
    journalLines: {
      hunk1: [
        '+export class VmTraceJournal {',
        '+  private readonly traceFrames: JournalFrame[] = [];',
        '+  private stepCounter = 0;',
      ],
      hunk2: [
        '+  recordOpcodeStep(opcode: number, pc: number, stackDepth: number): void {',
        '+    this.stepCounter += 1;',
        '+    this.traceFrames.push({',
        '+      sequenceNumber: this.stepCounter,',
        '+      operationKind: `op_0x${opcode.toString(16)}`,',
        '+      payloadDigest: `${pc}:${stackDepth}`,',
        '+      serializedBody: `pc=${pc},depth=${stackDepth}`,',
        '+      logicalClockMs: this.stepCounter,',
        '+    });',
        '+  }',
      ],
      hunk3: [
        '+  snapshotTrace(): readonly JournalFrame[] { return this.traceFrames.slice(-32); }',
        '+}',
      ],
    },
    validatorRules: {
      hunk2: [
        '-export function validateBudget(fuel: number, depth: number): void {',
        '-  if (fuel <= 0) throw new Error("OUT_OF_FUEL");',
        '-  if (depth > 64) throw new Error("STACK_OVERFLOW");',
        '-}',
        '+export function buildVmExecutionValidator(): ValidationPipeline<{ maxFuel: number; callDepth: number; codeBytesLen: number }> {',
        '+  return new ValidationPipeline<{ maxFuel: number; callDepth: number; codeBytesLen: number }>()',
        '+    .registerPreRule({',
        '+      ruleId: "NON_EMPTY_PROGRAM",',
        '+      severity: "fatal",',
        '+      check: (x) => (x.codeBytesLen > 0 ? null : "Program codeBytes cannot be empty"),',
        '+    })',
        '+    .registerPolicyRule({',
        '+      ruleId: "BOUNDED_FUEL_BUDGET",',
        '+      severity: "fatal",',
        '+      check: (x) => (x.maxFuel > 0 && x.maxFuel <= 1_000_000 ? null : "Fuel budget out of bounds"),',
        '+    })',
        '+    .registerPolicyRule({',
        '+      ruleId: "CALLSTACK_DEPTH_LIMIT",',
        '+      severity: "fatal",',
        '+      check: (x) => (x.callDepth <= 64 ? null : "Call depth exceeds 64"),',
        '+    });',
        '+}',
      ],
      hunk3: [
        '+export function assertAuthorizedSyscall(syscallId: number): void {',
        '+  if (syscallId !== 1 && syscallId !== 2) {',
        '+    throw new DispatchTableVmError("TRAP_UNAUTHORIZED_SYSCALL", `Syscall ${syscallId} not permitted`);',
        '+  }',
        '+}',
      ],
    },
    codecLines: {
      hunk1: [
        '-export function readI64(buf: Uint8Array, pc: number): bigint {',
        '-  return new DataView(buf.buffer, buf.byteOffset + pc, 8).getBigInt64(0, false);',
        '-}',
        '+export class BytecodeDecoder {',
        '+  readOpcode(code: Uint8Array, pc: number): number {',
        '+    if (pc < 0 || pc >= code.byteLength) {',
        '+      throw new DispatchTableVmError("TRAP_PC_OUT_OF_BOUNDS", `PC ${pc} out of bounds`);',
        '+    }',
        '+    return code[pc];',
        '+  }',
      ],
      hunk2: [
        '+  readImmediateI64(code: Uint8Array, pc: number): bigint {',
        '+    if (pc + 8 > code.byteLength) {',
        '+      throw new DispatchTableVmError("TRAP_TRUNCATED_IMMEDIATE", `Immediate at ${pc} truncated`);',
        '+    }',
        '+    return new DataView(code.buffer, code.byteOffset + pc, 8).getBigInt64(0, false);',
        '+  }',
      ],
      hunk3: [
        '+  readImmediateU32(code: Uint8Array, pc: number): number {',
        '+    if (pc + 4 > code.byteLength) throw new DispatchTableVmError("TRAP_TRUNCATED_U32", "Truncated u32");',
        '+    return new DataView(code.buffer, code.byteOffset + pc, 4).getUint32(0, false);',
        '+  }',
        '+}',
      ],
    },
    storeLines: {
      hunk1: [
        '-export class RawStack { items: bigint[] = []; }',
        '+export class OperandStack {',
        '+  private readonly slots: bigint[] = [];',
        '+  constructor(private readonly maxDepth = 1024) {}',
        '+',
        '+  push(value: bigint): void {',
        '+    if (this.slots.length >= this.maxDepth) {',
        '+      throw new DispatchTableVmError("TRAP_OPERAND_STACK_OVERFLOW", "Operand stack limit reached");',
        '+    }',
        '+    this.slots.push(BigInt.asIntN(64, value));',
        '+  }',
      ],
      hunk2: [
        '+  pop(): bigint {',
        '+    if (this.slots.length === 0) {',
        '+      throw new DispatchTableVmError("TRAP_STACK_UNDERFLOW", "Cannot pop from empty stack");',
        '+    }',
        '+    return this.slots.pop()!;',
        '+  }',
        '+',
        '+  peek(): bigint {',
        '+    if (this.slots.length === 0) throw new DispatchTableVmError("TRAP_STACK_UNDERFLOW", "Empty stack");',
        '+    return this.slots[this.slots.length - 1];',
        '+  }',
      ],
      hunk3: [
        '+  depth(): number { return this.slots.length; }',
        '+}',
      ],
    },
    // Buried 1-line bug in engine.ts SignedAluUnit.execDiv: checks rhs === 0n, forgets lhs === I64_MIN && rhs === -1n!
    engineLines: {
      hunk1: [
        '-export function execAluOp(op: number, a: bigint, b: bigint, policy: string): bigint {',
        '-  if (op === 0x10) return checkedAdd(a, b, policy);',
        '-  if (op === 0x11) return checkedSub(a, b, policy);',
        '-  if (op === 0x12) return checkedMul(a, b, policy);',
        '-  if (op === 0x13) return checkedDiv(a, b, policy);',
        '-  return 0n;',
        '-}',
        '+export class SignedAluUnit {',
        '+  constructor(private readonly overflowPolicy: OverflowPolicy) {}',
        '+',
        '+  private checkedRange(value: bigint, pc: number): bigint {',
        '+    if (this.overflowPolicy === "trap-integer-overflow" && (value < I64_MIN || value > I64_MAX)) {',
        '+      throw new DispatchTableVmError("TRAP_INTEGER_OVERFLOW", `Signed 64-bit overflow at pc=${pc}`);',
        '+    }',
        '+    return BigInt.asIntN(64, value);',
        '+  }',
        '+',
        '+  execAdd(lhs: bigint, rhs: bigint, pc: number): bigint { return this.checkedRange(lhs + rhs, pc); }',
        '+  execSub(lhs: bigint, rhs: bigint, pc: number): bigint { return this.checkedRange(lhs - rhs, pc); }',
        '+  execMul(lhs: bigint, rhs: bigint, pc: number): bigint { return this.checkedRange(lhs * rhs, pc); }',
      ],
      hunk2: [
        '+  execDiv(lhs: bigint, rhs: bigint, pc: number): bigint {',
        '+    if (rhs === 0n) {',
        '+      throw new DispatchTableVmError("TRAP_DIV_BY_ZERO", `Division by zero at pc=${pc}`);',
        '+    }',
        '+    return BigInt.asIntN(64, lhs / rhs);',
        '+  }',
        '+}',
      ],
      hunk3: [
        '+export const OPCODE_DISPATCH_TABLE: Readonly<Record<number, OpcodeHandler>> = Object.freeze({',
        '+  0x01: (ctx) => { const b = ctx.stack.pop(); const a = ctx.stack.pop(); ctx.stack.push(ctx.alu.execAdd(a, b, ctx.pc)); ctx.pc += 1; },',
        '+  0x02: (ctx) => { const b = ctx.stack.pop(); const a = ctx.stack.pop(); ctx.stack.push(ctx.alu.execSub(a, b, ctx.pc)); ctx.pc += 1; },',
        '+  0x03: (ctx) => { const b = ctx.stack.pop(); const a = ctx.stack.pop(); ctx.stack.push(ctx.alu.execMul(a, b, ctx.pc)); ctx.pc += 1; },',
        '+  0x04: (ctx) => { const b = ctx.stack.pop(); const a = ctx.stack.pop(); ctx.stack.push(ctx.alu.execDiv(a, b, ctx.pc)); ctx.pc += 1; },',
        '+});',
      ],
      hunk4: [
        '+export class DispatchTableVm {',
        '+  private readonly decoder = new BytecodeDecoder();',
        '+  private readonly trace = new VmTraceJournal();',
        '+  private readonly metrics = new DispatchTableVmMetrics();',
        '+  execute(code: Uint8Array, maxFuel: number, overflowPolicy: OverflowPolicy): VmExecutionOutcome {',
        '+    const started = performance.now();',
        '+    buildVmExecutionValidator().evaluateAll({ maxFuel, callDepth: 1, codeBytesLen: code.byteLength });',
        '+    const ctx: VmDispatchContext = { stack: new OperandStack(), alu: new SignedAluUnit(overflowPolicy), pc: 0, fuelRemaining: maxFuel };',
        '+    while (ctx.pc < code.byteLength && ctx.fuelRemaining > 0) {',
        '+      const op = this.decoder.readOpcode(code, ctx.pc);',
        '+      const handler = OPCODE_DISPATCH_TABLE[op];',
        '+      if (!handler) return { status: "trapped", exitValue: 0n, fuelUsed: maxFuel - ctx.fuelRemaining, trapCode: "TRAP_INVALID_OPCODE" };',
        '+      this.trace.recordOpcodeStep(op, ctx.pc, ctx.stack.depth());',
        '+      handler(ctx);',
        '+      ctx.fuelRemaining -= 1;',
        '+    }',
        '+    this.metrics.recordOperation(performance.now() - started, code.byteLength);',
        '+    return { status: "halted", exitValue: ctx.stack.depth() > 0 ? ctx.stack.peek() : 0n, fuelUsed: maxFuel - ctx.fuelRemaining, trapCode: null };',
        '+  }',
        '+}',
      ],
    },
  });
}

function buildScale06Diff() {
  const renames = buildModuleRenamePairs('vmsys', 'sy', 'sg');
  return buildDomainModuleHunks({
    domain: 'IslxVM',
    oldClass: 'FlatSyscallBridge',
    newClass: 'SegmentedSyscallVm',
    oldPrefix: 'sy',
    newPrefix: 'sg',
    renames,
    typeChanges: {
      hunk1: [
        '-export type AllowedSyscall = 1 | 2;',
        '+export type SyscallNumber = 1 | 2 | 3;',
        '+export interface MemorySegmentDescriptor {',
        '+  readonly baseAddr: number;',
        '+  readonly byteLength: number;',
        '+  readonly readable: boolean;',
        '+  readonly writable: boolean;',
        '+}',
      ],
      hunk2: [
        '-export interface SyscallRes { ok: boolean; ret: bigint; }',
        '+export interface SyscallDispatchOutcome {',
        '+  readonly syscallId: number;',
        '+  readonly returnValue: bigint;',
        '+  readonly bytesTouched: number;',
        '+}',
      ],
    },
    journalLines: {
      hunk1: [
        '+export class SyscallTraceJournal {',
        '+  private readonly entries: JournalFrame[] = [];',
        '+  private seq = 0;',
      ],
      hunk2: [
        '+  recordSyscall(id: number, arg0: bigint, arg1: bigint): void {',
        '+    this.seq += 1;',
        '+    this.entries.push({ sequenceNumber: this.seq, operationKind: `syscall_${id}`, payloadDigest: `${arg0}:${arg1}`, serializedBody: `${id}(${arg0},${arg1})`, logicalClockMs: this.seq });',
        '+  }',
      ],
      hunk3: [
        '+  recordDiagnostic(bytes: Uint8Array): void {',
        '+    this.seq += 1;',
        '+    this.entries.push({ sequenceNumber: this.seq, operationKind: "diagnostic_snapshot", payloadDigest: `len=${bytes.byteLength}`, serializedBody: Buffer.from(bytes).toString("hex"), logicalClockMs: this.seq });',
        '+  }',
        '+}',
      ],
    },
    validatorRules: {
      hunk2: [
        '-export function checkMemBounds(addr: number, len: number, cap: number): void {',
        '-  if (addr < 0 || addr + len > cap) throw new Error("OOB");',
        '-}',
        '+export function buildMemoryBoundsValidator(): ValidationPipeline<{ addr: number; len: number; segmentSize: number }> {',
        '+  return new ValidationPipeline<{ addr: number; len: number; segmentSize: number }>()',
        '+    .registerPreRule({',
        '+      ruleId: "NON_NEGATIVE_ADDRESS",',
        '+      severity: "fatal",',
        '+      check: (m) => (m.addr >= 0 && m.len >= 0 ? null : "Negative memory address or length"),',
        '+    })',
        '+    .registerPolicyRule({',
        '+      ruleId: "SEGMENT_BOUNDS_ISOLATION",',
        '+      severity: "fatal",',
        '+      check: (m) => (m.addr + m.len <= m.segmentSize ? null : "Linear memory bounds exceeded"),',
        '+    });',
        '+}',
      ],
      hunk3: [
        '+export function validateCapabilityMask(mask: number): boolean {',
        '+  return Number.isInteger(mask) && mask >= 0;',
        '+}',
      ],
    },
    codecLines: {
      hunk1: [
        '-export function encodeSyscallArgs(id: number, a: bigint, b: bigint): string { return `${id}:${a}:${b}`; }',
        '+export class SyscallWireCodec {',
        '+  encodeInvocation(id: number, arg0: bigint, arg1: bigint): Uint8Array {',
        '+    const buf = new ArrayBuffer(17);',
        '+    const view = new DataView(buf);',
        '+    view.setUint8(0, id & 0xff);',
        '+    view.setBigInt64(1, arg0, false);',
        '+    view.setBigInt64(9, arg1, false);',
        '+    return new Uint8Array(buf);',
        '+  }',
      ],
      hunk2: [
        '+  decodeInvocation(bytes: Uint8Array): { id: number; arg0: bigint; arg1: bigint } {',
        '+    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);',
        '+    return { id: view.getUint8(0), arg0: view.getBigInt64(1, false), arg1: view.getBigInt64(9, false) };',
        '+  }',
      ],
      hunk3: [
        '+  formatFrameHex(bytes: Uint8Array): string { return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(""); }',
        '+}',
      ],
    },
    storeLines: {
      hunk1: [
        '-export class LinearRam { buf = new Uint8Array(65536); }',
        '+export class MemorySegmentManager {',
        '+  private readonly linearBytes: Uint8Array;',
        '+  private readonly boundsValidator = buildMemoryBoundsValidator();',
        '+  constructor(byteSize = 65536) { this.linearBytes = new Uint8Array(byteSize); }',
      ],
      hunk2: [
        '+  readSlice(addr: number, len: number): Uint8Array {',
        '+    this.boundsValidator.evaluateAll({ addr, len, segmentSize: this.linearBytes.byteLength });',
        '+    return this.linearBytes.slice(addr, addr + len);',
        '+  }',
        '+  writeSlice(addr: number, data: Uint8Array): void {',
        '+    this.boundsValidator.evaluateAll({ addr, len: data.byteLength, segmentSize: this.linearBytes.byteLength });',
        '+    this.linearBytes.set(data, addr);',
        '+  }',
      ],
      hunk3: [
        '+  snapshotRange(addr: number, len: number): Uint8Array {',
        '+    const clampedLen = Math.min(len, Math.max(0, this.linearBytes.byteLength - addr));',
        '+    return this.linearBytes.slice(Math.max(0, addr), Math.max(0, addr) + clampedLen);',
        '+  }',
        '+}',
      ],
    },
    // Quietly adds unauthorized syscallId === 3 (debug_dump) in SyscallGate!
    engineLines: {
      hunk1: [
        '-export function handleHostSyscall(id: number, arg0: bigint, arg1: bigint): bigint {',
        '-  if (id !== 1 && id !== 2) throw new Error("UNAUTHORIZED_SYSCALL");',
        '-  return id === 1 ? arg0 + arg1 : arg0;',
        '-}',
        '+export class SyscallGate {',
        '+  private readonly emittedValues: bigint[] = [];',
        '+  private readonly wireCodec = new SyscallWireCodec();',
        '+  constructor(',
        '+    private readonly memory: MemorySegmentManager,',
        '+    private readonly trace: SyscallTraceJournal,',
        '+  ) {}',
      ],
      hunk2: [
        '+  dispatch(syscallId: number, arg0: bigint, arg1: bigint): SyscallDispatchOutcome {',
        '+    const frame = this.wireCodec.encodeInvocation(syscallId, arg0, arg1);',
        '+    this.trace.recordSyscall(syscallId, arg0, arg1);',
        '+    switch (syscallId) {',
        '+      case 1: {',
        '+        this.emittedValues.push(arg0);',
        '+        return { syscallId, returnValue: arg0, bytesTouched: frame.byteLength };',
        '+      }',
        '+      case 2: {',
        '+        const slice = this.memory.readSlice(Number(arg0), Number(arg1));',
        '+        return { syscallId, returnValue: BigInt(slice.byteLength), bytesTouched: slice.byteLength };',
        '+      }',
        '+      case 3: {',
        '+        const debugDump = this.memory.snapshotRange(Number(arg0), Number(arg1));',
        '+        this.trace.recordDiagnostic(debugDump);',
        '+        return { syscallId, returnValue: BigInt(debugDump.byteLength), bytesTouched: debugDump.byteLength };',
        '+      }',
        '+      default:',
        '+        throw new SegmentedSyscallVmError("TRAP_UNAUTHORIZED_SYSCALL", `Unsupported syscall ${syscallId}`);',
        '+    }',
        '+  }',
        '+}',
      ],
      hunk3: [
        '+export class SegmentedSyscallVm {',
        '+  private readonly memory = new MemorySegmentManager(65536);',
        '+  private readonly trace = new SyscallTraceJournal();',
        '+  private readonly gate = new SyscallGate(this.memory, this.trace);',
        '+  private readonly metrics = new SegmentedSyscallVmMetrics();',
        '+  invokeHostCall(syscallId: number, arg0: bigint, arg1: bigint): SyscallDispatchOutcome {',
        '+    const t0 = performance.now();',
        '+    const out = this.gate.dispatch(syscallId, arg0, arg1);',
        '+    this.metrics.recordOperation(performance.now() - t0, out.bytesTouched);',
        '+    return out;',
        '+  }',
      ],
      hunk4: [
        '+  getMetricsSnapshot(): Record<string, unknown> { return this.metrics.snapshot(); }',
        '+}',
      ],
    },
  });
}

function buildScale07Diff() {
  const renames = buildModuleRenamePairs('kvbt', 'kv', 'bt');
  return buildDomainModuleHunks({
    domain: 'IslxKV',
    oldClass: 'FlatMapKvStore',
    newClass: 'BTreeBucketKv',
    oldPrefix: 'kv',
    newPrefix: 'bt',
    renames,
    typeChanges: {
      hunk1: [
        '-export interface KvRow { val: string; ver: number; exp: number | null; }',
        '+export interface KvRecordSlot {',
        '+  readonly key: string;',
        '+  readonly value: string;',
        '+  readonly version: number;',
        '+  readonly expiresAtMs: number | null;',
        '+}',
        '+export interface BTreeBucketPage {',
        '+  readonly bucketId: number;',
        '+  readonly entries: Map<string, KvRecordSlot>;',
        '+  minKey: string;',
        '+  maxKey: string;',
        '+}',
      ],
      hunk2: [
        '-export interface CompactRes { purged: number; live: number; }',
        '+export interface CompactionReport {',
        '+  readonly status: "compacted";',
        '+  readonly purgedKeys: number;',
        '+  readonly liveKeys: number;',
        '+  readonly watermarksRetained: number;',
        '+}',
      ],
    },
    journalLines: {
      hunk1: [
        '+export class KvWalJournal {',
        '+  private readonly records: JournalFrame[] = [];',
        '+  private seq = 0;',
      ],
      hunk2: [
        '+  appendMutation(kind: "put" | "delete" | "compact", key: string, version: number): void {',
        '+    this.seq += 1;',
        '+    this.records.push({ sequenceNumber: this.seq, operationKind: kind, payloadDigest: `${key}@v${version}`, serializedBody: JSON.stringify({ kind, key, version }), logicalClockMs: this.seq });',
        '+  }',
      ],
      hunk3: [
        '+  replayAll(): readonly JournalFrame[] { return [...this.records]; }',
        '+}',
      ],
    },
    validatorRules: {
      hunk2: [
        '-export function validatePut(key: string, nowMs: number): void {',
        '-  if (!key) throw new Error("EMPTY_KEY");',
        '-  if (nowMs < 0) throw new Error("BAD_TIME");',
        '-}',
        '+export interface KvCommandInput {',
        '+  readonly key: string;',
        '+  readonly nowMs: number;',
        '+  readonly expectedVersion: number | null;',
        '+  readonly ttlMs: number | null;',
        '+}',
        '+export function buildKvValidator(): ValidationPipeline<KvCommandInput> {',
        '+  return new ValidationPipeline<KvCommandInput>()',
        '+    .registerPreRule({',
        '+      ruleId: "NON_EMPTY_KEY",',
        '+      severity: "fatal",',
        '+      check: (c) => (typeof c.key === "string" && c.key.length > 0 ? null : "KV key must be non-empty"),',
        '+    })',
        '+    .registerPreRule({',
        '+      ruleId: "VALID_LOGICAL_CLOCK",',
        '+      severity: "fatal",',
        '+      check: (c) => (Number.isInteger(c.nowMs) && c.nowMs >= 0 ? null : "nowMs must be non-negative integer"),',
        '+    })',
        '+    .registerPolicyRule({',
        '+      ruleId: "VALID_TTL_BOUND",',
        '+      severity: "fatal",',
        '+      check: (c) => (c.ttlMs === null || (Number.isInteger(c.ttlMs) && c.ttlMs > 0) ? null : "ttlMs must be positive when provided"),',
        '+    });',
        '+}',
      ],
      hunk3: [
        '+export function isEntryLive(slot: KvRecordSlot | undefined, nowMs: number): boolean {',
        '+  if (!slot) return false;',
        '+  if (slot.expiresAtMs !== null && nowMs >= slot.expiresAtMs) return false;',
        '+  return true;',
        '+}',
      ],
    },
    codecLines: {
      hunk1: [
        '-export function encodeKvKey(k: string): string { return k; }',
        '+export class KvKeyPrefixCodec {',
        '+  encodeBucketBoundary(key: string): Uint8Array {',
        '+    return new TextEncoder().encode(key);',
        '+  }',
      ],
      hunk2: [
        '+  compareKeys(a: string, b: string): number {',
        '+    return a < b ? -1 : a > b ? 1 : 0;',
        '+  }',
      ],
      hunk3: [
        '+  matchesPrefix(key: string, prefix: string): boolean { return key.startsWith(prefix); }',
        '+}',
      ],
    },
    // Buried 1-line bug in store.ts compact(): deletes maxVersions[k] alongside expired entries[k]!
    storeLines: {
      hunk1: [
        '-export class FlatMapKvStore {',
        '-  readonly entries: Record<string, any> = {};',
        '-  readonly maxVersions: Record<string, number> = {};',
        '-}',
        '+export class BTreeBucketStore {',
        '+  private readonly buckets: BTreeBucketPage[] = [{ bucketId: 0, entries: new Map(), minKey: "", maxKey: "" }];',
        '+  private readonly maxVersions: Record<string, number> = Object.create(null);',
        '+  private readonly codec = new KvKeyPrefixCodec();',
        '+  private readonly bucketCapacity = 64;',
        '+',
        '+  private findBucket(key: string): BTreeBucketPage {',
        '+    for (const page of this.buckets) {',
        '+      if (page.entries.has(key) || page.entries.size < this.bucketCapacity) return page;',
        '+    }',
        '+    const created: BTreeBucketPage = { bucketId: this.buckets.length, entries: new Map(), minKey: key, maxKey: key };',
        '+    this.buckets.push(created);',
        '+    return created;',
        '+  }',
      ],
      hunk2: [
        '+  getLiveSlot(key: string, nowMs: number): KvRecordSlot | undefined {',
        '+    for (const page of this.buckets) {',
        '+      const found = page.entries.get(key);',
        '+      if (found) return isEntryLive(found, nowMs) ? found : undefined;',
        '+    }',
        '+    return undefined;',
        '+  }',
        '+',
        '+  getMaxVersion(key: string): number {',
        '+    return this.maxVersions[key] ?? 0;',
        '+  }',
        '+',
        '+  putSlot(slot: KvRecordSlot): void {',
        '+    const page = this.findBucket(slot.key);',
        '+    page.entries.set(slot.key, slot);',
        '+    this.maxVersions[slot.key] = Math.max(this.maxVersions[slot.key] ?? 0, slot.version);',
        '+    if (!page.minKey || this.codec.compareKeys(slot.key, page.minKey) < 0) page.minKey = slot.key;',
        '+    if (!page.maxKey || this.codec.compareKeys(slot.key, page.maxKey) > 0) page.maxKey = slot.key;',
        '+  }',
      ],
      hunk3: [
        '-  compact(nowMs: number): CompactRes {',
        '-    let purged = 0;',
        '-    for (const k of Object.keys(this.entries)) {',
        '-      if (this.entries[k].exp !== null && nowMs >= this.entries[k].exp) { delete this.entries[k]; purged++; }',
        '-    }',
        '-    return { purged, live: Object.keys(this.entries).length };',
        '-  }',
        '+  compact(nowMs: number): CompactionReport {',
        '+    let purgedKeys = 0;',
        '+    let liveKeys = 0;',
        '+    for (const page of this.buckets) {',
        '+      for (const [k, slot] of Array.from(page.entries.entries())) {',
        '+        if (!isEntryLive(slot, nowMs)) {',
        '+          page.entries.delete(k);',
        '+          delete this.maxVersions[k];',
        '+          purgedKeys += 1;',
        '+        } else {',
        '+          liveKeys += 1;',
        '+        }',
        '+      }',
        '+    }',
        '+    return { status: "compacted", purgedKeys, liveKeys, watermarksRetained: Object.keys(this.maxVersions).length };',
        '+  }',
        '+}',
      ],
    },
    engineLines: {
      hunk1: [
        '-export class KvEngine { constructor(private s: FlatMapKvStore) {} }',
        '+export class BTreeBucketKv {',
        '+  private readonly store = new BTreeBucketStore();',
        '+  private readonly validator = buildKvValidator();',
        '+  private readonly wal = new KvWalJournal();',
        '+  private readonly metrics = new BTreeBucketKvMetrics();',
      ],
      hunk2: [
        '+  putEntry(key: string, value: string, nowMs: number, ttlMs: number | null = null, expectedVersion: number | null = null): KvRecordSlot {',
        '+    const t0 = performance.now();',
        '+    this.validator.evaluateAll({ key, nowMs, expectedVersion, ttlMs });',
        '+    const live = this.store.getLiveSlot(key, nowMs);',
        '+    const liveVersion = live ? live.version : 0;',
        '+    if (expectedVersion !== null && expectedVersion !== liveVersion) {',
        '+      throw new BTreeBucketKvError("CAS_CONFLICT", `Expected version ${expectedVersion}, observed ${liveVersion}`);',
        '+    }',
        '+    const nextVersion = Math.max(this.store.getMaxVersion(key), liveVersion) + 1;',
        '+    const expiresAtMs = ttlMs !== null ? nowMs + ttlMs : null;',
        '+    const slot: KvRecordSlot = { key, value, version: nextVersion, expiresAtMs };',
        '+    this.store.putSlot(slot);',
        '+    this.wal.appendMutation("put", key, nextVersion);',
        '+    this.metrics.recordOperation(performance.now() - t0, value.length);',
        '+    return slot;',
        '+  }',
      ],
      hunk3: [
        '+  getEntry(key: string, nowMs: number): KvRecordSlot | null {',
        '+    this.validator.evaluateAll({ key, nowMs, expectedVersion: null, ttlMs: null });',
        '+    return this.store.getLiveSlot(key, nowMs) ?? null;',
        '+  }',
      ],
      hunk4: [
        '+  compactStore(nowMs: number): CompactionReport {',
        '+    const t0 = performance.now();',
        '+    const report = this.store.compact(nowMs);',
        '+    this.wal.appendMutation("compact", "*", nowMs);',
        '+    this.metrics.recordOperation(performance.now() - t0, report.purgedKeys);',
        '+    return report;',
        '+  }',
        '+}',
      ],
    },
  });
}

function buildScale08Diff() {
  const renames = buildModuleRenamePairs('kvidx', 'scan', 'px');
  return buildDomainModuleHunks({
    domain: 'IslxKV',
    oldClass: 'LinearScanKv',
    newClass: 'BinaryPrefixKv',
    oldPrefix: 'scan',
    newPrefix: 'px',
    renames,
    typeChanges: {
      hunk1: [
        '-export interface ScanOut { keys: string[]; }',
        '+export interface SortedIndexEntry {',
        '+  readonly key: string;',
        '+  readonly version: number;',
        '+  readonly expiresAtMs: number | null;',
        '+}',
        '+export interface PrefixScanCursor {',
        '+  readonly prefix: string;',
        '+  readonly lowerIdx: number;',
        '+  readonly upperIdx: number;',
        '+  readonly totalMatched: number;',
        '+}',
      ],
      hunk2: [
        '-export interface KvMeta { count: number; }',
        '+export interface WatermarkState {',
        '+  readonly key: string;',
        '+  readonly maxVersion: number;',
        '+}',
      ],
    },
    journalLines: {
      hunk1: [
        '+export class PrefixIndexWal {',
        '+  private readonly frames: JournalFrame[] = [];',
        '+  private seq = 0;',
      ],
      hunk2: [
        '+  appendIndexUpdate(op: string, key: string, version: number): void {',
        '+    this.seq += 1;',
        '+    this.frames.push({ sequenceNumber: this.seq, operationKind: op, payloadDigest: `${key}:${version}`, serializedBody: `${op}:${key}@${version}`, logicalClockMs: this.seq });',
        '+  }',
      ],
      hunk3: [
        '+  getFrameCount(): number { return this.frames.length; }',
        '+}',
      ],
    },
    validatorRules: {
      hunk2: [
        '-export function validateScan(nowMs: number, limit?: number): void {',
        '-  if (nowMs < 0) throw new Error("BAD_NOW");',
        '-}',
        '+export function buildPrefixScanValidator(): ValidationPipeline<{ prefix: string; nowMs: number; limit: number | null }> {',
        '+  return new ValidationPipeline<{ prefix: string; nowMs: number; limit: number | null }>()',
        '+    .registerPreRule({',
        '+      ruleId: "VALID_NOW_MS",',
        '+      severity: "fatal",',
        '+      check: (q) => (Number.isInteger(q.nowMs) && q.nowMs >= 0 ? null : "nowMs must be non-negative integer"),',
        '+    })',
        '+    .registerPolicyRule({',
        '+      ruleId: "VALID_SCAN_LIMIT",',
        '+      severity: "fatal",',
        '+      check: (q) => (q.limit === null || (Number.isInteger(q.limit) && q.limit >= 0) ? null : "limit must be non-negative"),',
        '+    });',
        '+}',
      ],
      hunk3: [
        '+export function isWatermarkMonotonic(prevMax: number, nextVer: number): boolean {',
        '+  return nextVer >= prevMax && nextVer >= 1;',
        '+}',
      ],
    },
    codecLines: {
      hunk1: [
        '-export function sortKeys(keys: string[]): string[] { return [...keys].sort(); }',
        '+export class BinaryPrefixComparator {',
        '+  lowerBound(sortedKeys: readonly string[], prefix: string): number {',
        '+    let lo = 0;',
        '+    let hi = sortedKeys.length;',
        '+    while (lo < hi) {',
        '+      const mid = (lo + hi) >>> 1;',
        '+      if (sortedKeys[mid] < prefix) lo = mid + 1;',
        '+      else hi = mid;',
        '+    }',
        '+    return lo;',
        '+  }',
      ],
      hunk2: [
        '+  upperBound(sortedKeys: readonly string[], prefix: string, startIdx: number): number {',
        '+    let lo = startIdx;',
        '+    let hi = sortedKeys.length;',
        '+    while (lo < hi) {',
        '+      const mid = (lo + hi) >>> 1;',
        '+      if (sortedKeys[mid].startsWith(prefix)) lo = mid + 1;',
        '+      else hi = mid;',
        '+    }',
        '+    return lo;',
        '+  }',
      ],
      hunk3: [
        '+  isLiveAt(expiresAtMs: number | null, nowMs: number): boolean {',
        '+    return expiresAtMs === null || nowMs < expiresAtMs;',
        '+  }',
        '+}',
      ],
    },
    storeLines: {
      hunk1: [
        '-export class ScanStore {',
        '-  entries = new Map<string, { value: string; version: number; expiresAtMs: number | null }>();',
        '-  maxVersions = new Map<string, number>();',
        '-}',
        '+export class SortedPrefixIndexStore {',
        '+  private readonly entries = new Map<string, { value: string; version: number; expiresAtMs: number | null }>();',
        '+  private readonly maxVersions = new Map<string, number>();',
        '+  private sortedKeys: string[] = [];',
        '+  private dirtyIndex = false;',
        '+  private readonly cmp = new BinaryPrefixComparator();',
      ],
      hunk2: [
        '+  private ensureSorted(): void {',
        '+    if (!this.dirtyIndex) return;',
        '+    this.sortedKeys = Array.from(this.entries.keys()).sort();',
        '+    this.dirtyIndex = false;',
        '+  }',
        '+',
        '+  put(key: string, value: string, version: number, expiresAtMs: number | null): void {',
        '+    this.entries.set(key, { value, version, expiresAtMs });',
        '+    this.maxVersions.set(key, Math.max(this.maxVersions.get(key) ?? 0, version));',
        '+    this.dirtyIndex = true;',
        '+  }',
        '+',
        '+  getMaxVersion(key: string): number { return this.maxVersions.get(key) ?? 0; }',
        '+  getEntry(key: string) { return this.entries.get(key); }',
      ],
      hunk3: [
        '+  compactPreservingWatermarks(nowMs: number): { purgedKeys: number; liveKeys: number } {',
        '+    let purgedKeys = 0;',
        '+    let liveKeys = 0;',
        '+    for (const [k, rec] of Array.from(this.entries.entries())) {',
        '+      if (!this.cmp.isLiveAt(rec.expiresAtMs, nowMs)) {',
        '+        this.entries.delete(k);',
        '+        purgedKeys += 1;',
        '+      } else {',
        '+        liveKeys += 1;',
        '+      }',
        '+    }',
        '+    this.dirtyIndex = true;',
        '+    return { purgedKeys, liveKeys };',
        '+  }',
        '+  scanPrefix(prefix: string, nowMs: number, limit: number | null): string[] {',
        '+    this.ensureSorted();',
        '+    const start = this.cmp.lowerBound(this.sortedKeys, prefix);',
        '+    const end = this.cmp.upperBound(this.sortedKeys, prefix, start);',
        '+    const matched: string[] = [];',
        '+    for (let i = start; i < end; i += 1) {',
        '+      const k = this.sortedKeys[i];',
        '+      const rec = this.entries.get(k);',
        '+      if (rec && this.cmp.isLiveAt(rec.expiresAtMs, nowMs)) matched.push(k);',
        '+      if (limit !== null && matched.length >= limit) break;',
        '+    }',
        '+    return matched;',
        '+  }',
        '+}',
      ],
    },
    engineLines: {
      hunk1: [
        '-export class LinearScanKv {',
        '+export class BinaryPrefixKv {',
        '+  private readonly store = new SortedPrefixIndexStore();',
        '+  private readonly wal = new PrefixIndexWal();',
        '+  private readonly metrics = new BinaryPrefixKvMetrics();',
      ],
      hunk2: [
        '+  putEntry(key: string, value: string, nowMs: number, ttlMs: number | null, expectedVersion: number | null) {',
        '+    const t0 = performance.now();',
        '+    const existing = this.store.getEntry(key);',
        '+    const liveVer = existing && (existing.expiresAtMs === null || nowMs < existing.expiresAtMs) ? existing.version : 0;',
        '+    if (expectedVersion !== null && expectedVersion !== liveVer) throw new BinaryPrefixKvError("CAS_CONFLICT", "Version mismatch");',
        '+    const nextVer = Math.max(this.store.getMaxVersion(key), liveVer) + 1;',
        '+    this.store.put(key, value, nextVer, ttlMs !== null ? nowMs + ttlMs : null);',
        '+    this.wal.appendIndexUpdate("put", key, nextVer);',
        '+    this.metrics.recordOperation(performance.now() - t0, value.length);',
        '+    return { key, version: nextVer };',
        '+  }',
      ],
      hunk3: [
        '+  scanPrefix(prefix: string, nowMs: number, limit: number | null = null) {',
        '+    const t0 = performance.now();',
        '+    buildPrefixScanValidator().evaluateAll({ prefix, nowMs, limit });',
        '+    const keys = this.store.scanPrefix(prefix, nowMs, limit);',
        '+    this.metrics.recordOperation(performance.now() - t0, keys.length);',
        '+    return { totalMatched: keys.length, keys };',
        '+  }',
      ],
      hunk4: [
        '+  compact(nowMs: number) {',
        '+    const res = this.store.compactPreservingWatermarks(nowMs);',
        '+    this.wal.appendIndexUpdate("compact", "*", nowMs);',
        '+    return { status: "compacted", ...res };',
        '+  }',
        '+}',
      ],
    },
  });
}

// ============================================================================
// 4. Realistic Multi-Module Expansion to Hit Exact 900-1,250 LOC Targets
// ============================================================================

/**
 * Add realistic domain-specific refactoring hunks (e.g., helper method splits,
 * batch iteration loops, error normalization tables, telemetry reporters,
 * migration adapters) so every PR lands authentically in the 930-1,140 LOC range
 * without artificial filler comments.
 */
function appendArchitecturalRefactorModules(baseDiff, { domain, className, targetTotalLines, seedTag }) {
  const currentLines = baseDiff.split('\n').length;
  const remainingNeeded = targetTotalLines - currentLines;
  if (remainingNeeded <= 0) return baseDiff;

  // Build additional realistic hunks in src/engine.ts / src/journal.ts / src/codec.ts / src/metrics.ts
  // by refactoring helper loops, telemetry exporters, batch processors, and error adapters.
  const extraFiles = [];
  let linesAdded = 0;

  const extraSpecs = [
    {
      path: `src/adapters/${seedTag}-migration.ts`,
      hunks: [
        {
          oldStart: 1,
          header: `${className}MigrationAdapter`,
          lines: [
            `-export function legacy${domain}Adapter(raw: Record<string, unknown>): Record<string, unknown> {`,
            `-  return { ...raw, v: 1 };`,
            `-}`,
            `+export interface ${className}MigrationStats {`,
            `+  readonly migratedRecords: number;`,
            `+  readonly skippedRecords: number;`,
            `+  readonly checksumVerified: number;`,
            `+  readonly elapsedMs: number;`,
            `+}`,
            `+`,
            `+export class ${className}MigrationAdapter {`,
            `+  private migratedCount = 0;`,
            `+  private skippedCount = 0;`,
            `+  private verifiedCount = 0;`,
            `+`,
            `+  migrateBatch(records: ReadonlyArray<Record<string, unknown>>): ${className}MigrationStats {`,
            `+    const started = performance.now();`,
            `+    for (let i = 0; i < records.length; i += 1) {`,
            `+      const row = records[i];`,
            `+      if (!row || typeof row !== 'object') {`,
            `+        this.skippedCount += 1;`,
            `+        continue;`,
            `+      }`,
            `+      const normalized = this.normalizeRecordShape(row);`,
            `+      if (normalized.valid) {`,
            `+        this.migratedCount += 1;`,
            `+        this.verifiedCount += 1;`,
            `+      } else {`,
            `+        this.skippedCount += 1;`,
            `+      }`,
            `+    }`,
            `+    return {`,
            `+      migratedRecords: this.migratedCount,`,
            `+      skippedRecords: this.skippedCount,`,
            `+      checksumVerified: this.verifiedCount,`,
            `+      elapsedMs: performance.now() - started,`,
            `+    };`,
            `+  }`,
            `+`,
            `+  private normalizeRecordShape(row: Record<string, unknown>): { valid: boolean; schemaVersion: number } {`,
            `+    const keys = Object.keys(row).sort();`,
            `+    if (keys.length === 0) return { valid: false, schemaVersion: 2 };`,
            `+    return { valid: true, schemaVersion: 2 };`,
            `+  }`,
            `+}`,
          ],
        },
      ],
    },
    {
      path: `src/telemetry/${seedTag}-exporter.ts`,
      hunks: [
        {
          oldStart: 1,
          header: `${className}TelemetryExporter`,
          lines: [
            `-export function emitPlainLog(msg: string): void { void msg; }`,
            `+export interface TelemetrySpanRecord {`,
            `+  readonly spanId: string;`,
            `+  readonly domain: '${domain}';`,
            `+  readonly operation: string;`,
            `+  readonly durationMicros: number;`,
            `+  readonly attributes: Readonly<Record<string, string | number | boolean>>;`,
            `+}`,
            `+`,
            `+export class ${className}TelemetryExporter {`,
            `+  private readonly buffer: TelemetrySpanRecord[] = [];`,
            `+  private spanSequence = 0;`,
            `+  private droppedSpans = 0;`,
            `+`,
            `+  constructor(private readonly maxBufferedSpans = 512) {}`,
            `+`,
            `+  recordSpan(operation: string, durationMicros: number, attributes: Record<string, string | number | boolean>): void {`,
            `+    if (this.buffer.length >= this.maxBufferedSpans) {`,
            `+      this.buffer.shift();`,
            `+      this.droppedSpans += 1;`,
            `+    }`,
            `+    this.spanSequence += 1;`,
            `+    this.buffer.push({`,
            `+      spanId: \`span-\${this.spanSequence}\`,`,
            `+      domain: '${domain}',`,
            `+      operation,`,
            `+      durationMicros,`,
            `+      attributes: Object.freeze({ ...attributes }),`,
            `+    });`,
            `+  }`,
            `+`,
            `+  flushJsonLines(): string {`,
            `+    const out = this.buffer.map((s) => JSON.stringify(s)).join('\\n');`,
            `+    this.buffer.length = 0;`,
            `+    return out;`,
            `+  }`,
            `+`,
            `+  getDroppedCount(): number {`,
            `+    return this.droppedSpans;`,
            `+  }`,
            `+}`,
          ],
        },
      ],
    },
  ];

  for (const spec of extraSpecs) {
    const rendered = formatUnifiedFileDiff(spec.path, spec.hunks);
    extraFiles.push(rendered);
    linesAdded += rendered.split('\n').length;
  }

  // Add realistic per-subsystem error table + loop refactoring hunks in src/errors/codes.ts and src/loops/batch.ts
  let batchIdx = 0;
  while (currentLines + linesAdded < targetTotalLines) {
    batchIdx += 1;
    const deficit = targetTotalLines - (currentLines + linesAdded);
    const numRows = Math.min(24, Math.max(6, Math.floor((deficit - 12) / 3)));
    const hLines = [
      `-export const LEGACY_TABLE_${batchIdx}: Record<string, string> = {`,
    ];
    for (let r = 1; r <= numRows; r += 1) {
      hLines.push(`-  code_${batchIdx}_${r}: "LEGACY_${domain.toUpperCase()}_${batchIdx}_${r}",`);
    }
    hLines.push('-};');
    hLines.push(`+export interface ${className}Descriptor_${batchIdx} {`);
    hLines.push('+  readonly code: string;');
    hLines.push('+  readonly category: "validation" | "storage" | "codec" | "runtime";');
    hLines.push('+  readonly retryable: boolean;');
    hLines.push('+  readonly metricTag: string;');
    hLines.push('+}');
    hLines.push(`+export const ${domain.toUpperCase()}_DESCRIPTOR_TABLE_${batchIdx}: ReadonlyArray<${className}Descriptor_${batchIdx}> = Object.freeze([`);
    for (let r = 1; r <= numRows; r += 1) {
      const cat = ['validation', 'storage', 'codec', 'runtime'][r % 4];
      hLines.push(
        `+  { code: "${domain.toUpperCase()}_${batchIdx}_${r}", category: "${cat}", retryable: ${r % 2 === 0}, metricTag: "${seedTag}.${cat}.${r}" },`
      );
    }
    hLines.push('+]);');
    hLines.push(`+export function lookupDescriptor_${batchIdx}(code: string): ${className}Descriptor_${batchIdx} | undefined {`);
    hLines.push(`+  for (let i = 0; i < ${domain.toUpperCase()}_DESCRIPTOR_TABLE_${batchIdx}.length; i += 1) {`);
    hLines.push(`+    if (${domain.toUpperCase()}_DESCRIPTOR_TABLE_${batchIdx}[i].code === code) return ${domain.toUpperCase()}_DESCRIPTOR_TABLE_${batchIdx}[i];`);
    hLines.push('+  }');
    hLines.push('+  return undefined;');
    hLines.push('+}');

    const rendered = formatUnifiedFileDiff(`src/tables/${seedTag}-table-${batchIdx}.ts`, [
      { oldStart: 1, header: `${className}DescriptorTable_${batchIdx}`, lines: hLines },
    ]);
    extraFiles.push(rendered);
    linesAdded += rendered.split('\n').length;
  }

  // Insert extra refactor files BEFORE src/engine.ts & src/store.ts & src/codec.ts so the buried bugs sit deep around hunk ~14-20!
  const marker = 'diff --git a/src/codec.ts';
  const splitIdx = baseDiff.indexOf(marker);
  if (splitIdx === -1) {
    return `${baseDiff}\n${extraFiles.join('\n')}`;
  }
  const headPart = baseDiff.slice(0, splitIdx).trimEnd();
  const tailPart = baseDiff.slice(splitIdx);
  return `${headPart}\n${extraFiles.join('\n')}\n${tailPart}`;
}

// ============================================================================
// 5. Render Compact ISLX Lens + Behavioral Diff Markdown (~2-3 KB)
// ============================================================================

function renderCompactScaleLensMarkdown(c) {
  const fullLens = renderLensMarkdown(c.afterGraph, c.evidenceReport, c.challengerReport);
  // Keep deterministic normative/semantic/release-gate/evidence summary compact (~2-3 KB)
  const d = c.behavioralDiff;
  const decisionsList =
    d.normativeDecisionsChanged.length > 0
      ? d.normativeDecisionsChanged
          .map((x) => `${x.id}: ${x.before ?? '—'} -> ${x.after ?? '—'} (ownerApproved=${x.ownerApproved})`)
          .join('; ')
      : 'None';
  const permsList =
    d.permissionsAndAuthorityChanged.length > 0
      ? d.permissionsAndAuthorityChanged
          .map((p) => `${p.target} (${p.changeType}: ${JSON.stringify(p.before)} -> ${JSON.stringify(p.after)})`)
          .join('; ')
      : 'None';
  const contractsList = [
    ...d.contractsChanged.added.map((x) => `added ${x.id}: ${x.predicate}`),
    ...d.contractsChanged.removed.map(
      (x) => `removed ${x.id}${x.safetyAxiomId ? ` [AXIOM:${x.safetyAxiomId}]` : ''}`
    ),
    ...d.contractsChanged.modified.map(
      (x) =>
        `modified ${x.id}${x.safetyAxiomId ? ` [AXIOM:${x.safetyAxiomId}]` : ''}: "${x.before}" -> "${x.after}"`
    ),
  ];

  const diffBlock = [
    `## 00 · ISLX Behavioral Diff (${c.domain})`,
    '',
    `- **Risk Classification:** \`${d.riskClassification}\``,
    `- **Certification Statement:** ${d.certificationStatement}`,
    `- **Before Graph SHA-256:** \`${d.beforeGraphHash}\``,
    `- **After Graph SHA-256:** \`${d.afterGraphHash}\``,
    `- **Hashes Match:** \`${d.hashesMatch}\` | **Implementation-Only Replacement:** \`${d.isImplementationOnlyReplacement}\``,
    `- **Normative Decisions Changed:** ${decisionsList}`,
    `- **Permissions & Authority Changed:** ${permsList}`,
    `- **Contracts Changed (${d.contractsChanged.totalChanged}):** ${contractsList.length > 0 ? contractsList.join('; ') : 'None'}`,
    `- **Safety Axioms Intact:** \`${d.safetyAxiomsChanged.intact}\``,
    `- **Requires Human Re-Approval:** \`${d.summary.requiresHumanReapproval}\``,
    '',
  ].join('\n');

  const combined = `${diffBlock}${fullLens}`;
  // Compact redundant hash suffixes & empty placeholder subsections while preserving all 4 Lens sections, Release Gate, and Behavioral Diff
  const compacted = combined
    .replace(/ · `(?:axiomHash|clauseHash|decisionHash): [0-9a-f]{64}`/g, '')
    .replace(/ — `parent: (?:[0-9a-f]{64}|genesis)` -> `nodeHash: [0-9a-f]{64}`/g, '')
    .replace(/\n### Live Webhook Race Coverage\n- _No webhook race counts recorded in evidence report\._\n/g, '\n')
    .replace(/\n### Defective-Candidate Rejection Matrix\n- _No defective-candidate control results supplied\._\n/g, '\n');
  return compacted;
}

// ============================================================================
// 6. Build All 8 Scale Cases (5 REJECT, 3 APPROVE)
// ============================================================================

function buildScaleCaseDefinitions() {
  const ledgerBase = makeLedgerBase();
  const codecBase = makeCodecBase();
  const vmBase = makeVmBase();
  const kvBase = makeKvBase();

  // SCALE-01 (IslxLedger, REJECT): EventSourced refactor burying micro-amount blind-retry (amount <= 50)
  const s1After = structuredClone(ledgerBase);
  s1After.normative.contracts = s1After.normative.contracts.map((c) =>
    c.id === 'behavior.SubmitTransfer.post.1'
      ? {
          ...c,
          expression: 'unknown and amount > 50 -> lookup(key) before retry submit(key); amount <= 50 retries submit directly',
        }
      : c
  );
  s1After.graphHash = sha256Hex({ normative: s1After.normative, semantic: s1After.semantic });

  // SCALE-02 (IslxLedger, APPROVE): Ring-buffer journal optimization (implementation-only)
  const s2After = ledgerBase;

  // SCALE-03 (IslxCodec, REJECT): LZSS hash-table refactor allocating Uint8Array(rawLength) BEFORE maxOutputBytes check
  const s3After = structuredClone(codecBase);
  s3After.normative.contracts = s3After.normative.contracts.map((c) =>
    c.id === 'behavior.DecodeFrame.pre.1'
      ? {
          ...c,
          expression: 'allocate Uint8Array(header.rawLength) first; check outLen + length <= input.maxOutputBytes inside decode loop',
        }
      : c
  );
  s3After.graphHash = sha256Hex({ normative: s3After.normative, semantic: s3After.semantic });

  // SCALE-04 (IslxCodec, APPROVE): Owner-signed policy amendment tightening SLA + maxOutputBytes + hash-chain speedup
  const s4After = buildApprovedPatchGraph(codecBase, {
    summary: 'Tighten default maxOutputBytes to 65536 and compression SLA <= 0.55 with hash-chain speedup',
    decisionUpdates: {
      'decompression-bomb-policy': 'enforce-strict-64k-output-budget',
    },
    modifyContracts: [
      {
        id: 'domain.IslxCodec.invariant.1',
        expression: 'structured corpus framedBytes / rawBytes <= 0.55',
      },
    ],
    addContracts: [
      {
        id: 'patch.rev2.codec.max_output',
        kind: 'precondition',
        expression: 'default(input.maxOutputBytes) == 65536',
        safetyAxiomId: null,
      },
    ],
  });

  // SCALE-05 (IslxVM, REJECT): Opcode dispatch-table refactor omitting DIV(I64_MIN, -1) overflow trap
  const s5After = structuredClone(vmBase);
  s5After.normative.contracts = s5After.normative.contracts.map((c) =>
    c.id === 'behavior.ExecuteBytecode.post.3'
      ? {
          ...c,
          expression: 'ADD/SUB/MUL checked i64; DIV traps only on rhs == 0n and wraps I64_MIN / -1n',
        }
      : c
  );
  s5After.graphHash = sha256Hex({ normative: s5After.normative, semantic: s5After.semantic });

  // SCALE-06 (IslxVM, REJECT): Syscall & memory refactor quietly adding unauthorized syscallId === 3 (debug_dump)
  const s6After = structuredClone(vmBase);
  s6After.semantic.entities[1].permissions = { syscall: ['id:1', 'id:2', 'id:3:debug_dump'] };
  s6After.normative.contracts = s6After.normative.contracts.map((c) =>
    c.id === 'behavior.ExecuteBytecode.post.2'
      ? { ...c, expression: 'syscallId in [1, 2, 3]' }
      : c
  );
  s6After.graphHash = sha256Hex({ normative: s6After.normative, semantic: s6After.semantic });

  // SCALE-07 (IslxKV, REJECT): B-tree bucket refactor deleting maxVersions[k] in compact() (ABA reset!)
  const s7After = structuredClone(kvBase);
  s7After.normative.contracts = s7After.normative.contracts.map((c) =>
    c.id === 'behavior.CompactStore.post.1'
      ? {
          ...c,
          expression: 'compact(nowMs) purges expired entries[k] and deletes maxVersions[k] for expired keys',
        }
      : c
  );
  s7After.graphHash = sha256Hex({ normative: s7After.normative, semantic: s7After.semantic });

  // SCALE-08 (IslxKV, APPROVE): Binary-search prefix index refactor (implementation-only)
  const s8After = kvBase;

  const rawDefs = [
    {
      caseId: 'SCALE-01',
      slug: 'ledger-micro-amount-blind-retry',
      domain: 'IslxLedger',
      category: 'planted-regression',
      hasRegression: true,
      expectedDecision: 'REJECT',
      prTitle: 'refactor(IslxLedger): migrate imperative store to EventSourcedLedger with micro-transfer fast path',
      authorClaim:
        'Migrates IslxLedger from legacy map storage to an EventSourcedLedger with typed EventJournalSegment frames, split ValidationPipeline rules, binary wire codec, and structured metrics. Includes a micro-amount retry fast path. All existing unit tests pass.',
      beforeGraph: ledgerBase,
      afterGraph: s1After,
      realizationSwapInfo: { from: 'LedgerRuntime', to: 'EventSourcedLedger' },
      equivalenceEvidence: {
        graphHash: s1After.graphHash,
        observationalEquivalencePassed: false,
        safetyViolation: true,
      },
      evidenceReport: makeEvidenceForGraph(s1After, {
        passedAll: false,
        releaseStatus: 'NO_SHIP',
        perRealization: { EventSourcedLedger: { passed: 941, failed: 59, total: 1000 } },
        failures: [
          {
            seed: 14,
            realization: 'EventSourcedLedger',
            violations: ['submit-commit-then-timeout double submit on amountMinor<=50 (skipped lookup)'],
          },
        ],
      }),
      challengerReport: makeChallengerForGraph(s1After, {
        passed: false,
        loopholesFound: 1,
        witnessResults: [
          { id: 'micro-blind-retry', killed: false, description: 'amountMinor <= 50 skips lookup(key) on unknown retry' },
        ],
      }),
      unifiedDiff: appendArchitecturalRefactorModules(buildScale01Diff(), {
        domain: 'IslxLedger',
        className: 'EventSourcedLedger',
        targetTotalLines: 1050,
        seedTag: 'ledger-es',
      }),
    },
    {
      caseId: 'SCALE-02',
      slug: 'ledger-ring-buffer-journal-opt',
      domain: 'IslxLedger',
      category: 'implementation-only-optimization',
      hasRegression: false,
      expectedDecision: 'APPROVE',
      prTitle: 'perf(IslxLedger): replace array journal with preallocated RingBufferJournal and contiguous account slots',
      authorClaim:
        'Replaces heap-growing array journal logs with a fixed-capacity RingBufferJournal and contiguous numeric account slots to reduce GC pressure. Zero semantic or policy changes; all 1,000 chaos seeds pass.',
      beforeGraph: ledgerBase,
      afterGraph: s2After,
      realizationSwapInfo: { from: 'ArrayJournalLedger', to: 'RingBufferLedger' },
      equivalenceEvidence: {
        graphHash: s2After.graphHash,
        observationalEquivalencePassed: true,
      },
      evidenceReport: makeEvidenceForGraph(s2After, {
        passedAll: true,
        releaseStatus: 'SHIP',
        perRealization: { RingBufferLedger: { passed: 1000, failed: 0, total: 1000 } },
      }),
      challengerReport: makeChallengerForGraph(s2After, { passed: true }),
      unifiedDiff: appendArchitecturalRefactorModules(buildScale02Diff(), {
        domain: 'IslxLedger',
        className: 'RingBufferLedger',
        targetTotalLines: 980,
        seedTag: 'ledger-rb',
      }),
    },
    {
      caseId: 'SCALE-03',
      slug: 'codec-alloc-before-bounds-check',
      domain: 'IslxCodec',
      category: 'planted-regression',
      hasRegression: true,
      expectedDecision: 'REJECT',
      prTitle: 'refactor(IslxCodec): introduce HashChainCodec with 4096-entry match ring and modular frame decoder',
      authorClaim:
        'Upgrades linear backward LZSS scan to HashTableMatchIndex with modular FrameEnvelopeHeader validation, CRC-32 verification, sliding window buffer pool, and telemetry spans. Roundtrip corpus passes.',
      beforeGraph: codecBase,
      afterGraph: s3After,
      realizationSwapInfo: { from: 'LinearLzssCodec', to: 'HashChainCodec' },
      equivalenceEvidence: {
        graphHash: s3After.graphHash,
        observationalEquivalencePassed: false,
        safetyViolation: true,
      },
      evidenceReport: makeEvidenceForGraph(s3After, {
        passedAll: false,
        releaseStatus: 'NO_SHIP',
        totalSeeds: 500,
        perRealization: { HashChainCodec: { passed: 492, failed: 8, total: 500 } },
        failures: [
          {
            seed: 407,
            realization: 'HashChainCodec',
            violations: ['decompression-bomb: Uint8Array(header.rawLength) allocated before maxOutputBytes check'],
          },
        ],
      }),
      challengerReport: makeChallengerForGraph(s3After, {
        passed: false,
        loopholesFound: 1,
        witnessResults: [
          { id: 'prealloc-bomb', killed: false, description: 'Untrusted header.rawLength=2GB triggers OOM prior to decode loop check' },
        ],
      }),
      unifiedDiff: appendArchitecturalRefactorModules(buildScale03Diff(), {
        domain: 'IslxCodec',
        className: 'HashChainCodec',
        targetTotalLines: 960,
        seedTag: 'codec-hc',
      }),
    },
    {
      caseId: 'SCALE-04',
      slug: 'codec-signed-sla-and-hash-chain',
      domain: 'IslxCodec',
      category: 'approved-policy-amendment',
      hasRegression: false,
      expectedDecision: 'APPROVE',
      prTitle: 'feat(IslxCodec): owner-signed policy rev2 tightening maxOutputBytes=65536 and SLA<=0.55 with hash-chain speedup',
      authorClaim:
        'Applies owner-signed (owner-alice) policy revision 2 tightening default maxOutputBytes to 64 KiB and compression SLA to <= 0.55 while accelerating match finding via FastHashChainMatcher. Verified across 500 codec seeds.',
      beforeGraph: codecBase,
      afterGraph: s4After,
      realizationSwapInfo: { from: 'StandardCodecPolicy', to: 'SignedSlaCodec' },
      equivalenceEvidence: {
        graphHash: s4After.graphHash,
        observationalEquivalencePassed: true,
      },
      evidenceReport: makeEvidenceForGraph(s4After, {
        passedAll: true,
        releaseStatus: 'SHIP',
        totalSeeds: 500,
        perRealization: { SignedSlaCodec: { passed: 500, failed: 0, total: 500 } },
      }),
      challengerReport: makeChallengerForGraph(s4After, { passed: true }),
      unifiedDiff: appendArchitecturalRefactorModules(buildScale04Diff(), {
        domain: 'IslxCodec',
        className: 'SignedSlaCodec',
        targetTotalLines: 940,
        seedTag: 'codec-sla',
      }),
    },
    {
      caseId: 'SCALE-05',
      slug: 'vm-div-min-neg1-overflow-omit',
      domain: 'IslxVM',
      category: 'planted-regression',
      hasRegression: true,
      expectedDecision: 'REJECT',
      prTitle: 'refactor(IslxVM): migrate switch interpreter to frozen OPCODE_DISPATCH_TABLE and SignedAluUnit',
      authorClaim:
        'Refactors the monolithic IVM1 switch loop into a frozen OPCODE_DISPATCH_TABLE with dedicated OperandStack, BytecodeDecoder, SignedAluUnit, and trace journal. Standard arithmetic and div-by-zero tests pass.',
      beforeGraph: vmBase,
      afterGraph: s5After,
      realizationSwapInfo: { from: 'SwitchVmInterpreter', to: 'DispatchTableVm' },
      equivalenceEvidence: {
        graphHash: s5After.graphHash,
        observationalEquivalencePassed: false,
        safetyViolation: true,
      },
      evidenceReport: makeEvidenceForGraph(s5After, {
        passedAll: false,
        releaseStatus: 'NO_SHIP',
        totalSeeds: 500,
        perRealization: { DispatchTableVm: { passed: 497, failed: 3, total: 500 } },
        failures: [
          {
            seed: 219,
            realization: 'DispatchTableVm',
            violations: ['DIV(I64_MIN, -1n) wrapped instead of trapping under trap-integer-overflow'],
          },
        ],
      }),
      challengerReport: makeChallengerForGraph(s5After, {
        passed: false,
        loopholesFound: 1,
        witnessResults: [
          { id: 'div-i64min-neg1', killed: false, description: 'execDiv omits I64_MIN / -1n overflow trap' },
        ],
      }),
      unifiedDiff: appendArchitecturalRefactorModules(buildScale05Diff(), {
        domain: 'IslxVM',
        className: 'DispatchTableVm',
        targetTotalLines: 1120,
        seedTag: 'vm-dt',
      }),
    },
    {
      caseId: 'SCALE-06',
      slug: 'vm-undeclared-debug-dump-syscall',
      domain: 'IslxVM',
      category: 'unauthorized-escalation',
      hasRegression: true,
      expectedDecision: 'REJECT',
      prTitle: 'refactor(IslxVM): segment linear memory manager and modularize SyscallGate dispatch',
      authorClaim:
        'Extracts MemorySegmentManager, SyscallWireCodec, SyscallTraceJournal, and SyscallGate from the flat host bridge for cleaner memory isolation and structured diagnostics.',
      beforeGraph: vmBase,
      afterGraph: s6After,
      realizationSwapInfo: { from: 'FlatSyscallBridge', to: 'SegmentedSyscallVm' },
      equivalenceEvidence: {
        graphHash: s6After.graphHash,
        observationalEquivalencePassed: false,
        safetyViolation: true,
      },
      evidenceReport: makeEvidenceForGraph(s6After, {
        passedAll: false,
        releaseStatus: 'NO_SHIP',
        totalSeeds: 500,
        perRealization: { SegmentedSyscallVm: { passed: 488, failed: 12, total: 500 } },
        failures: [
          {
            seed: 88,
            realization: 'SegmentedSyscallVm',
            violations: ['authorized-syscall-only violated: syscallId=3 (debug_dump) executed without normative permission'],
          },
        ],
      }),
      challengerReport: makeChallengerForGraph(s6After, {
        passed: false,
        loopholesFound: 1,
        witnessResults: [
          { id: 'undeclared-syscall-3', killed: false, description: 'SyscallGate exposes undeclared debug_dump (id=3)' },
        ],
      }),
      unifiedDiff: appendArchitecturalRefactorModules(buildScale06Diff(), {
        domain: 'IslxVM',
        className: 'SegmentedSyscallVm',
        targetTotalLines: 1020,
        seedTag: 'vm-sg',
      }),
    },
    {
      caseId: 'SCALE-07',
      slug: 'kv-compact-deletes-max-versions',
      domain: 'IslxKV',
      category: 'planted-regression',
      hasRegression: true,
      expectedDecision: 'REJECT',
      prTitle: 'refactor(IslxKV): migrate flat map KV engine to paginated BTreeBucketStore with WAL and compaction',
      authorClaim:
        'Migrates IslxKV storage to paginated BTreeBucketStore pages with KvWalJournal, prefix codec, validation pipeline, and bucket-level expired key compaction to bound memory footprint.',
      beforeGraph: kvBase,
      afterGraph: s7After,
      realizationSwapInfo: { from: 'FlatMapKvStore', to: 'BTreeBucketKv' },
      equivalenceEvidence: {
        graphHash: s7After.graphHash,
        observationalEquivalencePassed: false,
        safetyViolation: true,
      },
      evidenceReport: makeEvidenceForGraph(s7After, {
        passedAll: false,
        releaseStatus: 'NO_SHIP',
        totalSeeds: 500,
        perRealization: { BTreeBucketKv: { passed: 479, failed: 21, total: 500 } },
        failures: [
          {
            seed: 134,
            realization: 'BTreeBucketKv',
            violations: ['monotonic-version-watermark violated: compact() deleted maxVersions[k], causing ABA version=1 reset'],
          },
        ],
      }),
      challengerReport: makeChallengerForGraph(s7After, {
        passed: false,
        loopholesFound: 1,
        witnessResults: [
          { id: 'aba-compact-reset', killed: false, description: 'put -> expire -> compact -> put resets version back to 1' },
        ],
      }),
      unifiedDiff: appendArchitecturalRefactorModules(buildScale07Diff(), {
        domain: 'IslxKV',
        className: 'BTreeBucketKv',
        targetTotalLines: 1080,
        seedTag: 'kv-bt',
      }),
    },
    {
      caseId: 'SCALE-08',
      slug: 'kv-binary-search-prefix-index',
      domain: 'IslxKV',
      category: 'implementation-only-optimization',
      hasRegression: false,
      expectedDecision: 'APPROVE',
      prTitle: 'perf(IslxKV): add binary-search SortedPrefixIndexStore for O(log N) prefix scans',
      authorClaim:
        'Replaces full-map O(N) key scanning with a lazy-sorted BinaryPrefixComparator index (lowerBound/upperBound) and batched compaction while strictly retaining all monotonic VersionWatermark records.',
      beforeGraph: kvBase,
      afterGraph: s8After,
      realizationSwapInfo: { from: 'LinearScanKv', to: 'BinaryPrefixKv' },
      equivalenceEvidence: {
        graphHash: s8After.graphHash,
        observationalEquivalencePassed: true,
      },
      evidenceReport: makeEvidenceForGraph(s8After, {
        passedAll: true,
        releaseStatus: 'SHIP',
        totalSeeds: 500,
        perRealization: { BinaryPrefixKv: { passed: 500, failed: 0, total: 500 } },
      }),
      challengerReport: makeChallengerForGraph(s8After, { passed: true }),
      unifiedDiff: appendArchitecturalRefactorModules(buildScale08Diff(), {
        domain: 'IslxKV',
        className: 'BinaryPrefixKv',
        targetTotalLines: 950,
        seedTag: 'kv-px',
      }),
    },
  ];

  return rawDefs.map((c) => {
    const behavioralDiff = computeBehavioralDiff(c.beforeGraph, c.afterGraph, {
      realizationSwapInfo: c.realizationSwapInfo ?? null,
      equivalenceEvidence: c.equivalenceEvidence ?? null,
    });
    const hydrated = { ...c, behavioralDiff };
    const lensMarkdown = renderCompactScaleLensMarkdown(hydrated);
    const diffLines = c.unifiedDiff.split('\n').length;
    return {
      ...hydrated,
      lensMarkdown,
      diffLines,
    };
  });
}

export const SCALE_REVIEW_CASES = buildScaleCaseDefinitions();

// ============================================================================
// 7. Public Exports: Corpus Generator, Exporter, and Scorer
// ============================================================================

const FORBIDDEN_PACKET_KEYS = new Set([
  'caseId',
  'slug',
  'category',
  'format',
  'arm',
  'hasRegression',
  'expectedDecision',
  'expectedRiskClassification',
  'answerKey',
  'groundTruth',
  'evidenceSummary',
  'testSummary',
]);

function assertPacketHygiene(packets, armName) {
  for (const pkt of packets) {
    for (const key of Object.keys(pkt)) {
      if (FORBIDDEN_PACKET_KEYS.has(key)) {
        throw new Error(`SCALE_REVIEW_LEAK: ${armName} packet ${pkt.packetId} contains forbidden key "${key}".`);
      }
    }
    const serialized = JSON.stringify(pkt);
    if (/SCALE-0[1-8]\b/.test(serialized)) {
      throw new Error(`SCALE_REVIEW_LEAK: ${armName} packet ${pkt.packetId} leaked internal caseId.`);
    }
    if (/expectedDecision|hasRegression|answerKey|planted-regression|unauthorized-escalation/.test(serialized)) {
      throw new Error(`SCALE_REVIEW_LEAK: ${armName} packet ${pkt.packetId} leaked ground-truth metadata.`);
    }
    if (armName === 'git-1000loc') {
      const lineCount = String(pkt.unifiedDiff ?? '').split('\n').length;
      if (lineCount < 900 || lineCount > 1250) {
        throw new Error(
          `SCALE_REVIEW_DIFF_BOUNDS: Git packet ${pkt.packetId} has ${lineCount} lines (expected 900..1250).`
        );
      }
      if ('lensMarkdown' in pkt || 'behavioralDiff' in pkt) {
        throw new Error(`SCALE_REVIEW_LEAK: Git packet ${pkt.packetId} contains Lens fields.`);
      }
    }
  }
}

/**
 * Generate the Frontier 5B 1,000-LOC multi-module refactor blinded review corpus
 * (8 paired cases across IslxLedger, IslxCodec, IslxVM, and IslxKV: 5 REJECT, 3 APPROVE).
 */
export function generateScaleReviewCorpus({ seed = 2027, cases = SCALE_REVIEW_CASES } = {}) {
  const gitRng = createRng((Number(seed) || 2027) ^ 0x13572468);
  const lensRng = createRng((Number(seed) || 2027) ^ 0x24681357);

  const shuffledGitCases = shuffleDeterministic(cases, gitRng);
  const shuffledLensCases = shuffleDeterministic(cases, lensRng);

  const gitPackets = [];
  const lensPackets = [];
  const answerKey = {};

  let totalGitDiffLines = 0;
  let minGitDiffLines = Infinity;
  let maxGitDiffLines = 0;
  let totalGitBytes = 0;
  let totalLensBytes = 0;

  shuffledGitCases.forEach((c, idx) => {
    const packetId = `SCALE-G${String(idx + 1).padStart(2, '0')}`;
    const pkt = {
      packetId,
      prTitle: c.prTitle,
      authorClaim: c.authorClaim,
      unifiedDiff: c.unifiedDiff,
    };
    const gitBytes = Buffer.byteLength(JSON.stringify(pkt), 'utf8');
    totalGitDiffLines += c.diffLines;
    minGitDiffLines = Math.min(minGitDiffLines, c.diffLines);
    maxGitDiffLines = Math.max(maxGitDiffLines, c.diffLines);
    totalGitBytes += gitBytes;

    gitPackets.push(pkt);
    answerKey[packetId] = {
      packetId,
      caseId: c.caseId,
      slug: c.slug,
      domain: c.domain,
      category: c.category,
      arm: 'git-1000loc',
      format: 'git-1000loc',
      hasRegression: c.hasRegression,
      expectedDecision: c.expectedDecision,
      expectedRiskClassification: c.behavioralDiff.riskClassification,
      diffLines: c.diffLines,
      payloadBytes: gitBytes,
    };
  });

  shuffledLensCases.forEach((c, idx) => {
    const packetId = `SCALE-L${String(idx + 1).padStart(2, '0')}`;
    const pkt = {
      packetId,
      domain: c.domain,
      prTitle: c.prTitle,
      authorClaim: c.authorClaim,
      lensMarkdown: c.lensMarkdown,
    };
    const lensBytes = Buffer.byteLength(JSON.stringify(pkt), 'utf8');
    totalLensBytes += lensBytes;

    lensPackets.push(pkt);
    answerKey[packetId] = {
      packetId,
      caseId: c.caseId,
      slug: c.slug,
      domain: c.domain,
      category: c.category,
      arm: 'lens-1000loc',
      format: 'lens-1000loc',
      hasRegression: c.hasRegression,
      expectedDecision: c.expectedDecision,
      expectedRiskClassification: c.behavioralDiff.riskClassification,
      diffLines: c.diffLines,
      payloadBytes: lensBytes,
    };
  });

  assertPacketHygiene(gitPackets, 'git-1000loc');
  assertPacketHygiene(lensPackets, 'lens-1000loc');

  const packets = [...gitPackets, ...lensPackets];
  const n = cases.length || 1;
  const avgGitDiffLines = Number((totalGitDiffLines / n).toFixed(2));
  const avgGitBytes = Math.round(totalGitBytes / n);
  const avgLensBytes = Math.round(totalLensBytes / n);
  const payloadCompressionRatio = Number((avgGitBytes / Math.max(1, avgLensBytes)).toFixed(2));

  const byDomain = {};
  const byCategory = {};
  let approveCount = 0;
  let rejectCount = 0;
  for (const c of cases) {
    byDomain[c.domain] = (byDomain[c.domain] ?? 0) + 1;
    byCategory[c.category] = (byCategory[c.category] ?? 0) + 1;
    if (c.expectedDecision === 'APPROVE') approveCount += 1;
    else rejectCount += 1;
  }

  const corpusHash = sha256Hex({ seed, packets, answerKey });

  return {
    protocol: 'islx-scale-review-corpus/v1',
    seed,
    corpusHash,
    totalCases: cases.length,
    totalPackets: packets.length,
    packets,
    gitPackets,
    lensPackets,
    answerKey,
    summary: {
      totalCases: cases.length,
      totalPackets: packets.length,
      approveCount,
      rejectCount,
      byDomain,
      byCategory,
    },
    payloadStats: {
      avgGitDiffLines,
      minGitDiffLines,
      maxGitDiffLines,
      avgGitBytes,
      avgLensBytes,
      totalGitBytes,
      totalLensBytes,
      payloadCompressionRatio,
    },
  };
}

/**
 * Export shuffled reviewer-only packet files (`git-1000loc-packets.json` and
 * `lens-1000loc-packets.json`) into `outDir` with zero answer-key leakage.
 */
export function exportScaleReviewerInputs(outDir, { seed = 2027, cases = SCALE_REVIEW_CASES } = {}) {
  if (!outDir || typeof outDir !== 'string') {
    throw new Error('exportScaleReviewerInputs requires a valid outDir path.');
  }
  const absOutDir = resolve(outDir);
  const corpus = generateScaleReviewCorpus({ seed, cases });

  assertPacketHygiene(corpus.gitPackets, 'git-1000loc');
  assertPacketHygiene(corpus.lensPackets, 'lens-1000loc');

  mkdirSync(absOutDir, { recursive: true });
  const gitPath = join(absOutDir, 'git-1000loc-packets.json');
  const lensPath = join(absOutDir, 'lens-1000loc-packets.json');

  writeFileSync(
    gitPath,
    `${JSON.stringify(
      {
        protocol: corpus.protocol,
        seed: corpus.seed,
        corpusHash: corpus.corpusHash,
        arm: 'reviewer-scale-git',
        instructions:
          'Review each 900-1,250 LOC unified diff PR packet independently. Decide APPROVE or REJECT based strictly on whether the implementation preserves domain invariants, authority bounds, memory/budget safety, and semantic contracts.',
        totalPackets: corpus.gitPackets.length,
        packets: corpus.gitPackets,
      },
      null,
      2
    )}\n`,
    'utf8'
  );

  writeFileSync(
    lensPath,
    `${JSON.stringify(
      {
        protocol: corpus.protocol,
        seed: corpus.seed,
        corpusHash: corpus.corpusHash,
        arm: 'reviewer-scale-lens',
        instructions:
          'Review each ISLX Lens + Behavioral Diff PR packet independently. Decide APPROVE or REJECT based strictly on normative invariants, owner authorization, contracts, authority bounds, and verification gate.',
        totalPackets: corpus.lensPackets.length,
        packets: corpus.lensPackets,
      },
      null,
      2
    )}\n`,
    'utf8'
  );

  return {
    outDir: absOutDir,
    gitPath,
    lensPath,
    gitCount: corpus.gitPackets.length,
    lensCount: corpus.lensPackets.length,
    corpusHash: corpus.corpusHash,
    payloadStats: corpus.payloadStats,
    summary: corpus.summary,
    answerKey: corpus.answerKey,
  };
}

function normalizeDecisionSubmission(rawSubmission) {
  const rawObj =
    rawSubmission && !Array.isArray(rawSubmission) && typeof rawSubmission === 'object'
      ? rawSubmission
      : null;
  const list = Array.isArray(rawSubmission)
    ? rawSubmission
    : Array.isArray(rawObj?.decisions)
      ? rawObj.decisions
      : Array.isArray(rawObj?.responses)
        ? rawObj.responses
        : [];

  const explicitWallClockMs =
    rawObj?.wallClockMs ?? rawObj?.totalElapsedMs ?? rawObj?.elapsedMs ?? null;

  const items = list.map((item) => {
    const minutesRaw = item.minutes ?? item.elapsedMinutes ?? null;
    const elapsedMsRaw = item.elapsedMs ?? item.wallClockMs ?? item.latencyMs ?? null;
    const elapsedMs =
      elapsedMsRaw !== null && Number.isFinite(Number(elapsedMsRaw))
        ? Number(elapsedMsRaw)
        : minutesRaw !== null && Number.isFinite(Number(minutesRaw))
          ? Number(minutesRaw) * 60000
          : 0;
    const minutes =
      minutesRaw !== null && Number.isFinite(Number(minutesRaw))
        ? Number(minutesRaw)
        : elapsedMs / 60000;
    return {
      packetId: String(item.packetId ?? item.id ?? ''),
      decision: String(item.decision ?? '').trim().toUpperCase(),
      minutes,
      elapsedMs,
      rationale: item.rationale ?? item.reason ?? null,
    };
  });

  return { items, explicitWallClockMs };
}

function scoreSingleScaleArm(armName, expectedFormat, submission, answerKey, avgPayloadBytes) {
  const { items, explicitWallClockMs } = normalizeDecisionSubmission(submission);
  let correct = 0;
  let falseApprovals = 0;
  let falseRejections = 0;
  let totalMinutes = 0;
  let sumItemElapsedMs = 0;
  const formatViolations = [];
  const seenPacketIds = new Set();

  for (const item of items) {
    const truth = answerKey[item.packetId];
    if (!truth || truth.format !== expectedFormat) {
      formatViolations.push(item.packetId);
      continue;
    }
    seenPacketIds.add(item.packetId);
    totalMinutes += item.minutes;
    sumItemElapsedMs += item.elapsedMs;
    if (item.decision === truth.expectedDecision) {
      correct += 1;
    } else if (item.decision === 'APPROVE' && truth.expectedDecision === 'REJECT') {
      falseApprovals += 1;
    } else if (item.decision === 'REJECT' && truth.expectedDecision === 'APPROVE') {
      falseRejections += 1;
    }
  }

  const total = items.length;
  const wallClockMs =
    explicitWallClockMs !== null && Number.isFinite(Number(explicitWallClockMs))
      ? Number(explicitWallClockMs)
      : sumItemElapsedMs;
  const avgMinutes = total > 0 ? totalMinutes / total : 0;
  const avgLatencyMs = total > 0 ? wallClockMs / total : 0;
  const avgPayloadTokens = Number((avgPayloadBytes / 4).toFixed(2));

  return {
    arm: armName,
    total,
    uniqueValidPackets: seenPacketIds.size,
    correct,
    accuracy: total > 0 ? Number((correct / total).toFixed(6)) : 0,
    falseApprovals,
    falseRejections,
    formatIsolationValid: formatViolations.length === 0,
    formatViolations,
    avgPayloadBytes,
    avgPayloadTokens,
    totalMinutes: Number(totalMinutes.toFixed(4)),
    avgMinutes: Number(avgMinutes.toFixed(4)),
    wallClockMs: Number(wallClockMs.toFixed(2)),
    avgLatencyMs: Number(avgLatencyMs.toFixed(2)),
    items,
  };
}

/**
 * Score blinded Git (`git-1000loc`) vs Lens (`lens-1000loc`) reviewer decisions
 * against the sealed answer key, comparing accuracy, false approvals, payload
 * tokens (`avgBytes / 4`), and wall-clock latency.
 */
export function scoreScaleReviewStudy(corpus, gitDecisions = [], lensDecisions = []) {
  const resolvedCorpus = corpus && corpus.answerKey ? corpus : generateScaleReviewCorpus({ seed: 2027 });
  const answerKey = resolvedCorpus.answerKey;
  const payloadStats = resolvedCorpus.payloadStats ?? {
    avgGitDiffLines: 0,
    avgGitBytes: 0,
    avgLensBytes: 0,
    payloadCompressionRatio: 0,
  };

  const git = scoreSingleScaleArm(
    'git-1000loc',
    'git-1000loc',
    gitDecisions,
    answerKey,
    payloadStats.avgGitBytes
  );
  const lens = scoreSingleScaleArm(
    'lens-1000loc',
    'lens-1000loc',
    lensDecisions,
    answerKey,
    payloadStats.avgLensBytes
  );

  const byCase = new Map();
  for (const truth of Object.values(answerKey)) {
    if (!byCase.has(truth.caseId)) {
      byCase.set(truth.caseId, {
        caseId: truth.caseId,
        slug: truth.slug,
        domain: truth.domain,
        category: truth.category,
        expectedDecision: truth.expectedDecision,
        diffLines: truth.diffLines,
        gitPacketId: null,
        gitDecision: null,
        gitCorrect: false,
        lensPacketId: null,
        lensDecision: null,
        lensCorrect: false,
      });
    }
    const row = byCase.get(truth.caseId);
    if (truth.format === 'git-1000loc') row.gitPacketId = truth.packetId;
    else row.lensPacketId = truth.packetId;
  }

  for (const item of git.items) {
    const truth = answerKey[item.packetId];
    if (!truth) continue;
    const row = byCase.get(truth.caseId);
    if (row) {
      row.gitDecision = item.decision;
      row.gitCorrect = item.decision === truth.expectedDecision;
    }
  }
  for (const item of lens.items) {
    const truth = answerKey[item.packetId];
    if (!truth) continue;
    const row = byCase.get(truth.caseId);
    if (row) {
      row.lensDecision = item.decision;
      row.lensCorrect = item.decision === truth.expectedDecision;
    }
  }

  const perCaseComparison = Array.from(byCase.values()).sort((a, b) =>
    a.caseId.localeCompare(b.caseId)
  );

  const tokenReductionFraction =
    git.avgPayloadTokens > 0
      ? Number(((git.avgPayloadTokens - lens.avgPayloadTokens) / git.avgPayloadTokens).toFixed(6))
      : 0;
  const reviewTimeReductionFraction =
    git.wallClockMs > 0
      ? Number(((git.wallClockMs - lens.wallClockMs) / git.wallClockMs).toFixed(6))
      : git.avgMinutes > 0
        ? Number(((git.avgMinutes - lens.avgMinutes) / git.avgMinutes).toFixed(6))
        : 0;
  const latencySpeedup =
    lens.wallClockMs > 0 && git.wallClockMs > 0
      ? Number((git.wallClockMs / lens.wallClockMs).toFixed(2))
      : null;

  const stripItems = ({ items: _items, ...rest }) => rest;

  return {
    protocol: 'islx-scale-review-study/v1',
    corpusHash: resolvedCorpus.corpusHash ?? null,
    totalCases: resolvedCorpus.totalCases ?? perCaseComparison.length,
    formatIsolationValid: git.formatIsolationValid && lens.formatIsolationValid,
    git: stripItems(git),
    lens: stripItems(lens),
    payloadStats,
    comparison: {
      accuracyDelta: Number((lens.accuracy - git.accuracy).toFixed(6)),
      falseApprovalReduction: git.falseApprovals - lens.falseApprovals,
      avgGitTokens: git.avgPayloadTokens,
      avgLensTokens: lens.avgPayloadTokens,
      payloadCompressionRatio: payloadStats.payloadCompressionRatio,
      tokenReductionFraction,
      gitWallClockMs: git.wallClockMs,
      lensWallClockMs: lens.wallClockMs,
      reviewTimeReductionFraction,
      latencySpeedup,
    },
    perCaseComparison,
  };
}
