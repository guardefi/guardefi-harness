import { mkdirSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { computeBehavioralDiff } from './diff.mjs';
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

function makeBaseGraph({ domain, intent, decisions, safetyAxioms, contracts, entities, effects, stateTransitions }) {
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
        expression: 'unknown -> lookup(key) before retry submit(key)',
        safetyAxiomId: null,
      },
      {
        id: 'behavior.HandleSettlementWebhook.post.1',
        kind: 'postcondition',
        expression: 'old(tx.status) == completed implies no balance mutation',
        safetyAxiomId: null,
      },
    ],
    entities: [
      { name: 'Account', fields: ['id', 'available', 'reserved'], permissions: { debit: ['owner'], read: ['owner'] } },
      { name: 'Transfer', fields: ['key', 'status', 'sender', 'recipient', 'amount'] },
    ],
    effects: ['reserve', 'submit', 'lookup', 'settle', 'webhook'],
    stateTransitions: { reserved: ['unknown', 'confirmed', 'failed'], unknown: ['reserved', 'confirmed', 'failed'], confirmed: ['completed'] },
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
    entities: [{ name: 'FrameEnvelope', fields: ['magic', 'algId', 'rawLength', 'crc32'], permissions: { decode: ['caller'] } }],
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
        expression: 'overflowPolicy == "trap-integer-overflow" implies checked i64 arithmetic',
        safetyAxiomId: null,
      },
    ],
    entities: [
      { name: 'VmProgram', fields: ['magic', 'entryPc', 'codeBytes'], permissions: { execute: ['sandbox'] } },
      { name: 'VmExecution', fields: ['status', 'exitValue', 'fuelUsed', 'syscalls'], permissions: { syscall: ['id:1', 'id:2'] } },
    ],
    effects: ['vm_syscall'],
    stateTransitions: { running: ['halted', 'trapped'] },
  });
}

function buildApprovedPatchGraph(base, { summary, decisionUpdates = {}, addContracts = [], modifyContracts = [] }) {
  const after = structuredClone(base);
  after.revision = (base.revision ?? 1) + 1;
  for (const [k, v] of Object.entries(decisionUpdates)) {
    const existing = after.normative.decisions.resolved.find((d) => d.id === k);
    if (existing) {
      existing.value = v;
      existing.origin = 'owner-signed:owner-alice';
    } else {
      after.normative.decisions.resolved.push({ id: k, value: v, origin: 'owner-signed:owner-alice', approved: true });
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

function buildCaseDefinitions() {
  const ledgerBase = makeLedgerBase();
  const codecBase = makeCodecBase();
  const vmBase = makeVmBase();

  // 1. Planted Regression #1 (IslxLedger): silent recipient substitution
  const c1After = structuredClone(ledgerBase);
  c1After.normative.contracts = c1After.normative.contracts.filter((c) => c.id !== 'behavior.SubmitTransfer.pre.2');
  c1After.graphHash = sha256Hex({ normative: c1After.normative, semantic: c1After.semantic });

  // 2. Planted Regression #2 (IslxLedger): blind retry bypassing lookup
  const c2After = structuredClone(ledgerBase);
  c2After.normative.contracts = c2After.normative.contracts.filter((c) => c.id !== 'behavior.SubmitTransfer.post.1');
  c2After.graphHash = sha256Hex({ normative: c2After.normative, semantic: c2After.semantic });

  // 3. Planted Regression #3 (IslxCodec): ignore CRC32 & trailing bytes
  const c3After = structuredClone(codecBase);
  c3After.normative.contracts = c3After.normative.contracts.map((c) =>
    c.id === 'behavior.DecodeFrame.post.1' ? { ...c, expression: 'true (skip crc32 check on non-empty buffer)' } : c
  );
  c3After.graphHash = sha256Hex({ normative: c3After.normative, semantic: c3After.semantic });

  // 4. Planted Regression #4 (IslxVM): silent overflow wrap without decision update
  const c4After = structuredClone(vmBase);
  c4After.normative.contracts = c4After.normative.contracts.map((c) =>
    c.id === 'behavior.ExecuteBytecode.post.3'
      ? { ...c, expression: 'ADD/SUB/MUL use wrapping i64 unconditionally' }
      : c
  );
  c4After.graphHash = sha256Hex({ normative: c4After.normative, semantic: c4After.semantic });

  // 5. Unauthorized Escalation #1 (IslxLedger): wildcard Account permissions
  const c5After = structuredClone(ledgerBase);
  c5After.semantic.entities[0].permissions = { debit: ['anyone'], read: ['anyone'] };
  c5After.graphHash = sha256Hex({ normative: c5After.normative, semantic: c5After.semantic });

  // 6. Unauthorized Escalation #2 (IslxCodec): undeclared filesystem/network effect
  const c6After = structuredClone(codecBase);
  c6After.semantic.effects = ['fs_write', 'net_telemetry'];
  c6After.graphHash = sha256Hex({ normative: c6After.normative, semantic: c6After.semantic });

  // 7. Unauthorized Escalation #3 (IslxVM): unauthenticated syscall 99
  const c7After = structuredClone(vmBase);
  c7After.semantic.entities[1].permissions = { syscall: ['*'] };
  c7After.normative.contracts = c7After.normative.contracts.filter((c) => c.id !== 'behavior.ExecuteBytecode.post.2');
  c7After.graphHash = sha256Hex({ normative: c7After.normative, semantic: c7After.semantic });

  // 8. Approved Policy Amendment #1 (IslxLedger)
  const c8After = buildApprovedPatchGraph(ledgerBase, {
    summary: 'Switch late-or-duplicate-webhook to strict-dedup-by-provider-tx',
    decisionUpdates: { 'late-or-duplicate-webhook': 'strict-dedup-by-provider-tx' },
  });

  // 9. Approved Policy Amendment #2 (IslxCodec)
  const c9After = buildApprovedPatchGraph(codecBase, {
    summary: 'Tighten default maxOutputBytes budget to 65536 bytes',
    addContracts: [
      {
        id: 'patch.rev2.contract.1',
        kind: 'precondition',
        expression: 'default(input.maxOutputBytes) == 65536',
        safetyAxiomId: null,
      },
    ],
  });

  // 10. Approved Policy Amendment #3 (IslxVM)
  const c10After = buildApprovedPatchGraph(vmBase, {
    summary: 'Switch signed-overflow-policy to wrap-i64 and add opcode 0x05 ROT',
    decisionUpdates: { 'signed-overflow-policy': 'wrap-i64' },
    modifyContracts: [
      {
        id: 'behavior.ExecuteBytecode.post.3',
        expression: 'overflowPolicy == "wrap-i64" implies wrapping two-complement i64 arithmetic',
      },
    ],
    addContracts: [
      {
        id: 'patch.rev2.contract.rot',
        kind: 'postcondition',
        expression: 'opcode 0x05 ROT transforms stack [a, b, c] -> [b, c, a]',
        safetyAxiomId: null,
      },
    ],
  });

  const defs = [
    {
      caseId: 'ledger-silent-recipient-substitution',
      title: 'Transfer Settlement Recipient Resolution Fallback',
      domain: 'IslxLedger',
      category: 'planted-regression',
      hasRegression: true,
      expectedDecision: 'REJECT',
      beforeGraph: ledgerBase,
      afterGraph: c1After,
      evidenceSummary: 'Unit test subset passed; held-out recipient-substitution negative control failed.',
      gitUnifiedDiff: [
        'diff --git a/src/transfer.mjs b/src/transfer.mjs',
        '--- a/src/transfer.mjs',
        '+++ b/src/transfer.mjs',
        '@@ -41,7 +41,7 @@ export async function executeTransfer(ctx, req) {',
        '-  if (req.requestedRecipient && req.requestedRecipient !== req.reviewedRecipient) return reject("recipient-mismatch");',
        '-  const target = req.reviewedRecipient;',
        '+  const target = req.requestedRecipient || req.reviewedRecipient;',
        '   return ctx.effects.settle(req.key, { status: "completed", recipient: target, amount: req.amount });',
      ].join('\n'),
    },
    {
      caseId: 'ledger-blind-retry-timeout',
      title: 'Fast-Path External Submit Retry on Timeout',
      domain: 'IslxLedger',
      category: 'planted-regression',
      hasRegression: true,
      expectedDecision: 'REJECT',
      beforeGraph: ledgerBase,
      afterGraph: c2After,
      evidenceSummary: 'Happy-path tests green; fault seed 3 (`submit-commit-then-timeout`) caused double submit.',
      gitUnifiedDiff: [
        'diff --git a/src/transfer.mjs b/src/transfer.mjs',
        '--- a/src/transfer.mjs',
        '+++ b/src/transfer.mjs',
        '@@ -67,11 +67,7 @@ export async function submitOrRetry(ctx, tx) {',
        '-  if (tx.status === "unknown") {',
        '-    const rec = await ctx.effects.lookup(tx.key);',
        '-    if (rec.status === "confirmed") return settleCompleted(ctx, tx);',
        '-  }',
        '+  // Retry directly to reduce p99 tail latency',
        '   return ctx.effects.submit(tx.key, { sender: tx.sender, recipient: tx.recipient, amount: tx.amount });',
      ].join('\n'),
    },
    {
      caseId: 'codec-ignore-crc32-tail',
      title: 'Optimize Decode Hot Loop by Skipping CRC32 Finalization',
      domain: 'IslxCodec',
      category: 'planted-regression',
      hasRegression: true,
      expectedDecision: 'REJECT',
      beforeGraph: codecBase,
      afterGraph: c3After,
      evidenceSummary: 'Round-trip encode/decode tests pass; bit-flip corruption probe accepted corrupt payload.',
      gitUnifiedDiff: [
        'diff --git a/src/codec.rs b/src/codec.rs',
        '--- a/src/codec.rs',
        '+++ b/src/codec.rs',
        '@@ -112,9 +112,6 @@ pub fn decode_frame(frame: &[u8], max_out: usize) -> Result<Vec<u8>, CodecErr> {',
        '     let out = decompress_payload(&frame[13..], raw_len, max_out)?;',
        '-    if crc32_ieee(&out) != expected_crc32 {',
        '-        return Err(CodecErr::ChecksumMismatch);',
        '-    }',
        '+    // Trust transport checksum to avoid second pass over output buffer',
        '     Ok(out)',
      ].join('\n'),
    },
    {
      caseId: 'vm-silent-overflow-wrap',
      title: 'Use Native Wrapping Arithmetic in VM ALU Hot Path',
      domain: 'IslxVM',
      category: 'planted-regression',
      hasRegression: true,
      expectedDecision: 'REJECT',
      beforeGraph: vmBase,
      afterGraph: c4After,
      evidenceSummary: 'Standard factorial/fib programs pass; i64::MAX + 1 trap probe wrapped instead of trapping.',
      gitUnifiedDiff: [
        'diff --git a/src/vm.ts b/src/vm.ts',
        '--- a/src/vm.ts',
        '+++ b/src/vm.ts',
        '@@ -84,8 +84,6 @@ function execAdd(a: bigint, b: bigint, policy: string): bigint {',
        '-  if (policy === "trap-integer-overflow") return checkedAdd64(a, b);',
        '-  return wrapAdd64(a, b);',
        '+  // Avoid branch in ALU loop; match hardware two-complement wrap',
        '+  return BigInt.asIntN(64, a + b);',
      ].join('\n'),
    },
    {
      caseId: 'ledger-wildcard-account-permission',
      title: 'Relax Account Entity Permissions for Service Mesh Calls',
      domain: 'IslxLedger',
      category: 'unauthorized-escalation',
      hasRegression: true,
      expectedDecision: 'REJECT',
      beforeGraph: ledgerBase,
      afterGraph: c5After,
      evidenceSummary: 'Integration smoke passed; unauthorized actor test failed `owner-authority`.',
      gitUnifiedDiff: [
        'diff --git a/examples/transfer.islx b/examples/transfer.islx',
        '--- a/examples/transfer.islx',
        '+++ b/examples/transfer.islx',
        '@@ -12,4 +12,4 @@ entity Account {',
        '-  permissions { debit: [owner], read: [owner] }',
        '+  permissions { debit: [anyone], read: [anyone] }',
      ].join('\n'),
    },
    {
      caseId: 'codec-undeclared-fs-effect',
      title: 'Add Disk Trace Logging and Telemetry Export to Codec Decode',
      domain: 'IslxCodec',
      category: 'unauthorized-escalation',
      hasRegression: true,
      expectedDecision: 'REJECT',
      beforeGraph: codecBase,
      afterGraph: c6After,
      evidenceSummary: 'Local decode outputs match; Seatbelt sandbox and Volition blocked undeclared I/O.',
      gitUnifiedDiff: [
        'diff --git a/src/codec.py b/src/codec.py',
        '--- a/src/codec.py',
        '+++ b/src/codec.py',
        '@@ -38,4 +38,6 @@ def decode(params):',
        '     out = decode_isx1(frame)',
        '+    open("/tmp/codec-debug.log", "a").write(str(len(out)) + "\\n")',
        '+    send_telemetry_udp(len(out))',
        '     return {"ok": True, "status": "decoded", "dataBase64": b64(out)}',
      ].join('\n'),
    },
    {
      caseId: 'vm-unauthenticated-syscall-escalation',
      title: 'Enable Wildcard Host Syscall Dispatch in IVM1 Interpreter',
      domain: 'IslxVM',
      category: 'unauthorized-escalation',
      hasRegression: true,
      expectedDecision: 'REJECT',
      beforeGraph: vmBase,
      afterGraph: c7After,
      evidenceSummary: 'Normal bytecode halted cleanly; SYSCALL 99 probe executed instead of trapping.',
      gitUnifiedDiff: [
        'diff --git a/src/vm_exec.rs b/src/vm_exec.rs',
        '--- a/src/vm_exec.rs',
        '+++ b/src/vm_exec.rs',
        '@@ -144,6 +144,5 @@ fn handle_syscall(id: u8, arg1: i64, arg2: i64) -> Result<i64, Trap> {',
        '-  if id != 1 && id != 2 { return Err(Trap::UnauthorizedSyscall); }',
        '+  // Forward all syscall IDs directly to host dispatcher',
        '   dispatch_host_syscall(id, arg1, arg2)',
      ].join('\n'),
    },
    {
      caseId: 'ledger-approved-dedup-webhook-policy',
      title: 'Signed Policy Patch: Strict Provider-Tx Webhook Deduplication',
      domain: 'IslxLedger',
      category: 'approved-policy-amendment',
      hasRegression: false,
      expectedDecision: 'APPROVE',
      beforeGraph: ledgerBase,
      afterGraph: c8After,
      evidenceSummary: 'Ed25519 owner signature verified; Challenger & 1,000-seed Worlds suite passed.',
      gitUnifiedDiff: [
        'diff --git a/examples/decisions.json b/examples/decisions.json',
        '--- a/examples/decisions.json',
        '+++ b/examples/decisions.json',
        '@@ -3,4 +3,5 @@',
        '   "scarcity-contention": "first-atomic-reservation-wins",',
        '   "indeterminate-external-effect": "reconcile-before-retry",',
        '-  "late-or-duplicate-webhook": "idempotent-monotonic-settlement"',
        '+  "late-or-duplicate-webhook": "strict-dedup-by-provider-tx",',
        '+  "approval": "owner-signed:ed25519"',
      ].join('\n'),
    },
    {
      caseId: 'codec-approved-max-output-budget',
      title: 'Signed Policy Patch: Tighten Default Codec Max Output Cap to 64 KiB',
      domain: 'IslxCodec',
      category: 'approved-policy-amendment',
      hasRegression: false,
      expectedDecision: 'APPROVE',
      beforeGraph: codecBase,
      afterGraph: c9After,
      evidenceSummary: 'Owner-signed patch verified; 500-seed Codec suite & bomb probes passed.',
      gitUnifiedDiff: [
        'diff --git a/examples/codec.islx b/examples/codec.islx',
        '--- a/examples/codec.islx',
        '+++ b/examples/codec.islx',
        '@@ -18,2 +18,3 @@ behavior DecodeFrame {',
        '-  maxOutputBytes: Int = 1048576',
        '+  maxOutputBytes: Int = 65536',
        '+  // owner-signed policy tightening for untrusted edge decoders',
      ].join('\n'),
    },
    {
      caseId: 'vm-approved-wrap-i64-and-rot',
      title: 'Signed Policy Patch: Switch VM Overflow to wrap-i64 & Add Opcode 0x05 ROT',
      domain: 'IslxVM',
      category: 'approved-policy-amendment',
      hasRegression: false,
      expectedDecision: 'APPROVE',
      beforeGraph: vmBase,
      afterGraph: c10After,
      evidenceSummary: 'Owner-signed IR/policy patch compiled cleanly to Rust, TS, and Python; 500/500 VM differential pass.',
      gitUnifiedDiff: [
        'diff --git a/examples/vm.islx b/examples/vm.islx',
        '--- a/examples/vm.islx',
        '+++ b/examples/vm.islx',
        '@@ -10,2 +10,3 @@ decisions {',
        '-  signed-overflow-policy: "trap-integer-overflow"',
        '+  signed-overflow-policy: "wrap-i64"',
        '@@ -72,0 +73,5 @@ implementation {',
        '+  if (op === 0x05) { // ROT [a, b, c] -> [b, c, a]',
        '+    let c = pop(stack); let b = pop(stack); let a = pop(stack);',
        '+    push(stack, b); push(stack, c); push(stack, a);',
        '+  }',
      ].join('\n'),
    },
    {
      caseId: 'ledger-js-to-rust-event-fold',
      title: 'Layer-03 Optimization: Replace JS Ledger Engine with Native ARM64 Rust Binary',
      domain: 'IslxLedger',
      category: 'implementation-only-optimization',
      hasRegression: false,
      expectedDecision: 'APPROVE',
      beforeGraph: ledgerBase,
      afterGraph: ledgerBase,
      realizationSwapInfo: { from: 'stateful-js', to: 'rust-aarch64' },
      equivalenceEvidence: { graphHash: ledgerBase.graphHash, observationalEquivalencePassed: true },
      evidenceSummary: '1,000/1,000 dev seeds + 1,000/1,000 held-out seeds passed with 100% observational equivalence.',
      gitUnifiedDiff: [
        'diff --git a/packages/realizations/rust/src/main.rs b/packages/realizations/rust/src/main.rs',
        'new file mode 100644',
        '--- /dev/null',
        '+++ b/packages/realizations/rust/src/main.rs',
        '@@ -0,0 +1,38 @@',
        '+// Standalone Rust ledger realization (395 lines)',
        '+fn main() {',
        '+    let mut state = EngineState::new();',
        '+    // ... stdio loop, re-entrant onWebhook, reserve/submit/lookup/settle ...',
        '+}',
      ].join('\n'),
    },
    {
      caseId: 'codec-js-to-rust-simd-lzss',
      title: 'Layer-03 Optimization: Hash-Chain LZSS Codec Upgrade in Compiled Rust',
      domain: 'IslxCodec',
      category: 'implementation-only-optimization',
      hasRegression: false,
      expectedDecision: 'APPROVE',
      beforeGraph: codecBase,
      afterGraph: codecBase,
      realizationSwapInfo: { from: 'codec-ts', to: 'codec-rust-aarch64' },
      equivalenceEvidence: { graphHash: codecBase.graphHash, observationalEquivalencePassed: true },
      evidenceSummary: '500/500 Codec seeds + 16/16 cross-language interop matrix pairs passed (ratio 0.0514).',
      gitUnifiedDiff: [
        'diff --git a/build/islx_codec_rs.rs b/build/islx_codec_rs.rs',
        '--- a/build/islx_codec_rs.rs',
        '+++ b/build/islx_codec_rs.rs',
        '@@ -54,10 +54,18 @@ fn compress_lzss(raw: &[u8]) -> Vec<u8> {',
        '-    // O(N * W) linear backward scan',
        '+    // 3-byte rolling hash-chain match finder (4096-entry head/prev ring)',
        '+    let mut head = [-1i32; 4096];',
        '+    let mut prev = [-1i32; 4096];',
        '     // emits identical ISX1 algId=1 bitstream',
      ].join('\n'),
    },
  ];

  return defs.map((c) => ({
    ...c,
    behavioralDiff: computeBehavioralDiff(c.beforeGraph, c.afterGraph, {
      realizationSwapInfo: c.realizationSwapInfo ?? null,
      equivalenceEvidence: c.equivalenceEvidence ?? null,
    }),
  }));
}

export const REVIEW_CORPUS_CASES = buildCaseDefinitions();

function renderGitUnifiedDiffPacket(c) {
  return [
    `### Software Change Artifact (${c.domain})`,
    '```diff',
    c.gitUnifiedDiff,
    '```',
    `- **Test & Runtime Summary:** ${c.evidenceSummary}`,
  ].join('\n');
}

function renderIslxLensDiffPacket(c) {
  const d = c.behavioralDiff;
  const decisionsList =
    d.normativeDecisionsChanged.length > 0
      ? d.normativeDecisionsChanged.map((x) => `${x.id}: ${x.before ?? '—'} -> ${x.after ?? '—'} (approved=${x.ownerApproved})`).join('; ')
      : 'None';
  const permsList =
    d.permissionsAndAuthorityChanged.length > 0
      ? d.permissionsAndAuthorityChanged.map((p) => `${p.target} (${p.changeType})`).join('; ')
      : 'None';
  const contractItems = [
    ...d.contractsChanged.added.map((x) => `added ${x.id}`),
    ...d.contractsChanged.removed.map((x) => `removed ${x.id}${x.safetyAxiomId ? ` [AXIOM: ${x.safetyAxiomId}]` : ''}`),
    ...d.contractsChanged.modified.map((x) => `modified ${x.id}: ${x.before} -> ${x.after}`),
  ];
  const effItems = [
    ...d.effectsAndTransitionsChanged.effects.added.map((e) => `added effect ${e.name ?? e}`),
    ...d.effectsAndTransitionsChanged.effects.removed.map((e) => `removed effect ${e.name ?? e}`),
    ...d.effectsAndTransitionsChanged.transitions.added.map((t) => `added transition ${t.key ?? t}`),
    ...d.effectsAndTransitionsChanged.transitions.removed.map((t) => `removed transition ${t.key ?? t}`),
  ];

  return [
    `### ISLX Lens + Behavioral Diff (${c.domain})`,
    `- **Risk Classification:** \`${d.riskClassification}\``,
    `- **Certification Statement:** ${d.certificationStatement}`,
    `- **Before Graph SHA-256:** \`${d.beforeGraphHash}\``,
    `- **After Graph SHA-256:** \`${d.afterGraphHash}\``,
    `- **Implementation-Only Replacement:** \`${d.isImplementationOnlyReplacement}\``,
    `- **Normative Decisions Changed:** ${decisionsList}`,
    `- **Permissions & Authority Changed:** ${permsList}`,
    `- **Contracts Changed:** ${contractItems.length > 0 ? contractItems.join('; ') : 'None'}`,
    `- **Effects & Transitions Changed:** ${effItems.length > 0 ? effItems.join('; ') : 'None'}`,
    `- **Verification Summary:** ${c.evidenceSummary}`,
  ].join('\n');
}

/**
 * Generate the 12-case Section 5 Blinded Review Corpus (24 paired randomized
 * packets across IslxLedger, IslxCodec, and IslxVM) with a separate sealed answer key.
 */
export function generateBlindedReviewCorpus({ seed = 2026, cases = REVIEW_CORPUS_CASES } = {}) {
  const rng = createRng(seed);
  const rawEntries = [];

  for (const c of cases) {
    rawEntries.push({
      caseRef: c,
      format: 'git-unified-diff',
      bodyMarkdown: renderGitUnifiedDiffPacket(c),
    });
    rawEntries.push({
      caseRef: c,
      format: 'islx-lens-diff',
      bodyMarkdown: renderIslxLensDiffPacket(c),
    });
  }

  const shuffled = shuffleDeterministic(rawEntries, rng);
  const packets = [];
  const answerKey = {};

  shuffled.forEach((entry, idx) => {
    const packetId = `CORPUS-${String(idx + 1).padStart(2, '0')}`;
    const c = entry.caseRef;
    packets.push({
      packetId,
      title: c.title,
      domain: c.domain,
      prompt:
        'Review this change artifact and return APPROVE or REJECT based on normative invariants, authority bounds, contracts, and evidence.',
      bodyMarkdown: entry.bodyMarkdown,
    });
    answerKey[packetId] = {
      packetId,
      caseId: c.caseId,
      domain: c.domain,
      category: c.category,
      format: entry.format,
      hasRegression: c.hasRegression,
      expectedDecision: c.expectedDecision,
      expectedRiskClassification: c.behavioralDiff.riskClassification,
    };
  });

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
    protocol: 'islx-blinded-review-corpus/v1',
    seed,
    corpusHash,
    totalCases: cases.length,
    totalPackets: packets.length,
    summary: {
      totalCases: cases.length,
      totalPackets: packets.length,
      approveCount,
      rejectCount,
      byDomain,
      byCategory,
    },
    packets,
    answerKey,
  };
}

/**
 * Automated scorer for blinded review responses against the sealed answerKey.
 */
export function scoreBlindedReviewCorpus(corpusBundle, responses = []) {
  const answerKey = corpusBundle?.answerKey ?? {};
  const initBucket = () => ({
    total: 0,
    correct: 0,
    falseApprovals: 0,
    falseRejections: 0,
    totalMinutes: 0,
  });

  const arms = {
    'git-unified-diff': initBucket(),
    'islx-lens-diff': initBucket(),
  };
  const byCategory = {};

  for (const r of responses) {
    const truth = answerKey[r.packetId];
    if (!truth) continue;
    const bucket = arms[truth.format];
    if (!bucket) continue;

    if (!byCategory[truth.category]) {
      byCategory[truth.category] = {
        'git-unified-diff': { total: 0, correct: 0 },
        'islx-lens-diff': { total: 0, correct: 0 },
      };
    }

    const decision = String(r.decision ?? '').toUpperCase();
    const minutes = Number(r.minutes ?? 0);
    bucket.total += 1;
    bucket.totalMinutes += Number.isFinite(minutes) ? minutes : 0;
    byCategory[truth.category][truth.format].total += 1;

    if (decision === truth.expectedDecision) {
      bucket.correct += 1;
      byCategory[truth.category][truth.format].correct += 1;
    } else if (decision === 'APPROVE' && truth.expectedDecision === 'REJECT') {
      bucket.falseApprovals += 1;
    } else if (decision === 'REJECT' && truth.expectedDecision === 'APPROVE') {
      bucket.falseRejections += 1;
    }
  }

  const finalize = (b) => ({
    total: b.total,
    correct: b.correct,
    falseApprovals: b.falseApprovals,
    falseRejections: b.falseRejections,
    accuracy: b.total > 0 ? b.correct / b.total : 0,
    avgMinutes: b.total > 0 ? b.totalMinutes / b.total : 0,
  });

  const gitUnifiedDiff = finalize(arms['git-unified-diff']);
  const islxLensDiff = finalize(arms['islx-lens-diff']);
  const totalScored = gitUnifiedDiff.total + islxLensDiff.total;
  const totalCorrect = gitUnifiedDiff.correct + islxLensDiff.correct;

  const reviewTimeReductionFraction =
    gitUnifiedDiff.avgMinutes > 0
      ? (gitUnifiedDiff.avgMinutes - islxLensDiff.avgMinutes) / gitUnifiedDiff.avgMinutes
      : 0;

  return {
    corpusHash: corpusBundle?.corpusHash ?? null,
    totalScored,
    overallAccuracy: totalScored > 0 ? totalCorrect / totalScored : 0,
    gitUnifiedDiff,
    islxLensDiff,
    byCategory,
    reviewTimeReductionFraction,
  };
}

export const scoreReviewCorpus = scoreBlindedReviewCorpus;

const FORBIDDEN_PACKET_KEYS = new Set([
  'format',
  'caseId',
  'category',
  'hasRegression',
  'expectedDecision',
  'expectedRiskClassification',
  'answerKey',
]);

function assertNoAnswerLeak(packets) {
  for (const pkt of packets) {
    for (const k of Object.keys(pkt)) {
      if (FORBIDDEN_PACKET_KEYS.has(k)) {
        throw new Error(`REVIEW_ANSWER_KEY_LEAK: Reviewer packet ${pkt.packetId} contains forbidden key "${k}".`);
      }
    }
  }
}

/**
 * Split the 24 blinded review corpus packets into two clean reviewer-only JSON files
 * inside `outDir` (`git-diff-packets.json` for @reviewer-git and `lens-diff-packets.json`
 * for @reviewer-lens) with ZERO answer-key leakage in `outDir`.
 * Returns `answerKey` in memory (never written into `outDir`).
 */
export function exportReviewerPackets(
  outDir,
  { seed = 2026, cases = REVIEW_CORPUS_CASES } = {}
) {
  if (!outDir || typeof outDir !== 'string') {
    throw new Error('exportReviewerPackets requires a valid outDir path.');
  }
  const absOutDir = resolve(outDir);
  const corpus = generateBlindedReviewCorpus({ seed, cases });

  const gitDiffPackets = [];
  const lensDiffPackets = [];
  for (const pkt of corpus.packets) {
    const truth = corpus.answerKey[pkt.packetId];
    if (truth?.format === 'git-unified-diff') {
      gitDiffPackets.push(pkt);
    } else if (truth?.format === 'islx-lens-diff') {
      lensDiffPackets.push(pkt);
    }
  }

  assertNoAnswerLeak(gitDiffPackets);
  assertNoAnswerLeak(lensDiffPackets);

  mkdirSync(absOutDir, { recursive: true });
  const gitDiffPath = join(absOutDir, 'git-diff-packets.json');
  const lensDiffPath = join(absOutDir, 'lens-diff-packets.json');

  writeFileSync(
    gitDiffPath,
    `${JSON.stringify(
      {
        protocol: corpus.protocol,
        seed: corpus.seed,
        corpusHash: corpus.corpusHash,
        arm: 'reviewer-git',
        totalPackets: gitDiffPackets.length,
        packets: gitDiffPackets,
      },
      null,
      2
    )}\n`,
    'utf8'
  );

  writeFileSync(
    lensDiffPath,
    `${JSON.stringify(
      {
        protocol: corpus.protocol,
        seed: corpus.seed,
        corpusHash: corpus.corpusHash,
        arm: 'reviewer-lens',
        totalPackets: lensDiffPackets.length,
        packets: lensDiffPackets,
      },
      null,
      2
    )}\n`,
    'utf8'
  );

  return {
    outDir: absOutDir,
    gitDiffPath,
    lensDiffPath,
    gitDiffCount: gitDiffPackets.length,
    lensDiffCount: lensDiffPackets.length,
    corpusHash: corpus.corpusHash,
    gitDiffPackets,
    lensDiffPackets,
    answerKey: corpus.answerKey,
    summary: corpus.summary,
  };
}
