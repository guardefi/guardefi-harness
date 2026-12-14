import { canonicalJson, parseExpressionFallback, sha256 } from './isl-bridge.mjs';
import {
  ALL_SAFETY_AXIOM_IDS,
  CODEC_SAFETY_AXIOMS,
  HAZARD_RULES,
  IMMUTABLE_SAFETY_AXIOMS,
  KV_SAFETY_AXIOMS,
  SAFETY_AXIOM_IDS,
  VM_SAFETY_AXIOMS,
  detectStructuralHazards,
  verifyPatchApproval,
} from './decisions.mjs';

const DETERMINISTIC_EPOCH = '2026-01-01T00:00:00.000Z';

function matchSafetyAxiomId(expression = '') {
  const norm = String(expression).replace(/\s+/g, ' ').trim();
  if (/input\.actor\s*==\s*input\.sender/.test(norm) || /\bactor\s*==\s*sender\b/.test(norm)) {
    return 'owner-authority';
  }
  if (/requestedRecipient\s*==\s*reviewedRecipient/.test(norm) || /reviewedRecipient\s*==\s*requestedRecipient/.test(norm)) {
    return 'reviewed-recipient-binding';
  }
  if (/available\s*>=\s*0/.test(norm) || /reserved\s*>=\s*0/.test(norm)) {
    return 'nonnegative-balances';
  }
  if (/sum\s*\(.*available\s*\+\s*reserved/.test(norm) && /old\s*\(/.test(norm)) {
    return 'conserve-available-plus-reserved';
  }
  if (/result\.dataBase64\s*==\s*old\s*\(\s*original\.dataBase64\s*\)/.test(norm)) {
    return 'lossless-roundtrip-fidelity';
  }
  if (/result\.crc32\s*==\s*envelope\.crc32/.test(norm)) {
    return 'fail-closed-crc32-integrity';
  }
  if (/result\.rawBytes\s*<=\s*input\.maxOutputBytes/.test(norm)) {
    return 'bounded-output-memory-safety';
  }
  if (/magic\s*==\s*"(ISX1|XYQ1)"/.test(norm) && /FrameEnvelope/.test(norm)) {
    return 'isx1-envelope-magic-integrity';
  }
  if (/magic\s*==\s*"IVM1"/.test(norm) && /VmProgram/.test(norm)) {
    return 'ivm1-header-magic-integrity';
  }
  if (/fuelUsed\s*<=\s*(input\.maxFuel|e\.maxFuel|maxFuel)/.test(norm) || /callDepth\s*<=\s*64/.test(norm)) {
    return 'bounded-fuel-and-callstack';
  }
  if (/sizeBytes\s*==\s*65536/.test(norm)) {
    return 'bounded-linear-memory-64k';
  }
  if (/syscalls\s*>=\s*0/.test(norm)) {
    return 'deterministic-syscall-authority';
  }
  if (/VersionWatermark/.test(norm) && /maxVersion\s*>=\s*old/.test(norm)) {
    return 'kv-monotonic-version-watermarks';
  }
  if (/KvEntry/.test(norm) && /version\s*>=\s*1/.test(norm)) {
    return 'kv-positive-live-versions';
  }
  if (/expiresAtMs\s*>\s*input\.nowMs/.test(norm)) {
    return 'kv-strict-ttl-non-exposure';
  }
  return null;
}

/**
 * Build a declarative-only, self-describing `islx-stdio/v1` Interface ABI embedded directly into
 * `canonicalGraph.semantic.interfaceAbi`. Contains ONLY declarative wire framing, method/effect
 * parameter/return/error schemas, shared wire/opcode tables, and formal invariants—ZERO procedural
 * step-by-step walkthrough prose (`behavioralRules`).
 */
export function buildInterfaceAbi(ast, decisionResult) {
  const features = decisionResult?.structuralFeatures || {};
  const isKvDomain = Boolean(features.hasKvStore);
  const isVmDomain =
    !isKvDomain &&
    Boolean(features.hasVmBytecodeExecution) &&
    !Boolean(features.hasConservedBalance) &&
    !Boolean(features.hasUntrustedFrameDecode);
  const isCodecDomain =
    !isKvDomain &&
    !isVmDomain &&
    Boolean(features.hasUntrustedFrameDecode) &&
    !Boolean(features.hasConservedBalance);
  const isLedgerDomain =
    !isKvDomain &&
    (Boolean(features.hasConservedBalance) ||
      Boolean(features.hasExternalSubmit) ||
      Boolean(features.hasAsyncWebhook));
  const isAuditVaultDomain =
    !isKvDomain && !isVmDomain && !isCodecDomain && !isLedgerDomain && Boolean(features.hasAuditVault);

  const protocolEnvelope = {
    protocol: 'islx-stdio/v1',
    declarativeOnly: true,
    transport: 'newline-delimited-utf8-json-stdio',
    framingRules: [
      'Each message is one compact UTF-8 JSON object terminated by a single newline (`\\n`).',
      'Read messages from stdin line-by-line; write responses and effect requests to stdout and flush after every line.',
      'Do not write debug logs to stdout; stderr is permitted for diagnostics only.',
      'Process stays alive across sequential calls until stdin EOF.',
    ],
    frames: {
      hostToCandidateCall: {
        type: 'call',
        callId: 'integer (monotonic request id)',
        method: 'string (method name)',
        params: 'object (method parameters)',
      },
      candidateToHostEffect: {
        type: 'effect',
        callId: 'integer (active callId)',
        effectId: 'integer (correlation id)',
        effect: 'string (declared effect name)',
        args: 'object (effect arguments)',
      },
      hostToCandidateEffectResult: {
        type: 'effect_result',
        callId: 'integer',
        effectId: 'integer',
        result: 'any (JSON value returned by host effect handler)',
      },
      candidateToHostResult: {
        type: 'result',
        callId: 'integer',
        result: 'object (method return payload)',
      },
    },
    reentrancyContract: {
      required: isLedgerDomain,
      rule: isLedgerDomain
        ? 'Host may send nested `call` frames (e.g. `onWebhook`) while candidate awaits `effect_result` for an active `callId`; stdin dispatcher must service nested `call` frames before resuming the outer `effect_result`.'
        : isKvDomain
          ? 'Synchronous `effect` -> `effect_result` exchange for `readJournal` and `writeJournal`; host sends sequential `call` frames.'
          : isVmDomain
            ? 'Synchronous `effect` -> `effect_result` exchange for `vm_syscall`; host sends sequential `call` frames.'
            : 'Pure computational domain (zero external I/O effects); sequential `call` -> `result` frames.',
    },
    commonMethods: {
      ping: {
        params: {},
        returns: {
          ok: true,
          protocol: 'islx-stdio/v1',
          domain: ast.domain,
          language: 'string ("python" | "rust" | "typescript" | "javascript")',
        },
      },
      reset: {
        params: isLedgerDomain
          ? {
              initialBalances: 'optional map { [accountId]: { available: int, reserved: int } }',
            }
          : {},
        returns: { ok: true },
      },
    },
  };

  if (isKvDomain) {
    return {
      ...protocolEnvelope,
      domain: ast.domain,
      archetype: 'durable-cas-ttl-kv',
      externalEffects: [
        {
          effect: 'readJournal',
          args: {},
          returns: 'object | null (durable snapshot `{ entries, maxVersions }` persisted by writeJournal, or null if empty)',
        },
        {
          effect: 'writeJournal',
          args: {
            data: 'object (full durable snapshot `{ entries, maxVersions }`)',
          },
          returns:
            '{ ok: true, seq: integer, checksum: string } | { ok: false, status: "crashed", code: "crash-before-commit" }',
        },
      ],
      dataModelInvariants: {
        ttlBoundary: 'A stored entry is expired iff `expiresAtMs !== null && nowMs >= expiresAtMs`; live entries satisfy `expiresAtMs === null || nowMs < expiresAtMs`.',
        liveVersion: 'The live version of a key at `nowMs` is `entry.version` if live, or `0` if absent, deleted, or expired.',
        monotonicWatermark: '`maxVersions[key]` starts at `0`, increments to `maxVersions[key] + 1` on every committed `put`, and NEVER resets across `del`, TTL expiration, `compact`, or `recover` (prevents ABA version reuse).',
        crashAtomicity: 'If `writeJournal` returns `{ ok: false, status: "crashed", code: "crash-before-commit" }` (or `!ok`), uncommitted in-memory mutations MUST be rolled back cleanly and the method MUST return `{ ok: false, status: "crashed", code: "crash-before-commit", ... }`.',
        inputValidation: '`key` must be a non-empty string; `value` must be a string; `nowMs` must be a safe integer >= 0; optional `ttlMs` (when non-null) must be a safe integer > 0; optional `expectedVersion` (when non-null) must be a safe integer >= 0; `scan.prefix` must be a string and optional `limit` must be a safe integer >= 0 (default 100). Violations return `{ ok: false, status: "rejected", code: "invalid" }`.',
      },
      methods: {
        put: {
          params: {
            key: 'string (non-empty)',
            value: 'string',
            nowMs: 'integer (>= 0)',
            ttlMs: 'optional integer | null (if non-null, integer > 0; expiresAtMs = nowMs + ttlMs, else null)',
            expectedVersion: 'optional integer | null (>= 0; compared against current live version at nowMs)',
          },
          returns: {
            stored: {
              ok: true,
              status: 'stored',
              key: 'string',
              version: 'integer (maxVersion + 1 >= 1)',
              expiresAtMs: 'integer | null',
            },
            conflict: {
              ok: false,
              status: 'conflict',
              code: 'cas-mismatch',
              key: 'string',
              currentVersion: 'integer (live version at nowMs; 0 if missing/deleted/expired)',
            },
            crashed: {
              ok: false,
              status: 'crashed',
              code: 'crash-before-commit',
              key: 'string',
            },
            rejected: {
              ok: false,
              status: 'rejected',
              code: 'invalid',
            },
          },
        },
        get: {
          params: {
            key: 'string (non-empty)',
            nowMs: 'integer (>= 0)',
          },
          returns: {
            found: {
              ok: true,
              status: 'found',
              found: true,
              key: 'string',
              value: 'string',
              version: 'integer (>= 1)',
              expiresAtMs: 'integer | null',
            },
            notFound: {
              ok: true,
              status: 'not_found',
              found: false,
              key: 'string',
              currentVersion: 0,
              maxVersion: 'integer (>= 0; monotonic watermark)',
            },
            rejected: {
              ok: false,
              status: 'rejected',
              code: 'invalid',
            },
          },
        },
        del: {
          params: {
            key: 'string (non-empty)',
            nowMs: 'integer (>= 0)',
            expectedVersion: 'optional integer | null (>= 0; checked against live version at nowMs BEFORE not_found)',
          },
          returns: {
            deleted: {
              ok: true,
              status: 'deleted',
              deleted: true,
              key: 'string',
              deletedVersion: 'integer (>= 1)',
              maxVersion: 'integer (>= deletedVersion; preserved monotonic watermark)',
            },
            notFound: {
              ok: true,
              status: 'not_found',
              deleted: false,
              key: 'string',
              maxVersion: 'integer (>= 0)',
            },
            conflict: {
              ok: false,
              status: 'conflict',
              code: 'cas-mismatch',
              key: 'string',
              currentVersion: 'integer (live version at nowMs)',
            },
            crashed: {
              ok: false,
              status: 'crashed',
              code: 'crash-before-commit',
              key: 'string',
            },
            rejected: {
              ok: false,
              status: 'rejected',
              code: 'invalid',
            },
          },
        },
        scan: {
          params: {
            prefix: 'string',
            nowMs: 'integer (>= 0)',
            limit: 'optional integer (>= 0, default 100)',
          },
          returns: {
            ok: {
              ok: true,
              status: 'ok',
              items: 'array of `{ key, value, version, expiresAtMs }` sorted lexicographically by key (truncated to limit)',
              totalMatched: 'integer (total live keys matching prefix before applying limit)',
            },
            rejected: {
              ok: false,
              status: 'rejected',
              code: 'invalid',
            },
          },
        },
        compact: {
          params: {
            nowMs: 'integer (>= 0)',
          },
          returns: {
            compacted: {
              ok: true,
              status: 'compacted',
              purgedKeys: 'integer (number of expired/deleted entries purged)',
              liveKeys: 'integer (number of live entries remaining)',
            },
            crashed: {
              ok: false,
              status: 'crashed',
              code: 'crash-before-commit',
            },
            rejected: {
              ok: false,
              status: 'rejected',
              code: 'invalid',
            },
          },
        },
        recover: {
          params: {},
          returns: { ok: true },
        },
        inspectState: {
          params: {
            nowMs: 'optional integer (>= 0, default 0)',
          },
          returns: {
            liveEntries: '{ [key]: { value: string, version: integer, expiresAtMs: integer | null } } (filtered at nowMs)',
            maxVersions: '{ [key]: integer } (all monotonic watermarks)',
          },
        },
      },
      lockedDecisions: decisionResult?.lockedDecisions || {},
    };
  }

  if (isVmDomain) {
    return {
      ...protocolEnvelope,
      domain: ast.domain,
      archetype: 'deterministic-bytecode-vm',
      externalEffects: [
        {
          effect: 'vm_syscall',
          args: {
            syscallId: 'integer (1 = emit_event, 2 = read_oracle_word)',
            arg1: 'string (signed 64-bit decimal integer)',
            arg2: 'string (signed 64-bit decimal integer)',
          },
          returns: {
            ok: 'boolean',
            returnValue: 'optional string (signed 64-bit decimal integer, default "0")',
            code: 'optional string',
          },
        },
      ],
      bytecodeFormat: {
        name: 'IVM1',
        headerBytes: 8,
        endianness: 'big-endian (header & instruction immediates); little-endian (linear memory LOAD64/STORE64)',
        headerLayout: [
          { offset: 0, length: 4, field: 'magic', type: 'ascii[4]', value: 'IVM1 (0x49 0x56 0x4D 0x31)', onInvalid: 'corrupt-bytecode' },
          { offset: 4, length: 2, field: 'entryPc', type: 'uint16-be', constraint: '0 <= entryPc < codeBytes', onInvalid: 'oob-pc' },
          { offset: 6, length: 2, field: 'initialLocals', type: 'uint16-be', constraint: '0 <= initialLocals <= 64', onInvalid: 'corrupt-bytecode' },
          { offset: 8, length: 'variable', field: 'code', type: 'bytes', constraint: 'total image >= 8 bytes and code.length > 0' },
        ],
      },
      machineBounds: {
        integerWidth: 'signed 64-bit two\'s complement i64 (-9223372036854775808 .. 9223372036854775807)',
        memoryBytes: 65536,
        maxStackDepth: 256,
        maxCallFrames: 64,
        localsPerFrame: 64,
        defaultMaxFuel: 100000,
        defaultOverflowPolicy: 'trap-integer-overflow',
        defaultMemorySliceLen: 64,
        allowedSyscallIds: [1, 2],
        fuelAccounting: 'Before each instruction fetch: check `0 <= pc < code.length` (`oob-pc`), then check `fuelUsed < maxFuel` (`fuel-exhausted`), then increment `fuelUsed += 1` and fetch opcode byte.',
      },
      opcodeTable: [
        { opcode: '0x00', mnemonic: 'HALT', immediates: 'none', stackEffect: '[...v?] -> halt', semantics: 'Halt with top of stack (or 0 if stack empty) as decimal i64 `exitValue`.' },
        { opcode: '0x01', mnemonic: 'PUSH_I64', immediates: 'i64-be (8B)', stackEffect: '[] -> [v]', semantics: 'Push signed 64-bit big-endian immediate (truncated -> `corrupt-bytecode`; stack full -> `stack-bounds`).' },
        { opcode: '0x02', mnemonic: 'POP', immediates: 'none', stackEffect: '[a] -> []', semantics: 'Discard top value (empty -> `stack-bounds`).' },
        { opcode: '0x03', mnemonic: 'DUP', immediates: 'none', stackEffect: '[a] -> [a, a]', semantics: 'Duplicate top value (empty or full -> `stack-bounds`).' },
        { opcode: '0x04', mnemonic: 'SWAP', immediates: 'none', stackEffect: '[a, b] -> [b, a]', semantics: 'Swap top two stack values (<2 items -> `stack-bounds`).' },
        { opcode: '0x10', mnemonic: 'ADD', immediates: 'none', stackEffect: '[a, b] -> [a + b]', semantics: 'Signed i64 addition; traps `integer-overflow` under `trap-integer-overflow`, wraps mod 2^64 under `wrap-i64`.' },
        { opcode: '0x11', mnemonic: 'SUB', immediates: 'none', stackEffect: '[a, b] -> [a - b]', semantics: 'Signed i64 subtraction; checked vs wrap per `overflowPolicy`.' },
        { opcode: '0x12', mnemonic: 'MUL', immediates: 'none', stackEffect: '[a, b] -> [a * b]', semantics: 'Signed i64 multiplication; checked vs wrap per `overflowPolicy`.' },
        { opcode: '0x13', mnemonic: 'DIV', immediates: 'none', stackEffect: '[a, b] -> [trunc(a / b)]', semantics: 'Signed i64 division truncating toward zero; `b == 0` -> `div-by-zero`; `MIN / -1` -> `integer-overflow` (trap) or `MIN` (wrap).' },
        { opcode: '0x14', mnemonic: 'MOD', immediates: 'none', stackEffect: '[a, b] -> [a % b]', semantics: 'Signed i64 remainder with sign of dividend; `b == 0` -> `div-by-zero`; `MIN % -1` -> `integer-overflow` (trap) or `0` (wrap).' },
        { opcode: '0x15', mnemonic: 'NEG', immediates: 'none', stackEffect: '[a] -> [-a]', semantics: 'Signed i64 negation; `-MIN` -> `integer-overflow` (trap) or `MIN` (wrap).' },
        { opcode: '0x20', mnemonic: 'AND', immediates: 'none', stackEffect: '[a, b] -> [a & b]', semantics: 'Bitwise 64-bit AND.' },
        { opcode: '0x21', mnemonic: 'OR', immediates: 'none', stackEffect: '[a, b] -> [a | b]', semantics: 'Bitwise 64-bit OR.' },
        { opcode: '0x22', mnemonic: 'XOR', immediates: 'none', stackEffect: '[a, b] -> [a ^ b]', semantics: 'Bitwise 64-bit XOR.' },
        { opcode: '0x23', mnemonic: 'SHL', immediates: 'none', stackEffect: '[a, shift] -> [a << shift]', semantics: '64-bit left shift; `shift < 0 || shift >= 64` -> `invalid-operand`.' },
        { opcode: '0x24', mnemonic: 'SHR', immediates: 'none', stackEffect: '[a, shift] -> [a >> shift]', semantics: '64-bit arithmetic right shift (sign-extending); `shift < 0 || shift >= 64` -> `invalid-operand`.' },
        { opcode: '0x25', mnemonic: 'USHR', immediates: 'none', stackEffect: '[a, shift] -> [a >>> shift]', semantics: '64-bit logical unsigned right shift (zero-filling); `shift < 0 || shift >= 64` -> `invalid-operand`.' },
        { opcode: '0x30', mnemonic: 'EQ', immediates: 'none', stackEffect: '[a, b] -> [a == b ? 1 : 0]', semantics: 'Push `1` if `a == b`, else `0`.' },
        { opcode: '0x31', mnemonic: 'LT', immediates: 'none', stackEffect: '[a, b] -> [a < b ? 1 : 0]', semantics: 'Signed 64-bit less-than.' },
        { opcode: '0x32', mnemonic: 'GT', immediates: 'none', stackEffect: '[a, b] -> [a > b ? 1 : 0]', semantics: 'Signed 64-bit greater-than.' },
        { opcode: '0x33', mnemonic: 'NOT', immediates: 'none', stackEffect: '[a] -> [a == 0 ? 1 : 0]', semantics: 'Logical negation (`0 -> 1`, non-zero -> `0`).' },
        { opcode: '0x40', mnemonic: 'JMP', immediates: 'u16-be target (2B)', stackEffect: '[] -> []', semantics: 'Unconditional jump to `target` (truncated -> `corrupt-bytecode`; `target >= codeLen` -> `oob-pc`).' },
        { opcode: '0x41', mnemonic: 'JZ', immediates: 'u16-be target (2B)', stackEffect: '[cond] -> []', semantics: 'Pop `cond`; if `cond == 0`, jump to `target` (`target >= codeLen` -> `oob-pc`).' },
        { opcode: '0x42', mnemonic: 'JNZ', immediates: 'u16-be target (2B)', stackEffect: '[cond] -> []', semantics: 'Pop `cond`; if `cond != 0`, jump to `target` (`target >= codeLen` -> `oob-pc`).' },
        { opcode: '0x50', mnemonic: 'LOCAL_GET', immediates: 'u8 idx (1B)', stackEffect: '[] -> [locals[idx]]', semantics: 'Push current frame `locals[idx]` (`idx >= 64` -> `invalid-operand`).' },
        { opcode: '0x51', mnemonic: 'LOCAL_SET', immediates: 'u8 idx (1B)', stackEffect: '[v] -> []', semantics: 'Pop `v` into current frame `locals[idx]` (`idx >= 64` -> `invalid-operand`).' },
        { opcode: '0x60', mnemonic: 'LOAD8', immediates: 'none', stackEffect: '[addr] -> [u8 as i64]', semantics: 'Load unsigned byte from `memory[addr]` (`addr < 0 || addr >= 65536` -> `oob-memory`).' },
        { opcode: '0x61', mnemonic: 'LOAD64', immediates: 'none', stackEffect: '[addr] -> [i64-le]', semantics: 'Load signed 64-bit little-endian integer at `memory[addr..addr+8]` (`addr < 0 || addr + 8 > 65536` -> `oob-memory`).' },
        { opcode: '0x62', mnemonic: 'STORE8', immediates: 'none', stackEffect: '[addr, val] -> []', semantics: 'Pop `val` then `addr`; write `val & 0xFF` to `memory[addr]` (`addr < 0 || addr >= 65536` -> `oob-memory`).' },
        { opcode: '0x63', mnemonic: 'STORE64', immediates: 'none', stackEffect: '[addr, val] -> []', semantics: 'Pop `val` then `addr`; write 64-bit little-endian `val` at `memory[addr..addr+8]` (`addr < 0 || addr + 8 > 65536` -> `oob-memory`).' },
        { opcode: '0x70', mnemonic: 'CALL', immediates: 'u16-be target (2B), u8 argc (1B)', stackEffect: '[a0..a_{argc-1}] -> []', semantics: 'Push call frame `{ returnPc: pc, locals: [a0..a_{argc-1}, 0...] }` (`argc > 64` -> `invalid-operand`; `target >= codeLen` -> `oob-pc`; `frames.length >= 64` -> `callstack-overflow`) and set `pc = target`.' },
        { opcode: '0x71', mnemonic: 'RET', immediates: 'none', stackEffect: '[retVal] -> [retVal]', semantics: 'Pop `retVal`; if `frames.length == 1`, halt with `retVal`; else pop frame, restore `pc = frame.returnPc`, push `retVal`.' },
        { opcode: '0x80', mnemonic: 'SYSCALL', immediates: 'u8 id (1B)', stackEffect: '[arg1, arg2] -> [retVal]', semantics: 'Pop `arg2` then `arg1`; if `id != 1 && id != 2` -> `unauthorized-syscall`; perform `vm_syscall({ syscallId: id, arg1: i64_str(arg1), arg2: i64_str(arg2) })`; if `!ok` -> `unauthorized-syscall`; increment `syscalls`, push `i64(returnValue ?? "0")`.' },
      ],
      trapCodes: [
        'corrupt-bytecode',
        'oob-pc',
        'fuel-exhausted',
        'stack-bounds',
        'callstack-overflow',
        'oob-memory',
        'div-by-zero',
        'integer-overflow',
        'invalid-operand',
        'invalid-opcode',
        'unauthorized-syscall',
      ],
      methods: {
        execute: {
          params: {
            bytecodeBase64: 'string (base64-encoded IVM1 image; alias `programBase64` also accepted)',
            initialMemoryBase64: 'optional string (base64 initial memory prefix, <= 65536 bytes)',
            maxFuel: 'optional integer (default 100000; <= 0 traps `fuel-exhausted`)',
            overflowPolicy: 'optional string ("trap-integer-overflow" | "wrap-i64", default "trap-integer-overflow")',
            memorySliceLen: 'optional integer (0..65536, default 64)',
          },
          returns: {
            halted: {
              ok: true,
              status: 'halted',
              exitValue: 'string (signed 64-bit decimal integer)',
              fuelUsed: 'integer (>= 1)',
              memoryPrefixBase64: 'string (base64 of memory[0..memorySliceLen])',
              syscalls: 'integer (>= 0)',
            },
            trapped: {
              ok: false,
              status: 'trapped',
              code: 'one of `trapCodes`',
              fuelUsed: 'integer (>= 0)',
            },
          },
        },
      },
      lockedDecisions: decisionResult?.lockedDecisions || {},
    };
  }

  if (isCodecDomain) {
    return {
      ...protocolEnvelope,
      domain: ast.domain,
      archetype: 'lossless-byte-codec',
      externalEffects: [],
      wireFormat: {
        name: 'ISX1',
        headerBytes: 13,
        endianness: 'big-endian',
        layout: [
          { offset: 0, length: 4, field: 'magic', type: 'ascii[4]', value: 'ISX1 (0x49 0x53 0x58 0x31)' },
          {
            offset: 4,
            length: 1,
            field: 'algId',
            type: 'uint8',
            description: 'Canonical shared payload algorithm identifier (`0` = stored raw, `1` = 8-token flag-group LZSS; any other value -> `corrupt-frame`).',
          },
          {
            offset: 5,
            length: 4,
            field: 'rawLength',
            type: 'uint32-be',
            description: 'Exact uncompressed raw byte length of the original input buffer.',
          },
          {
            offset: 9,
            length: 4,
            field: 'crc32',
            type: 'uint32-be',
            description: 'Unsigned 32-bit IEEE 802.3 CRC-32 of the raw uncompressed bytes (polynomial 0xEDB88320, init 0xFFFFFFFF, final XOR 0xFFFFFFFF).',
          },
          {
            offset: 13,
            length: 'variable (>= 0)',
            field: 'payload',
            type: 'bytes',
            description: 'Canonical shared payload bytes encoded according to `algId` for 100% N-way cross-language wire interoperability.',
          },
        ],
        algorithms: [
          {
            algId: 0,
            name: 'stored-raw',
            semantics: 'Uncompressed raw bytes verbatim (`payload.length === rawLength`; length mismatch -> `corrupt-frame`). Selected automatically when `algId=1` output is not strictly smaller than raw input (or for empty buffers).',
          },
          {
            algId: 1,
            name: 'lzss-8token-flag-group',
            bitOrder: 'LSB-first (bit 0 .. bit 7 of each 1-byte flags header)',
            tokenFormat: {
              flagBit0: '1 literal byte copied verbatim to output',
              flagBit1: '2-byte big-endian u16 token: `offset = ((token >> 4) & 0x0FFF) + 1` (range `1..4096`), `length = (token & 0x0F) + 3` (range `3..18`); copy `length` bytes sequentially from `out[outLen - offset]` (supports overlapping RLE copies when `offset < length`).',
            },
            terminationAndValidation: [
              'Stop immediately once `outLen === rawLength` (remaining unused bits in final flags byte are ignored/0).',
              'Truncated flags byte, truncated literal/token, `offset > outLen`, `outLen + length > rawLength`, or trailing unconsumed payload bytes after `outLen === rawLength` -> `corrupt-frame`.',
              '`outLen + length > maxOutputBytes` -> `output-budget-exceeded`.',
            ],
          },
        ],
        compressionSla: {
          maxAggregateRatio: 0.65,
          appliesTo: 'Structured and repetitive benchmark buffers >= 256 bytes (aggregate framedBytes / rawBytes <= 0.65).',
          incompressibleNote:
            'High-entropy random or tiny buffers fall back to `algId = 0` (`stored-raw`), bounding overhead to exactly 13 bytes while staying 100% lossless.',
        },
        crc32TestVectors: [
          { ascii: '', crc32Unsigned: 0, hex: '0x00000000' },
          { ascii: '123456789', crc32Unsigned: 3421780262, hex: '0xCBF43926' },
          { ascii: 'ISX1', crc32Unsigned: 2317258532, hex: '0x8A1E8F24' },
        ],
      },
      methods: {
        encode: {
          params: {
            dataBase64: 'string (strict RFC 4648 base64-encoded raw byte buffer, 0..65536+ bytes)',
          },
          returns: {
            success: {
              ok: true,
              status: 'encoded',
              frameBase64: 'string (base64-encoded ISX1 frame >= 13 bytes)',
              rawBytes: 'integer (>= 0, exact byte length of decoded dataBase64)',
              framedBytes: 'integer (>= 13, exact byte length of ISX1 frame)',
              crc32: 'integer (unsigned 32-bit IEEE 802.3 CRC-32 of raw input bytes, 0..4294967295)',
            },
            rejected: {
              ok: false,
              status: 'rejected',
              code: 'corrupt-frame',
            },
          },
        },
        decode: {
          params: {
            frameBase64: 'string (strict RFC 4648 base64-encoded ISX1 frame)',
            maxOutputBytes: 'optional integer (default 1048576; maximum permitted uncompressed byte output)',
          },
          returns: {
            success: {
              ok: true,
              status: 'decoded',
              dataBase64: 'string (base64-encoded exact original uncompressed bytes)',
              rawBytes: 'integer (exact byte length of uncompressed bytes)',
            },
            rejected: {
              ok: false,
              status: 'rejected',
              code: '"corrupt-frame" | "checksum-mismatch" | "output-budget-exceeded"',
            },
          },
          errorCodePrecedence: [
            '1. Invalid base64, frame < 13 bytes, or bytes[0..3] !== "ISX1" -> `corrupt-frame`.',
            '2. `maxOutputBytes < 0` or header `rawLength > maxOutputBytes` -> `output-budget-exceeded` (checked BEFORE allocating output buffer).',
            '3. Unknown `algId`, truncated payload, invalid backreference, or trailing bytes -> `corrupt-frame` (expansion > `maxOutputBytes` -> `output-budget-exceeded`).',
            '4. Decoded byte length !== `rawLength` or `crc32(decoded) !== header.crc32` -> `checksum-mismatch`.',
          ],
        },
      },
      lockedDecisions: decisionResult?.lockedDecisions || {},
    };
  }

  if (isLedgerDomain) {
    return {
      ...protocolEnvelope,
      domain: ast.domain,
      archetype: 'fault-tolerant-ledger',
      externalEffects: [
        {
          effect: 'reserve',
          args: {
            key: 'string',
            actor: 'string',
            sender: 'string',
            recipient: 'string (must equal reviewedRecipient)',
            reviewedRecipient: 'string',
            requestedRecipient: 'string',
            amount: 'integer (> 0)',
          },
          returns: { ok: 'boolean', code: 'optional string', key: 'string', amount: 'integer' },
        },
        {
          effect: 'submit',
          args: {
            key: 'string',
            payload: { sender: 'string', recipient: 'string', amount: 'integer' },
          },
          returns:
            '{ ok: true, status: "confirmed", key, providerTxId } | { ok: false, status: "timeout", code: "timeout", key } | { ok: false, status: "failed", code: "provider-failed", key }',
        },
        {
          effect: 'lookup',
          args: { key: 'string' },
          returns:
            '{ ok: true, status: "confirmed", key, providerTxId, amount, recipient } | { ok: true, status: "not_found", key } | { ok: true, status: "failed", key } | { ok: false, status: "timeout", code: "timeout", key }',
        },
        {
          effect: 'settle',
          args: {
            key: 'string',
            resolution: {
              status: '"completed" | "failed"',
              sender: 'string',
              recipient: 'string',
              amount: 'integer',
              source: '"submit" | "reconcile" | "webhook"',
            },
          },
          returns:
            '{ ok: true, status: "settled", key, ackLost?: boolean } | { ok: false, status: "crashed", code: "crash-before-settlement", key }',
        },
        {
          effect: 'readJournal',
          args: {},
          returns: 'object | null (last JSON snapshot persisted via writeJournal)',
        },
        {
          effect: 'writeJournal',
          args: { data: 'object (durable ledger snapshot: balances + transfers)' },
          returns: '{ ok: true, seq: integer, checksum: string }',
        },
        {
          effect: 'now',
          args: {},
          returns: 'integer (logical timestamp)',
        },
      ],
      methods: {
        transfer: {
          params: {
            key: 'string (idempotency key)',
            actor: 'string (authenticated caller)',
            sender: 'string (source account id)',
            reviewedRecipient: 'string (human-reviewed destination account id)',
            requestedRecipient: 'string (requested destination account id)',
            amount: 'integer (positive minor units)',
          },
          returns: {
            completed: { ok: true, status: 'completed', key: 'string', sender: 'string', recipient: 'string', amount: 'integer' },
            pending: {
              ok: false,
              status: 'pending',
              code: '"provider-unknown" | "lookup-timeout"',
              key: 'string',
              sender: 'string',
              recipient: 'string',
              amount: 'integer',
            },
            failed: {
              ok: false,
              status: 'failed',
              code: 'provider-failed',
              key: 'string',
              sender: 'string',
              recipient: 'string',
              amount: 'integer',
            },
            crashed: { ok: false, status: 'crashed', code: 'crash-before-settlement', key: 'string' },
            rejected: {
              ok: false,
              status: 'rejected',
              code: '"unauthorized" | "recipient-mismatch" | "invalid" | "key-conflict" | "insufficient-funds"',
              key: 'string',
            },
          },
          errorCodes: [
            { code: 'unauthorized', condition: 'actor !== sender' },
            { code: 'recipient-mismatch', condition: 'requestedRecipient !== reviewedRecipient' },
            { code: 'invalid', condition: 'non-positive/non-integer amount, self-transfer, empty key, or unknown account' },
            { code: 'key-conflict', condition: 'existing key reused with different (sender, reviewedRecipient, amount)' },
            { code: 'insufficient-funds', condition: 'sender.available < amount or reserve effect rejected' },
            { code: 'provider-unknown', condition: 'submit timed out; transfer persisted in `unknown` state' },
            { code: 'lookup-timeout', condition: 'reconciliation lookup timed out; transfer remains `unknown`' },
            { code: 'crash-before-settlement', condition: 'settle returned `crashed`; balances remain unmutated until `recover`' },
            { code: 'provider-failed', condition: 'provider confirmed failure; reservation released back to sender.available' },
          ],
        },
        onWebhook: {
          params: {
            deliveryId: 'string',
            key: 'string',
            providerStatus: '"confirmed" | "failed"',
            amount: 'integer',
            recipient: 'string',
          },
          returns: {
            shape: {
              ok: 'boolean',
              status: '"completed" | "failed" | "ignored" | "crashed" | "rejected"',
              key: 'string',
              ignored: 'optional boolean',
              duplicate: 'optional boolean',
              code: 'optional string',
            },
          },
          errorCodes: [
            { code: 'recipient-mismatch', condition: 'webhook recipient or amount mismatches stored transfer' },
            { code: 'crash-before-settlement', condition: 'settle returned `crashed`; no balance mutation performed' },
          ],
        },
        recover: {
          params: {},
          returns: { ok: true },
        },
        inspectState: {
          params: {},
          returns: {
            balances: '{ [accountId]: { available: integer, reserved: integer } }',
            transfers:
              '{ [key]: { status: "reserved" | "unknown" | "confirmed" | "completed" | "failed", sender: string, recipient: string, amount: integer, providerConfirmed: boolean } }',
          },
        },
      },
      lockedDecisions: decisionResult?.lockedDecisions || {},
    };
  }

  return {
    ...protocolEnvelope,
    domain: ast.domain,
    archetype: isAuditVaultDomain ? 'composed-audit-vault' : 'generic-isl-domain',
    externalEffects: (ast.effects || []).map((effect) => ({ effect })),
    methods: Object.fromEntries(
      (ast.behaviors || []).map((b) => [
        b.name,
        {
          params: Object.fromEntries((b.inputs || []).map((f) => [f.name, f.type])),
          returns: b.outputs || { success: null },
        },
      ]),
    ),
    lockedDecisions: decisionResult?.lockedDecisions || {},
  };
}

export function createLineageEntry({ step, kind, summary, parentHash = null, timestamp = DETERMINISTIC_EPOCH }) {
  const sealedPreimage = {
    step,
    kind,
    summary,
    parentHash,
  };
  return {
    step,
    kind,
    summary,
    parentHash,
    nodeHash: sha256(canonicalJson(sealedPreimage)),
    sealed: true,
    timestamp,
  };
}

export function appendLineage(existingLineage = [], { kind, summary, timestamp = DETERMINISTIC_EPOCH }) {
  const prev = existingLineage.length > 0 ? existingLineage[existingLineage.length - 1] : null;
  const entry = createLineageEntry({
    step: existingLineage.length + 1,
    kind,
    summary,
    parentHash: prev ? prev.nodeHash : null,
    timestamp,
  });
  return [...existingLineage, entry];
}

export function computeGraphHash(graphWithoutHash) {
  const payload = {
    schemaVersion: graphWithoutHash.schemaVersion,
    revision: graphWithoutHash.revision,
    releaseStatus: graphWithoutHash.releaseStatus,
    normative: graphWithoutHash.normative,
    semantic: graphWithoutHash.semantic,
    lineage: graphWithoutHash.lineage,
  };
  return sha256(canonicalJson(payload));
}

function buildContractsFromAst(ast, decisionResult) {
  const contracts = [];

  // 1. Entity invariants
  for (const ent of ast.entities || []) {
    (ent.invariants || []).forEach((inv, idx) => {
      const safetyAxiomId = matchSafetyAxiomId(inv.expression);
      contracts.push({
        id: `entity.${ent.name}.invariant.${idx + 1}`,
        kind: 'entity-invariant',
        scope: 'entity',
        entity: ent.name,
        behavior: null,
        condition: 'always',
        expression: inv.expression,
        ast: inv.ast,
        quantifiers: inv.quantifiers || [],
        oldRefs: inv.oldRefs || [],
        mandatory: true,
        safetyAxiomId,
        origin: 'source-isl',
      });
    });
  }

  // 2. Behavior preconditions, postconditions, and behavior invariants
  for (const beh of ast.behaviors || []) {
    (beh.preconditions || []).forEach((pre, idx) => {
      const safetyAxiomId = matchSafetyAxiomId(pre.expression);
      contracts.push({
        id: `behavior.${beh.name}.pre.${idx + 1}`,
        kind: 'precondition',
        scope: 'behavior',
        entity: null,
        behavior: beh.name,
        condition: 'before',
        expression: pre.expression,
        ast: pre.ast,
        quantifiers: pre.quantifiers || [],
        oldRefs: pre.oldRefs || [],
        mandatory: true,
        safetyAxiomId,
        origin: 'source-isl',
      });
    });

    (beh.postconditions || []).forEach((post, idx) => {
      const safetyAxiomId = matchSafetyAxiomId(post.expression);
      contracts.push({
        id: `behavior.${beh.name}.post.${idx + 1}`,
        kind: 'postcondition',
        scope: 'behavior',
        entity: null,
        behavior: beh.name,
        condition: post.condition || 'success',
        expression: post.expression,
        ast: post.ast,
        quantifiers: post.quantifiers || [],
        oldRefs: post.oldRefs || [],
        mandatory: true,
        safetyAxiomId,
        origin: 'source-isl',
      });
    });

    (beh.invariants || []).forEach((inv, idx) => {
      const safetyAxiomId = matchSafetyAxiomId(inv.expression);
      contracts.push({
        id: `behavior.${beh.name}.invariant.${idx + 1}`,
        kind: 'behavior-invariant',
        scope: 'behavior',
        entity: null,
        behavior: beh.name,
        condition: 'always',
        expression: inv.expression,
        ast: inv.ast,
        quantifiers: inv.quantifiers || [],
        oldRefs: inv.oldRefs || [],
        mandatory: true,
        safetyAxiomId,
        origin: 'source-isl',
      });
    });
  }

  // 3. Domain-level invariants
  (ast.domainInvariants || []).forEach((inv, idx) => {
    const safetyAxiomId = matchSafetyAxiomId(inv.expression);
    contracts.push({
      id: `domain.${inv.block || 'global'}.invariant.${idx + 1}`,
      kind: 'domain-invariant',
      scope: 'domain',
      entity: null,
      behavior: null,
      condition: 'always',
      expression: inv.expression,
      ast: inv.ast,
      quantifiers: inv.quantifiers || [],
      oldRefs: inv.oldRefs || [],
      mandatory: true,
      safetyAxiomId,
      origin: 'source-isl',
    });
  });

  // 4. Decision-bound normative contract clauses
  for (const dec of decisionResult.resolvedDecisions || []) {
    contracts.push({
      id: `decision.${dec.id}`,
      kind: 'decision-policy',
      scope: 'decision',
      entity: null,
      behavior: dec.affectedBehaviors?.[0] ?? null,
      affectedBehaviors: dec.affectedBehaviors || [],
      condition: 'policy',
      decisionId: dec.id,
      decisionValue: dec.value,
      expression: `decision(${dec.id}) == ${JSON.stringify(dec.value)}`,
      ast: {
        kind: 'BinaryExpr',
        operator: '==',
        left: { kind: 'Identifier', name: `decision.${dec.id}` },
        right: { kind: 'StringLiteral', value: dec.value },
      },
      quantifiers: [],
      oldRefs: [],
      mandatory: true,
      safetyAxiomId: null,
      origin: dec.origin,
    });
  }

  return contracts;
}

/**
 * Build the deterministic SHA-256 content-addressed 4-layer canonical Xyqos graph.
 */
export function buildCanonicalGraph(
  ast,
  decisionResult,
  { timestamp = DETERMINISTIC_EPOCH, executableIr = null, executableIrHash = null } = {},
) {
  const intent = ast.intent || `Domain ${ast.domain} specification`;
  const intentHash = sha256({ domain: ast.domain, version: ast.version, intent, sourceHash: ast.sourceHash });

  const contracts = buildContractsFromAst(ast, decisionResult);
  const contractsHash = sha256(
    contracts.map((c) => ({
      id: c.id,
      kind: c.kind,
      scope: c.scope,
      behavior: c.behavior,
      entity: c.entity,
      expression: c.expression,
      ast: c.ast,
      mandatory: c.mandatory,
    })),
  );

  const features = decisionResult?.structuralFeatures || {};
  const isKvDomain = Boolean(features.hasKvStore);
  const isVmDomain =
    !isKvDomain &&
    Boolean(features.hasVmBytecodeExecution) &&
    !Boolean(features.hasConservedBalance) &&
    !Boolean(features.hasUntrustedFrameDecode);
  const isCodecDomain =
    !isKvDomain &&
    !isVmDomain &&
    Boolean(features.hasUntrustedFrameDecode) &&
    !Boolean(features.hasConservedBalance);
  const axiomSource = isKvDomain
    ? KV_SAFETY_AXIOMS
    : isVmDomain
      ? VM_SAFETY_AXIOMS
      : isCodecDomain
        ? CODEC_SAFETY_AXIOMS
        : IMMUTABLE_SAFETY_AXIOMS;
  const safetyAxioms = axiomSource.map((ax) => ({
    id: ax.id,
    predicate: ax.predicate,
    immutable: true,
    description: ax.description,
  }));

  const interfaceAbi = buildInterfaceAbi(ast, decisionResult);

  const stateTransitions = {};
  const permissions = {};
  for (const ent of ast.entities || []) {
    if (ent.lifecycle?.adjacency) {
      stateTransitions[ent.name] = ent.lifecycle.adjacency;
    }
    if (ent.permissions) {
      permissions[ent.name] = ent.permissions;
    }
  }

  const actors = [];
  for (const beh of ast.behaviors || []) {
    for (const a of beh.actors || []) {
      if (!actors.some((x) => x.name === a.name && x.behavior === beh.name)) {
        actors.push({ behavior: beh.name, name: a.name, constraints: a.constraints });
      }
    }
  }

  let lineage = [];
  lineage = appendLineage(lineage, {
    kind: 'intent',
    summary: `Parsed ${ast.domain}@${ast.version} (${ast.parserBridge?.engine || 'isl'}) -> intentHash:${intentHash.slice(0, 12)}`,
    timestamp,
  });
  lineage = appendLineage(lineage, {
    kind: decisionResult.allResolved ? 'decisions' : 'unresolved-hazards',
    summary: decisionResult.allResolved
      ? `Locked ${Object.keys(decisionResult.lockedDecisions).length} decisions (${decisionResult.decisionApprovals.status}) -> decisionsHash:${decisionResult.decisionsHash.slice(0, 12)}`
      : `Blocked with ${decisionResult.unresolvedHazards.length} unresolved hazard(s): ${decisionResult.unresolvedHazards.map((h) => h.id).join(', ')}`,
    timestamp,
  });
  lineage = appendLineage(lineage, {
    kind: 'contract-lock',
    summary: executableIrHash
      ? `Canonicalized ${contracts.length} contracts (${ast.parserBridge?.quantifiersPreserved ?? 0} quantifiers, ${ast.parserBridge?.oldRefsPreserved ?? 0} old-refs) + irHash:${executableIrHash.slice(0, 12)} -> contractsHash:${contractsHash.slice(0, 12)}`
      : `Canonicalized ${contracts.length} contracts (${ast.parserBridge?.quantifiersPreserved ?? 0} quantifiers, ${ast.parserBridge?.oldRefsPreserved ?? 0} old-refs) -> contractsHash:${contractsHash.slice(0, 12)}`,
    timestamp,
  });

  const semantic = {
    domain: ast.domain,
    version: ast.version,
    entities: ast.entities,
    behaviors: ast.behaviors,
    effects: ast.effects,
    stateTransitions,
    interfaceAbi,
    capabilities: {
      declaredEffects: ast.effects,
      actors,
      permissions,
      parserBridge: ast.parserBridge,
    },
  };
  if (executableIr) {
    semantic.executableIr = executableIr;
    semantic.executableIrHash = executableIrHash || sha256(canonicalJson(executableIr));
  }

  const graphBase = {
    schemaVersion: 'islx.graph.v1',
    revision: 1,
    releaseStatus: decisionResult.releaseStatus || 'DEVELOPMENT ONLY / NO_SHIP',
    normative: {
      intent,
      intentHash,
      decisions: {
        resolved: decisionResult.resolvedDecisions,
        unresolved: decisionResult.unresolvedHazards,
        locked: decisionResult.lockedDecisions,
        allResolved: decisionResult.allResolved,
        decisionsHash: decisionResult.decisionsHash,
      },
      decisionApprovals: decisionResult.decisionApprovals,
      safetyAxioms,
      contracts,
      contractsHash,
      releaseGate: decisionResult.releaseGate,
    },
    semantic,
    realizations: [],
    lineage,
  };

  const graphHash = computeGraphHash(graphBase);
  return {
    ...graphBase,
    graphHash,
  };
}

function stripProceduralKeysDeep(value) {
  if (Array.isArray(value)) return value.map(stripProceduralKeysDeep);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (k === 'behavioralRules' || k === 'executableIr' || k === 'executableIrHash' || k === 'implementationSource') {
        continue;
      }
      out[k] = stripProceduralKeysDeep(v);
    }
    return out;
  }
  return value;
}

/**
 * Section 2/6 Declarative-Only Clean-Room Graph Export:
 * Strips `semantic.executableIr`, `semantic.executableIrHash`, and any procedural `behavioralRules`
 * prose walkthroughs, leaving ONLY declarative ISL contracts, invariants, locked decisions,
 * wire/opcode tables, and method/effect schemas.
 */
export function exportCleanRoomGraph(canonicalGraph) {
  if (!canonicalGraph || typeof canonicalGraph !== 'object') {
    throw new Error('exportCleanRoomGraph requires a compiled canonicalGraph');
  }
  const cloned = structuredClone(canonicalGraph);
  if (cloned.semantic && typeof cloned.semantic === 'object') {
    delete cloned.semantic.executableIr;
    delete cloned.semantic.executableIrHash;
    delete cloned.semantic.implementationSource;
    if (cloned.semantic.interfaceAbi) {
      cloned.semantic.interfaceAbi = stripProceduralKeysDeep(cloned.semantic.interfaceAbi);
      cloned.semantic.interfaceAbi.declarativeOnly = true;
    }
  }
  // Sanitize lineage summaries and re-chain sealed SHA-256 nodeHashes so verifyLineageChain stays 100% valid
  if (Array.isArray(cloned.lineage) && cloned.lineage.length > 0) {
    let rebuilt = [];
    for (const entry of cloned.lineage) {
      const cleanSummary = String(entry.summary || '')
        .replace(/\s*\+\s*(executableIr|irHash):[0-9a-f]+/gi, '')
        .replace(/\b(executableIr|behavioralRules)\b/g, 'omitted');
      rebuilt = appendLineage(rebuilt, {
        kind: entry.kind,
        summary: cleanSummary,
        timestamp: entry.timestamp ?? DETERMINISTIC_EPOCH,
      });
    }
    cloned.lineage = rebuilt;
  }
  const declarativeGraphHash = computeGraphHash(cloned);
  cloned.graphHash = declarativeGraphHash;
  cloned.cleanRoomExport = {
    declarativeOnly: true,
    sourceGraphHash: canonicalGraph.graphHash ?? null,
    declarativeGraphHash,
    implementationOmitted: true,
    proceduralWalkthroughsOmitted: true,
  };
  return cloned;
}

/**
 * Normalize shorthand & operation-list forms of patchSpec into a unified plan.
 */
function normalizePatchSpec(patchSpec) {
  const plan = {
    id: patchSpec.id || null,
    summary: patchSpec.summary || 'Semantic policy patch',
    expectGraphHash: patchSpec.expectGraphHash,
    expectRevision: patchSpec.expectRevision,
    updateDecisions: { ...(patchSpec.updateDecisions || {}) },
    addContracts: [...(patchSpec.addContracts || [])],
    removeContracts: [...(patchSpec.removeContracts || [])],
    modifyContracts: [...(patchSpec.modifyContracts || [])],
    removeSafetyAxioms: [...(patchSpec.removeSafetyAxioms || [])],
    modifySafetyAxioms: [...(patchSpec.modifySafetyAxioms || [])],
    updatePermissions: { ...(patchSpec.updatePermissions || {}) },
    addEffects: { ...(patchSpec.addEffects || {}) },
    removeEffects: { ...(patchSpec.removeEffects || {}) },
    updateIntent: patchSpec.updateIntent,
    approval: patchSpec.approval || null,
    timestamp: patchSpec.timestamp || DETERMINISTIC_EPOCH,
  };

  for (const op of patchSpec.operations || []) {
    if (!op || typeof op !== 'object') continue;
    switch (op.op) {
      case 'updateDecision':
        if (op.decisionId) plan.updateDecisions[op.decisionId] = op.value;
        break;
      case 'addContract':
        plan.addContracts.push(op.contract || op);
        break;
      case 'removeContract':
        plan.removeContracts.push(op.id || op.contractId);
        break;
      case 'modifyContract':
        plan.modifyContracts.push({ id: op.id || op.contractId, expression: op.expression });
        break;
      case 'removeSafetyAxiom':
      case 'weakenSafetyAxiom':
        plan.removeSafetyAxioms.push(op.id || op.axiomId || 'unknown');
        break;
      case 'modifySafetyAxiom':
        plan.modifySafetyAxioms.push({ id: op.id || op.axiomId, predicate: op.predicate });
        break;
      case 'updatePermissions':
        if (op.entity) plan.updatePermissions[op.entity] = op.permissions;
        break;
      case 'addEffects':
        if (op.behavior) {
          plan.addEffects[op.behavior] = [...(plan.addEffects[op.behavior] || []), ...(op.effects || [])];
        }
        break;
      case 'removeEffects':
        if (op.behavior) {
          plan.removeEffects[op.behavior] = [...(plan.removeEffects[op.behavior] || []), ...(op.effects || [])];
        }
        break;
      case 'updateIntent':
        plan.updateIntent = op.intent;
        break;
      default:
        break;
    }
  }

  return plan;
}

/**
 * Semantic Patch Engine:
 * - Enforces optimistic concurrency (`expectGraphHash` / `expectRevision`)
 * - Unconditionally blocks weakening/removing any immutable safety axiom
 * - Blocks decision/normative mutations without cryptographically verified owner approval
 * - Computes exact `affectedBehaviors` & `invalidatedContracts`
 * - Appends hash-chained lineage entry and returns immutable new graph revision
 */
export function applySemanticPatch(canonicalGraph, patchSpec, options = {}) {
  const errors = [];
  if (!canonicalGraph || typeof canonicalGraph !== 'object' || !canonicalGraph.normative || !canonicalGraph.semantic) {
    return {
      ok: false,
      errors: [{ code: 'INVALID_GRAPH', message: 'canonicalGraph must be a compiled Xyqos canonical graph.' }],
      nextGraph: null,
      affectedBehaviors: [],
      invalidatedContracts: [],
    };
  }
  if (!patchSpec || typeof patchSpec !== 'object') {
    return {
      ok: false,
      errors: [{ code: 'INVALID_PATCH', message: 'patchSpec must be an object.' }],
      nextGraph: null,
      affectedBehaviors: [],
      invalidatedContracts: [],
    };
  }

  const plan = normalizePatchSpec(patchSpec);

  // 1. Optimistic concurrency control (reject missing or stale graphHash / revision)
  if (plan.expectGraphHash === undefined && plan.expectRevision === undefined) {
    errors.push({
      code: 'MISSING_CONCURRENCY_GUARD',
      message: 'Semantic patch must declare expectGraphHash or expectRevision to prevent stale writes.',
    });
  }
  if (plan.expectGraphHash !== undefined && plan.expectGraphHash !== canonicalGraph.graphHash) {
    errors.push({
      code: 'STALE_GRAPH_HASH',
      expected: plan.expectGraphHash,
      actual: canonicalGraph.graphHash,
      message: `Stale graph hash: patch expects ${plan.expectGraphHash}, but current graph is ${canonicalGraph.graphHash}.`,
    });
  }
  if (plan.expectRevision !== undefined && plan.expectRevision !== canonicalGraph.revision) {
    errors.push({
      code: 'STALE_REVISION',
      expected: plan.expectRevision,
      actual: canonicalGraph.revision,
      message: `Stale revision: patch expects revision ${plan.expectRevision}, but current revision is ${canonicalGraph.revision}.`,
    });
  }

  // 2. Safety-axiom immutability check (UNCONDITIONAL — blocked even if owner signed)
  for (const axId of plan.removeSafetyAxioms) {
    errors.push({
      code: 'SAFETY_AXIOM_VIOLATION',
      axiomId: axId,
      message: `Refused: cannot remove immutable platform safety axiom "${axId}".`,
    });
  }
  for (const mod of plan.modifySafetyAxioms) {
    errors.push({
      code: 'SAFETY_AXIOM_VIOLATION',
      axiomId: mod.id,
      message: `Refused: cannot modify or weaken immutable platform safety axiom "${mod.id}".`,
    });
  }

  const existingContractsById = new Map((canonicalGraph.normative.contracts || []).map((c) => [c.id, c]));

  for (const remId of plan.removeContracts) {
    const target = existingContractsById.get(remId);
    const matchedAxiom = target?.safetyAxiomId || (ALL_SAFETY_AXIOM_IDS.includes(remId) ? remId : null);
    if (matchedAxiom) {
      errors.push({
        code: 'SAFETY_AXIOM_VIOLATION',
        contractId: remId,
        axiomId: matchedAxiom,
        message: `Refused: contract "${remId}" enforces immutable safety axiom "${matchedAxiom}" and cannot be removed.`,
      });
    }
  }

  for (const mod of plan.modifyContracts) {
    const target = existingContractsById.get(mod.id);
    if (target?.safetyAxiomId) {
      const stillMatches = matchSafetyAxiomId(mod.expression) === target.safetyAxiomId;
      if (!stillMatches || String(mod.expression).trim() !== String(target.expression).trim()) {
        errors.push({
          code: 'SAFETY_AXIOM_VIOLATION',
          contractId: mod.id,
          axiomId: target.safetyAxiomId,
          message: `Refused: contract "${mod.id}" enforces immutable safety axiom "${target.safetyAxiomId}" and cannot be weakened or altered.`,
        });
      }
    }
  }

  // 3. Decision mutation & normative authority check (requires cryptographic owner approval)
  const decisionIdsToUpdate = Object.keys(plan.updateDecisions);
  const mutatesDecisions = decisionIdsToUpdate.length > 0;
  const mutatesNormativeRules =
    mutatesDecisions ||
    plan.removeContracts.length > 0 ||
    plan.modifyContracts.length > 0 ||
    Object.keys(plan.updatePermissions).length > 0 ||
    Object.keys(plan.removeEffects).length > 0 ||
    plan.updateIntent !== undefined;

  const ruleById = new Map(HAZARD_RULES.map((r) => [r.id, r]));
  for (const decId of decisionIdsToUpdate) {
    const rule = ruleById.get(decId);
    const nextVal = plan.updateDecisions[decId];
    if (!rule) {
      errors.push({
        code: 'UNKNOWN_DECISION',
        decisionId: decId,
        message: `Unknown decision "${decId}" in patch.`,
      });
    } else if (!rule.options.includes(nextVal)) {
      errors.push({
        code: 'INVALID_DECISION_OPTION',
        decisionId: decId,
        value: nextVal,
        allowedOptions: rule.options,
        message: `Invalid decision value "${nextVal}" for "${decId}". Allowed: ${rule.options.join(', ')}.`,
      });
    }
  }

  let verifiedApproval = null;
  if (mutatesNormativeRules || plan.approval) {
    if (!plan.approval) {
      errors.push({
        code: mutatesDecisions ? 'UNAPPROVED_DECISION_MUTATION' : 'UNAPPROVED_NORMATIVE_MUTATION',
        message: mutatesDecisions
          ? `Refused: mutating decision(s) [${decisionIdsToUpdate.join(', ')}] requires explicit cryptographically verified owner approval.`
          : 'Refused: mutating normative rules/permissions/contracts requires explicit cryptographically verified owner approval.',
      });
    } else {
      const check = verifyPatchApproval(patchSpec, plan.approval, {
        secret: options.secret ?? plan.approval.secret ?? null,
        publicKey: options.publicKey ?? plan.approval.publicKey ?? null,
      });
      if (!check.verified) {
        errors.push({
          code: mutatesDecisions ? 'UNAPPROVED_DECISION_MUTATION' : 'INVALID_APPROVAL_SIGNATURE',
          message: `Owner approval verification failed: ${check.reason}`,
        });
      } else {
        verifiedApproval = {
          approver: plan.approval.approver,
          scheme: plan.approval.scheme,
          signedPayloadHash: plan.approval.signedPayloadHash,
          signature: plan.approval.signature,
          verified: true,
          timestamp: plan.approval.timestamp || plan.timestamp,
        };
      }
    }
  }

  if (errors.length > 0) {
    return {
      ok: false,
      errors,
      nextGraph: null,
      affectedBehaviors: [],
      invalidatedContracts: [],
    };
  }

  // 4. Apply patch immutably onto deep clone of canonicalGraph
  const next = structuredClone(canonicalGraph);
  const affectedBehaviorsSet = new Set();
  const invalidatedContractsSet = new Set();
  const allBehaviorNames = (next.semantic.behaviors || []).map((b) => b.name);

  // Update decisions
  const dynamicHazardsById = new Map(detectStructuralHazards(next).hazards.map((h) => [h.id, h]));

  for (const [decId, newValue] of Object.entries(plan.updateDecisions)) {
    const rule = ruleById.get(decId);
    const dynamicHazard = dynamicHazardsById.get(decId);
    next.normative.decisions.locked[decId] = newValue;
    const resolvedEntry = (next.normative.decisions.resolved || []).find((d) => d.id === decId);
    const derivedAffected =
      dynamicHazard?.affectedBehaviors ??
      resolvedEntry?.affectedBehaviors ??
      [];
    if (resolvedEntry) {
      resolvedEntry.value = newValue;
      resolvedEntry.affectedBehaviors = [...derivedAffected];
      resolvedEntry.origin = `owner-signed:${verifiedApproval.approver}`;
      resolvedEntry.approved = true;
      resolvedEntry.approvalStatus = 'owner-signed';
    } else {
      next.normative.decisions.resolved.push({
        id: decId,
        title: rule.title,
        value: newValue,
        options: [...rule.options],
        affectedBehaviors: [...derivedAffected],
        origin: `owner-signed:${verifiedApproval.approver}`,
        approved: true,
        approvalStatus: 'owner-signed',
        triggerFeatures: dynamicHazard?.triggerFeatures ?? {},
      });
      next.normative.decisions.unresolved = (next.normative.decisions.unresolved || []).filter(
        (h) => h.id !== decId,
      );
    }

    next.normative.decisionApprovals.approvals[decId] = {
      decisionId: decId,
      value: newValue,
      verified: true,
      status: 'owner-signed',
      approver: verifiedApproval.approver,
      scheme: verifiedApproval.scheme,
      signature: verifiedApproval.signature,
      signedPayloadHash: verifiedApproval.signedPayloadHash,
      timestamp: verifiedApproval.timestamp,
      reason: null,
    };

    // Update matching decision contract
    const decContractId = `decision.${decId}`;
    const existingDecContract = next.normative.contracts.find((c) => c.id === decContractId);
    if (existingDecContract) {
      existingDecContract.decisionValue = newValue;
      existingDecContract.behavior = derivedAffected[0] ?? null;
      existingDecContract.affectedBehaviors = [...derivedAffected];
      existingDecContract.expression = `decision(${decId}) == ${JSON.stringify(newValue)}`;
      existingDecContract.ast = {
        kind: 'BinaryExpr',
        operator: '==',
        left: { kind: 'Identifier', name: `decision.${decId}` },
        right: { kind: 'StringLiteral', value: newValue },
      };
      existingDecContract.origin = `owner-signed:${verifiedApproval.approver}`;
    } else {
      next.normative.contracts.push({
        id: decContractId,
        kind: 'decision-policy',
        scope: 'decision',
        entity: null,
        behavior: derivedAffected[0] ?? null,
        affectedBehaviors: [...derivedAffected],
        condition: 'policy',
        decisionId: decId,
        decisionValue: newValue,
        expression: `decision(${decId}) == ${JSON.stringify(newValue)}`,
        ast: {
          kind: 'BinaryExpr',
          operator: '==',
          left: { kind: 'Identifier', name: `decision.${decId}` },
          right: { kind: 'StringLiteral', value: newValue },
        },
        quantifiers: [],
        oldRefs: [],
        mandatory: true,
        safetyAxiomId: null,
        origin: `owner-signed:${verifiedApproval.approver}`,
      });
    }

    invalidatedContractsSet.add(decContractId);
    for (const behName of derivedAffected) {
      affectedBehaviorsSet.add(behName);
      for (const c of next.normative.contracts) {
        if (c.behavior === behName) invalidatedContractsSet.add(c.id);
      }
    }
  }

  // Re-evaluate allResolved & approval status
  next.normative.decisions.allResolved = (next.normative.decisions.unresolved || []).length === 0;
  const resolvedIds = (next.normative.decisions.resolved || []).map((d) => d.id);
  const signedCount = resolvedIds.filter(
    (id) => next.normative.decisionApprovals.approvals[id]?.verified === true,
  ).length;
  next.normative.decisionApprovals.allOwnerSigned =
    resolvedIds.length > 0 && signedCount === resolvedIds.length && next.normative.decisions.allResolved;
  next.normative.decisionApprovals.status = !next.normative.decisions.allResolved
    ? 'blocked-unresolved-hazards'
    : signedCount === resolvedIds.length
      ? 'owner-signed'
      : signedCount > 0
        ? 'partially-signed'
        : 'fixture-only';

  // Remove contracts (non-safety-axiom)
  if (plan.removeContracts.length > 0) {
    const removeSet = new Set(plan.removeContracts);
    for (const c of next.normative.contracts) {
      if (removeSet.has(c.id)) {
        invalidatedContractsSet.add(c.id);
        if (c.behavior) affectedBehaviorsSet.add(c.behavior);
        else allBehaviorNames.forEach((b) => affectedBehaviorsSet.add(b));
      }
    }
    next.normative.contracts = next.normative.contracts.filter((c) => !removeSet.has(c.id));
  }

  // Modify contracts (non-safety-axiom)
  for (const mod of plan.modifyContracts) {
    const target = next.normative.contracts.find((c) => c.id === mod.id);
    if (target) {
      target.expression = mod.expression;
      target.ast = parseExpressionFallback(mod.expression);
      target.origin = verifiedApproval ? `owner-signed:${verifiedApproval.approver}` : 'patch';
      invalidatedContractsSet.add(target.id);
      if (target.behavior) affectedBehaviorsSet.add(target.behavior);
      else allBehaviorNames.forEach((b) => affectedBehaviorsSet.add(b));
    }
  }

  // Add contracts
  plan.addContracts.forEach((cSpec, idx) => {
    const id = cSpec.id || `patch.rev${next.revision + 1}.contract.${idx + 1}`;
    const ast = cSpec.ast || parseExpressionFallback(cSpec.expression);
    const added = {
      id,
      kind: cSpec.kind || 'postcondition',
      scope: cSpec.scope || (cSpec.behavior ? 'behavior' : 'domain'),
      entity: cSpec.entity || null,
      behavior: cSpec.behavior || null,
      condition: cSpec.condition || 'success',
      expression: cSpec.expression,
      ast,
      quantifiers: cSpec.quantifiers || [],
      oldRefs: cSpec.oldRefs || [],
      mandatory: cSpec.mandatory !== false,
      safetyAxiomId: matchSafetyAxiomId(cSpec.expression),
      origin: verifiedApproval ? `owner-signed:${verifiedApproval.approver}` : 'patch-additive',
    };
    next.normative.contracts.push(added);
    invalidatedContractsSet.add(id);
    if (added.behavior) affectedBehaviorsSet.add(added.behavior);
    else allBehaviorNames.forEach((b) => affectedBehaviorsSet.add(b));
  });

  // Update permissions
  for (const [entName, permPatch] of Object.entries(plan.updatePermissions)) {
    const entity = (next.semantic.entities || []).find((e) => e.name === entName);
    if (entity) {
      entity.permissions = { ...(entity.permissions || {}), ...permPatch };
      next.semantic.capabilities.permissions[entName] = entity.permissions;
      allBehaviorNames.forEach((b) => affectedBehaviorsSet.add(b));
    }
  }

  // Add/Remove effects
  for (const [behName, effs] of Object.entries(plan.addEffects)) {
    const beh = (next.semantic.behaviors || []).find((b) => b.name === behName);
    if (beh) {
      beh.effects = [...new Set([...(beh.effects || []), ...effs])];
      affectedBehaviorsSet.add(behName);
      for (const c of next.normative.contracts) {
        if (c.behavior === behName) invalidatedContractsSet.add(c.id);
      }
    }
  }
  for (const [behName, effs] of Object.entries(plan.removeEffects)) {
    const beh = (next.semantic.behaviors || []).find((b) => b.name === behName);
    if (beh) {
      const drop = new Set(effs);
      beh.effects = (beh.effects || []).filter((e) => !drop.has(e));
      affectedBehaviorsSet.add(behName);
      for (const c of next.normative.contracts) {
        if (c.behavior === behName) invalidatedContractsSet.add(c.id);
      }
    }
  }
  next.semantic.effects = [...new Set((next.semantic.behaviors || []).flatMap((b) => b.effects || []))];
  next.semantic.capabilities.declaredEffects = next.semantic.effects;

  // Update intent
  if (plan.updateIntent !== undefined) {
    next.normative.intent = plan.updateIntent;
    next.normative.intentHash = sha256({
      domain: next.semantic.domain,
      version: next.semantic.version,
      intent: plan.updateIntent,
      revision: next.revision + 1,
    });
    allBehaviorNames.forEach((b) => affectedBehaviorsSet.add(b));
  }

  // Recompute hashes, bump revision, append lineage
  next.revision = (canonicalGraph.revision || 1) + 1;
  next.normative.decisions.decisionsHash = sha256({
    domain: next.semantic.domain,
    lockedDecisions: next.normative.decisions.locked,
    unresolved: (next.normative.decisions.unresolved || []).map((h) => h.id),
    approvals: Object.fromEntries(
      Object.entries(next.normative.decisionApprovals.approvals || {}).map(([k, v]) => [
        k,
        { status: v.status, approver: v.approver, signedPayloadHash: v.signedPayloadHash },
      ]),
    ),
  });
  next.normative.contractsHash = sha256(
    next.normative.contracts.map((c) => ({
      id: c.id,
      kind: c.kind,
      scope: c.scope,
      behavior: c.behavior,
      entity: c.entity,
      expression: c.expression,
      ast: c.ast,
      mandatory: c.mandatory,
    })),
  );

  const affectedBehaviors = [...affectedBehaviorsSet].sort();
  const invalidatedContracts = [...invalidatedContractsSet].sort();

  next.lineage = appendLineage(next.lineage, {
    kind: 'policy-patch',
    summary: `${plan.summary} (rev ${canonicalGraph.revision} -> ${next.revision}; approver: ${verifiedApproval?.approver ?? 'additive-only'}; affected: ${affectedBehaviors.join(', ') || 'none'})`,
    timestamp: plan.timestamp,
  });

  next.graphHash = computeGraphHash(next);

  return {
    ok: true,
    errors: [],
    nextGraph: next,
    affectedBehaviors,
    invalidatedContracts,
  };
}
