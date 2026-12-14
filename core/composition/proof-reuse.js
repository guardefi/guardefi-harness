// Compositional Upgrade Assurance: exact-input symbolic batch reuse AND
// per-selector selective verification reuse with sound semantic invalidation.
//
// Two complementary reuse layers live here, outside the frozen engine files:
//   1. Exact-input checker batch shim (`reuseKey`, `reusable`, `withReuse`,
//      `executeWithReuse`): caches complete determinate Halmos batch outputs
//      keyed by every project file, argument, and pinned toolchain digest.
//   2. Selective obligation/behavior proof reuse (`analyzeSelectorSlice`,
//      `analyzeContractFootprint`, `planSelectiveReuse`, `createCompositionalCache`,
//      `verifyBehaviorsSelective`): analyzes reachable EVM control-flow graphs
//      and semantic footprints per selector and getter, reusing proven obligations
//      across contract upgrades ONLY when slice semantics and all cross-cutting
//      frames hold, and soundly invalidating when dependencies, storage frames,
//      callbacks, return values, reachability, gas behavior, or authority change.
//
// Reuse never self-authorizes deployment (`authorization: 'BLOCKED'`).
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const { canonical } = require('../canonical-json');
const { keccak256 } = require('../keccak');
const { compareLayouts } = require('../generic');
const defaultTools = require('../tools');
const { parseHalmosOutput, checkerStatus } = defaultTools;
const { digest, hash, createReplayRuntime } = require('../engine/replay-runtime');
const { EFFECT, TERMINAL } = require('../engine/provenance');
const { upgradeAuthority, immutablesOf, IMPLEMENTATION } = require('../engine/upgrade-authority');
const { checkDependencyReuse } = require('./dependency');
const { evaluateDependencyObservations } = require('../dependency-intelligence');
const { compileBehaviorISL } = require('../isl-compiler');
const { storageWords, unsupportedReasons, readBuild } = require('../isl/behavior-storage');
const { emitBase, emitMaps, emitChecks, emitFoundry } = require('../isl/behavior-solidity');
const { reduceStatus, proven } = require('../isl/behavior-verify');

const DETERMINATE = new Set(['proven', 'bounded', 'violated']);
const SKIP = new Set(['.guardefi-tools', 'out', 'cache', 'home']);

const INVALIDATION_REASONS = Object.freeze([
  'dependencies',
  'storage',
  'callbacks',
  'return-values',
  'reachability',
  'gas',
  'authority',
  'policy',
  'toolchain',
  'incomplete-proof',
]);

const ERC1967_ADMIN = 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103n;
const ERC1967_BEACON = 0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50n;
const ERC1967_ROLLBACK = 0x4910fdfa16fed3260ed0e7147f7cc6da11a60208b5b9406d12a635614ffd9143n;
const AUTHORITY_SLOTS = new Set([IMPLEMENTATION, ERC1967_ADMIN, ERC1967_BEACON, ERC1967_ROLLBACK]);

const WORD_MASK = (1n << 256n) - 1n;
const MAX_SLICE_STATES = 200_000;
const SLICE_WIDEN_AFTER = 8;

const GAS_OPCODES = {
  0x3a: 'GASPRICE',
  0x45: 'GASLIMIT',
  0x48: 'BASEFEE',
  0x4a: 'BLOBBASEFEE',
  0x5a: 'GAS',
};

const UNMODELED_TRAP_OPCODES = {
  0x31: 'BALANCE', 0x32: 'ORIGIN', 0x39: 'CODECOPY', 0x3a: 'GASPRICE',
  0x3b: 'EXTCODESIZE', 0x3c: 'EXTCODECOPY', 0x3f: 'EXTCODEHASH',
  0x40: 'BLOCKHASH', 0x41: 'COINBASE', 0x42: 'TIMESTAMP', 0x43: 'NUMBER',
  0x44: 'PREVRANDAO', 0x45: 'GASLIMIT', 0x47: 'SELFBALANCE', 0x48: 'BASEFEE',
  0x49: 'BLOBHASH', 0x4a: 'BLOBBASEFEE', 0x5a: 'GAS', 0x5c: 'TLOAD', 0x5d: 'TSTORE',
  0xf0: 'CREATE', 0xf1: 'CALL', 0xf2: 'CALLCODE', 0xf4: 'DELEGATECALL',
  0xf5: 'CREATE2', 0xfa: 'STATICCALL', 0xff: 'SELFDESTRUCT',
};

const CALL_OPCODES = {
  0xf0: 'CREATE',
  0xf1: 'CALL',
  0xf2: 'CALLCODE',
  0xf4: 'DELEGATECALL',
  0xf5: 'CREATE2',
  0xfa: 'STATICCALL',
  0xff: 'SELFDESTRUCT',
};

const TERMINAL_NAMES = {
  0x00: 'STOP',
  0xf3: 'RETURN',
  0xfd: 'REVERT',
  0xfe: 'INVALID',
  0xff: 'SELFDESTRUCT',
};

// ---------------------------------------------------------------------------
// Layer 1: Exact-input Halmos checker batch reuse
// ---------------------------------------------------------------------------

function projectFiles(root, dir = root, list = []) {
  for (const name of fs.readdirSync(dir).sort()) {
    const file = path.join(dir, name);
    const relative = path.relative(root, file);
    if (dir === root && SKIP.has(name)) continue;
    const stat = fs.lstatSync(file);
    if (stat.isSymbolicLink()) list.push([relative, 'symlink', fs.readlinkSync(file)]);
    else if (stat.isDirectory()) projectFiles(root, file, list);
    else if (stat.isFile()) list.push([relative, hash(fs.readFileSync(file))]);
    else throw new Error(`Unexpected checker input entry: ${relative}`);
  }
  return list;
}

function splitArgs(args) {
  const rest = [];
  let root = null;
  let json = null;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--root') root = args[++i];
    else if (args[i] === '--json-output') json = args[++i];
    else rest.push(args[i]);
  }
  if (!root || !json) throw new Error('Checker invocation lacks --root or --json-output.');
  return { root, json, rest };
}

function reuseKey(root, rest, toolchain) {
  if (!/^[0-9a-f]{64}$/.test(toolchain || '')) throw new Error('Reuse requires a pinned toolchain digest.');
  return digest({ schema: 'guardefi.checker-reuse-key.v1', files: projectFiles(root), args: rest, toolchain });
}

function reusable(raw, exitCode, signal) {
  if (signal || !Number.isInteger(exitCode)) return false;
  let parsed;
  try {
    parsed = parseHalmosOutput(raw);
  } catch {
    return false;
  }
  const results = Object.values(parsed);
  return results.length > 0 && results.every((result) => DETERMINATE.has(checkerStatus(result)));
}

function writeAtomic(file, bytes) {
  const tmp = `${file}.${process.pid}.${Math.random().toString(16).slice(2, 8)}.tmp`;
  fs.writeFileSync(tmp, bytes, { flag: 'wx' });
  fs.renameSync(tmp, file);
}

const compiledPath = (root) => path.join(root, 'out', 'Engine.t.sol', 'Engine.json');

function shim(argv, env) {
  const cacheDir = env.GUARDEFI_REUSE_CACHE;
  const { root, json, rest } = splitArgs(argv);
  const key = reuseKey(root, rest, env.GUARDEFI_REUSE_TOOLCHAIN);
  const entry = path.join(cacheDir, key);
  if (fs.existsSync(path.join(entry, 'entry.json'))) {
    const meta = JSON.parse(fs.readFileSync(path.join(entry, 'entry.json'), 'utf8'));
    const output = fs.readFileSync(path.join(entry, 'output.json'));
    const compiled = fs.readFileSync(path.join(entry, 'Engine.json'));
    if (hash(output) !== meta.outputSha256 || hash(compiled) !== meta.compiledSha256 || !reusable(output, meta.exitCode, null)) {
      throw new Error('Cached checker entry failed integrity checks.');
    }
    fs.mkdirSync(path.dirname(compiledPath(root)), { recursive: true });
    fs.writeFileSync(compiledPath(root), compiled);
    fs.writeFileSync(json, output);
    fs.appendFileSync(path.join(cacheDir, 'hits.log'), `${key}\n`);
    process.exitCode = meta.exitCode;
    return;
  }
  const child = spawn(env.GUARDEFI_REAL_HALMOS, argv, { stdio: 'inherit', env });
  for (const name of ['SIGTERM', 'SIGINT', 'SIGHUP']) process.on(name, () => { child.kill(name); process.exit(1); });
  child.on('exit', (code, signal) => {
    if (fs.existsSync(json) && fs.existsSync(compiledPath(root))) {
      const output = fs.readFileSync(json);
      if (reusable(output, code, signal)) {
        const compiled = fs.readFileSync(compiledPath(root));
        fs.mkdirSync(entry, { recursive: true });
        writeAtomic(path.join(entry, 'output.json'), output);
        writeAtomic(path.join(entry, 'Engine.json'), compiled);
        writeAtomic(path.join(entry, 'entry.json'), JSON.stringify({ exitCode: code, outputSha256: hash(output), compiledSha256: hash(compiled) }));
      }
    }
    process.exitCode = signal ? 1 : code;
  });
}

function withReuse(replayRuntime, cacheDir) {
  const toolchain = digest(replayRuntime.identity);
  return {
    ...replayRuntime,
    prepare(dir) {
      const batch = replayRuntime.prepare(dir);
      const shimPath = path.join(dir, '.guardefi-tools', 'halmos-reuse');
      fs.writeFileSync(shimPath, `#!/bin/sh\nexec ${JSON.stringify(process.execPath)} ${JSON.stringify(__filename)} "$@"\n`, { mode: 0o755 });
      return {
        ...batch,
        halmos: shimPath,
        env: { ...batch.env, GUARDEFI_REUSE_CACHE: cacheDir, GUARDEFI_REUSE_TOOLCHAIN: toolchain, GUARDEFI_REAL_HALMOS: batch.halmos },
      };
    },
  };
}

function readHits(cacheDir) {
  const file = path.join(cacheDir, 'hits.log');
  return fs.existsSync(file) ? fs.readFileSync(file, 'utf8').split('\n').filter(Boolean) : [];
}

async function executeWithReuse(file, expected, cacheDir, { allowLocalEngine = false } = {}) {
  const { PROFILE } = require('./controlled-worker');
  const { verifyUpgrade } = require('../engine');
  const { inspectProofPackage } = require('../engine/proof-package');
  const { summarizeExecution } = require('./outcomes');
  const body = inspectProofPackage(JSON.parse(fs.readFileSync(file, 'utf8')), expected);
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-reuse-'));
  try {
    for (const { id, contents } of body.artifacts) {
      const target = path.join(root, 'out', id);
      fs.mkdirSync(path.dirname(target), { recursive: true });
      fs.writeFileSync(target, Buffer.from(contents, 'base64'), { flag: 'wx' });
    }
    const artifact = (side) => JSON.parse(fs.readFileSync(path.join(root, 'out', body.archive.manifest[side].id), 'utf8'));
    const runtime = await createReplayRuntime(root);
    if (!allowLocalEngine && canonical(body.archive.toolchain) !== canonical(runtime.identity)) {
      throw new Error('Local checker toolchain differs from the frozen package.');
    }
    const controlled = {
      ...runtime,
      prepare(dir) {
        const batch = runtime.prepare(dir);
        return { ...batch, solverArgs: [...batch.solverArgs, '--solver-timeout-branching', PROFILE.branchTimeout] };
      },
    };
    const before = readHits(cacheDir).length;
    const { init, policy } = body.archive.recipe;
    const report = await verifyUpgrade({
      dir: root,
      artifact: artifact('candidate'),
      baseArtifact: artifact('baseline'),
      init,
      policy,
      mode: PROFILE.engineMode,
      replayRuntime: withReuse(controlled, cacheDir),
    });
    const outcome = summarizeExecution(report);
    return { subject: expected, status: outcome.status, outcome, report, reusedBatches: readHits(cacheDir).length - before, authorization: 'BLOCKED' };
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------------------
// Layer 2: Per-selector EVM slice analysis & sound compositional invalidation
// ---------------------------------------------------------------------------

function abiParamType(param) {
  if (!param || typeof param !== 'object') return 'unknown';
  if (param.type === 'tuple' || param.type.startsWith('tuple[')) {
    const suffix = param.type.slice('tuple'.length);
    const inner = (param.components || []).map(abiParamType).join(',');
    return `(${inner})${suffix}`;
  }
  return param.type;
}

function functionSignature(fn) {
  return `${fn.name}(${(fn.inputs || []).map(abiParamType).join(',')})`;
}

function selectorOf(signature) {
  return keccak256(signature).slice(0, 10).toLowerCase();
}

const slotHex = (n) => '0x' + BigInt(n).toString(16).padStart(64, '0');

function compactExpr(text) {
  if (!text) return '?';
  return text.length <= 96 ? text : `H:${hash(Buffer.from(text, 'utf8')).slice(0, 16)}`;
}

function foldWord(op, x, y) {
  switch (op) {
    case 0x01: return (x + y) & WORD_MASK;
    case 0x02: return (x * y) & WORD_MASK;
    case 0x03: return (x - y) & WORD_MASK;
    case 0x04: return y === 0n ? 0n : x / y;
    case 0x06: return y === 0n ? 0n : x % y;
    case 0x0a: {
      let r = 1n;
      let base = x;
      let e = y;
      while (e > 0n) {
        if (e & 1n) r = (r * base) & WORD_MASK;
        base = (base * base) & WORD_MASK;
        e >>= 1n;
      }
      return r;
    }
    case 0x10: return x < y ? 1n : 0n;
    case 0x11: return x > y ? 1n : 0n;
    case 0x14: return x === y ? 1n : 0n;
    case 0x16: return x & y;
    case 0x17: return x | y;
    case 0x18: return x ^ y;
    case 0x1a: return x >= 32n ? 0n : (y >> ((31n - x) * 8n)) & 0xffn;
    case 0x1b: return x >= 256n ? 0n : (y << x) & WORD_MASK;
    case 0x1c: return x >= 256n ? 0n : y >> x;
    default: return null;
  }
}

function prepareLinkedRuntime(artifact, runtimeOverride = null, libraryHashes = {}) {
  const deployed = artifact?.deployedBytecode || {};
  const runtimeInstantiated = typeof runtimeOverride === 'string' && runtimeOverride.trim().length > 0;
  let raw = runtimeInstantiated ? runtimeOverride : (deployed.object || '');
  raw = raw.replace(/^0x/i, '');
  const creationRaw = typeof artifact?.bytecode?.object === 'string'
    ? artifact.bytecode.object.replace(/^0x/i, '')
    : '';
  const creationSha256 = creationRaw.length >= 2 && creationRaw.length % 2 === 0 && /^[0-9a-f]+$/i.test(creationRaw)
    ? hash(Buffer.from(creationRaw.toLowerCase(), 'hex'))
    : null;
  const links = [];
  const linkRefs = deployed.linkReferences || {};
  let libIndex = 0;
  const linkedLibraries = [];
  const seenLibs = new Set();
  for (const [sourceName, contracts] of Object.entries(linkRefs).sort(([a], [b]) => a.localeCompare(b))) {
    for (const [libName, ranges] of Object.entries(contracts || {}).sort(([a], [b]) => a.localeCompare(b))) {
      libIndex++;
      const libId = `${sourceName}:${libName}`;
      seenLibs.add(libId);
      const placeholderAddr = `dead0000000000000000000000000000${libIndex.toString(16).padStart(8, '0')}`;
      const libDigest = libraryHashes[libId] || libraryHashes[libName] || null;
      linkedLibraries.push({ id: libId, placeholder: '0x' + placeholderAddr, sha256: libDigest });
      for (const { start, length } of ranges) {
        const hexStart = start * 2;
        const hexLen = length * 2;
        if (raw.slice(hexStart, hexStart + 2) === '__' || /^[0-9a-f]+$/i.test(raw.slice(hexStart, hexStart + hexLen))) {
          if (raw.slice(hexStart, hexStart + 2) === '__') {
            raw = raw.slice(0, hexStart) + placeholderAddr + raw.slice(hexStart + hexLen);
          }
          links.push({ start, length, id: libId, sha256: libDigest });
        }
      }
    }
  }
  const rawMeta = artifact?.metadata ?? artifact?.rawMetadata;
  let parsedMeta = null;
  try { parsedMeta = typeof rawMeta === 'string' ? JSON.parse(rawMeta) : rawMeta; } catch {}
  for (const [sourceName, contracts] of Object.entries(parsedMeta?.settings?.libraries || {}).sort(([a], [b]) => a.localeCompare(b))) {
    for (const libName of Object.keys(contracts || {}).sort()) {
      const libId = `${sourceName}:${libName}`;
      if (!seenLibs.has(libId)) {
        seenLibs.add(libId);
        const libDigest = libraryHashes[libId] || libraryHashes[libName] || null;
        linkedLibraries.push({ id: libId, placeholder: null, sha256: libDigest });
      }
    }
  }
  if (!raw || raw.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(raw)) {
    return {
      valid: false,
      runtimeInstantiated,
      creationSha256,
      buffer: Buffer.alloc(0),
      hex: '0x',
      links: [],
      linkedLibraries,
      immutables: [],
    };
  }
  const immutables = immutablesOf(artifact);
  const buffer = Buffer.from(raw.toLowerCase(), 'hex');
  return {
    valid: true,
    runtimeInstantiated,
    creationSha256,
    buffer,
    hex: '0x' + raw.toLowerCase(),
    links,
    linkedLibraries,
    immutables,
  };
}

function jumpdestSet(code) {
  const set = new Set();
  for (let pc = 0; pc < code.length; pc++) {
    const op = code[pc];
    if (op === 0x5b) set.add(pc);
    if (op >= 0x60 && op <= 0x7f) pc += op - 0x5f;
  }
  return set;
}

// Checks whether a nonpayable revert branch (`PUSH0 DUP1 REVERT`) terminates immediately without side effects.
function immediateRevert(code, startPc, maxSteps = 8) {
  let pc = startPc;
  let depth = 0;
  for (let step = 0; step < maxSteps && pc < code.length; step++) {
    const op = code[pc];
    if (op === 0xfd || op === 0xfe) return true;
    if (op === 0x5b) { pc++; continue; }
    if (op === 0x5f) { depth++; pc++; continue; }
    if (op >= 0x60 && op <= 0x7f) { depth++; pc += (op - 0x5f) + 1; continue; }
    if (op >= 0x80 && op <= 0x8f) { depth++; pc++; continue; }
    if (op === 0x50 && depth > 0) { depth--; pc++; continue; }
    return false;
  }
  return false;
}

// Normalizes a matched function wrapper prologue (`JUMPDEST [CALLVALUE zero-guard] POP`)
// so Solidity hoisting/unhoisting the nonpayable check across upgrades preserves slice identity.
function normalizeWrapperEntry(code, jumpdests, entryPc, stack, callvalueZero) {
  let pc = entryPc;
  const st = [...stack];
  let cvZero = callvalueZero;
  if (code[pc] === 0x5b) pc++;
  // Optional nonpayable guard: CALLVALUE DUP1 ISZERO PUSH1/2 <ok> JUMPI <immediate revert> JUMPDEST POP
  if (!cvZero && code[pc] === 0x34 && code[pc + 1] === 0x80 && code[pc + 2] === 0x15) {
    const pushOp = code[pc + 3];
    if (pushOp >= 0x60 && pushOp <= 0x63) {
      const n = pushOp - 0x5f;
      const target = Number(BigInt('0x' + (code.subarray(pc + 4, pc + 4 + n).toString('hex') || '0')));
      const jumpiPc = pc + 4 + n;
      if (code[jumpiPc] === 0x57 && jumpdests.has(target) && immediateRevert(code, jumpiPc + 1) &&
          code[target] === 0x5b && code[target + 1] === 0x50) {
        cvZero = true;
        pc = target + 2;
      }
    }
  }
  if (code[pc] === 0x5b) pc++;
  // Pop residual selector left on stack by the dispatcher.
  if (code[pc] === 0x50 && st.length > 0 && st[st.length - 1].fromSel) {
    st.pop();
    pc++;
  }
  return { entryPc: pc, stack: st, callvalueZero: cvZero };
}
// If any non-dispatcher instruction is encountered, falls back conservatively to exploring from pc = 0.
function walkSelectorDispatcher(code, jumpdests, selectorBig, linkAt, immutableAt) {
  let pc = 0;
  let stack = [];
  const mem = new Map();
  let callvalueZero = false;
  let steps = 0;
  while (steps++ < 512 && pc < code.length) {
    const op = code[pc];
    if (op === 0xfd || op === 0xfe) {
      return { kind: 'always-reverts', callvalueZero };
    }
    if (op === 0x00) {
      return { kind: 'always-stops', callvalueZero };
    }
    if (op === 0x5b) { pc++; continue; }
    if (op === 0x5f) { stack.push({ c: 0n, t: [], expr: 'C:0' }); pc++; continue; }
    if (op >= 0x60 && op <= 0x7f) {
      const n = op - 0x5f;
      if (linkAt.has(pc + 1) || immutableAt.has(pc + 1)) return { kind: 'fallback-root' };
      const c = BigInt('0x' + (code.subarray(pc + 1, pc + 1 + n).toString('hex') || '0'));
      stack.push({ c, t: [], expr: `C:${c.toString(16)}` });
      pc += n + 1;
      continue;
    }
    if (op >= 0x80 && op <= 0x8f) {
      const n = op - 0x7f;
      if (stack.length < n) return { kind: 'fallback-root' };
      stack.push(stack[stack.length - n]);
      pc++;
      continue;
    }
    if (op >= 0x90 && op <= 0x9f) {
      const n = op - 0x8f;
      if (stack.length < n + 1) return { kind: 'fallback-root' };
      const top = stack.length - 1;
      [stack[top], stack[top - n]] = [stack[top - n], stack[top]];
      pc++;
      continue;
    }
    if (op === 0x50) {
      if (!stack.length) return { kind: 'fallback-root' };
      stack.pop();
      pc++;
      continue;
    }
    if (op === 0x52) {
      if (stack.length < 2) return { kind: 'fallback-root' };
      const offset = stack.pop();
      const val = stack.pop();
      if (offset.c === undefined || val.c === undefined) return { kind: 'fallback-root' };
      mem.set(offset.c, val);
      pc++;
      continue;
    }
    if (op === 0x34) {
      stack.push(callvalueZero ? { c: 0n, t: [], expr: 'C:0' } : { t: ['V'], cvZero: 0, expr: 'VALUE' });
      pc++;
      continue;
    }
    if (op === 0x36) {
      stack.push({ t: ['D'], isCds: true, expr: 'CDS' });
      pc++;
      continue;
    }
    if (op === 0x35) {
      if (!stack.length) return { kind: 'fallback-root' };
      const off = stack.pop();
      if (off.c !== 0n) return { kind: 'fallback-root' };
      stack.push({ t: ['D'], cd0: true, hi32: selectorBig, expr: 'CD:0' });
      pc++;
      continue;
    }
    if (op === 0x15) {
      if (!stack.length) return { kind: 'fallback-root' };
      const a = stack.pop();
      if (a.c !== undefined) {
        stack.push({
          c: a.c === 0n ? 1n : 0n,
          t: [],
          fromSel: a.fromSel,
          matchedSelector: a.matchedSelector,
          expr: `C:${a.c === 0n ? 1 : 0}`,
        });
      } else if (a.cvZero !== undefined) {
        stack.push({ t: ['V'], cvZero: 1 - a.cvZero, expr: 'ISZERO(VALUE)' });
      } else if (a.isCds) {
        stack.push({ c: 0n, t: [], expr: 'C:0' });
      } else {
        return { kind: 'fallback-root' };
      }
      pc++;
      continue;
    }
    if ([0x01, 0x03, 0x04, 0x10, 0x11, 0x14, 0x16, 0x18, 0x1c].includes(op)) {
      if (stack.length < 2) return { kind: 'fallback-root' };
      const a = stack.pop();
      const b = stack.pop();
      if (op === 0x1c && a.c === 224n && b.hi32 !== undefined) {
        stack.push({ c: b.hi32, t: [], fromSel: true, expr: `C:${b.hi32.toString(16)}` });
        pc++;
        continue;
      }
      if (op === 0x04 && b.c === (1n << 224n) && a.hi32 !== undefined) {
        stack.push({ c: a.hi32, t: [], fromSel: true, expr: `C:${a.hi32.toString(16)}` });
        pc++;
        continue;
      }
      if (op === 0x10 && a.isCds && b.c !== undefined && b.c <= 4n) {
        stack.push({ c: 0n, t: [], expr: 'C:0' });
        pc++;
        continue;
      }
      if (op === 0x11 && a.c !== undefined && a.c <= 4n && b.isCds) {
        stack.push({ c: 0n, t: [], expr: 'C:0' });
        pc++;
        continue;
      }
      if (a.c !== undefined && b.c !== undefined) {
        const c = foldWord(op, a.c, b.c);
        if (c === null) return { kind: 'fallback-root' };
        const fromSel = Boolean(a.fromSel || b.fromSel);
        const isExactSel = fromSel && [0x14, 0x03, 0x18].includes(op) && a.c === b.c && a.c === selectorBig;
        stack.push({ c, t: [], fromSel, matchedSelector: isExactSel, expr: `C:${c.toString(16)}` });
        pc++;
        continue;
      }
      return { kind: 'fallback-root' };
    }
    if (op === 0x56) {
      if (!stack.length) return { kind: 'fallback-root' };
      const target = stack.pop();
      if (target.c === undefined || !jumpdests.has(Number(target.c))) return { kind: 'fallback-root' };
      pc = Number(target.c);
      continue;
    }
    if (op === 0x57) {
      if (stack.length < 2) return { kind: 'fallback-root' };
      const target = stack.pop();
      const cond = stack.pop();
      if (target.c === undefined || !jumpdests.has(Number(target.c))) return { kind: 'fallback-root' };
      const dest = Number(target.c);
      if (cond.c !== undefined) {
        if (cond.c !== 0n) {
          if (cond.matchedSelector) {
            const normalized = normalizeWrapperEntry(code, jumpdests, dest, stack, callvalueZero);
            return { kind: 'matched', ...normalized, mem };
          }
          pc = dest;
        } else {
          pc += 1;
        }
        continue;
      }
      if (cond.cvZero === 1 && immediateRevert(code, pc + 1)) {
        callvalueZero = true;
        pc = dest;
        continue;
      }
      if (cond.cvZero === 0 && immediateRevert(code, dest)) {
        callvalueZero = true;
        pc += 1;
        continue;
      }
      return { kind: 'fallback-root' };
    }
    return { kind: 'fallback-root' };
  }
  return { kind: 'fallback-root' };
}

function stackSlotKey(v) {
  if (v.c !== undefined) return `c:${v.c.toString(16)}`;
  if (v.lib) return `L:${v.lib}`;
  if (v.imm) return `I:${v.imm}`;
  return [
    (v.t || []).join('+'),
    v.f ? `f:${v.f}` : '',
    v.g ? `g:${v.g}:${v.pol}` : '',
    v.keccakBaseSlot ? `m:${v.keccakBaseSlot}` : v.kh ? 'kh' : '',
    v.cvZero !== undefined ? `cv:${v.cvZero}` : '',
  ].filter(Boolean).join('|') || '?';
}

function combineTags(...vals) {
  return [...new Set(vals.flatMap((v) => v?.t || []))].sort();
}

/**
 * Abstractly explores the reachable EVM bytecode slice for one entry mode
 * (`selector`, `receive`, or `fallback`), extracting both a relocatable
 * canonical CFG digest and structured semantic facets across all 7 invalidation
 * dimensions (dependencies, storage, callbacks, return-values, reachability,
 * gas, and authority).
 */
function analyzeSelectorSlice(prepared, mode, { abiEntry = null, evmVersion = 'prague' } = {}) {
  const empty = (reason) => ({
    complete: false,
    reason,
    matchedDispatcher: false,
    sliceDigest: null,
    storage: { reads: [], writes: [], keccakReads: [], keccakWrites: [], writeExpressions: [], hasDynamicRead: false, hasDynamicWrite: false, transientReads: false, transientWrites: false },
    callbacks: { calls: [], hasExternalCall: false, hasDelegatecall: false, hasStateWriteAfterCall: false },
    returnValues: { outputs: (abiEntry?.outputs || []).map(abiParamType), stateMutability: abiEntry?.stateMutability || null, terminals: [], returnSummaries: [], readsReturnData: false, revertsOnValue: false },
    reachability: { canSucceed: false, canRevert: false, trappedOpcodes: [], branchCount: 0 },
    gas: { evmVersion, gasOpcodes: [], callGasKinds: [], hasLoops: false, sloadCount: 0, sstoreCount: 0 },
    authority: { usesCaller: false, usesOrigin: false, ownerGuards: [], writesAuthoritySlots: [] },
    dependencies: { libraries: [], readsImmutables: false, uninstantiatedImmutables: false },
  });

  if (!prepared?.valid) return empty('invalid-runtime');
  const code = prepared.buffer;
  const jumpdests = jumpdestSet(code);
  const linkAt = new Map(prepared.links.map((l) => [l.start, l]));
  const immutableAt = new Map(prepared.immutables.map((r) => [r.start, r]));

  let startPc = 0;
  let initialStack = [];
  let initialMem = new Map();
  let initialCvZero = false;
  let matchedDispatcher = false;

  if (mode.kind === 'selector') {
    const selectorBig = BigInt(mode.selectorHex);
    const walked = walkSelectorDispatcher(code, jumpdests, selectorBig, linkAt, immutableAt);
    if (walked.kind === 'always-reverts' || walked.kind === 'always-stops') {
      const term = walked.kind === 'always-reverts' ? 'REVERT' : 'STOP';
      const base = {
        ...empty(null),
        complete: true,
        matchedDispatcher: false,
        returnValues: {
          outputs: (abiEntry?.outputs || []).map(abiParamType),
          stateMutability: abiEntry?.stateMutability || null,
          terminals: [term],
          returnSummaries: [],
          readsReturnData: false,
          revertsOnValue: walked.callvalueZero,
        },
        reachability: {
          canSucceed: term === 'STOP',
          canRevert: term === 'REVERT',
          trappedOpcodes: [],
          branchCount: 0,
        },
      };
      base.sliceDigest = digest({ kind: mode.kind, unmatchedTerminal: term, revertsOnValue: walked.callvalueZero });
      return base;
    }
    if (walked.kind === 'matched') {
      startPc = walked.entryPc;
      initialStack = walked.stack.map((item) => ({ ...item, pushPcs: [] }));
      initialMem = new Map(walked.mem);
      initialCvZero = walked.callvalueZero;
      matchedDispatcher = true;
    }
  }

  // Track push origins to distinguish jump-label PUSHes from data PUSHes soundly.
  const pushConstants = new Map(); // pc -> { op, c }
  const jumpTargetPushes = new Map(); // pushPc -> Set<targetPc>
  const dataPushes = new Set(); // pushPc consumed as data
  const markData = (...vals) => {
    for (const v of vals) {
      if (v?.pushPcs) {
        for (const p of v.pushPcs) dataPushes.add(p);
      }
    }
  };

  // Control-flow graph recording over Phase 2 instructions.
  const blockStarts = new Set([startPc]);
  const instructionAt = new Map(); // pc -> descriptor
  const jumpEdges = new Map(); // jumpPc -> Set<targetPc>
  const jumpiEdges = new Map(); // jumpiPc -> { taken: Set<targetPc>, fall: fallPc }
  const copiedSlices = new Map(); // codecopyPc -> hex

  // Facet accumulators.
  const storageReads = new Set();
  const storageWrites = new Set();
  const keccakReads = new Set();
  const keccakWrites = new Set();
  const writeExpressions = new Set();
  let hasDynamicRead = false;
  let hasDynamicWrite = false;
  let transientReads = false;
  let transientWrites = false;

  const callSites = new Map();
  let hasStateWriteAfterCall = false;

  const terminals = new Set();
  const returnSummaries = new Set();
  let readsReturnData = false;
  let revertsOnValue = initialCvZero;

  const trappedOpcodes = new Set();
  const branchPcs = new Set();

  const gasOpcodes = new Set();
  const callGasKinds = new Set();
  let hasLoops = false;
  const sloadPcs = new Set();
  const sstorePcs = new Set();

  let usesCaller = false;
  let usesOrigin = false;
  const ownerGuards = new Set();
  const writesAuthoritySlots = new Set();
  const librariesUsed = new Map();
  let readsImmutables = false;

  let nonRelocatable = null;

  const seen = new Set();
  const visits = new Map();
  const work = [{
    pc: startPc,
    stack: initialStack,
    mem: initialMem,
    mt: [],
    cvZero: initialCvZero,
    sawCall: false,
    guards: [],
  }];

  const selectorBig = mode.kind === 'selector' ? BigInt(mode.selectorHex) : null;

  while (work.length) {
    let s = work.pop();
    for (;;) {
      const count = (visits.get(s.pc) || 0) + 1;
      visits.set(s.pc, count);
      if (count > SLICE_WIDEN_AFTER) {
        hasLoops = true;
        const widen = (v) => (v.k ? { t: v.t || [], expr: '?' } : (v.expr && v.c === undefined ? { ...v, expr: '?' } : v));
        s = {
          ...s,
          stack: s.stack.map(widen),
          mem: new Map([...s.mem].map(([k, v]) => [k, widen(v)])),
        };
      }
      const stateId = `${s.pc}|${s.stack.map(stackSlotKey).join(',')}|${[...s.mem].map(([o, v]) => `${o}=${stackSlotKey(v)}`).join(',')}|${s.mt.join('+')}|${s.cvZero ? 1 : 0}|${s.sawCall ? 1 : 0}|${s.guards.join(',')}`;
      if (seen.has(stateId)) break;
      seen.add(stateId);
      if (seen.size > MAX_SLICE_STATES) return empty('state-budget-exceeded');

      if (s.pc >= code.length) {
        terminals.add('STOP');
        break;
      }

      const pc = s.pc;
      const op = code[pc];
      if (UNMODELED_TRAP_OPCODES[op]) trappedOpcodes.add(UNMODELED_TRAP_OPCODES[op]);
      if (GAS_OPCODES[op]) gasOpcodes.add(GAS_OPCODES[op]);
      if (op === 0x58 || op === 0x38) nonRelocatable = op === 0x58 ? 'PC' : 'CODESIZE';

      if (TERMINAL.has(op)) {
        const termName = TERMINAL_NAMES[op] || `0x${op.toString(16)}`;
        terminals.add(termName);
        instructionAt.set(pc, { op, kind: 'terminal', name: termName, nextPc: null });
        if (op === 0xf3) {
          if (s.stack.length < 2) return empty(`stack-underflow-at-${pc}`);
          const offset = s.stack[s.stack.length - 1];
          const size = s.stack[s.stack.length - 2];
          markData(offset, size);
          if (offset.c !== undefined && size.c !== undefined && size.c <= 256n && size.c % 32n === 0n) {
            const words = [];
            for (let w = 0n; w < size.c; w += 32n) {
              const slotVal = s.mem.get(offset.c + w);
              words.push(slotVal?.expr || stackSlotKey(slotVal || { t: s.mt }));
            }
            returnSummaries.add(`len=${size.c}:${words.join(';')}`);
          } else {
            returnSummaries.add(`dyn:${stackSlotKey(offset)}:${stackSlotKey(size)}`);
          }
        } else if (op === 0xfd) {
          if (s.stack.length < 2) return empty(`stack-underflow-at-${pc}`);
          markData(s.stack[s.stack.length - 1], s.stack[s.stack.length - 2]);
        } else if (op === 0xff) {
          if (s.stack.length < 1) return empty(`stack-underflow-at-${pc}`);
          markData(s.stack[s.stack.length - 1]);
          callSites.set(pc, { op: 'SELFDESTRUCT', fixedTarget: s.stack[s.stack.length - 1].c !== undefined });
        }
        break;
      }

      if (op === 0x5b) {
        instructionAt.set(pc, { op, kind: 'jumpdest', nextPc: pc + 1 });
        s = { ...s, pc: pc + 1 };
        continue;
      }

      if (op === 0x5f) {
        instructionAt.set(pc, { op, kind: 'push0', nextPc: pc + 1 });
        s = { ...s, stack: [...s.stack, { c: 0n, t: [], expr: 'C:0' }], pc: pc + 1 };
        continue;
      }

      if (op >= 0x60 && op <= 0x7f) {
        const n = op - 0x5f;
        const nextPc = pc + n + 1;
        if (n === 20 && linkAt.has(pc + 1)) {
          const lib = linkAt.get(pc + 1);
          librariesUsed.set(lib.id, lib.sha256);
          instructionAt.set(pc, { op, kind: 'push-lib', libId: lib.id, libSha256: lib.sha256, nextPc });
          s = { ...s, stack: [...s.stack, { lib: lib.id, t: ['L'], expr: `LIB:${lib.id}` }], pc: nextPc };
          continue;
        }
        if (immutableAt.has(pc + 1)) {
          readsImmutables = true;
          const imm = immutableAt.get(pc + 1);
          if (prepared.runtimeInstantiated) {
            const immHex = code.subarray(pc + 1, pc + 1 + n).toString('hex');
            instructionAt.set(pc, { op, kind: 'push-imm', immHex, start: imm.start, length: imm.length, nextPc });
            s = { ...s, stack: [...s.stack, { imm: `${imm.start}:${immHex}`, t: ['I'], expr: `IMM:${immHex}` }], pc: nextPc };
          } else {
            const creationBind = prepared.creationSha256 || 'missing-creation';
            instructionAt.set(pc, { op, kind: 'push-imm-uninstantiated', start: imm.start, length: imm.length, creationBind, nextPc });
            s = { ...s, stack: [...s.stack, { imm: `uninst:${imm.start}:${creationBind}`, t: ['I'], expr: compactExpr(`IMM_UNINST(${imm.start},${creationBind})`) }], pc: nextPc };
          }
          continue;
        }
        const c = BigInt('0x' + (code.subarray(pc + 1, pc + 1 + n).toString('hex') || '0'));
        pushConstants.set(pc, { op, c });
        instructionAt.set(pc, { op, kind: 'push', c, pushPc: pc, nextPc });
        s = { ...s, stack: [...s.stack, { c, pushPcs: [pc], t: [], expr: `C:${c.toString(16)}` }], pc: nextPc };
        continue;
      }

      if (op >= 0x80 && op <= 0x8f) {
        const n = op - 0x7f;
        if (s.stack.length < n) return empty(`stack-underflow-at-${pc}`);
        instructionAt.set(pc, { op, kind: 'op', nextPc: pc + 1 });
        s = { ...s, stack: [...s.stack, s.stack[s.stack.length - n]], pc: pc + 1 };
        continue;
      }

      if (op >= 0x90 && op <= 0x9f) {
        const n = op - 0x8f;
        if (s.stack.length < n + 1) return empty(`stack-underflow-at-${pc}`);
        instructionAt.set(pc, { op, kind: 'op', nextPc: pc + 1 });
        const next = [...s.stack];
        const top = next.length - 1;
        [next[top], next[top - n]] = [next[top - n], next[top]];
        s = { ...s, stack: next, pc: pc + 1 };
        continue;
      }

      if (op === 0x56 || op === 0x57) {
        const needed = op === 0x56 ? 1 : 2;
        if (s.stack.length < needed) return empty(`stack-underflow-at-${pc}`);
        const destVal = s.stack[s.stack.length - 1];
        if (destVal.c === undefined || !jumpdests.has(Number(destVal.c))) {
          return empty(`unknown-jump-target-at-${pc}`);
        }
        const targetPc = Number(destVal.c);
        blockStarts.add(targetPc);
        if (destVal.pushPcs) {
          for (const p of destVal.pushPcs) {
            const set = jumpTargetPushes.get(p) || new Set();
            set.add(targetPc);
            jumpTargetPushes.set(p, set);
          }
        }
        const rest = s.stack.slice(0, s.stack.length - needed);
        if (op === 0x56) {
          instructionAt.set(pc, { op, kind: 'jump', nextPc: null });
          const targets = jumpEdges.get(pc) || new Set();
          targets.add(targetPc);
          jumpEdges.set(pc, targets);
          s = { ...s, stack: rest, pc: targetPc };
          continue;
        }

        const cond = s.stack[s.stack.length - 2];
        markData(cond);
        const fallPc = pc + 1;
        blockStarts.add(fallPc);
        instructionAt.set(pc, { op, kind: 'jumpi', nextPc: null });
        const rec = jumpiEdges.get(pc) || { taken: new Set(), fall: new Set() };

        // Prune infeasible branches when condition is a known constant.
        if (cond.c !== undefined) {
          if (cond.c !== 0n) {
            rec.taken.add(targetPc);
            jumpiEdges.set(pc, rec);
            s = { ...s, stack: rest, pc: targetPc };
          } else {
            rec.fall.add(fallPc);
            jumpiEdges.set(pc, rec);
            s = { ...s, stack: rest, pc: fallPc };
          }
          continue;
        }

        branchPcs.add(pc);
        if (cond.cvZero === 1 && immediateRevert(code, fallPc)) {
          revertsOnValue = true;
        } else if (cond.cvZero === 0 && immediateRevert(code, targetPc)) {
          revertsOnValue = true;
        }

        const nextGuards = (taken) => {
          if (cond.t?.some((tag) => tag === 'C' || tag === 'O' || tag === 'G')) {
            ownerGuards.add(`${taken ? '+' : '-'}:${cond.g || cond.expr || combineTags(cond).join('+')}`);
          }
          if (!cond.g) return s.guards;
          const matchesOwner = taken === (cond.pol === 1);
          if (!matchesOwner) return s.guards;
          const fact = `G:${cond.g}`;
          ownerGuards.add(fact);
          return s.guards.includes(fact) ? s.guards : [...s.guards, fact].sort();
        };

        rec.taken.add(targetPc);
        rec.fall.add(fallPc);
        jumpiEdges.set(pc, rec);

        work.push({
          ...s,
          stack: rest,
          pc: fallPc,
          cvZero: s.cvZero || cond.cvZero === 0,
          guards: nextGuards(false),
        });
        s = {
          ...s,
          stack: rest,
          pc: targetPc,
          cvZero: s.cvZero || cond.cvZero === 1,
          guards: nextGuards(true),
        };
        continue;
      }

      const effect = EFFECT[op];
      if (!effect) return empty(`unsupported-opcode-0x${op.toString(16)}-at-${pc}`);
      const [pops, pushes] = effect;
      if (s.stack.length < pops) return empty(`stack-underflow-at-${pc}`);
      const args = s.stack.slice(s.stack.length - pops).reverse();
      if (op !== 0x50) markData(...args);
      const nextStack = s.stack.slice(0, s.stack.length - pops);
      let { mem, mt, sawCall } = s;

      const clobber = (offset, size, taint) => {
        mt = [...new Set([...mt, ...taint, 'W'])].sort();
        if (offset?.c === undefined || size?.c === undefined) {
          mem = new Map();
          return;
        }
        const lo = offset.c;
        const hi = offset.c + size.c;
        mem = new Map([...mem].filter(([o]) => o + 32n <= lo || o >= hi));
      };

      instructionAt.set(pc, { op, kind: 'op', nextPc: pc + 1 });
      let result = null;

      if (pushes && pops === 2) {
        const [a, b] = args;
        if (op === 0x1c && a.c === 224n && b.hi32 !== undefined) {
          result = { c: b.hi32, k: true, t: [], expr: `C:${b.hi32.toString(16)}` };
        } else if (op === 0x10 && a.isCds && b.c !== undefined && mode.kind === 'selector' && b.c <= 4n) {
          result = { c: 0n, k: true, t: [], expr: 'C:0' };
        } else if (a.c !== undefined && b.c !== undefined) {
          const folded = foldWord(op, a.c, b.c);
          if (folded !== null) result = { c: folded, k: true, t: [], expr: `C:${folded.toString(16)}` };
        }
        if (!result) {
          if (op === 0x14 || op === 0x03 || op === 0x18) {
            const pol = op === 0x14 ? 1 : 0;
            const onlyCaller = (v) => v.c === undefined && v.t?.length === 1 && v.t[0] === 'C' && !v.g;
            const slotField = (v) => (v.c === undefined && v.f && !v.g ? v.f : null);
            const gSlot = onlyCaller(a) ? slotField(b) : onlyCaller(b) ? slotField(a) : null;
            if (gSlot) result = { t: ['G'], g: gSlot, pol, expr: compactExpr(`GUARD(${gSlot},${pol})`) };
          }
          if (!result && op === 0x16 && (a.c !== undefined || b.c !== undefined)) {
            const [maskVal, other] = a.c !== undefined ? [a.c, b] : [b.c, a];
            const out = { ...other, pushPcs: [], expr: compactExpr(`AND(${other.expr || '?'},${maskVal.toString(16)})`) };
            if (out.f && !out.f.endsWith(`&${maskVal.toString(16)}`)) out.f = `${out.f}&${maskVal.toString(16)}`;
            if (!(maskVal & 1n)) { delete out.g; delete out.pol; delete out.cvZero; }
            result = out;
          }
          if (!result && op === 0x1c && a.c !== undefined && b.f) {
            result = {
              t: b.t,
              f: a.c ? `${b.f}>>${a.c.toString(16)}` : b.f,
              expr: compactExpr(`SHR(${a.c.toString(16)},${b.expr || '?'})`),
            };
          }
          if (!result && op === 0x04 && b.c !== undefined && a.f) {
            result = {
              t: a.t,
              f: b.c === 1n ? a.f : `${a.f}/${b.c.toString(16)}`,
              expr: compactExpr(`DIV(${a.expr || '?'},${b.c.toString(16)})`),
            };
          }
          if (!result && op === 0x01 && ((a.kh && b.c !== undefined) || (b.kh && a.c !== undefined))) {
            const base = a.keccakBaseSlot || b.keccakBaseSlot || null;
            result = { t: combineTags(a, b), kh: true, keccakBaseSlot: base, expr: compactExpr(`ADD(${a.expr || '?'},${b.expr || '?'})`) };
          }
          if (!result) {
            result = { t: combineTags(a, b), expr: compactExpr(`OP${op.toString(16)}(${a.expr || '?'},${b.expr || '?'})`) };
          }
        }
      } else if (pushes && pops === 1 && (op === 0x15 || op === 0x19)) {
        const [a] = args;
        if (op === 0x15) {
          if (a.c !== undefined) result = { c: a.c === 0n ? 1n : 0n, k: true, t: [], expr: `C:${a.c === 0n ? 1 : 0}` };
          else if (a.cvZero !== undefined) result = { t: ['V'], cvZero: 1 - a.cvZero, expr: compactExpr(`ISZERO(${a.expr || '?'})`) };
          else if (a.g) result = { ...a, pushPcs: [], pol: 1 - a.pol, expr: compactExpr(`NOT(${a.expr || '?'})`) };
          else result = { t: a.t || [], expr: compactExpr(`ISZERO(${a.expr || '?'})`) };
        } else {
          result = a.c !== undefined
            ? { c: (~a.c) & WORD_MASK, k: true, t: [], expr: `C:${((~a.c) & WORD_MASK).toString(16)}` }
            : { t: a.t || [], expr: compactExpr(`NOT(${a.expr || '?'})`) };
        }
      }

      switch (op) {
        case 0x32:
          usesOrigin = true;
          result = { t: ['O'], expr: 'ORIGIN' };
          break;
        case 0x33:
          usesCaller = true;
          result = { t: ['C'], expr: 'CALLER' };
          break;
        case 0x34:
          result = s.cvZero ? { c: 0n, k: true, t: [], expr: 'C:0' } : { t: ['V'], cvZero: 0, expr: 'VALUE' };
          break;
        case 0x35:
          if (mode.kind === 'receive') result = { c: 0n, k: true, t: [], expr: 'C:0' };
          else if (args[0].c === 0n && selectorBig !== null) result = { t: ['D'], cd0: true, hi32: selectorBig, expr: 'CD:0' };
          else result = { t: ['D'], expr: args[0].c !== undefined ? `CD:${args[0].c.toString(16)}` : 'CD:?' };
          break;
        case 0x36:
          result = mode.kind === 'receive' ? { c: 0n, k: true, t: [], expr: 'C:0' } : { t: ['D'], isCds: true, expr: 'CDS' };
          break;
        case 0x37:
          clobber(args[0], args[2], ['D']);
          break;
        case 0x39: {
          const [destOff, codeOff, len] = args;
          clobber(destOff, len, []);
          if (codeOff.c === undefined || len.c === undefined || codeOff.c + len.c > BigInt(code.length)) {
            nonRelocatable = 'DYNAMIC_CODECOPY';
          } else {
            const bytesHex = code.subarray(Number(codeOff.c), Number(codeOff.c + len.c)).toString('hex');
            copiedSlices.set(pc, bytesHex);
            instructionAt.set(pc, { op, kind: 'codecopy', bytesHex, nextPc: pc + 1 });
          }
          break;
        }
        case 0x3c:
          clobber(args[1], args[3], ['E']);
          break;
        case 0x3d:
          readsReturnData = true;
          result = { t: ['R'], expr: 'RDSIZE' };
          break;
        case 0x3e:
          readsReturnData = true;
          clobber(args[0], args[2], ['R']);
          break;
        case 0x20: {
          let keccakBaseSlot = null;
          if (args[0].c === 0n && args[1].c === 64n) {
            const slotWord = s.mem.get(32n);
            if (slotWord?.c !== undefined) keccakBaseSlot = slotHex(slotWord.c);
            else if (slotWord?.keccakBaseSlot) keccakBaseSlot = slotWord.keccakBaseSlot;
          }
          const m0 = args[0].c === 0n ? s.mem.get(0n) : null;
          result = {
            t: [...new Set([...combineTags(args[0], args[1], m0), 'K'])].sort(),
            kh: true,
            keccakBaseSlot,
            expr: compactExpr(`KECCAK(${keccakBaseSlot || '?'}:${m0?.expr || '?'})`),
          };
          break;
        }
        case 0x51: {
          const off = args[0];
          if (off.c !== undefined && s.mem.has(off.c)) {
            result = s.mem.get(off.c);
          } else if (off.c !== undefined && !s.mt.length && ![...s.mem.keys()].some((o) => o + 32n > off.c && o < off.c + 32n)) {
            result = { c: 0n, k: true, t: [], expr: 'C:0' };
          } else {
            result = { t: [...s.mt], expr: 'MEM:?' };
          }
          break;
        }
        case 0x52:
          clobber(args[0], { c: 32n }, args[1].t || []);
          if (args[0].c !== undefined) mem = new Map([...mem, [args[0].c, { ...args[1], pushPcs: [] }]]);
          break;
        case 0x53:
          clobber(args[0], { c: 1n }, args[1].t || []);
          break;
        case 0x5e:
          clobber(args[0], args[2], [...s.mt]);
          break;
        case 0x54: {
          sloadPcs.add(pc);
          const slot = args[0];
          if (slot.c !== undefined) {
            const hexSlot = slotHex(slot.c);
            storageReads.add(hexSlot);
            result = { t: [`S:${slot.c.toString(16)}`], f: `S:${slot.c.toString(16)}`, expr: `S:${slot.c.toString(16)}` };
          } else if (slot.keccakBaseSlot) {
            keccakReads.add(slot.keccakBaseSlot);
            result = { t: [`M:${slot.keccakBaseSlot}`], expr: compactExpr(`SLOAD(${slot.expr || slot.keccakBaseSlot})`) };
          } else {
            hasDynamicRead = true;
            result = { t: ['S?'], expr: 'SLOAD(?)' };
          }
          break;
        }
        case 0x55: {
          sstorePcs.add(pc);
          if (sawCall) hasStateWriteAfterCall = true;
          const [slot, val] = args;
          if (slot.c !== undefined) {
            const hexSlot = slotHex(slot.c);
            storageWrites.add(hexSlot);
            if (AUTHORITY_SLOTS.has(slot.c)) writesAuthoritySlots.add(hexSlot);
            writeExpressions.add(`${hexSlot}:=${val.expr || '?'}`);
          } else if (slot.keccakBaseSlot) {
            keccakWrites.add(slot.keccakBaseSlot);
            writeExpressions.add(`${slot.keccakBaseSlot}[*]:=${val.expr || '?'}`);
          } else if (slot.kh) {
            hasDynamicWrite = true;
            writeExpressions.add(`KH[*]:=${val.expr || '?'}`);
          } else {
            hasDynamicWrite = true;
            writeExpressions.add(`DYN[*]:=${val.expr || '?'}`);
          }
          break;
        }
        case 0x5c:
          transientReads = true;
          result = { t: ['T'], expr: 'TLOAD' };
          break;
        case 0x5d:
          transientWrites = true;
          if (sawCall) hasStateWriteAfterCall = true;
          break;
        case 0xf1:
        case 0xf2:
        case 0xf4:
        case 0xfa: {
          const [gasArg, targetArg] = args;
          const gasKind = gasArg.c !== undefined ? `const:${gasArg.c.toString(16)}` : 'dynamic';
          callGasKinds.add(`${CALL_OPCODES[op]}:${gasKind}`);
          const targetKind = targetArg.lib ? `lib:${targetArg.lib}` : targetArg.c !== undefined ? `const:0x${targetArg.c.toString(16)}` : 'dynamic';
          const valueNonZero = (op === 0xf1 || op === 0xf2) ? args[2].c !== 0n : false;
          callSites.set(pc, { op: CALL_OPCODES[op], targetKind, gasKind, valueNonZero });
          if (op === 0xf1 || op === 0xf2 || op === 0xf4) sawCall = true;
          const retOff = args[op === 0xf1 || op === 0xf2 ? 5 : 4];
          const retLen = args[op === 0xf1 || op === 0xf2 ? 6 : 5];
          clobber(retOff, retLen, ['R']);
          result = { t: ['R'], expr: `${CALL_OPCODES[op]}_OK` };
          break;
        }
        case 0xf0:
        case 0xf5:
          callSites.set(pc, { op: CALL_OPCODES[op], targetKind: 'create', gasKind: 'all', valueNonZero: args[0].c !== 0n });
          sawCall = true;
          result = { t: ['X'], expr: `${CALL_OPCODES[op]}_ADDR` };
          break;
        default:
          if (pushes && !result) {
            result = { t: combineTags(...args), expr: `OP${op.toString(16)}` };
          }
          break;
      }

      if (pushes) nextStack.push(result || { t: combineTags(...args), expr: '?' });
      s = { ...s, stack: nextStack, mem, mt, sawCall, pc: pc + 1 };
    }
  }

  if (nonRelocatable) return empty(`non-relocatable-${nonRelocatable}`);

  // Split linear fallthroughs where an interior pc is also a blockStart.
  for (const [pc, ins] of instructionAt.entries()) {
    if (ins.nextPc !== null && !instructionAt.has(ins.nextPc) && ins.nextPc >= code.length) {
      blockStarts.add(ins.nextPc);
    }
  }

  // Canonicalize basic blocks in deterministic BFS discovery order from startPc.
  const blockIndex = new Map();
  const blockQueue = [startPc];
  blockIndex.set(startPc, 0);
  const rawBlocks = [];

  while (blockQueue.length) {
    const bStart = blockQueue.shift();
    const items = [];
    let cursor = bStart;
    let edge = null;
    while (instructionAt.has(cursor)) {
      if (cursor !== bStart && blockStarts.has(cursor)) {
        if (!blockIndex.has(cursor)) {
          blockIndex.set(cursor, blockIndex.size);
          blockQueue.push(cursor);
        }
        edge = { kind: 'fall', next: cursor };
        break;
      }
      const ins = instructionAt.get(cursor);
      items.push({ pc: cursor, ...ins });
      if (ins.kind === 'terminal') {
        edge = { kind: 'term', name: ins.name };
        break;
      }
      if (ins.kind === 'jump') {
        const targets = [...(jumpEdges.get(cursor) || [])];
        for (const t of targets) {
          if (!blockIndex.has(t)) {
            blockIndex.set(t, blockIndex.size);
            blockQueue.push(t);
          }
        }
        edge = { kind: 'jump', targets };
        break;
      }
      if (ins.kind === 'jumpi') {
        const rec = jumpiEdges.get(cursor) || { taken: new Set(), fall: new Set() };
        const fall = [...rec.fall];
        const taken = [...rec.taken];
        for (const t of [...fall, ...taken]) {
          if (!blockIndex.has(t)) {
            blockIndex.set(t, blockIndex.size);
            blockQueue.push(t);
          }
        }
        edge = { kind: 'jumpi', taken, fall };
        break;
      }
      cursor = ins.nextPc;
      if (cursor >= code.length) {
        edge = { kind: 'term', name: 'STOP' };
        break;
      }
    }
    rawBlocks.push({ id: blockIndex.get(bStart), items, edge });
  }

  const canonicalBlocks = rawBlocks.map(({ id, items, edge }) => ({
    id,
    ops: items.map((ins) => {
      if (ins.kind === 'push') {
        const targets = jumpTargetPushes.get(ins.pushPc);
        const isJumpOnly = Boolean(targets && targets.size > 0 && !dataPushes.has(ins.pushPc));
        if (isJumpOnly && [...targets].every((t) => blockIndex.has(t))) {
          return ['PUSH_LABEL', [...targets].map((t) => blockIndex.get(t)).sort((a, b) => a - b)];
        }
        if (!targets && !dataPushes.has(ins.pushPc) && jumpdests.has(Number(ins.c))) {
          return ['PUSH_DEAD_JUMPDEST'];
        }
        return ['PUSH_CONST', ins.c.toString(16)];
      }
      if (ins.kind === 'push0') return ['PUSH_CONST', '0'];
      if (ins.kind === 'push-lib') return ['PUSH_LIB', ins.libId, ins.libSha256 || 'unhashed'];
      if (ins.kind === 'push-imm') return ['PUSH_IMM', ins.start, ins.immHex];
      if (ins.kind === 'push-imm-uninstantiated') return ['PUSH_IMM_UNINST', ins.start, ins.length, ins.creationBind];
      if (ins.kind === 'codecopy') return ['CODECOPY', ins.bytesHex];
      return [ins.op];
    }),
    edge: !edge ? ['NONE']
      : edge.kind === 'term' ? ['TERM', edge.name]
        : edge.kind === 'fall' ? ['FALL', blockIndex.get(edge.next)]
          : edge.kind === 'jump' ? ['JUMP', edge.targets.map((t) => blockIndex.get(t)).sort((a, b) => a - b)]
            : ['JUMPI', edge.taken.map((t) => blockIndex.get(t)).sort((a, b) => a - b), edge.fall.map((t) => blockIndex.get(t)).sort((a, b) => a - b)],
  }));

  const callsList = [...callSites.values()];
  const hasExternalCall = callsList.some((c) => ['CALL', 'CALLCODE', 'DELEGATECALL', 'STATICCALL', 'CREATE', 'CREATE2', 'SELFDESTRUCT'].includes(c.op));
  const hasDelegatecall = callsList.some((c) => c.op === 'DELEGATECALL' || c.op === 'CALLCODE');
  const termList = [...terminals].sort();

  const sliceSummary = {
    schema: 'guardefi.selector-slice.v1',
    mode: mode.kind === 'selector' ? { kind: 'selector', selector: mode.selectorHex } : { kind: mode.kind },
    abiOutputs: (abiEntry?.outputs || []).map(abiParamType),
    stateMutability: abiEntry?.stateMutability || null,
    revertsOnValue,
    evmVersion,
    blocks: canonicalBlocks,
  };

  return {
    complete: true,
    reason: null,
    matchedDispatcher,
    sliceDigest: digest(sliceSummary),
    storage: {
      reads: [...storageReads].sort(),
      writes: [...storageWrites].sort(),
      keccakReads: [...keccakReads].sort(),
      keccakWrites: [...keccakWrites].sort(),
      writeExpressions: [...writeExpressions].sort(),
      hasDynamicRead,
      hasDynamicWrite,
      transientReads,
      transientWrites,
    },
    callbacks: {
      calls: callsList,
      hasExternalCall,
      hasDelegatecall,
      hasStateWriteAfterCall,
    },
    returnValues: {
      outputs: (abiEntry?.outputs || []).map(abiParamType),
      stateMutability: abiEntry?.stateMutability || null,
      terminals: termList,
      returnSummaries: [...returnSummaries].sort(),
      readsReturnData,
      revertsOnValue,
    },
    reachability: {
      canSucceed: termList.includes('STOP') || termList.includes('RETURN'),
      canRevert: termList.includes('REVERT') || termList.includes('INVALID'),
      trappedOpcodes: [...trappedOpcodes].sort(),
      branchCount: branchPcs.size,
    },
    gas: {
      evmVersion,
      gasOpcodes: [...gasOpcodes].sort(),
      callGasKinds: [...callGasKinds].sort(),
      hasLoops,
      sloadCount: sloadPcs.size,
      sstoreCount: sstorePcs.size,
    },
    authority: {
      usesCaller,
      usesOrigin,
      ownerGuards: [...ownerGuards].sort(),
      writesAuthoritySlots: [...writesAuthoritySlots].sort(),
    },
    dependencies: {
      libraries: [...librariesUsed.entries()].map(([id, sha256]) => ({ id, sha256 })),
      readsImmutables,
      uninstantiatedImmutables: !prepared.runtimeInstantiated && readsImmutables,
    },
  };
}

function normalizeLayoutDescriptor(storageLayout) {
  if (!storageLayout?.storage) return { valid: false, digest: null, variables: [], wordReasons: ['missing-storage-layout'] };
  const types = storageLayout.types || {};
  const describeType = (typeId, depth = 0) => {
    if (depth > 8 || !types[typeId]) return { label: typeId || 'unknown' };
    const t = types[typeId];
    return {
      encoding: t.encoding,
      label: t.label,
      numberOfBytes: String(t.numberOfBytes),
      ...(t.key ? { key: describeType(t.key, depth + 1) } : {}),
      ...(t.value ? { value: describeType(t.value, depth + 1) } : {}),
      ...(t.base ? { base: describeType(t.base, depth + 1) } : {}),
      ...(t.members ? { members: t.members.map((m) => ({ label: m.label, slot: String(m.slot), offset: Number(m.offset), type: describeType(m.type, depth + 1) })) } : {}),
    };
  };
  const variables = (storageLayout.storage || []).map((item) => ({
    label: item.label,
    slot: String(item.slot),
    offset: Number(item.offset),
    type: describeType(item.type),
  }));
  const sw = storageWords(storageLayout);
  return {
    valid: true,
    variables,
    wordsCount: sw.words.length,
    wordReasons: sw.reasons,
    digest: digest({ variables, words: sw.words }),
  };
}

function normalizeDependencies(dependencies = null, linkedLibraries = []) {
  const libs = [...linkedLibraries].sort((a, b) => a.id.localeCompare(b.id));
  const libsValid = libs.every((l) => typeof l.sha256 === 'string' && /^[0-9a-f]{64}$/i.test(l.sha256));
  if (!dependencies) {
    return {
      status: libs.length === 0 ? 'NONE' : (libsValid ? 'VALID' : 'INVALIDATED'),
      valid: libsValid,
      libraries: libs,
      external: [],
      digest: digest({ libs, external: [], valid: libsValid }),
    };
  }
  const external = [];
  let valid = libsValid;
  if (Array.isArray(dependencies.staticFrames)) {
    for (const entry of dependencies.staticFrames) {
      if (entry.previousProof) {
        const recheck = checkDependencyReuse(entry.previousProof, entry.inputs, entry.call);
        if (recheck.status !== 'EXACT_GUARANTEE_REVALIDATED') valid = false;
        external.push({ kind: 'static-frame', key: recheck.current?.proof?.key || null, status: recheck.status });
      } else {
        const { checkDependencyUse } = require('./dependency');
        const check = checkDependencyUse(entry.inputs, entry.call);
        if (check.status !== 'ADMITTED_STATIC_FRAME') valid = false;
        external.push({ kind: 'static-frame', key: check.proof?.key || null, status: check.status });
      }
    }
  }
  if (dependencies.manifest && dependencies.observationSnapshot) {
    const report = evaluateDependencyObservations(dependencies.manifest, dependencies.observationSnapshot);
    if (report.overallStatus !== 'ASSUMPTIONS_HOLD') valid = false;
    external.push({ kind: 'manifest', digest: report.integrity.digest, status: report.overallStatus });
  }
  if (dependencies.bindings && typeof dependencies.bindings === 'object') {
    for (const [id, binding] of Object.entries(dependencies.bindings).sort(([a], [b]) => a.localeCompare(b))) {
      external.push({ kind: 'binding', id, value: binding });
    }
  }
  if (libs.some((l) => !l.sha256)) valid = false;
  return {
    status: valid ? 'VALID' : 'INVALIDATED',
    valid,
    libraries: libs,
    external,
    digest: digest({ libs, external, valid }),
  };
}

/**
 * Computes the complete compositional semantic footprint of a compiled contract.
 */
function analyzeContractFootprint(artifact, {
  runtime = null,
  dependencies = null,
  pins = [],
  evmVersion = 'prague',
  libraryHashes = {},
  unsupported = [],
} = {}) {
  const prepared = prepareLinkedRuntime(artifact, runtime, libraryHashes);
  const abi = Array.isArray(artifact?.abi) ? artifact.abi : [];
  const functions = abi.filter((row) => row?.type === 'function');
  const selectors = {};
  const selectorHexes = new Set();

  for (const fn of functions) {
    const sig = functionSignature(fn);
    const sel = selectorOf(sig);
    selectorHexes.add(BigInt(sel));
    selectors[sig] = {
      signature: sig,
      name: fn.name,
      selector: sel,
      slice: analyzeSelectorSlice(prepared, { kind: 'selector', selectorHex: sel, signature: sig }, { abiEntry: fn, evmVersion }),
    };
  }

  const receiveSlice = analyzeSelectorSlice(prepared, { kind: 'receive' }, {
    abiEntry: abi.find((row) => row?.type === 'receive') || null,
    evmVersion,
  });
  const fallbackSlice = analyzeSelectorSlice(prepared, { kind: 'fallback', excludedSelectors: selectorHexes }, {
    abiEntry: abi.find((row) => row?.type === 'fallback') || null,
    evmVersion,
  });

  const authority = prepared.valid
    ? upgradeAuthority(prepared.hex, { immutables: prepared.immutables })
    : { status: 'unresolved', reason: 'invalid runtime', proxiable: 'unknown' };

  const layout = normalizeLayoutDescriptor(artifact?.storageLayout);
  const layoutRaw = artifact?.storageLayout || null;
  const normalizedPins = [...pins].map((p) => ({ slot: String(p.slot).toLowerCase(), value: String(p.value).toLowerCase() }))
    .sort((a, b) => a.slot.localeCompare(b.slot));
  const depSummary = normalizeDependencies(dependencies, prepared.linkedLibraries);

  const allSlices = [...Object.values(selectors).map((s) => s.slice), receiveSlice, fallbackSlice];
  const contractCallbacks = {
    hasExternalCall: allSlices.some((s) => s.callbacks.hasExternalCall),
    hasDelegatecall: allSlices.some((s) => s.callbacks.hasDelegatecall),
    hasStateWriteAfterCall: allSlices.some((s) => s.callbacks.hasStateWriteAfterCall),
    callBearingSelectors: Object.entries(selectors).filter(([, v]) => v.slice.callbacks.hasExternalCall).map(([k]) => k).sort(),
  };
  const contractStorage = {
    hasAnyDynamicWrite: allSlices.some((s) => s.storage.hasDynamicWrite),
    writtenSlots: [...new Set(allSlices.flatMap((s) => s.storage.writes))].sort(),
    writtenKeccakSlots: [...new Set(allSlices.flatMap((s) => s.storage.keccakWrites))].sort(),
  };
  const contractAuthority = {
    upgrade: authority,
    authorityWriters: Object.entries(selectors).filter(([, v]) => v.slice.authority.writesAuthoritySlots.length > 0).map(([k]) => k).sort(),
    usesOriginAnywhere: allSlices.some((s) => s.authority.usesOrigin),
  };
  const contractTrapped = [...new Set(allSlices.flatMap((s) => s.reachability.trappedOpcodes))].sort();

  return {
    schema: 'guardefi.contract-footprint.v1',
    runtimeSha256: prepared.valid ? hash(prepared.buffer) : null,
    runtimeInstantiated: prepared.runtimeInstantiated,
    creationSha256: prepared.creationSha256,
    immutablesCount: prepared.immutables.length,
    evmVersion,
    abiDigest: digest(abi),
    selectors,
    receive: receiveSlice,
    fallback: fallbackSlice,
    layout,
    storageLayout: layoutRaw,
    pins: normalizedPins,
    pinsDigest: digest(normalizedPins),
    dependencies: depSummary,
    callbacks: contractCallbacks,
    storage: contractStorage,
    authority: contractAuthority,
    trappedOpcodes: contractTrapped,
    unsupported: [...unsupported].sort(),
  };
}

function classifySliceDelta(prevSlice, currSlice, reasons) {
  if (!prevSlice || !currSlice) {
    reasons.add('reachability');
    return;
  }
  if (!prevSlice.complete || !currSlice.complete) {
    reasons.add('incomplete-proof');
    reasons.add('reachability');
  }
  if (canonical(prevSlice.dependencies) !== canonical(currSlice.dependencies)) {
    reasons.add('dependencies');
  }
  if (canonical(prevSlice.storage) !== canonical(currSlice.storage)) {
    reasons.add('storage');
  }
  if (canonical(prevSlice.callbacks) !== canonical(currSlice.callbacks)) {
    reasons.add('callbacks');
  }
  const prevRet = { ...prevSlice.returnValues, revertsOnValue: undefined, stateMutability: undefined };
  const currRet = { ...currSlice.returnValues, revertsOnValue: undefined, stateMutability: undefined };
  if (canonical(prevRet) !== canonical(currRet)) {
    reasons.add('return-values');
  }
  if (canonical(prevSlice.authority) !== canonical(currSlice.authority)) {
    reasons.add('authority');
  }
  if (canonical(prevSlice.gas) !== canonical(currSlice.gas)) {
    reasons.add('gas');
  }
  if (canonical(prevSlice.reachability) !== canonical(currSlice.reachability) ||
      prevSlice.returnValues.revertsOnValue !== currSlice.returnValues.revertsOnValue ||
      prevSlice.matchedDispatcher !== currSlice.matchedDispatcher) {
    reasons.add('reachability');
  }
  // Soundness catch-all: if canonical CFG differs even when coarse facet summaries match,
  // never allow silent reuse; classify the control/dataflow delta explicitly.
  if (prevSlice.sliceDigest !== currSlice.sliceDigest && reasons.size === 0) {
    reasons.add('reachability');
  }
}

function extractBehaviorGetters(property) {
  const getters = new Set();
  const visit = (node) => {
    if (!node || typeof node !== 'object') return;
    if (node.kind === 'getter' && node.signature) getters.add(node.signature);
    if (node.when) visit(node.when);
    if (node.left) visit(node.left);
    if (node.right) visit(node.right);
  };
  for (const p of [...(property.pre || []), ...(property.post || []), ...(property.assumptions || [])]) visit(p);
  for (const s of property.snapshots || []) visit(s);
  for (const g of property.grants || []) if (g.getter?.signature) getters.add(g.getter.signature);
  return [...getters].sort();
}

function defaultUnitsFromFootprint(footprint, islPolicySource = null) {
  if (islPolicySource) {
    const abi = Object.values(footprint.selectors).map((entry) => ({
      type: 'function',
      name: entry.name,
      stateMutability: entry.slice.returnValues.stateMutability || 'nonpayable',
      inputs: entry.signature.slice(entry.name.length + 1, -1).split(',').filter(Boolean).map((type) => ({ type })),
      outputs: entry.slice.returnValues.outputs.map((type) => ({ type })),
    }));
    const compiled = compileBehaviorISL(islPolicySource, abi);
    return compiled.properties.map((prop) => ({
      id: prop.id,
      kind: 'behavior',
      signature: prop.signature,
      getters: extractBehaviorGetters(prop),
      policyDigest: digest({
        id: prop.id,
        signature: prop.signature,
        returns: prop.returns,
        pre: prop.pre,
        post: prop.post,
        assumptions: prop.assumptions,
        grants: prop.grants,
      }),
      checksStorageFrame: true,
      requiresClosedCallbacks: true,
      authoritySensitive: false,
    }));
  }
  return Object.values(footprint.selectors)
    .sort((a, b) => a.signature.localeCompare(b.signature))
    .map((entry) => ({
      id: `function:${entry.signature}`,
      kind: 'function',
      signature: entry.signature,
      getters: [],
      policyDigest: hash(Buffer.from(entry.signature, 'utf8')),
      checksStorageFrame: true,
      requiresClosedCallbacks: true,
      authoritySensitive: entry.slice.authority.usesCaller || entry.slice.authority.writesAuthoritySlots.length > 0,
    }));
}

/**
 * Soundly plans selective reuse vs invalidation across an upgrade (`previous` -> `candidate`).
 *
 * A unit is marked `REUSED` IF AND ONLY IF:
 *   - `previous` recorded a determinate proven result for that unit under the same toolchain & unit policy,
 *   - candidate has no contract-wide unsupported features or dynamic unknown storage writes,
 *   - layout, pinned slots, dependencies, EVM fork/gas, callbacks closure, and upgrade authority hold,
 *   - target selector slice AND all referenced getter slices are complete (`complete === true`) and
 *     have identical relocatable CFG digests (`sliceDigest`).
 */
function planSelectiveReuse(previous, candidate) {
  const prevFootprint = previous?.footprint;
  const currFootprint = candidate?.footprint;
  if (!prevFootprint || !currFootprint) throw new Error('planSelectiveReuse requires previous and candidate footprints.');

  const prevToolchain = previous.toolchainDigest || null;
  const currToolchain = candidate.toolchainDigest || null;
  const prevAdapter = previous.adapterDigest ?? null;
  const currAdapter = candidate.adapterDigest ?? null;
  const units = candidate.units || defaultUnitsFromFootprint(currFootprint, candidate.policySource || null);
  const provenUnits = previous.provenUnits || {};

  const layoutProblems = prevFootprint.storageLayout && currFootprint.storageLayout
    ? compareLayouts(prevFootprint.storageLayout, currFootprint.storageLayout)
    : [];
  const layoutChanged = !prevFootprint.layout.valid || !currFootprint.layout.valid ||
    layoutProblems.length > 0 || prevFootprint.layout.digest !== currFootprint.layout.digest;
  const pinsChanged = prevFootprint.pinsDigest !== currFootprint.pinsDigest;
  const forkChanged = prevFootprint.evmVersion !== currFootprint.evmVersion;
  const authorityChanged = canonical(prevFootprint.authority.upgrade) !== canonical(currFootprint.authority.upgrade) ||
    canonical(prevFootprint.authority.authorityWriters) !== canonical(currFootprint.authority.authorityWriters) ||
    (!prevFootprint.authority.usesOriginAnywhere && currFootprint.authority.usesOriginAnywhere);
  const unboundImmutables = [prevFootprint, currFootprint]
    .some((footprint) => footprint.immutablesCount !== 0 && !footprint.runtimeInstantiated);
  const depsInvalid = unboundImmutables || !prevFootprint.dependencies.valid ||
    !currFootprint.dependencies.valid || prevFootprint.dependencies.digest !== currFootprint.dependencies.digest;
  const callbacksClosureChanged = (!prevFootprint.callbacks.hasExternalCall && currFootprint.callbacks.hasExternalCall) ||
    (!prevFootprint.callbacks.hasDelegatecall && currFootprint.callbacks.hasDelegatecall) ||
    (!prevFootprint.callbacks.hasStateWriteAfterCall && currFootprint.callbacks.hasStateWriteAfterCall);

  const unsupportedContractReasons = new Set();
  for (const reason of currFootprint.unsupported || []) {
    if (/reaches (?:CALL|CALLCODE|DELEGATECALL|STATICCALL|CREATE|CREATE2|SELFDESTRUCT)/i.test(reason)) unsupportedContractReasons.add('callbacks');
    else if (/reaches (?:GAS|GASPRICE|GASLIMIT|BASEFEE|BLOBBASEFEE)/i.test(reason)) unsupportedContractReasons.add('gas');
    else if (/reaches ORIGIN/i.test(reason)) unsupportedContractReasons.add('authority');
    else if (/linked libraries/i.test(reason)) unsupportedContractReasons.add('dependencies');
    else if (/storage|sstore|tstore|\.slot/i.test(reason)) unsupportedContractReasons.add('storage');
    else unsupportedContractReasons.add('reachability');
  }

  // Detect newly writable slots that were previously read-only across the entire baseline contract.
  const prevWritable = new Set([...prevFootprint.storage.writtenSlots, ...prevFootprint.storage.writtenKeccakSlots]);
  const newlyWritableSlots = new Set(
    [...currFootprint.storage.writtenSlots, ...currFootprint.storage.writtenKeccakSlots].filter((s) => !prevWritable.has(s))
  );

  const plannedUnits = units.map((unit) => {
    const reasons = new Set();
    const prior = provenUnits[unit.id];

    if (!prior || !prior.reusable) reasons.add('incomplete-proof');
    if (!prevToolchain || !currToolchain || prevToolchain !== currToolchain) reasons.add('toolchain');
    if (prior && prior.policyDigest !== unit.policyDigest) reasons.add('policy');
    if (prevAdapter !== currAdapter) reasons.add('dependencies');

    for (const r of unsupportedContractReasons) reasons.add(r);
    if (depsInvalid) reasons.add('dependencies');
    if (forkChanged) reasons.add('gas');
    if (pinsChanged) reasons.add('storage');
    if (currFootprint.storage.hasAnyDynamicWrite) reasons.add('storage');
    if (unit.checksStorageFrame && layoutChanged) reasons.add('storage');
    if (unit.requiresClosedCallbacks && (callbacksClosureChanged || currFootprint.callbacks.hasExternalCall)) {
      if (callbacksClosureChanged || prevFootprint.callbacks.hasExternalCall !== currFootprint.callbacks.hasExternalCall ||
          canonical(prevFootprint.callbacks) !== canonical(currFootprint.callbacks)) {
        reasons.add('callbacks');
      }
    }
    if ((unit.authoritySensitive || authorityChanged) && authorityChanged) {
      reasons.add('authority');
    }

    if (unit.kind === 'unspecified') {
      const prevSels = Object.keys(prevFootprint.selectors).sort();
      const currSels = Object.keys(currFootprint.selectors).sort();
      if (canonical(prevSels) !== canonical(currSels)) reasons.add('reachability');
      classifySliceDelta(prevFootprint.receive, currFootprint.receive, reasons);
      classifySliceDelta(prevFootprint.fallback, currFootprint.fallback, reasons);
      for (const sig of currSels) {
        classifySliceDelta(prevFootprint.selectors[sig]?.slice, currFootprint.selectors[sig]?.slice, reasons);
      }
    } else {
      const prevEntry = prevFootprint.selectors[unit.signature];
      const currEntry = currFootprint.selectors[unit.signature];
      if (!prevEntry || !currEntry) {
        reasons.add('reachability');
      } else {
        const prevSlice = prevEntry.slice;
        const currSlice = currEntry.slice;
        if (!prevSlice.complete || !currSlice.complete || prevSlice.sliceDigest !== currSlice.sliceDigest) {
          classifySliceDelta(prevSlice, currSlice, reasons);
        }
        // Check if another function newly mutates a slot that this slice or its getters read as invariant/config.
        for (const readSlot of [...currSlice.storage.reads, ...currSlice.storage.keccakReads]) {
          if (newlyWritableSlots.has(readSlot)) reasons.add('storage');
          if (AUTHORITY_SLOTS.has(BigInt(readSlot)) && authorityChanged) reasons.add('authority');
        }
        if (currSlice.callbacks.hasExternalCall && canonical(prevFootprint.selectors) !== canonical(currFootprint.selectors)) {
          reasons.add('callbacks');
        }
      }

      for (const getterSig of unit.getters || []) {
        const prevGetter = prevFootprint.selectors[getterSig]?.slice;
        const currGetter = currFootprint.selectors[getterSig]?.slice;
        if (!prevGetter || !currGetter || !prevGetter.complete || !currGetter.complete ||
            prevGetter.sliceDigest !== currGetter.sliceDigest) {
          classifySliceDelta(prevGetter, currGetter, reasons);
        }
      }
    }

    const orderedReasons = INVALIDATION_REASONS.filter((r) => reasons.has(r));
    const status = orderedReasons.length === 0 ? 'REUSED' : 'INVALIDATED';
    return {
      id: unit.id,
      signature: unit.signature || null,
      getters: unit.getters || [],
      status,
      invalidatedBy: orderedReasons,
      reusedProof: status === 'REUSED',
    };
  });

  const reusedCount = plannedUnits.filter((u) => u.status === 'REUSED').length;
  const invalidatedCount = plannedUnits.length - reusedCount;
  const triggeredReasons = INVALIDATION_REASONS.filter((r) => plannedUnits.some((u) => u.invalidatedBy.includes(r)));

  return {
    schema: 'guardefi.selective-reuse-plan.v1',
    baselineRuntimeSha256: prevFootprint.runtimeSha256,
    candidateRuntimeSha256: currFootprint.runtimeSha256,
    totalUnits: plannedUnits.length,
    reusedCount,
    invalidatedCount,
    reuseRatio: plannedUnits.length ? reusedCount / plannedUnits.length : 0,
    triggeredReasons,
    layoutCompatible: layoutProblems.length === 0,
    layoutProblems,
    units: plannedUnits,
    authorization: 'BLOCKED',
  };
}

function createCompositionalCache() {
  let state = null;
  return {
    hasBaseline() {
      return state !== null;
    },
    inspect() {
      return state ? structuredClone(state) : null;
    },
    record({ footprint, toolchainDigest, adapterDigest = null, units, resultsById, locatedGetters = {} }) {
      const provenUnits = {};
      for (const unit of units) {
        const res = resultsById[unit.id];
        if (res && proven(res.status) && Array.isArray(res.checks) && res.checks.length > 0 &&
            res.checks.every((c) => c.status === 'proven')) {
          provenUnits[unit.id] = {
            reusable: true,
            policyDigest: unit.policyDigest,
            behaviorResult: structuredClone(res),
          };
        }
      }
      state = {
        footprint,
        toolchainDigest,
        adapterDigest,
        provenUnits,
        locatedGetters: structuredClone(locatedGetters),
      };
      return state;
    },
    clear() {
      state = null;
    },
  };
}

// Mirrors core/isl/behavior-verify.js constants so selective reports match full reports 1-to-1.
const BEHAVIOR_HALMOS_ARGS = ['--storage-layout', 'solidity', '--loop', '8', '--solver-timeout-assertion', '30000'];
const BEHAVIOR_STATUS_ORDER = ['UNSUPPORTED', 'VIOLATED', 'INCONCLUSIVE', 'PROVEN_UNDER_ASSUMPTIONS', 'PROVEN'];
const BEHAVIOR_LIMITS = [
  'Each result covers one canonical ABI call that sends zero ETH.',
  'A violation with startState "any" may start from a state the contract cannot reach.',
  'Hash collisions are excluded, and dynamic arrays are assumed short enough not to wrap storage.',
  'Dynamic storage frame checks cover only data word offsets below 2**64.',
  'Logs, gas and other contracts are outside every result.',
  'A result grants no authority to approve or deploy.',
];
const ANY_STATE_LIMIT = 'No project adapter: availability from the deployed state and the concrete example were not checked.';
const SYNTH_TARGET = 'address(uint160(0xA11CE))';

function synthesizeAdapter(properties, runtimeHex) {
  const examples = properties.map((_, i) => `    function _guardefiExample${i + 1}() internal view override returns (Behavior${i + 1}Input memory s) {}`);
  return [
    '// SPDX-License-Identifier: MIT',
    'pragma solidity ^0.8.20;',
    '',
    'import {GuardefiBehaviorBase} from "./GuardefiBehaviorBase.sol";',
    '',
    'abstract contract GuardefiAdapter is GuardefiBehaviorBase {',
    `    function setUp() public { vm.etch(${SYNTH_TARGET}, hex"${runtimeHex.replace(/^0x/, '')}"); }`,
    `    function _guardefiTarget() internal view override returns (address) { return ${SYNTH_TARGET}; }`,
    ...examples,
    '}',
    '',
  ].join('\n');
}

function describeAssumption(value, inputs) {
  const show = (item) => describeAssumption(item, inputs);
  if (value.op) return `${value.when ? `${show(value.when)} implies ` : ''}${show(value.left)} ${value.op} ${show(value.right)}`;
  switch (value.kind) {
    case 'input': return value.index === 0 ? 'caller' : inputs[value.index - 1].name;
    case 'literal': return value.type === 'bool' ? String(value.word === '1') : value.word;
    case 'getter': return `${value.signature.split('(')[0]}(${value.params.map(show).join(', ')})`;
    default: return `${show(value.left)} ${value.kind === 'add' ? '+' : '-'} ${show(value.right)}`;
  }
}

function parseFoundryResults(stdout) {
  const results = Object.create(null);
  let suites;
  try { suites = JSON.parse(stdout); } catch { return results; }
  const suite = Object.entries(suites).find(([key]) => key.endsWith(':GuardefiFoundry'))?.[1];
  for (const [signature, test] of Object.entries(suite?.test_results || {})) {
    results[signature.replace(/\(.*/, '')] = test.status === 'Success'
      ? { exitcode: 0, boundedLoops: 0 }
      : /assertion failed/.test(test.reason || '')
        ? { exitcode: 1, validModel: true, counterexample: { calldata: test.counterexample?.Single?.calldata ?? null } }
        : { exitcode: 3 };
  }
  return results;
}

/**
 * Selective compositional ISL behavior verifier.
 *
 * Uses `planSelectiveReuse` to reuse proven behavior obligations whose function
 * slice, referenced getter slices, storage frame, callbacks, return values,
 * reachability, gas profile, authority, and external dependencies are unchanged,
 * running Halmos + Foundry ONLY on invalidated or newly added behaviors.
 */
async function verifyBehaviorsSelective({
  policyFile,
  policySource,
  project: root,
  contract,
  adapterFile = null,
  adapterSource = null,
  cache,
  dependencies = null,
  pins = [],
  evmVersion = 'prague',
  libraryHashes = {},
  tools = defaultTools,
}) {
  if (!cache || typeof cache.hasBaseline !== 'function') {
    throw new Error('verifyBehaviorsSelective requires a cache created by createCompositionalCache().');
  }
  const project = path.resolve(root);
  const policy = policySource ?? fs.readFileSync(policyFile, 'utf8');
  let adapter = adapterSource ?? (adapterFile ? fs.readFileSync(adapterFile, 'utf8') : null);
  const anyStateOnly = adapter === null;
  const userAdapterDigest = anyStateOnly ? null : hash(Buffer.from(adapter, 'utf8'));

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-selective-'));
  const report = {
    contract,
    status: 'INCONCLUSIVE',
    mode: anyStateOnly ? 'any-state' : 'full',
    behaviors: [],
    notes: [],
    limits: anyStateOnly ? [...BEHAVIOR_LIMITS, ANY_STATE_LIMIT] : BEHAVIOR_LIMITS,
    digests: { policy: hash(Buffer.from(policy, 'utf8')), adapter: userAdapterDigest },
    tools: {},
  };
  const inMode = (check) => !anyStateOnly || check.startState === 'any' || check.kind === 'target';
  const execOptions = { cwd: dir };
  let halmosCalls = 0;

  const build = async () => {
    const { code, stdout, stderr } = await tools.run(
      'forge',
      ['build', '--force', '--root', dir, '--out', 'out', '--ast', '--extra-output', 'storageLayout'],
      execOptions
    );
    if (code !== 0) report.notes.push(`Build failed. ${(stderr || stdout).trim().slice(0, 4000)}`);
    return code === 0;
  };

  const solve = async (harness, extraArgs = []) => {
    halmosCalls++;
    try {
      let diagnostic = '';
      const receipt = (result) => { diagnostic = result.diagnostic || ''; };
      const results = await tools.runHalmos(dir, harness, [...BEHAVIOR_HALMOS_ARGS, ...extraArgs], { ...execOptions, receipt });
      if (!Object.keys(results).length) report.notes.push(`Halmos returned no checks for ${harness}. ${diagnostic}`.trim());
      return results;
    } catch (err) {
      report.notes.push(`Halmos failed for ${harness}. ${err.message}`);
      return {};
    }
  };

  try {
    const skipped = new Set(['out', 'cache', '.git', 'lib', 'node_modules'].map((name) => path.join(project, name)));
    fs.cpSync(project, dir, { recursive: true, filter: (source) => !skipped.has(source) });
    for (const name of ['lib', 'node_modules']) {
      const source = path.join(project, name);
      if (fs.existsSync(source)) fs.symlinkSync(fs.realpathSync(source), path.join(dir, name));
    }
    for (const name of ['forge', 'halmos']) {
      const { code, stdout } = await tools.run(name, ['--version']);
      report.tools[name] = code === 0 ? stdout.trim().split('\n')[0] : null;
      if (code !== 0) report.notes.push(`${name} is not available.`);
    }
    if (!await build()) {
      return { report, plan: null, reuse: { mode: 'failed-build', totalUnits: 0, reusedCount: 0, verifiedCount: 0, halmosCalls, authorization: 'BLOCKED' } };
    }

    const { artifacts, asts } = readBuild(dir);
    const matches = artifacts.filter(({ name }) => name === contract);
    if (matches.length !== 1) throw new Error(`The project needs exactly one contract named ${contract}; found ${matches.length}.`);
    const { artifact } = matches[0];
    const compiled = compileBehaviorISL(policy, artifact.abi);
    const { properties } = compiled;
    Object.assign(report, { compiler: compiled.compiler });
    Object.assign(report.digests, { abi: compiled.abiSha256, artifact: hash(Buffer.from(canonical(artifact), 'utf8')) });
    report.tools.solc = artifact.metadata?.compiler?.version ?? null;

    const reasons = unsupportedReasons(artifact, asts);
    const { words } = storageWords(artifact.storageLayout || {});
    const immutables = immutablesOf(artifact);
    if (anyStateOnly && immutables.length) reasons.push('immutables need a project adapter that deploys the contract');

    const toolchainDigest = digest({
      compiler: compiled.compiler,
      forge: report.tools.forge,
      halmos: report.tools.halmos,
      solc: report.tools.solc,
    });

    const footprint = analyzeContractFootprint(artifact, {
      dependencies,
      pins,
      evmVersion,
      libraryHashes,
      unsupported: reasons,
    });

    const units = properties.map((prop, index) => ({
      id: prop.id,
      index: index + 1,
      kind: 'behavior',
      signature: prop.signature,
      getters: extractBehaviorGetters(prop),
      policyDigest: digest({
        id: prop.id,
        signature: prop.signature,
        returns: prop.returns,
        pre: prop.pre,
        post: prop.post,
        assumptions: prop.assumptions,
        grants: prop.grants,
      }),
      checksStorageFrame: true,
      requiresClosedCallbacks: true,
      authoritySensitive: false,
    }));

    const priorState = cache.inspect();
    const plan = priorState
      ? planSelectiveReuse(priorState, { footprint, toolchainDigest, adapterDigest: userAdapterDigest, units })
      : null;

    if (reasons.length || !footprint.dependencies.valid) {
      const extraReasons = !footprint.dependencies.valid ? ['external dependency guarantee invalidated'] : [];
      const allReasons = [...reasons, ...extraReasons];
      report.behaviors = properties.map((property) => {
        const assumptions = [
          ...property.assumptions.map((item) => describeAssumption(item, property.inputs)),
          ...(immutables.length ? ['Immutable values are those the test setup deployed.'] : []),
        ];
        const reduced = reduceStatus({ reasons: allReasons, assumptions, results: {}, expected: [] });
        return { id: property.id, ...reduced, reasons: allReasons, assumptions, maps: {} };
      });
      const statuses = report.behaviors.map(({ status }) => status);
      report.status = BEHAVIOR_STATUS_ORDER.find((s) => statuses.includes(s)) || 'INCONCLUSIVE';
      return {
        report,
        plan,
        reuse: {
          mode: plan ? 'selective' : 'cold',
          totalUnits: units.length,
          reusedCount: 0,
          verifiedCount: units.length,
          halmosCalls,
          authorization: 'BLOCKED',
        },
      };
    }

    if (anyStateOnly) {
      adapter = synthesizeAdapter(properties, artifact.deployedBytecode.object);
      report.digests.adapter = hash(Buffer.from(adapter, 'utf8'));
    }

    const reusedUnitMap = new Map();
    const invalidatedIndices = [];
    if (plan) {
      for (let i = 0; i < units.length; i++) {
        const uPlan = plan.units[i];
        const cached = priorState.provenUnits[units[i].id];
        if (uPlan.status === 'REUSED' && cached?.reusable) {
          reusedUnitMap.set(units[i].id, cached.behaviorResult);
        } else {
          invalidatedIndices.push(i + 1);
        }
      }
    } else {
      for (let i = 0; i < units.length; i++) invalidatedIndices.push(i + 1);
    }

    const folder = path.join(dir, 'test', 'guardefi');
    if (fs.existsSync(folder)) throw new Error('The project already has test/guardefi, which verification needs.');
    fs.mkdirSync(folder, { recursive: true });
    const written = {};
    const write = ({ file, source }) => { written[file] = source; fs.writeFileSync(path.join(folder, file), source); };
    const baseOut = emitBase(properties);
    const mapsOut = emitMaps(properties, words, { hex: artifact.deployedBytecode.object, immutables });

    // Fast path: 100% of behaviors reused — zero Halmos / Foundry solver invocations required!
    if (invalidatedIndices.length === 0) {
      const located = new Map();
      for (const [sig, entry] of Object.entries(priorState.locatedGetters || {})) {
        const wordMatch = words.find((w) => w.root === entry.root && w.slot === entry.slot && canonical(w.steps) === canonical(entry.steps));
        const fieldMatch = wordMatch?.fields.find((f) => f.label === entry.fieldLabel);
        if (wordMatch && fieldMatch) located.set(sig, { getter: sig, word: wordMatch, field: fieldMatch });
      }
      const checksOut = emitChecks(properties, words, located);
      const foundryOut = emitFoundry(properties);
      written[baseOut.file] = baseOut.source;
      written[mapsOut.file] = mapsOut.source;
      written[checksOut.file] = checksOut.source;
      written[foundryOut.file] = foundryOut.source;
      report.digests.harness = hash(Buffer.from(canonical(written), 'utf8'));
      report.behaviors = properties.map((p) => structuredClone(reusedUnitMap.get(p.id)));
      const statuses = report.behaviors.map(({ status }) => status);
      report.status = BEHAVIOR_STATUS_ORDER.find((s) => statuses.includes(s)) || 'INCONCLUSIVE';
      return {
        report,
        plan,
        reuse: {
          mode: 'selective',
          totalUnits: units.length,
          reusedCount: units.length,
          verifiedCount: 0,
          halmosCalls,
          authorization: 'BLOCKED',
        },
      };
    }

    fs.writeFileSync(path.join(folder, 'GuardefiAdapter.sol'), adapter);
    write(baseOut);
    write(mapsOut);
    if (!await build()) {
      return { report, plan, reuse: { mode: plan ? 'selective' : 'cold', totalUnits: units.length, reusedCount: 0, verifiedCount: units.length, halmosCalls, authorization: 'BLOCKED' } };
    }

    const invalidatedProperties = invalidatedIndices.map((idx) => properties[idx - 1]);
    const neededGetters = new Set(invalidatedProperties.flatMap((p) => p.grants.map(({ getter }) => getter.signature)));
    const located = new Map();
    const failures = new Map();

    // Reuse proven getter->field mappings for unchanged getters when layout & adapter are unchanged.
    const canReuseGetterMaps = Boolean(
      plan &&
      plan.layoutCompatible &&
      priorState.footprint.layout.digest === footprint.layout.digest &&
      priorState.adapterDigest === userAdapterDigest
    );
    const gettersToSolve = new Set();
    for (const sig of new Set(properties.flatMap((p) => p.grants.map(({ getter }) => getter.signature)))) {
      const priorGetterSlice = priorState?.footprint?.selectors[sig]?.slice;
      const currGetterSlice = footprint.selectors[sig]?.slice;
      const cachedMap = priorState?.locatedGetters?.[sig];
      if (canReuseGetterMaps && cachedMap && priorGetterSlice?.complete && currGetterSlice?.complete &&
          priorGetterSlice.sliceDigest === currGetterSlice.sliceDigest) {
        const wordMatch = words.find((w) => w.root === cachedMap.root && w.slot === cachedMap.slot && canonical(w.steps) === canonical(cachedMap.steps));
        const fieldMatch = wordMatch?.fields.find((f) => f.label === cachedMap.fieldLabel);
        if (wordMatch && fieldMatch) {
          located.set(sig, { getter: sig, word: wordMatch, field: fieldMatch });
          continue;
        }
      }
      if (neededGetters.has(sig)) gettersToSolve.add(sig);
    }

    let targetStatus = canReuseGetterMaps && anyStateOnly ? 'proven' : null;
    if (gettersToSolve.size > 0 || targetStatus !== 'proven') {
      const mapCheckNames = ['check_target'];
      for (const check of mapsOut.checks) {
        if (gettersToSolve.has(check.getter)) mapCheckNames.push(check.name);
      }
      const mapFilter = `^(?:${mapCheckNames.join('|')})(?:\\(|$)`;
      const mapResults = await solve('GuardefiMaps', ['--function', mapFilter]);
      targetStatus = checkerStatus(mapResults.check_target);
      if (targetStatus === 'violated') reasons.push('the adapter target runtime differs from the built contract');
      for (const sig of gettersToSolve) {
        const tried = mapsOut.checks.filter((c) => c.getter === sig).map((c) => ({ check: c, status: checkerStatus(mapResults[c.name]) }));
        const found = tried.filter(({ status }) => status === 'proven');
        if (found.length === 1) located.set(sig, found[0].check);
        else if (found.length || tried.every(({ status }) => status === 'violated')) {
          failures.set(sig, `no single declared variable is proven to back ${sig}`);
        }
      }
    }

    const signatures = (property) => [...new Set(property.grants.map(({ getter }) => getter.signature))];
    const perBehavior = (property) => ({
      reasons: signatures(property).filter((name) => failures.has(name)).map((name) => failures.get(name)),
      blocked: targetStatus !== 'proven' || signatures(property).some((name) => !located.has(name)),
      maps: Object.fromEntries(signatures(property).filter((name) => located.has(name)).map((name) => [name, located.get(name).field.label])),
    });

    const checksOut = emitChecks(properties, words, located);
    const foundryOut = emitFoundry(properties);
    write(checksOut);
    write(foundryOut);
    report.digests.harness = hash(Buffer.from(canonical(written), 'utf8'));

    const expected = [...checksOut.checks, ...(anyStateOnly ? [] : foundryOut.checks)].filter(inMode);
    let combinedResults = Object.create(null);

    const runnableIndices = invalidatedIndices.filter((idx) => !perBehavior(properties[idx - 1]).blocked);
    if (!reasons.length && runnableIndices.length > 0 && await build()) {
      const idxAlternation = runnableIndices.join('|');
      const checkPattern = `^check_(?:safety|frame|available|example)_(?:${idxAlternation})(?:_|\\(|$)`;
      const halmosResults = await solve('GuardefiChecks', ['--function', checkPattern]);
      combinedResults = Object.assign(combinedResults, halmosResults);

      if (!anyStateOnly) {
        const foundryPattern = `^test_(?:safety|available|example)_(?:${idxAlternation})\\(`;
        const { code, interrupted, stdout, stderr } = await tools.run(
          'forge',
          ['test', '--root', dir, '--out', 'out', '--match-contract', '^GuardefiFoundry$', '--match-test', foundryPattern, '--fuzz-seed', '1', '--json'],
          execOptions
        );
        const concrete = interrupted ? {} : parseFoundryResults(stdout);
        if (interrupted || (code !== 0 && !Object.values(concrete).some((r) => r.exitcode === 1))) {
          report.notes.push(`${interrupted ? 'Foundry was interrupted.' : `Foundry exited with code ${code}.`} ${stderr.trim().slice(0, 4000)}`.trim());
        } else {
          combinedResults = Object.assign(combinedResults, concrete);
        }
      }
    }

    report.behaviors = properties.map((property) => {
      if (!reasons.length && reusedUnitMap.has(property.id)) {
        return structuredClone(reusedUnitMap.get(property.id));
      }
      const { reasons: ownReasons, blocked, maps } = perBehavior(property);
      const assumptions = [
        ...property.assumptions.map((item) => describeAssumption(item, property.inputs)),
        ...(immutables.length ? ['Immutable values are those the test setup deployed.'] : []),
      ];
      const all = [...reasons, ...ownReasons];
      const reduced = reduceStatus({
        reasons: all,
        assumptions,
        results: combinedResults,
        expected: blocked ? [] : expected.filter((c) => c.behavior === property.id),
      });
      return { id: property.id, ...reduced, reasons: all, assumptions, maps };
    });

    const statuses = report.behaviors.map(({ status }) => status);
    report.status = BEHAVIOR_STATUS_ORDER.find((s) => statuses.includes(s)) || 'INCONCLUSIVE';

    const resultsById = Object.fromEntries(report.behaviors.map((b) => [b.id, b]));
    const locatedSerializable = {};
    for (const [sig, entry] of located.entries()) {
      locatedSerializable[sig] = {
        root: entry.word.root,
        slot: entry.word.slot,
        steps: entry.word.steps,
        fieldLabel: entry.field.label,
      };
    }
    cache.record({
      footprint,
      toolchainDigest,
      adapterDigest: userAdapterDigest,
      units,
      resultsById,
      locatedGetters: locatedSerializable,
    });

    return {
      report,
      plan,
      reuse: {
        mode: plan ? 'selective' : 'cold',
        totalUnits: units.length,
        reusedCount: reusedUnitMap.size,
        verifiedCount: units.length - reusedUnitMap.size,
        halmosCalls,
        authorization: 'BLOCKED',
      },
    };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

if (require.main === module) {
  try { shim(process.argv.slice(2), process.env); } catch (error) { console.error(error.message); process.exitCode = 3; }
}

module.exports = {
  INVALIDATION_REASONS,
  reuseKey,
  reusable,
  splitArgs,
  projectFiles,
  withReuse,
  executeWithReuse,
  selectorOf,
  analyzeSelectorSlice,
  analyzeContractFootprint,
  planSelectiveReuse,
  createCompositionalCache,
  verifyBehaviorsSelective,
};
