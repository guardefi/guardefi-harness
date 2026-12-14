// ISLX Forge — Proof-Carrying `.islxpkg` Capability Registry & Compounding Inheritance.
// Zero external dependencies.

import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_CODEC_DECISIONS,
  compileIslxSpec,
  runChallenger,
} from '../core/index.mjs';
import {
  compileExecutableIslx,
  createKernelInstance,
  extractImplementationBlock,
  linkCapabilities,
} from '../kernel/index.mjs';
import {
  DEFAULT_FORGE_SIGNING_SECRET,
  ENVELOPE_FORMAT,
  buildCapabilityEnvelope,
  parseEnvelope,
  serializeEnvelope,
  verifyCapabilityEnvelope,
} from './envelope.mjs';
import { CapabilityRegistry } from './registry.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, '..', '..');
const EXAMPLES_DIR = join(REPO_ROOT, 'examples');

export {
  ENVELOPE_FORMAT,
  DEFAULT_FORGE_SIGNING_SECRET,
  buildCapabilityEnvelope,
  verifyCapabilityEnvelope,
  serializeEnvelope,
  parseEnvelope,
  CapabilityRegistry,
};

function countNonEmptyLines(text) {
  return String(text || '')
    .split('\n')
    .filter((line) => line.trim().length > 0).length;
}

function countTotalLines(text) {
  const s = String(text || '');
  if (!s) return 0;
  return s.endsWith('\n') ? s.split('\n').length - 1 : s.split('\n').length;
}

function countTokens(text) {
  const matches = String(text || '').match(/[A-Za-z_][A-Za-z0-9_]*|\d+n?|"(?:\\.|[^"\\])*"|===|!==|<=|>=|&&|\|\||<<|>>|>>>|\S/g);
  return matches ? matches.length : 0;
}

async function runMerkleSelfEvidence(merkleIr) {
  const inst = createKernelInstance(merkleIr);
  const g = await inst.call('genesisSeal', {});
  const p1 = Buffer.from('audit-event-1:transfer:alice->bob:100', 'utf8').toString('base64');
  const p2 = Buffer.from('audit-event-2:settlement:confirmed', 'utf8').toString('base64');
  const s0 = await inst.call('sealRecord', { seq: 0, prevSeal: g.seal, payloadBase64: p1 });
  const s1 = await inst.call('sealRecord', { seq: 1, prevSeal: s0.seal, payloadBase64: p2 });

  const validChain = await inst.call('verifyChain', {
    records: [
      { seq: 0, prevSeal: g.seal, seal: s0.seal, payloadBase64: p1 },
      { seq: 1, prevSeal: s0.seal, seal: s1.seal, payloadBase64: p2 },
    ],
  });

  // Negative tamper probe: flip 1 byte in record 0 payload
  const tamperedP1 = Buffer.from('audit-event-1:transfer:alice->bob:999', 'utf8').toString('base64');
  const tamperedChain = await inst.call('verifyChain', {
    records: [
      { seq: 0, prevSeal: g.seal, seal: s0.seal, payloadBase64: tamperedP1 },
      { seq: 1, prevSeal: s0.seal, seal: s1.seal, payloadBase64: p2 },
    ],
  });

  const passed = Boolean(
    g.ok &&
    s0.ok &&
    s1.ok &&
    validChain.ok &&
    validChain.valid === true &&
    validChain.verifiedCount === 2 &&
    validChain.headSeal === s1.seal &&
    tamperedChain.ok === false &&
    tamperedChain.valid === false &&
    tamperedChain.brokenAt === 0
  );

  return {
    passed,
    suite: 'merkle-seal-evidence-v1',
    checksPassed: passed ? 4 : 0,
    totalChecks: 4,
    tamperRejected: tamperedChain.ok === false && tamperedChain.code === 'seal-mismatch',
  };
}

async function runCodecSelfEvidence(codecIr) {
  const inst = createKernelInstance(codecIr);
  const sample = Buffer.from('ISLX-FORGE-CODEC-VERIFY:'.repeat(32), 'utf8').toString('base64');
  const enc = await inst.call('encode', { dataBase64: sample });
  const dec = await inst.call('decode', { frameBase64: enc.frameBase64, maxOutputBytes: 16384 });
  const bomb = await inst.call('decode', { frameBase64: enc.frameBase64, maxOutputBytes: 16 });
  const passed = Boolean(
    enc.ok &&
    enc.framedBytes < enc.rawBytes &&
    dec.ok &&
    dec.dataBase64 === sample &&
    bomb.ok === false &&
    bomb.code === 'output-budget-exceeded'
  );
  return {
    passed,
    suite: 'codec-evidence-v1',
    compressionRatio: enc.rawBytes > 0 ? Number((enc.framedBytes / enc.rawBytes).toFixed(4)) : 1,
    bombRejected: bomb.ok === false && bomb.code === 'output-budget-exceeded',
  };
}

/**
 * Builds and registers the standard verified ISLX Forge capability registry containing:
 * - `islx/codec@1.0.0` (from `examples/codec.islx` + `examples/codec-decisions.json`)
 * - `islx/merkle-seal@1.0.0` (from `examples/merkle-seal.islx`)
 */
export async function createStandardForgeRegistry({
  signingSecret = DEFAULT_FORGE_SIGNING_SECRET,
  storeDir = null,
} = {}) {
  const registry = new CapabilityRegistry({ signingSecret, storeDir });

  // 1. Forge & verify `islx/codec@1.0.0`
  const codecSource = readFileSync(join(EXAMPLES_DIR, 'codec.islx'), 'utf8');
  const codecDecisions = JSON.parse(readFileSync(join(EXAMPLES_DIR, 'codec-decisions.json'), 'utf8'));
  const codecCompiled = compileIslxSpec(codecSource, {
    decisions: { ...DEFAULT_CODEC_DECISIONS, ...codecDecisions },
    filename: 'codec.islx',
  });
  const codecChallenger = runChallenger(codecCompiled.canonicalGraph);
  const codecEvidence = await runCodecSelfEvidence(codecCompiled.executableIr);
  const codecBuilt = buildCapabilityEnvelope({
    capId: 'islx/codec',
    version: '1.0.0',
    islxSource: codecSource,
    decisions: { ...DEFAULT_CODEC_DECISIONS, ...codecDecisions },
    challengerReport: codecChallenger,
    evidenceSummary: codecEvidence,
    signingSecret,
    description: 'Lossless ISX1 LZSS/raw framing codec with IEEE 802.3 CRC-32 and decompression-bomb output budget protection.',
    keywords: ['codec', 'compression', 'lzss', 'isx1', 'crc32', 'framing', 'bytes'],
  });
  if (!codecBuilt.ok) {
    throw new Error(`Failed to forge islx/codec@1.0.0: ${JSON.stringify(codecBuilt.errors)}`);
  }
  const codecReg = registry.register(codecBuilt.envelope, { signingSecret });
  if (!codecReg.ok) {
    throw new Error(`Failed to register islx/codec@1.0.0: ${JSON.stringify(codecReg.errors)}`);
  }

  // 2. Forge & verify `islx/merkle-seal@1.0.0`
  const merkleSource = readFileSync(join(EXAMPLES_DIR, 'merkle-seal.islx'), 'utf8');
  const merkleCompiled = compileIslxSpec(merkleSource, { filename: 'merkle-seal.islx' });
  const merkleChallenger = runChallenger(merkleCompiled.canonicalGraph);
  const merkleEvidence = await runMerkleSelfEvidence(merkleCompiled.executableIr);
  const merkleBuilt = buildCapabilityEnvelope({
    capId: 'islx/merkle-seal',
    version: '1.0.0',
    islxSource: merkleSource,
    challengerReport: merkleChallenger,
    evidenceSummary: merkleEvidence,
    signingSecret,
    description: 'Deterministic 128-bit CRC32 + 64-bit FNV-1a/SplitMix64 chained Merkle receipt sealing and tamper-evident chain verification.',
    keywords: ['merkle', 'seal', 'audit', 'hash-chain', 'tamper-evident', 'receipt', 'crc32'],
  });
  if (!merkleBuilt.ok) {
    throw new Error(`Failed to forge islx/merkle-seal@1.0.0: ${JSON.stringify(merkleBuilt.errors)}`);
  }
  const merkleReg = registry.register(merkleBuilt.envelope, { signingSecret });
  if (!merkleReg.ok) {
    throw new Error(`Failed to register islx/merkle-seal@1.0.0: ${JSON.stringify(merkleReg.errors)}`);
  }

  return {
    registry,
    envelopes: {
      'islx/codec@1.0.0': codecBuilt.envelope,
      'islx/merkle-seal@1.0.0': merkleBuilt.envelope,
    },
  };
}

/**
 * Compiles and links `examples/audit-vault.islx` against the verified capability registry.
 */
export async function compileLinkedAuditVault({
  registry = null,
  signingSecret = DEFAULT_FORGE_SIGNING_SECRET,
} = {}) {
  const reg = registry || (await createStandardForgeRegistry({ signingSecret })).registry;
  const vaultSource = readFileSync(join(EXAMPLES_DIR, 'audit-vault.islx'), 'utf8');
  const compiled = compileIslxSpec(vaultSource, {
    filename: 'audit-vault.islx',
    capabilityRegistry: reg,
  });
  const execRaw = compileExecutableIslx(vaultSource);
  const linked = execRaw.ok ? linkCapabilities(execRaw.programIr, reg) : { ok: false, errors: execRaw.errors };
  return {
    ok: Boolean(compiled.ok && linked.ok),
    compiled,
    linked,
    programIr: linked.programIr || compiled.executableIr,
    registry: reg,
    vaultSource,
  };
}

/**
 * Measures Compounding Inheritance Reuse for `examples/audit-vault.islx`:
 * compares the composed vault (importing verified `islx/codec@1.0.0` + `islx/merkle-seal@1.0.0`)
 * against the equivalent standalone monolithic implementation containing all codec + Merkle + vault logic.
 */
export function measureCompoundingReuse({
  vaultPath = join(EXAMPLES_DIR, 'audit-vault.islx'),
  codecPath = join(EXAMPLES_DIR, 'codec.islx'),
  merklePath = join(EXAMPLES_DIR, 'merkle-seal.islx'),
} = {}) {
  const vaultSrc = readFileSync(vaultPath, 'utf8');
  const codecSrc = readFileSync(codecPath, 'utf8');
  const merkleSrc = readFileSync(merklePath, 'utf8');

  const vaultImpl = extractImplementationBlock(vaultSrc).implementationSource || '';
  const codecImpl = extractImplementationBlock(codecSrc).implementationSource || '';
  const merkleImpl = extractImplementationBlock(merkleSrc).implementationSource || '';

  const composedTotalLines = countTotalLines(vaultSrc);
  const composedLoc = countNonEmptyLines(vaultSrc);
  const composedImplLoc = countNonEmptyLines(vaultImpl);
  const composedChars = vaultSrc.length;
  const composedTokens = countTokens(vaultSrc);
  const composedImplTokens = countTokens(vaultImpl);

  const codecLoc = countNonEmptyLines(codecSrc);
  const merkleLoc = countNonEmptyLines(merkleSrc);
  const codecImplLoc = countNonEmptyLines(codecImpl);
  const merkleImplLoc = countNonEmptyLines(merkleImpl);

  // Equivalent standalone monolithic implementation must author all vault + codec + merkle-seal logic
  const monolithicTotalLines = countTotalLines(vaultSrc) + countTotalLines(codecSrc) + countTotalLines(merkleSrc);
  const monolithicLoc = composedLoc + codecLoc + merkleLoc;
  const monolithicImplLoc = composedImplLoc + codecImplLoc + merkleImplLoc;
  const monolithicChars = vaultSrc.length + codecSrc.length + merkleSrc.length;
  const monolithicTokens = composedTokens + countTokens(codecSrc) + countTokens(merkleSrc);
  const monolithicImplTokens = composedImplTokens + countTokens(codecImpl) + countTokens(merkleImpl);

  const locReduction = monolithicLoc - composedLoc;
  const locReductionPct = Number(((locReduction / monolithicLoc) * 100).toFixed(2));
  const implLocReduction = monolithicImplLoc - composedImplLoc;
  const implLocReductionPct = Number(((implLocReduction / monolithicImplLoc) * 100).toFixed(2));
  const tokenReduction = monolithicTokens - composedTokens;
  const tokenReductionPct = Number(((tokenReduction / monolithicTokens) * 100).toFixed(2));
  const implTokenReduction = monolithicImplTokens - composedImplTokens;
  const implTokenReductionPct = Number(((implTokenReduction / monolithicImplTokens) * 100).toFixed(2));

  return {
    domain: 'IslxAuditVault',
    reusedCapabilities: ['islx/codec@1.0.0', 'islx/merkle-seal@1.0.0'],
    composed: {
      totalLines: composedTotalLines,
      loc: composedLoc,
      implLoc: composedImplLoc,
      chars: composedChars,
      tokens: composedTokens,
      implTokens: composedImplTokens,
    },
    monolithic: {
      totalLines: monolithicTotalLines,
      loc: monolithicLoc,
      implLoc: monolithicImplLoc,
      chars: monolithicChars,
      tokens: monolithicTokens,
      implTokens: monolithicImplTokens,
      breakdown: {
        vaultLoc: composedLoc,
        codecLoc,
        merkleLoc,
      },
    },
    savings: {
      locReduction,
      locReductionPct,
      implLocReduction,
      implLocReductionPct,
      tokenReduction,
      tokenReductionPct,
      implTokenReduction,
      implTokenReductionPct,
      reuseMultiplier: Number((monolithicTokens / Math.max(1, composedTokens)).toFixed(2)),
    },
    // Top-level convenience fields
    composedLoc,
    monolithicLoc,
    locReductionPct,
    composedTokens,
    monolithicTokens,
    tokenReductionPct,
  };
}
