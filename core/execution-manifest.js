'use strict';
/**
 * Pinned execution manifests and deterministic solver binary verification.
 * Records exact toolchain versions, binary SHA-256 digests, git commit & dirty status,
 * resource guardrails, and scrubbed fork parameters so any run can be reproduced months later.
 */
const { createHash } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { canonical } = require('./canonical-json');
const { inspectGitState } = require('./git-state');
const { scrubUrl } = require('./secret-scrub');

const PINNED_TOOL_VERSIONS = Object.freeze({
  halmos: '0.3.3',
});

const TOOL_NAMES = ['forge', 'cast', 'anvil', 'halmos', 'z3', 'cvc5', 'solc'];

function extraSearchPaths() {
  const home = os.homedir();
  const pathKey = Object.keys(process.env).find((k) => k.toUpperCase() === 'PATH') || 'PATH';
  return [
    path.join(home, '.foundry', 'bin'),
    path.join(home, '.local', 'bin'),
    ...(process.env[pathKey] || '').split(path.delimiter),
  ].filter(Boolean);
}

function resolveExecutable(name) {
  const dirs = extraSearchPaths();
  const exts = process.platform === 'win32' ? ['.exe', '.cmd', '.bat', ''] : [''];
  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, name + ext);
      try {
        const stat = fs.statSync(candidate);
        if (stat.isFile()) return fs.realpathSync(candidate);
      } catch {}
    }
  }
  return null;
}

function hashFileSha256(filePath) {
  try {
    const hash = createHash('sha256');
    const fd = fs.openSync(filePath, 'r');
    const buf = Buffer.allocUnsafe(65536);
    try {
      let bytes = 0;
      while ((bytes = fs.readSync(fd, buf, 0, buf.length, null)) > 0) {
        hash.update(buf.subarray(0, bytes));
      }
    } finally {
      fs.closeSync(fd);
    }
    return hash.digest('hex');
  } catch {
    return null;
  }
}

function readToolVersion(execPath, name) {
  try {
    const args = name === 'z3' ? ['--version'] : ['--version'];
    const out = execFileSync(execPath, args, {
      encoding: 'utf8',
      timeout: 3500,
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    return out.split('\n')[0] || null;
  } catch {
    return null;
  }
}

function inspectToolchain({ includeHashes = true } = {}) {
  const tools = {};
  for (const name of TOOL_NAMES) {
    const resolved = resolveExecutable(name);
    if (!resolved) {
      tools[name] = { present: false, version: null, sha256: null };
      continue;
    }
    tools[name] = {
      present: true,
      version: readToolVersion(resolved, name),
      sha256: includeHashes ? hashFileSha256(resolved) : null,
      binary: path.basename(resolved),
    };
  }
  tools.node = { present: true, version: process.version, sha256: null };
  return tools;
}

function loadToolchainLock(projectDir) {
  if (!projectDir) return null;
  const lockPath = path.join(projectDir, '.guardefi', 'toolchain.lock.json');
  if (!fs.existsSync(lockPath)) return null;
  try {
    return JSON.parse(fs.readFileSync(lockPath, 'utf8'));
  } catch {
    return null;
  }
}

function verifyToolchainLock(projectDir, inspected = null) {
  const toolchain = inspected || inspectToolchain({ includeHashes: true });
  const lock = loadToolchainLock(projectDir);
  const checks = [];
  for (const name of ['forge', 'halmos', 'z3', 'cvc5']) {
    const actual = toolchain[name];
    const locked = lock?.tools?.[name] || null;
    if (!actual?.present) {
      checks.push({ tool: name, status: 'MISSING', version: null, expectedHash: locked?.sha256 || null, actualHash: null });
      continue;
    }
    if (locked?.sha256) {
      const match = locked.sha256 === actual.sha256;
      checks.push({
        tool: name,
        status: match ? 'PINNED_VERIFIED' : 'HASH_MISMATCH',
        version: actual.version,
        expectedHash: locked.sha256,
        actualHash: actual.sha256,
      });
    } else if (PINNED_TOOL_VERSIONS[name]) {
      const verMatch = Boolean(actual.version && actual.version.includes(PINNED_TOOL_VERSIONS[name]));
      checks.push({
        tool: name,
        status: verMatch ? 'PINNED_VERIFIED' : 'VERSION_DRIFT',
        version: actual.version,
        expectedVersion: PINNED_TOOL_VERSIONS[name],
        actualHash: actual.sha256,
      });
    } else {
      checks.push({
        tool: name,
        status: 'UNPINNED',
        version: actual.version,
        actualHash: actual.sha256,
      });
    }
  }
  const hasMismatch = checks.some((c) => c.status === 'HASH_MISMATCH');
  return {
    lockPresent: Boolean(lock),
    status: hasMismatch ? 'MISMATCH' : lock ? 'VERIFIED' : 'ADVISORY',
    checks,
  };
}

function writeToolchainLock(projectDir) {
  const toolchain = inspectToolchain({ includeHashes: true });
  const dir = path.join(projectDir, '.guardefi');
  fs.mkdirSync(dir, { recursive: true });
  const payload = {
    schemaVersion: 'guardefi.toolchain-lock.v1',
    platform: `${process.platform}-${process.arch}`,
    generatedAtUtc: new Date().toISOString(),
    tools: Object.fromEntries(
      Object.entries(toolchain)
        .filter(([, info]) => info.present)
        .map(([k, info]) => [k, { version: info.version, sha256: info.sha256 }]),
    ),
  };
  const lockPath = path.join(dir, 'toolchain.lock.json');
  fs.writeFileSync(lockPath, JSON.stringify(payload, null, 2) + '\n', 'utf8');
  return { path: lockPath, lock: payload };
}

function buildExecutionManifest({
  projectDir = null,
  guardrails = {},
  fork = null,
  solcVersion = null,
  appVersion = null,
  includeHashes = true,
} = {}) {
  const git = inspectGitState(projectDir);
  const toolchain = inspectToolchain({ includeHashes });
  if (solcVersion && !toolchain.solc?.version) {
    toolchain.solc = { present: true, version: String(solcVersion), sha256: null };
  }
  const solverTrust = verifyToolchainLock(projectDir, toolchain);
  const manifestCore = {
    schemaVersion: 'guardefi.manifest.v1',
    timestampUtc: new Date().toISOString(),
    appVersion: appVersion || null,
    platform: `${process.platform}-${process.arch}`,
    git: {
      isGitRepo: git.isGitRepo,
      commitSha: git.commitSha,
      shortSha: git.shortSha,
      branch: git.branch,
      dirty: git.dirty,
      dirtyFilesCount: git.dirtyFilesCount,
    },
    toolchain,
    solverTrust: {
      lockPresent: solverTrust.lockPresent,
      status: solverTrust.status,
      checks: solverTrust.checks,
    },
    guardrails: {
      maxWorkers: Number(guardrails.maxWorkers) || Math.max(1, Math.min(4, os.cpus().length)),
      maxMemoryMb: Number(guardrails.maxMemoryMb) || 4096,
      perInvariantTimeoutSec: Number(guardrails.perInvariantTimeoutSec) || 120,
    },
    fork: fork ? {
      rpcUrl: fork.rpcUrl ? scrubUrl(fork.rpcUrl) : null,
      chainId: fork.chainId ?? null,
      blockNumber: fork.blockNumber ?? null,
    } : null,
  };
  const manifestSha256 = createHash('sha256').update(canonical(manifestCore), 'utf8').digest('hex');
  return { ...manifestCore, manifestSha256 };
}

module.exports = {
  PINNED_TOOL_VERSIONS,
  inspectToolchain,
  verifyToolchainLock,
  writeToolchainLock,
  buildExecutionManifest,
};
