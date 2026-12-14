#!/usr/bin/env node
// Freezes the candidate GuardeFi V2 engine prior to Independent Protocol Gauntlet evaluation.
// Computes SHA-256 digests of every engine source file in core/ and SafeReleaseGuard.sol.
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { canonical } = require('../core/canonical-json');

const ROOT = path.resolve(__dirname, '..');
const MANIFEST_PATH = path.join(__dirname, 'FROZEN_ENGINE_MANIFEST.json');

function walk(dir, base = ROOT) {
  const files = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    if (entry.name.startsWith('.') || entry.name === 'node_modules') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) files.push(...walk(full, base));
    else if (/\.(js|json|cjs|sol)$/.test(entry.name)) {
      files.push(path.relative(base, full).split(path.sep).join('/'));
    }
  }
  return files;
}

function snapshotEngine() {
  const tracked = [
    ...walk(path.join(ROOT, 'core')),
    'upgrade-gate/src/SafeReleaseGuard.sol',
    'upgrade-gate/src/ProofCarryingGate.sol',
    'upgrade-gate/src/GatedProxy.sol',
  ].sort();

  const files = {};
  for (const rel of tracked) {
    const bytes = fs.readFileSync(path.join(ROOT, rel));
    files[rel] = createHash('sha256').update(bytes).digest('hex');
  }
  const engineDigest = createHash('sha256').update(canonical(files), 'utf8').digest('hex');
  return { engineVersion: 'GuardeFi-PRA-2.8.2-rc1', fileCount: tracked.length, engineDigest, files };
}

function verifyFreeze() {
  if (!fs.existsSync(MANIFEST_PATH)) {
    throw new Error('Missing gauntlet/FROZEN_ENGINE_MANIFEST.json. Freeze the engine first.');
  }
  const frozen = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8'));
  const current = snapshotEngine();
  if (frozen.engineVersion !== current.engineVersion || frozen.fileCount !== current.fileCount ||
      current.engineDigest !== frozen.engineDigest || canonical(current.files) !== canonical(frozen.files)) {
    const changed = Object.keys({ ...frozen.files, ...current.files }).filter((k) => frozen.files[k] !== current.files[k]);
    throw new Error(`Engine integrity violation: frozen engine was modified after freeze (${changed.join(', ')}).`);
  }
  return frozen;
}

if (require.main === module) {
  const mode = process.argv[2] || 'freeze';
  if (mode === 'verify') {
    const frozen = verifyFreeze();
    console.log(JSON.stringify({ verified: true, engineVersion: frozen.engineVersion, engineDigest: frozen.engineDigest, fileCount: frozen.fileCount }, null, 2));
  } else {
    if (fs.existsSync(MANIFEST_PATH) && !process.argv.includes('--force')) {
      console.error('Refusing to overwrite existing FROZEN_ENGINE_MANIFEST.json. Engine is already frozen.');
      process.exit(1);
    }
    const snap = { ...snapshotEngine(), frozenAt: new Date().toISOString() };
    fs.writeFileSync(MANIFEST_PATH, JSON.stringify(snap, null, 2) + '\n');
    console.log(JSON.stringify({ frozen: true, engineVersion: snap.engineVersion, engineDigest: snap.engineDigest, fileCount: snap.fileCount }, null, 2));
  }
}

module.exports = { snapshotEngine, verifyFreeze, MANIFEST_PATH };
