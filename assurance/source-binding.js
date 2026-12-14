const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { execFileSync } = require('node:child_process');

const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const previousFormat = 'guardefi.project-inputs.v2';
const format = 'guardefi.project-inputs.v3';
const ignoredDirectories = new Set(['node_modules','out','cache','cache_hardhat','artifacts','coverage','build','dist','typechain-types','broadcast']);
const configuration = new Set(['foundry.toml','remappings.txt','package.json','package-lock.json','pnpm-lock.yaml','yarn.lock','foundry.lock','tsconfig.json','.gitmodules']);
function isProjectInput(name) {
  if (typeof name !== 'string' || name.includes('\\') || path.isAbsolute(name)) return false;
  const parts = name.split('/');
  if (parts.some(p => !p || (p.startsWith('.') && p !== '.gitmodules') || ignoredDirectories.has(p))) return false;
  return /\.(?:sol|yul|vy|isl|[cm]?[jt]sx?)$/.test(name) || configuration.has(name) ||
    /^(?:spec|test|tests|script|scripts|tasks)\/.*\.(?:json|toml|py|sh)$/.test(name);
}
function currentFiles(root) {
  const files = [];
  let entries = 0, bytes = 0;
  function walk(relative) {
    for (const item of fs.readdirSync(path.join(root,relative),{withFileTypes:true})) {
      if (++entries > 120000) throw new Error('Project inventory exceeds 120000 entries.');
      if ((item.name.startsWith('.') && item.name !== '.gitmodules') || ignoredDirectories.has(item.name)) continue;
      const name = relative ? relative+'/'+item.name : item.name;
      if (item.isDirectory()) { walk(name); continue; }
      if (item.isSymbolicLink()) throw new Error('Cannot bind linked project input: '+name);
      if (!isProjectInput(name)) continue;
      const local = path.join(root,name), stat = fs.lstatSync(local);
      bytes += stat.size;
      if (!stat.isFile() || stat.size > 32*1024*1024 || bytes > 256*1024*1024 || files.length >= 20000) throw new Error('Unsupported or oversized project input: '+name);
      files.push({path:name,sha256:sha256(fs.readFileSync(local))});
    }
  }
  walk('');
  return files;
}
function verifyManifest(source) {
  if (source?.format !== format || !Array.isArray(source.manifest) || !source.manifest.length || source.manifest.length !== source.files || source.files > 20000) return false;
  let previous = '';
  const files = [];
  for (const item of source.manifest) {
    if (!isProjectInput(item?.path) || Object.keys(item).sort().join() !== 'path,sha256' || item.path <= previous ||
      item.path.startsWith('/') || item.path.includes('\\') || item.path.split('/').some(s => !s || s === '.' || s === '..') || !/^[a-f0-9]{64}$/.test(item.sha256 || '')) return false;
    files.push({path:item.path,sha256:item.sha256}); previous = item.path;
  }
  return sha256(JSON.stringify(files)) === source.digest;
}

// The manifest covers project-owned source, harnesses, policy and build settings.
// External package contents are identified separately by compiled runtime hashes.
function projectBinding(root, { legacy = false, version = format } = {}) {
  const dir = fs.realpathSync(root);
  const foundry = fs.existsSync(path.join(dir, 'foundry.toml'));
  const configs = foundry ? ['foundry.toml'] : ['hardhat.config.js', 'hardhat.config.ts', 'hardhat.config.cjs', 'hardhat.config.mjs'];
  const inputs = [foundry ? 'src' : 'contracts', 'spec', ...configs];
  if (!legacy) inputs.push('test', 'remappings.txt', 'package.json', 'package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'foundry.lock');
  const modern = !legacy && version === format;
  const files = modern ? currentFiles(dir) : [];
  function visit(relative, isRoot) {
    const file = path.join(dir, relative);
    const stat = fs.lstatSync(file, { throwIfNoEntry: false });
    if (!stat && isRoot) return;
    if (!stat || stat.isSymbolicLink()) throw new Error('Cannot bind missing or linked project input: ' + relative);
    if (stat.isDirectory()) {
      for (const name of fs.readdirSync(file)) visit(relative + '/' + name, false);
    } else if (isRoot || /\.(sol|json|isl|toml)$/.test(relative)) {
      if (!stat.isFile()) throw new Error('Cannot bind a non-regular project input: ' + relative);
      files.push({ path: relative, sha256: sha256(fs.readFileSync(file)) });
    }
  }
  if (!modern) for (const input of inputs) visit(input, true);
  files.sort((a, b) => a.path < b.path ? -1 : 1);
  let commit = null;
  try {
    const git = (...args) => execFileSync('git', ['-c', 'core.fsmonitor=false', '-C', dir, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    const tracked = new Set(git('ls-files', '-z', '--', ...(modern ? ['.'] : inputs)).split('\0'));
    if (files.length && files.every(f => tracked.has(f.path)) && !git('status', '--porcelain', '--untracked-files=no', '--', '.').trim()) {
      commit = git('rev-parse', 'HEAD').trim();
    }
  } catch { /* Source bytes can still be identified outside a clean Git checkout. */ }
  const source = { digest: sha256(JSON.stringify(files)), files: files.length };
  if (!legacy) Object.assign(source, { format:version, manifest: files });
  return { source, commit };
}
module.exports = { projectBinding, format, previousFormat, sha256, verifyManifest, isProjectInput };
