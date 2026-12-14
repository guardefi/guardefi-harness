// Build artifacts from Foundry, Hardhat, solc standard JSON or a precompiled folder, in one shape:
//   { name, sourcePath, abi, bytecode, deployedBytecode, immutableReferences, linkReferences: { bytecode, deployedBytecode },
//     storageLayout, compiler: { version, settings, optimizer, evmVersion, viaIR }, metadataHash, sourceHashes,
//     origin, file, gaps }
// A field the inputs do not carry is null and named in `gaps`. Checks that need it (storage layout above all)
// must report it as unknown; nothing here fills it in.
const fs = require('node:fs');
const path = require('node:path');
const { run } = require('../core/tools');
const { keccak256 } = require('../core/keccak');

const HARDHAT_CONFIGS = ['hardhat.config.js', 'hardhat.config.ts', 'hardhat.config.cjs', 'hardhat.config.mjs'];
const MAX_JSON = 256 * 1024 * 1024;

const strip0x = (hex) => String(hex || '').replace(/^0x/i, '').toLowerCase();
const with0x = (hex) => (hex == null ? null : '0x' + strip0x(hex));

/** Minimal CBOR reader for the solc metadata tail: a map of text keys to bytes, text or bool. */
function readCbor(buf) {
  let i = 0;
  const arg = (info) => {
    if (info < 24) return info;
    const n = { 24: 1, 25: 2, 26: 4 }[info];
    if (!n || i + n > buf.length) throw new Error('cbor');
    const v = buf.readUIntBE(i, n);
    i += n;
    return v;
  };
  const item = () => {
    if (i >= buf.length) throw new Error('cbor');
    const b = buf[i++];
    const major = b >> 5;
    const info = b & 31;
    if (major === 7 && (info === 20 || info === 21)) return info === 21;
    const len = arg(info);
    if (major === 2 || major === 3) {
      if (i + len > buf.length) throw new Error('cbor');
      const v = buf.subarray(i, i + len);
      i += len;
      return major === 2 ? '0x' + v.toString('hex') : v.toString('utf8');
    }
    if (major === 0) return len;
    throw new Error('cbor');
  };
  if (buf[i] >> 5 !== 5) throw new Error('cbor');
  const size = arg(buf[i++] & 31);
  const out = {};
  for (let k = 0; k < size; k++) {
    const key = item();
    if (typeof key !== 'string') throw new Error('cbor');
    out[key] = item();
  }
  if (i !== buf.length) throw new Error('cbor');
  return out;
}

/** The CBOR metadata tail of runtime code: { length (bytes, incl. the 2 length bytes), fields } or null. */
function cborTail(code) {
  const hex = strip0x(code);
  if (hex.length < 4 || !/^[0-9a-f]*$/.test(hex) || hex.length % 2) return null;
  const buf = Buffer.from(hex, 'hex');
  const len = buf.readUInt16BE(buf.length - 2);
  if (len === 0 || len + 2 > buf.length) return null;
  try {
    return { length: len + 2, fields: readCbor(buf.subarray(buf.length - 2 - len, buf.length - 2)) };
  } catch {
    return null;
  }
}

function metadataHashOf(code) {
  const tail = cborTail(code);
  if (!tail) return null;
  for (const scheme of ['ipfs', 'bzzr1', 'bzzr0']) {
    if (typeof tail.fields[scheme] === 'string') return { scheme, digest: tail.fields[scheme] };
  }
  return null;
}

function parseMetadata(meta) {
  if (!meta) return null;
  if (typeof meta === 'object') return meta;
  try {
    return JSON.parse(meta);
  } catch {
    return null;
  }
}

function compilerOf(meta, version, settings) {
  const s = meta?.settings || settings || null;
  const v = meta?.compiler?.version || version || null;
  if (!s && !v) return null;
  return {
    version: v,
    settings: s,
    optimizer: s?.optimizer ?? null,
    evmVersion: s?.evmVersion ?? null,
    viaIR: s ? s.viaIR === true : null,
  };
}

function sourceHashesOf(meta, inputSources) {
  if (meta?.sources) {
    return Object.fromEntries(Object.entries(meta.sources).map(([p, s]) => [p, s.keccak256 ?? null]));
  }
  if (inputSources) {
    return Object.fromEntries(Object.entries(inputSources)
      .map(([p, s]) => [p, typeof s.content === 'string' ? keccak256(Buffer.from(s.content, 'utf8')) : null]));
  }
  return null;
}

function finish(a) {
  a.gaps = ['abi', 'deployedBytecode', 'immutableReferences', 'storageLayout', 'compiler', 'sourceHashes']
    .filter((k) => a[k] == null);
  return a;
}

/** One contract from solc standard JSON output (also the `output` of a Hardhat build-info). */
function fromSolcContract(sourcePath, name, c, { version, settings, inputSources, origin, file }) {
  const meta = parseMetadata(c.metadata);
  const dep = c.evm?.deployedBytecode;
  return finish({
    name,
    sourcePath,
    abi: c.abi ?? null,
    bytecode: with0x(c.evm?.bytecode?.object),
    deployedBytecode: with0x(dep?.object),
    immutableReferences: dep ? dep.immutableReferences ?? {} : null,
    linkReferences: { bytecode: c.evm?.bytecode?.linkReferences ?? null, deployedBytecode: dep?.linkReferences ?? null },
    storageLayout: c.storageLayout ?? null,
    compiler: compilerOf(meta, version, settings),
    metadataHash: dep ? metadataHashOf(dep.object) : null,
    sourceHashes: sourceHashesOf(meta, inputSources),
    origin,
    file,
  });
}

function fromStandardJson(json, origin, file) {
  // Hardhat build-info: { solcVersion, solcLongVersion, input, output }. Bare solc output: { contracts, sources }.
  const output = json.output || json;
  const input = json.input || null;
  const version = json.solcLongVersion || json.solcVersion || json.compiler?.version || null;
  const list = [];
  for (const [sourcePath, contracts] of Object.entries(output.contracts || {})) {
    for (const [name, c] of Object.entries(contracts)) {
      list.push(fromSolcContract(sourcePath, name, c, { version, settings: input?.settings, inputSources: input?.sources, origin, file }));
    }
  }
  return list;
}

/** A Foundry `out/` artifact. */
function fromFoundryArtifact(a, name, file) {
  const meta = parseMetadata(a.metadata) || parseMetadata(a.rawMetadata);
  const target = meta?.settings?.compilationTarget;
  return finish({
    name,
    sourcePath: (target && Object.keys(target)[0]) || a.ast?.absolutePath || null,
    abi: a.abi ?? null,
    bytecode: with0x(a.bytecode?.object),
    deployedBytecode: with0x(a.deployedBytecode?.object),
    immutableReferences: a.deployedBytecode ? a.deployedBytecode.immutableReferences ?? {} : null,
    linkReferences: { bytecode: a.bytecode?.linkReferences ?? null, deployedBytecode: a.deployedBytecode?.linkReferences ?? null },
    storageLayout: a.storageLayout ?? null,
    compiler: compilerOf(meta),
    metadataHash: metadataHashOf(a.deployedBytecode?.object),
    sourceHashes: sourceHashesOf(meta),
    origin: 'foundry',
    file,
  });
}

/**
 * A Hardhat `artifacts/` file: hh-sol-artifact-1 (Hardhat 2) or hh3-artifact-1 (Hardhat 3, which also carries the
 * immutable references and the source name solc saw). Layout and compiler come from its build-info.
 */
function fromHardhatArtifact(a, file) {
  const out = finish({
    name: a.contractName,
    sourcePath: a.sourceName,
    abi: a.abi ?? null,
    bytecode: with0x(a.bytecode),
    deployedBytecode: with0x(a.deployedBytecode),
    immutableReferences: a.immutableReferences && typeof a.immutableReferences === 'object' ? a.immutableReferences : null,
    linkReferences: { bytecode: a.linkReferences ?? null, deployedBytecode: a.deployedLinkReferences ?? null },
    storageLayout: null,
    compiler: null,
    metadataHash: metadataHashOf(a.deployedBytecode),
    sourceHashes: null,
    origin: 'hardhat',
    file,
  });
  // Hardhat 3 compiles `contracts/X.sol` as `project/contracts/X.sol`; the build-info is keyed by the latter.
  if (typeof a.inputSourceName === 'string') Object.defineProperty(out, 'inputSourceName', { value: a.inputSourceName });
  return out;
}

/** Classify one JSON file and return the artifacts it holds. */
function readJsonArtifacts(file, origin) {
  if (fs.statSync(file).size > MAX_JSON) throw new Error(`${file} is too large to read as an artifact.`);
  let json;
  try {
    json = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return { artifacts: [], standard: [] };
  }
  if (!json || typeof json !== 'object') return { artifacts: [], standard: [] };
  // Hardhat 3 splits a build-info into <id>.json (input) and <id>.output.json (output); the input file reads both.
  if (json._format === 'hh3-sol-build-info-output-1') return { artifacts: [], standard: [] };
  if (json._format === 'hh3-sol-build-info-1' && json.input && !json.output) {
    const outFile = file.replace(/\.json$/, '.output.json');
    if (!fs.existsSync(outFile)) return { artifacts: [], standard: [] };
    let output;
    try {
      if (fs.statSync(outFile).size > MAX_JSON) throw new Error();
      output = JSON.parse(fs.readFileSync(outFile, 'utf8'));
    } catch {
      return { artifacts: [], standard: [] };
    }
    if (output?.id !== json.id || !output.output?.contracts) return { artifacts: [], standard: [] };
    json = { ...json, output: output.output };
  }
  if (json.output?.contracts || (json.contracts && typeof json.contracts === 'object' && !Array.isArray(json.contracts))) {
    return { artifacts: [], standard: fromStandardJson(json, origin === 'hardhat' ? 'hardhat' : 'solc-standard-json', file) };
  }
  if (typeof json.contractName === 'string' && typeof json.deployedBytecode === 'string') {
    return { artifacts: [fromHardhatArtifact(json, file)], standard: [] };
  }
  if (json.deployedBytecode && typeof json.deployedBytecode === 'object' && 'object' in json.deployedBytecode) {
    return { artifacts: [fromFoundryArtifact(json, path.basename(file, '.json'), file)], standard: [] };
  }
  return { artifacts: [], standard: [] };
}

function walkJson(dir, skip = () => false) {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, entry.name);
    if (skip(p, entry)) continue;
    if (entry.isDirectory()) out.push(...walkJson(p, skip));
    else if (entry.isFile() && entry.name.endsWith('.json') && !entry.name.endsWith('.dbg.json')) out.push(p);
  }
  return out.sort();
}

/**
 * Artifact files define the set of contracts. Compiler JSON (build-info, standard output) enriches an artifact
 * only when source path, name and runtime code all agree, so a stale build-info can never lend its layout or
 * immutables to a different build. Without artifact files, the compiler JSON is the set.
 */
function merge(artifacts, standard) {
  if (!artifacts.length) return standard;
  return artifacts.map((a) => {
    const twin = standard.find((s) => s.name === a.name && s.sourcePath === (a.inputSourceName ?? a.sourcePath) && s.deployedBytecode === a.deployedBytecode);
    if (!twin) return a;
    const merged = { ...a };
    for (const k of ['abi', 'bytecode', 'immutableReferences', 'storageLayout', 'compiler', 'sourceHashes', 'metadataHash']) {
      if (merged[k] == null) merged[k] = twin[k];
    }
    if (!merged.linkReferences.bytecode) merged.linkReferences = twin.linkReferences;
    merged.buildInfo = twin.file;
    return finish(merged);
  });
}

function collect(files, origin) {
  const artifacts = [];
  const standard = [];
  for (const f of files) {
    const r = readJsonArtifacts(f, origin);
    artifacts.push(...r.artifacts);
    standard.push(...r.standard);
  }
  return merge(artifacts, standard);
}

function foundryOut(dir) {
  const toml = fs.readFileSync(path.join(dir, 'foundry.toml'), 'utf8');
  const profile = toml.split(/^\[/m).find((s) => s.startsWith('profile.default]')) || '';
  return profile.match(/^\s*out\s*=\s*["']([^"']+)["']/m)?.[1] || 'out';
}

function detect(projectDir) {
  if (fs.statSync(projectDir).isFile()) return 'solc-standard-json';
  if (fs.existsSync(path.join(projectDir, 'foundry.toml'))) return 'foundry';
  if (HARDHAT_CONFIGS.some((f) => fs.existsSync(path.join(projectDir, f)))) return 'hardhat';
  return 'precompiled';
}

const tail = (r) => (r.stderr || r.stdout).trim().split('\n').slice(-12).join('\n');

async function buildFoundry(dir) {
  const r = await run('forge', ['build', '--root', dir, '--extra-output', 'storageLayout']);
  if (r.code !== 0) throw new Error('forge build failed:\n' + tail(r));
}

async function buildHardhat(dir) {
  // Only the project's own Hardhat. Nothing is installed: npx could fetch a package, so it is not used.
  const bin = path.join(dir, 'node_modules', '.bin', process.platform === 'win32' ? 'hardhat.cmd' : 'hardhat');
  if (!fs.existsSync(bin)) {
    throw new Error(`Hardhat is not installed in ${dir}/node_modules. Install the project's dependencies, or pass build: false to read existing artifacts.`);
  }
  const r = await run(bin, ['compile'], { cwd: dir, env: { ...process.env, HARDHAT_DISABLE_TELEMETRY_PROMPT: 'true' } });
  if (r.code !== 0) throw new Error('hardhat compile failed:\n' + tail(r));
}

/**
 * Hardhat's artifacts folder. A config that sets `paths.artifacts` is code we do not evaluate, so the caller passes
 * the folder as `artifactsDir`; without it we refuse rather than read a default `artifacts/` that may be stale.
 */
function hardhatArtifactsDir(dir, artifactsDir) {
  if (artifactsDir) return path.resolve(dir, artifactsDir);
  const config = HARDHAT_CONFIGS.map((f) => path.join(dir, f)).find((f) => fs.existsSync(f));
  const text = config ? fs.readFileSync(config, 'utf8') : '';
  if (/\bartifacts\s*:/.test(text)) {
    throw new Error(`${path.basename(config)} sets a custom paths.artifacts; pass artifactsDir (relative to the project) so the right folder is read.`);
  }
  return path.join(dir, 'artifacts');
}

/**
 * Load every contract artifact of a project. `projectDir` may be a Foundry or Hardhat project,
 * a folder of precompiled artifacts, or a single solc standard JSON output / build-info file.
 * For Hardhat with a custom paths.artifacts, pass `artifactsDir`.
 */
async function loadArtifacts(projectDir, { build = true, artifactsDir = null } = {}) {
  const dir = path.resolve(projectDir);
  const kind = detect(dir);
  let artifacts;
  if (kind === 'solc-standard-json') {
    artifacts = collect([dir], kind);
  } else if (kind === 'foundry') {
    if (build) await buildFoundry(dir);
    const out = path.join(dir, foundryOut(dir));
    artifacts = collect(walkJson(out), kind);
  } else if (kind === 'hardhat') {
    const root = hardhatArtifactsDir(dir, artifactsDir);
    if (build) await buildHardhat(dir);
    const buildInfo = path.join(root, 'build-info');
    const own = walkJson(root, (p) => p === buildInfo);
    artifacts = collect([...own, ...walkJson(buildInfo)], kind);
  } else {
    artifacts = collect(walkJson(dir, (p, e) => e.isDirectory() && e.name === 'node_modules'), kind);
  }
  if (!artifacts.length) throw new Error(`No contract artifacts found in ${dir} (${kind}).`);
  return { kind, dir, artifacts };
}

/** The one artifact for a contract name (optionally `path/To.sol:Name`). Throws when absent or ambiguous. */
function findArtifact(artifacts, ref) {
  const [p, n] = ref.includes(':') ? ref.split(':') : [null, ref];
  const hits = artifacts.filter((a) => a.name === n && (!p || a.sourcePath === p));
  if (hits.length !== 1) throw new Error(`Expected one artifact for ${ref}, found ${hits.length}.`);
  return hits[0];
}

module.exports = { loadArtifacts, findArtifact, cborTail, metadataHashOf, fromStandardJson };
