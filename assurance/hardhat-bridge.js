'use strict';

/**
 * First-class Hardhat 2 & Hardhat 3 project adapter (`assurance/hardhat-bridge.js`).
 *
 * Extends GuardeFi's frozen `core/hardhat.js` without modifying any frozen file:
 *   - Supports both Hardhat 2 (`hh-sol-artifact-1` + `.dbg.json` -> `build-info/*.json`)
 *     and Hardhat 3 (`hh3-artifact-1` + split `build-info/*.json` / `*.output.json`).
 *   - Statically reads `hardhat.config.{js,ts,cjs,mjs}` (never executes untrusted user config)
 *     for custom `paths.sources`, `paths.artifacts`, `paths.tests`, Solidity compiler version,
 *     optimizer, `viaIR`, `evmVersion`, and `storageLayout` outputSelection hints.
 *   - Auto-discovers Solidity npm packages inside `node_modules/` (`@openzeppelin/*`,
 *     `@chainlink/*`, `@uniswap/*`, `solmate`, `solady`, etc.) and generates exact
 *     Forge remappings so Hardhat imports compile seamlessly in the isolated workspace.
 *   - Enforces strict runtime bytecode cross-checking against compiled Hardhat artifacts:
 *     GuardeFi refuses to prove or inspect bytecode that differs from what Hardhat built.
 *   - Leaves the Hardhat project directory completely untouched (zero `foundry.toml` / `out/` writes).
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const HARDHAT_CONFIGS = Object.freeze([
  'hardhat.config.js',
  'hardhat.config.ts',
  'hardhat.config.cjs',
  'hardhat.config.mjs',
]);

const toml = (v) => JSON.stringify(v);

function stripComments(text) {
  return String(text || '').replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, '');
}

function findHardhatConfig(dir) {
  const root = path.resolve(dir);
  for (const file of HARDHAT_CONFIGS) {
    const full = path.join(root, file);
    if (fs.existsSync(full) && fs.statSync(full).isFile()) return full;
  }
  return null;
}

function isHardhatProject(dir) {
  const root = path.resolve(dir);
  if (fs.existsSync(path.join(root, 'foundry.toml'))) return false;
  return Boolean(findHardhatConfig(root));
}

function normalizeRelPath(raw, fallback) {
  if (!raw || typeof raw !== 'string') return fallback;
  const cleaned = raw.trim().replace(/^\.\//, '').replace(/\/+$/, '');
  if (!cleaned || path.isAbsolute(cleaned) || cleaned.split('/').includes('..')) return fallback;
  return cleaned;
}

/**
 * Statically inspect `hardhat.config.*` without executing arbitrary JS/TS.
 * Extracts paths, Solidity compiler versions/settings, and artifact readiness.
 */
function inspectHardhatConfig(dir) {
  const root = path.resolve(dir);
  const configFile = findHardhatConfig(root);
  const hasFoundryToml = fs.existsSync(path.join(root, 'foundry.toml'));
  const raw = configFile ? fs.readFileSync(configFile, 'utf8') : '';
  const clean = stripComments(raw);

  // Extract `paths: { sources, artifacts, tests }` block if present
  const pathsBlockMatch = /\bpaths\s*:\s*\{([\s\S]*?)\}/.exec(clean);
  const pathsBlock = pathsBlockMatch ? pathsBlockMatch[1] : '';
  const extractPath = (key, fallback) => {
    const m = new RegExp(`\\b${key}\\s*:\\s*['"\`]([^'"\`]+)['"\`]`).exec(pathsBlock);
    return normalizeRelPath(m ? m[1] : null, fallback);
  };

  const sourcesDir = extractPath('sources', 'contracts');
  const artifactsDir = extractPath('artifacts', 'artifacts');
  const testsDir = extractPath('tests', 'test');

  // Extract compiler version(s)
  const versions = new Set();
  const shortSol = /\bsolidity\s*:\s*['"](\d+\.\d+\.\d+)['"]/.exec(clean);
  if (shortSol) versions.add(shortSol[1]);
  for (const m of clean.matchAll(/\bversion\s*:\s*['"](\d+\.\d+\.\d+)['"]/g)) {
    versions.add(m[1]);
  }

  const optBlockMatch = /\boptimizer\s*:\s*\{([\s\S]*?)\}/.exec(clean);
  const optBlock = optBlockMatch ? optBlockMatch[1] : '';
  const optimizerEnabled = /\benabled\s*:\s*true\b/.test(optBlock);
  const runsMatch = /\bruns\s*:\s*(\d+)\b/.exec(optBlock);
  const optimizerRuns = runsMatch ? Number(runsMatch[1]) : 200;
  const viaIR = /\bviaIR\s*:\s*true\b/.test(clean);
  const evmMatch = /\bevmVersion\s*:\s*['"]([a-zA-Z0-9_]+)['"]/.exec(clean);
  const evmVersion = evmMatch ? evmMatch[1] : null;
  const hasStorageLayoutOutput = /['"]storageLayout['"]/.test(clean);

  const hhBin = path.join(root, 'node_modules', '.bin', process.platform === 'win32' ? 'hardhat.cmd' : 'hardhat');
  const hardhatInstalled = fs.existsSync(hhBin);

  const artifactsRoot = path.join(root, artifactsDir);
  const buildInfoDir = path.join(artifactsRoot, 'build-info');
  let artifactFormat = null;
  let buildInfoCount = 0;
  let compiledContractCount = 0;

  if (fs.existsSync(buildInfoDir)) {
    for (const f of fs.readdirSync(buildInfoDir)) {
      if (f.endsWith('.json') && !f.endsWith('.output.json')) buildInfoCount++;
    }
  }
  const sourcesArtifactsRoot = path.join(artifactsRoot, sourcesDir);
  if (fs.existsSync(sourcesArtifactsRoot)) {
    const walkCount = (d) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        if (e.isDirectory()) walkCount(p);
        else if (e.isFile() && e.name.endsWith('.json') && !e.name.endsWith('.dbg.json')) {
          compiledContractCount++;
          if (!artifactFormat) {
            try {
              const parsed = JSON.parse(fs.readFileSync(p, 'utf8'));
              if (parsed._format === 'hh-sol-artifact-1' || parsed._format === 'hh3-artifact-1') {
                artifactFormat = parsed._format;
              }
            } catch { /* ignore */ }
          }
        }
      }
    };
    walkCount(sourcesArtifactsRoot);
  }

  const nodeModulesRemappings = discoverNodeModulesRemappings(root);

  return {
    schema: 'guardefi.hardhat-config.v1',
    root,
    isHardhat: Boolean(configFile),
    hybridFoundryHardhat: Boolean(configFile && hasFoundryToml),
    configFile: configFile ? path.relative(root, configFile) : null,
    paths: {
      sources: sourcesDir,
      artifacts: artifactsDir,
      tests: testsDir,
    },
    sourcesExist: fs.existsSync(path.join(root, sourcesDir)),
    solidity: {
      versions: [...versions],
      optimizer: { enabled: optimizerEnabled, runs: optimizerRuns },
      viaIR,
      evmVersion,
      hasStorageLayoutOutput,
    },
    hardhatInstalled,
    artifacts: {
      present: compiledContractCount > 0,
      format: artifactFormat,
      compiledContractCount,
      buildInfoCount,
    },
    nodeModulesRemappings,
  };
}

function dirContainsSol(dir, maxDepth = 4, depth = 0) {
  if (!fs.existsSync(dir) || depth > maxDepth) return false;
  try {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (ent.name === 'node_modules' || ent.name.startsWith('.')) continue;
      const full = path.join(dir, ent.name);
      if (ent.isFile() && ent.name.endsWith('.sol')) return true;
      if (ent.isDirectory() && dirContainsSol(full, maxDepth, depth + 1)) return true;
    }
  } catch {
    return false;
  }
  return false;
}

/**
 * Auto-discover Solidity packages inside `node_modules/` so Forge resolves
 * standard Hardhat imports like `@openzeppelin/contracts/token/ERC20/ERC20.sol`
 * without requiring a hand-written `remappings.txt`.
 */
function discoverNodeModulesRemappings(dir) {
  const nm = path.join(path.resolve(dir), 'node_modules');
  if (!fs.existsSync(nm)) return [];
  const remappings = [];
  let entries = [];
  try {
    entries = fs.readdirSync(nm, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  } catch {
    return [];
  }
  for (const ent of entries) {
    if (ent.name.startsWith('.')) continue;
    const full = path.join(nm, ent.name);
    if (!ent.isDirectory() && !ent.isSymbolicLink()) continue;
    if (ent.name.startsWith('@')) {
      let scoped = [];
      try {
        scoped = fs.readdirSync(full, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
      } catch {
        continue;
      }
      for (const pkg of scoped) {
        if (pkg.name.startsWith('.')) continue;
        const pkgDir = path.join(full, pkg.name);
        if (dirContainsSol(pkgDir, 3)) {
          remappings.push(`${ent.name}/${pkg.name}/=node_modules/${ent.name}/${pkg.name}/`);
        }
      }
    } else if (dirContainsSol(full, 3)) {
      remappings.push(`${ent.name}/=node_modules/${ent.name}/`);
    }
  }
  return remappings;
}

/**
 * Locate a compiled Hardhat 2 (`hh-sol-artifact-1`) or Hardhat 3 (`hh3-artifact-1`)
 * artifact and its corresponding build-info file for a contract name.
 */
function findHardhatArtifact(dir, name, cfg = null) {
  const info = cfg || inspectHardhatConfig(dir);
  const root = path.join(info.root, info.paths.artifacts, info.paths.sources);
  const hits = [];
  const walk = (d) => {
    if (!fs.existsSync(d)) return;
    for (const e of fs.readdirSync(d, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile() && e.name === `${name}.json`) hits.push(p);
    }
  };
  walk(root);
  if (!hits.length) return null;
  if (hits.length > 1) {
    throw new Error(`refusing Hardhat proof: ${hits.length} Hardhat artifacts are named ${name}`);
  }
  const artifact = JSON.parse(fs.readFileSync(hits[0], 'utf8'));
  const format = artifact._format;
  if (!['hh-sol-artifact-1', 'hh3-artifact-1'].includes(format) || typeof artifact.deployedBytecode !== 'string') {
    throw new Error(`refusing Hardhat proof: ${path.relative(info.root, hits[0])} is not a supported Hardhat 2 or Hardhat 3 artifact`);
  }

  let buildInfo = null;
  if (format === 'hh-sol-artifact-1') {
    const dbg = hits[0].replace(/\.json$/, '.dbg.json');
    if (fs.existsSync(dbg)) {
      const candidate = path.resolve(path.dirname(dbg), JSON.parse(fs.readFileSync(dbg, 'utf8')).buildInfo);
      if (fs.existsSync(candidate)) buildInfo = candidate;
    }
  } else if (format === 'hh3-artifact-1') {
    const buildInfoDir = path.join(info.root, info.paths.artifacts, 'build-info');
    if (artifact.buildInfoId && fs.existsSync(path.join(buildInfoDir, `${artifact.buildInfoId}.json`))) {
      buildInfo = path.join(buildInfoDir, `${artifact.buildInfoId}.json`);
    } else if (fs.existsSync(buildInfoDir)) {
      const expectedSource = artifact.inputSourceName || artifact.sourceName;
      for (const f of fs.readdirSync(buildInfoDir).sort()) {
        if (!f.endsWith('.json') || f.endsWith('.output.json')) continue;
        const candidate = path.join(buildInfoDir, f);
        try {
          const bi = JSON.parse(fs.readFileSync(candidate, 'utf8'));
          if (bi._format === 'hh3-sol-build-info-1' && bi.input?.sources && Object.hasOwn(bi.input.sources, expectedSource)) {
            buildInfo = candidate;
            break;
          }
        } catch { /* skip malformed */ }
      }
    }
  }

  return { file: hits[0], format, artifact, buildInfo };
}

function readRemappingsTxt(dir) {
  const file = path.join(path.resolve(dir), 'remappings.txt');
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#'));
}

function mergeRemappings(...lists) {
  const seen = new Set();
  const merged = [];
  for (const list of lists) {
    for (const item of list || []) {
      const trimmed = String(item || '').trim();
      if (!trimmed || seen.has(trimmed)) continue;
      seen.add(trimmed);
      merged.push(trimmed);
    }
  }
  return merged;
}

function settingsLinesFromBuildInfo(buildInfoFile) {
  const info = JSON.parse(fs.readFileSync(buildInfoFile, 'utf8'));
  const s = info.input?.settings || {};
  const solcVersion = info.solcVersion || (typeof info.solcLongVersion === 'string' ? info.solcLongVersion.split('+')[0] : null);
  if (!solcVersion) throw new Error('refusing Hardhat proof: the build-info does not name its solc version');
  if (s.optimizer?.details || Object.keys(s.libraries || {}).length || s.modelChecker) {
    throw new Error('refusing Hardhat proof: the build-info uses compiler settings GuardeFi cannot reproduce with forge (optimizer details, libraries or model checker)');
  }
  return [
    `solc = ${toml(solcVersion)}`,
    `optimizer = ${Boolean(s.optimizer?.enabled)}`,
    `optimizer_runs = ${Number(s.optimizer?.runs ?? 200)}`,
    ...(s.evmVersion ? [`evm_version = ${toml(s.evmVersion)}`] : []),
    `via_ir = ${s.viaIR === true}`,
    `bytecode_hash = ${toml(s.metadata?.bytecodeHash ?? 'ipfs')}`,
    `cbor_metadata = ${s.metadata?.appendCBOR !== false}`,
    'auto_detect_remappings = false',
    `remappings = ${toml(s.remappings || [])}`,
  ];
}

function settingsLinesFromConfig(cfg, extraRemappings = []) {
  const remappings = mergeRemappings(extraRemappings);
  const lines = [];
  if (cfg.solidity.optimizer.enabled) {
    lines.push('optimizer = true');
    lines.push(`optimizer_runs = ${Number(cfg.solidity.optimizer.runs ?? 200)}`);
  }
  if (cfg.solidity.viaIR) lines.push('via_ir = true');
  if (cfg.solidity.evmVersion) lines.push(`evm_version = ${toml(cfg.solidity.evmVersion)}`);
  if (remappings.length) lines.push(`remappings = ${toml(remappings)}`);
  return lines;
}

/**
 * Create a disposable isolated Foundry workspace mirroring a Hardhat 2 or Hardhat 3 project.
 * Supports custom `paths.sources`, `paths.artifacts`, `node_modules` remappings, and
 * strict runtime bytecode cross-checking via `crossCheck(forgeArtifacts)`.
 */
function createHardhatWorkspace(dir, names = []) {
  const cfg = inspectHardhatConfig(dir);
  const rootDir = cfg.root;
  const srcRel = cfg.paths.sources;
  const testRel = cfg.paths.tests;
  if (!fs.existsSync(path.join(rootDir, srcRel))) {
    throw new Error(`Hardhat project has no ${srcRel}/ folder`);
  }

  const built = Object.fromEntries(names.filter(Boolean).map((n) => [n, findHardhatArtifact(rootDir, n, cfg)]));
  const reference = Object.values(built).find((b) => b?.buildInfo);
  if (Object.values(built).some(Boolean) && !reference) {
    throw new Error('refusing Hardhat proof: Hardhat artifacts exist but their build-info is missing; recompile with Hardhat');
  }

  const extraRemappings = mergeRemappings(readRemappingsTxt(rootDir), cfg.nodeModulesRemappings);
  // Hardhat 3 compiles `contracts/X.sol` as `project/contracts/X.sol`, which changes solc's
  // CBOR metadata hash. Mirror the exact source prefix when Hardhat 3 artifacts exist so
  // Forge reproduces identical runtime bytecode byte-for-byte (including CBOR metadata).
  let hh3Prefix = '';
  if (reference?.format === 'hh3-artifact-1' &&
      typeof reference.artifact.inputSourceName === 'string' &&
      typeof reference.artifact.sourceName === 'string' &&
      reference.artifact.inputSourceName.endsWith(reference.artifact.sourceName)) {
    const candidatePrefix = reference.artifact.inputSourceName.slice(0, reference.artifact.inputSourceName.length - reference.artifact.sourceName.length);
    if (candidatePrefix && !path.isAbsolute(candidatePrefix) && !candidatePrefix.split('/').includes('..')) {
      hh3Prefix = candidatePrefix.replace(/\/+$/, '');
    }
  }
  const effectiveSrcRel = hh3Prefix ? path.posix.join(hh3Prefix, srcRel) : srcRel;
  const effectiveTestRel = hh3Prefix ? path.posix.join(hh3Prefix, testRel) : testRel;
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-hardhat-'));
  try {
    const srcDest = path.join(tmpRoot, effectiveSrcRel);
    fs.mkdirSync(path.dirname(srcDest), { recursive: true });
    fs.cpSync(path.join(rootDir, srcRel), srcDest, { recursive: true, dereference: true });
    if (testRel !== srcRel && fs.existsSync(path.join(rootDir, testRel))) {
      const testDest = path.join(tmpRoot, effectiveTestRel);
      fs.mkdirSync(path.dirname(testDest), { recursive: true });
      fs.cpSync(path.join(rootDir, testRel), testDest, { recursive: true, dereference: true });
    }
    for (const part of ['spec', 'policies']) {
      if (part === srcRel || part === testRel) continue;
      const srcPath = path.join(rootDir, part);
      if (fs.existsSync(srcPath)) {
        fs.cpSync(srcPath, path.join(tmpRoot, part), { recursive: true, dereference: true });
      }
    }
    if (fs.existsSync(path.join(rootDir, 'remappings.txt'))) {
      fs.copyFileSync(path.join(rootDir, 'remappings.txt'), path.join(tmpRoot, 'remappings.txt'));
    }
    const libs = [];
    for (const lib of ['lib', 'node_modules']) {
      if (fs.existsSync(path.join(rootDir, lib))) {
        fs.symlinkSync(path.join(rootDir, lib), path.join(tmpRoot, lib));
        libs.push(lib);
      }
    }
    // Mirror Solidity scopes/packages from node_modules at tmpRoot so `import "@openzeppelin/..."`
    // resolves under the EXACT source key Hardhat feeds to solc, with zero spurious `remappings`
    // polluting the CBOR metadata hash during byte-for-byte cross-checks.
    const nmDir = path.join(rootDir, 'node_modules');
    if (fs.existsSync(nmDir)) {
      const reserved = new Set(['out', 'cache', 'lib', 'node_modules', 'spec', 'policies', 'foundry.toml', 'remappings.txt', srcRel.split('/')[0], testRel.split('/')[0], hh3Prefix.split('/')[0]].filter(Boolean));
      for (const rem of cfg.nodeModulesRemappings) {
        const topEntry = rem.split('/')[0];
        if (!topEntry || reserved.has(topEntry)) continue;
        const srcTarget = path.join(nmDir, topEntry);
        const destLink = path.join(tmpRoot, topEntry);
        if (fs.existsSync(srcTarget) && !fs.existsSync(destLink)) {
          fs.symlinkSync(srcTarget, destLink);
          reserved.add(topEntry);
        }
      }
    }
    const settingsSource = reference
      ? 'hardhat-build-info'
      : (cfg.solidity.optimizer.enabled || cfg.solidity.viaIR || cfg.solidity.evmVersion || extraRemappings.length ? 'hardhat-config' : 'forge-defaults');

    const compilerLines = reference
      ? settingsLinesFromBuildInfo(reference.buildInfo)
      : settingsLinesFromConfig(cfg, extraRemappings);

    fs.writeFileSync(path.join(tmpRoot, 'foundry.toml'), [
      '[profile.default]',
      `src = ${toml(effectiveSrcRel)}`,
      `test = ${toml(effectiveTestRel)}`,
      'out = "out"',
      `libs = ${toml(libs)}`,
      'ast = true',
      ...compilerLines,
      '',
    ].join('\n'));

    return {
      root: tmpRoot,
      config: cfg,
      project: {
        kind: 'hardhat',
        format: reference?.format || cfg.artifacts.format || null,
        sources: srcRel,
        settings: settingsSource,
        remappingsCount: extraRemappings.length,
        artifacts: {},
      },
      /** Compare forge's runtime bytecode against Hardhat's built artifact for each contract; throws on any mismatch. */
      crossCheck(forgeArtifacts) {
        const out = {};
        for (const [name, forge] of Object.entries(forgeArtifacts)) {
          const hh = built[name];
          if (!hh) {
            out[name] = 'no-hardhat-artifact';
            continue;
          }
          const a = String(forge?.deployedBytecode?.object ?? forge?.deployedBytecode ?? '').toLowerCase().replace(/^0x/, '');
          const b = String(hh.artifact.deployedBytecode || '').toLowerCase().replace(/^0x/, '');
          if (!a || a !== b) {
            throw new Error(
              `refusing Hardhat proof: forge's build of ${name} differs from Hardhat's artifact ${path.relative(rootDir, hh.file)}; ` +
              'the proof would not be about the code Hardhat built (stale artifacts or a compiler setting forge does not reproduce)',
            );
          }
          out[name] = 'matches-hardhat-artifact';
        }
        this.project.artifacts = out;
        return out;
      },
      cleanup() {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
      },
    };
  } catch (error) {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
    throw error;
  }
}

/**
 * Render a standalone zero-dependency Hardhat task module (`tasks/guardefi.js`)
 * that projects can require from `hardhat.config.js` / `hardhat.config.ts`.
 */
function renderHardhatTasksModule() {
  return `'use strict';

/**
 * GuardeFi Hardhat Tasks — load tasks/guardefi.js from hardhat.config.js / hardhat.config.ts.
 *
 * Adds:
 *   npx hardhat guardefi:check   [--candidate Name] [--baseline Name] [--isl file.isl] [--fast] [--no-compile]
 *   npx hardhat guardefi:storage --contract Name [--other Name] [--no-compile]
 *   npx hardhat guardefi:triage  --baseline Name --candidate Name
 *   npx hardhat guardefi:doctor
 */

const { spawnSync } = require('node:child_process');

function invokeGuardefi(args, cwd) {
  const bin = process.env.GUARDEFI_BIN || 'guardefi';
  const res = spawnSync(bin, args, { cwd, stdio: 'inherit', env: process.env });
  if (res.error && res.error.code === 'ENOENT') {
    const npx = spawnSync(process.platform === 'win32' ? 'npx.cmd' : 'npx', ['--yes', '@guardefi/cli', ...args], {
      cwd,
      stdio: 'inherit',
      env: process.env,
    });
    if (npx.status !== 0) process.exitCode = npx.status ?? 1;
    return npx.status ?? 0;
  }
  if (res.status !== 0) process.exitCode = res.status ?? 1;
  return res.status ?? 0;
}

function registerGuardefiTasks(task) {
  task('guardefi:check', 'Prove upgrade compatibility and ISL invariants with GuardeFi')
    .addOptionalParam('candidate', 'Candidate contract name')
    .addOptionalParam('baseline', 'Baseline contract name')
    .addOptionalParam('isl', 'Path to ISL policy file')
    .addFlag('fast', 'Fast static + storage diff only (skips Halmos symbolic proof)')
    .addFlag('noCompile', 'Skip running hardhat compile before verification')
    .addFlag('json', 'Emit machine-readable JSON output')
    .setAction(async (args, hre) => {
      if (!args.noCompile) await hre.run('compile');
      const cliArgs = ['check', hre.config.paths.root];
      if (args.candidate) cliArgs.push(args.candidate);
      if (args.baseline) cliArgs.push(args.baseline);
      if (args.isl) cliArgs.push('--isl', args.isl);
      if (args.fast) cliArgs.push('--fast');
      if (args.json) cliArgs.push('--json');
      return invokeGuardefi(cliArgs, hre.config.paths.root);
    });

  task('guardefi:storage', 'Inspect or diff 32-byte storage layouts with GuardeFi')
    .addParam('contract', 'Contract (or baseline contract) name')
    .addOptionalParam('other', 'Candidate contract name to compare against')
    .addFlag('noCompile', 'Skip running hardhat compile before inspection')
    .addFlag('json', 'Emit machine-readable JSON output')
    .setAction(async (args, hre) => {
      if (!args.noCompile) await hre.run('compile');
      const cliArgs = ['storage', hre.config.paths.root, args.contract];
      if (args.other) cliArgs.push(args.other);
      if (args.json) cliArgs.push('--json');
      return invokeGuardefi(cliArgs, hre.config.paths.root);
    });

  task('guardefi:triage', 'Rank changed Solidity functions by security risk with Hunter2')
    .addParam('baseline', 'Baseline contract name')
    .addParam('candidate', 'Candidate contract name')
    .addFlag('json', 'Emit machine-readable JSON output')
    .setAction(async (args, hre) => {
      const cliArgs = ['triage', '--project', hre.config.paths.root, '--baseline', args.baseline, '--candidate', args.candidate];
      if (args.json) cliArgs.push('--json');
      return invokeGuardefi(cliArgs, hre.config.paths.root);
    });

  task('guardefi:doctor', 'Check GuardeFi & Hardhat environment readiness')
    .addFlag('json', 'Emit machine-readable JSON output')
    .setAction(async (args, hre) => {
      const cliArgs = ['doctor', hre.config.paths.root];
      if (args.json) cliArgs.push('--json');
      return invokeGuardefi(cliArgs, hre.config.paths.root);
    });
}

if (typeof globalThis.task === 'function') {
  registerGuardefiTasks(globalThis.task);
} else {
  try {
    const { task } = require('hardhat/config');
    if (typeof task === 'function') registerGuardefiTasks(task);
  } catch {
    // Loaded outside Hardhat runtime (e.g. unit test); export registerGuardefiTasks for explicit registration.
  }
}

module.exports = { registerGuardefiTasks, invokeGuardefi };
`;
}

module.exports = {
  HARDHAT_CONFIGS,
  findHardhatConfig,
  isHardhatProject,
  inspectHardhatConfig,
  discoverNodeModulesRemappings,
  findHardhatArtifact,
  createHardhatWorkspace,
  renderHardhatTasksModule,
};
