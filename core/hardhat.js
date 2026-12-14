// Prove a Hardhat project with the Foundry toolchain without touching it.
// The project's contracts/, test/, spec/ (and lib/, remappings.txt) are copied
// into a temporary Foundry workspace at the same relative paths, so forge sees
// the source names Hardhat compiles (contracts/X.sol). When Hardhat 2 artifacts
// exist, the compiler settings come from the candidate's build-info, and every
// contract compared must have the same runtime code in both builds, or the
// proof is refused: GuardeFi never proves code other than what Hardhat built.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const CONFIGS = ['hardhat.config.js', 'hardhat.config.ts', 'hardhat.config.cjs', 'hardhat.config.mjs'];
// ponytail: Hardhat's default paths only (sources: contracts, artifacts: artifacts); custom paths in the config are not read.
const SOURCES = 'contracts';

const isHardhat = (dir) => !fs.existsSync(path.join(dir, 'foundry.toml')) && CONFIGS.some((f) => fs.existsSync(path.join(dir, f)));
const toml = (v) => JSON.stringify(v);

/** Hardhat 2 artifact (hh-sol-artifact-1) and its build-info for a contract name, or null when not built. */
function hardhatArtifact(dir, name) {
  const root = path.join(dir, 'artifacts', SOURCES);
  const hits = [];
  const walk = (d) => {
    if (!fs.existsSync(d)) return;
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.name === `${name}.json`) hits.push(p);
    }
  };
  walk(root);
  if (!hits.length) return null;
  if (hits.length > 1) throw new Error(`refusing Hardhat proof: ${hits.length} Hardhat artifacts are named ${name}`);
  const artifact = JSON.parse(fs.readFileSync(hits[0], 'utf8'));
  if (artifact._format !== 'hh-sol-artifact-1' || typeof artifact.deployedBytecode !== 'string') {
    throw new Error(`refusing Hardhat proof: ${path.relative(dir, hits[0])} is not a Hardhat 2 artifact`);
  }
  const dbg = hits[0].replace(/\.json$/, '.dbg.json');
  const buildInfo = fs.existsSync(dbg) ? path.resolve(path.dirname(dbg), JSON.parse(fs.readFileSync(dbg, 'utf8')).buildInfo) : null;
  return { file: hits[0], artifact, buildInfo: buildInfo && fs.existsSync(buildInfo) ? buildInfo : null };
}

/** foundry.toml lines reproducing a Hardhat build-info's compiler settings. Unmapped settings refuse. */
function settingsOf(buildInfoFile) {
  const info = JSON.parse(fs.readFileSync(buildInfoFile, 'utf8'));
  const s = info.input?.settings || {};
  if (!info.solcVersion) throw new Error('refusing Hardhat proof: the build-info does not name its solc version');
  if (s.optimizer?.details || Object.keys(s.libraries || {}).length || s.modelChecker) {
    throw new Error('refusing Hardhat proof: the build-info uses compiler settings GuardeFi cannot reproduce with forge (optimizer details, libraries or model checker)');
  }
  return [
    `solc = ${toml(info.solcVersion)}`,
    `optimizer = ${Boolean(s.optimizer?.enabled)}`,
    `optimizer_runs = ${Number(s.optimizer?.runs ?? 200)}`,
    ...(s.evmVersion ? [`evm_version = ${toml(s.evmVersion)}`] : []),
    `via_ir = ${s.viaIR === true}`,
    `bytecode_hash = ${toml(s.metadata?.bytecodeHash ?? 'ipfs')}`,
    `cbor_metadata = ${s.metadata?.appendCBOR !== false}`,
    `remappings = ${toml(s.remappings || [])}`,
  ];
}

/**
 * A temporary Foundry workspace for a Hardhat project. `names` are the contracts
 * that will be proven: the first with a Hardhat artifact supplies the settings.
 * Returns { root, project, crossCheck(names), cleanup() }.
 */
function hardhatWorkspace(dir, names = []) {
  if (!fs.existsSync(path.join(dir, SOURCES))) throw new Error(`Hardhat project has no ${SOURCES}/ folder`);
  const built = Object.fromEntries(names.filter(Boolean).map((n) => [n, hardhatArtifact(dir, n)]));
  const reference = Object.values(built).find((b) => b?.buildInfo);
  if (Object.values(built).some(Boolean) && !reference) throw new Error('refusing Hardhat proof: Hardhat artifacts exist but their build-info is missing; recompile with Hardhat');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-hardhat-'));
  try {
    for (const part of [SOURCES, 'test', 'spec']) {
      if (fs.existsSync(path.join(dir, part))) fs.cpSync(path.join(dir, part), path.join(root, part), { recursive: true, dereference: true });
    }
    if (fs.existsSync(path.join(dir, 'remappings.txt'))) fs.copyFileSync(path.join(dir, 'remappings.txt'), path.join(root, 'remappings.txt'));
    const libs = [];
    for (const lib of ['lib', 'node_modules']) {
      if (fs.existsSync(path.join(dir, lib))) { fs.symlinkSync(path.join(dir, lib), path.join(root, lib)); libs.push(lib); }
    }
    fs.writeFileSync(path.join(root, 'foundry.toml'), [
      '[profile.default]', `src = ${toml(SOURCES)}`, 'test = "test"', 'out = "out"', `libs = ${toml(libs)}`, 'ast = true',
      ...(reference ? settingsOf(reference.buildInfo) : []), '',
    ].join('\n'));
  } catch (error) {
    fs.rmSync(root, { recursive: true, force: true });
    throw error;
  }
  return {
    root,
    project: { kind: 'hardhat', settings: reference ? 'hardhat-build-info' : 'forge-defaults', artifacts: {} },
    /** Compare forge's runtime code with Hardhat's for each name; throws on any difference. */
    crossCheck(forgeArtifacts) {
      const out = {};
      for (const [name, forge] of Object.entries(forgeArtifacts)) {
        const hh = built[name];
        if (!hh) { out[name] = 'no-hardhat-artifact'; continue; }
        const a = String(forge.deployedBytecode?.object || '').toLowerCase().replace(/^0x/, '');
        const b = hh.artifact.deployedBytecode.toLowerCase().replace(/^0x/, '');
        if (!a || a !== b) {
          throw new Error(`refusing Hardhat proof: forge's build of ${name} differs from Hardhat's artifact ${path.relative(dir, hh.file)}; ` +
            'the proof would not be about the code Hardhat built (stale artifacts or a compiler setting forge does not reproduce)');
        }
        out[name] = 'matches-hardhat-artifact';
      }
      return out;
    },
    cleanup() { fs.rmSync(root, { recursive: true, force: true }); },
  };
}

module.exports = { isHardhat, hardhatWorkspace };
