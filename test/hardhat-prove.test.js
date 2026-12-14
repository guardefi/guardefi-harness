// A Hardhat-layout project (contracts/, hardhat.config.js, no foundry.toml, no
// node_modules) proven through a temporary Foundry workspace.
// Requires real Forge, Halmos and solc 0.8.28 (svm).
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test, before, after } = require('node:test');
const { execFileSync } = require('node:child_process');
const { prove } = require('../core/prove');

const GATE = path.resolve(__dirname, '..', 'upgrade-gate');
const project = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-hardhat-project-'));
const SOURCE = 'contracts/Treasury.sol';
const listing = () => fs.readdirSync(project).sort();

// Hardhat 2 artifacts as Hardhat writes them: solc standard JSON with Hardhat's
// default settings and source names, an hh-sol-artifact-1 file per contract,
// a .dbg.json pointing at the build-info. Produced by solc directly, not forge.
function hardhatCompile() {
  const solc = ['.svm', 'Library/Application Support/svm'].map((d) => path.join(os.homedir(), d, '0.8.28', 'solc-0.8.28')).find(fs.existsSync);
  assert.ok(solc, 'solc 0.8.28 is installed by svm');
  const input = {
    language: 'Solidity',
    sources: { [SOURCE]: { content: fs.readFileSync(path.join(project, SOURCE), 'utf8') } },
    settings: { optimizer: { enabled: false, runs: 200 }, evmVersion: 'cancun',
      outputSelection: { '*': { '*': ['abi', 'evm.bytecode', 'evm.deployedBytecode', 'evm.methodIdentifiers', 'metadata'], '': ['ast'] } } },
  };
  const output = JSON.parse(execFileSync(solc, ['--standard-json'], { input: JSON.stringify(input), maxBuffer: 64 * 1024 * 1024 }));
  const id = 'a'.repeat(32);
  fs.rmSync(path.join(project, 'artifacts'), { recursive: true, force: true });
  fs.mkdirSync(path.join(project, 'artifacts', 'build-info'), { recursive: true });
  fs.writeFileSync(path.join(project, 'artifacts', 'build-info', `${id}.json`),
    JSON.stringify({ id, _format: 'hh-sol-build-info-1', solcVersion: '0.8.28', solcLongVersion: '0.8.28+commit.7893614a', input, output }));
  const folder = path.join(project, 'artifacts', SOURCE);
  fs.mkdirSync(folder, { recursive: true });
  for (const [name, c] of Object.entries(output.contracts[SOURCE])) {
    fs.writeFileSync(path.join(folder, `${name}.json`), JSON.stringify({ _format: 'hh-sol-artifact-1', contractName: name, sourceName: SOURCE, abi: c.abi,
      bytecode: '0x' + c.evm.bytecode.object, deployedBytecode: '0x' + c.evm.deployedBytecode.object, linkReferences: {}, deployedLinkReferences: {} }));
    fs.writeFileSync(path.join(folder, `${name}.dbg.json`), JSON.stringify({ _format: 'hh-sol-dbg-1', buildInfo: `../../build-info/${id}.json` }));
  }
}

before(() => {
  fs.writeFileSync(path.join(project, 'hardhat.config.js'), "module.exports = { solidity: '0.8.28' };\n");
  fs.mkdirSync(path.join(project, 'contracts'));
  fs.copyFileSync(path.join(GATE, 'src', 'Treasury.sol'), path.join(project, SOURCE));
  // The Halmos spec harness lives in test/ next to Hardhat's own JavaScript tests.
  fs.mkdirSync(path.join(project, 'test'));
  fs.writeFileSync(path.join(project, 'test', 'TreasurySpec.t.sol'),
    fs.readFileSync(path.join(GATE, 'test', 'TreasurySpec.t.sol'), 'utf8').replace('"../src/Treasury.sol"', '"../contracts/Treasury.sol"'));
  fs.writeFileSync(path.join(project, 'test', 'treasury.js'), "describe('Treasury', () => {});\n");
  fs.mkdirSync(path.join(project, 'spec'));
  fs.copyFileSync(path.join(GATE, 'spec', 'treasury.spec.json'), path.join(project, 'spec', 'treasury.spec.json'));
});

after(() => fs.rmSync(project, { recursive: true, force: true }));

test('a Hardhat project is proven with its Halmos spec harness and the project folder is left untouched', async () => {
  const before = listing();
  const good = await prove(project, 'TreasuryV2');
  assert.equal(good.verdict, 'SHIP', JSON.stringify(good.reasons));
  assert.equal(good.assurance, 'spec-bounded');
  assert.ok(good.properties.some((p) => p.name === 'check_mint_onlyOwner' && p.proven));
  assert.deepEqual(good.project, { kind: 'hardhat', settings: 'forge-defaults', artifacts: { TreasuryV2: 'no-hardhat-artifact' } });
  const bad = await prove(project, 'TreasuryV2NoGuard');
  assert.equal(bad.verdict, 'NO_SHIP');
  assert.ok(bad.properties.some((p) => p.name === 'check_mint_onlyOwner' && p.status === 'failed'));
  assert.deepEqual(listing(), before, 'no foundry.toml, out/ or cache/ is written into the Hardhat project');
});

test('with Hardhat artifacts, forge must rebuild the same bytes; stale artifacts are refused', async () => {
  hardhatCompile();
  const good = await prove(project, 'TreasuryV2');
  assert.equal(good.verdict, 'SHIP', JSON.stringify(good.reasons));
  assert.equal(good.project.settings, 'hardhat-build-info');
  assert.equal(good.project.artifacts.TreasuryV2, 'matches-hardhat-artifact');
  const hardhat = JSON.parse(fs.readFileSync(path.join(project, 'artifacts', SOURCE, 'TreasuryV2.json'), 'utf8'));
  const { keccak256 } = require('../core/keccak');
  assert.equal(good.codehash.toLowerCase(), keccak256(hardhat.deployedBytecode).toLowerCase(), 'the proven code hash is the code hash of Hardhat\'s build');

  // The source changed after Hardhat compiled: the artifacts describe other code.
  fs.appendFileSync(path.join(project, SOURCE), '\n// edited after the Hardhat build\n');
  await assert.rejects(prove(project, 'TreasuryV2'), /refusing Hardhat proof: forge's build of TreasuryV2 differs from Hardhat's artifact/);
  hardhatCompile();
  assert.equal((await prove(project, 'TreasuryV2')).project.artifacts.TreasuryV2, 'matches-hardhat-artifact');

  // A build-info that is gone leaves the settings unknown: refused, not guessed.
  fs.rmSync(path.join(project, 'artifacts', 'build-info'), { recursive: true });
  await assert.rejects(prove(project, 'TreasuryV2'), /build-info is missing/);
});
