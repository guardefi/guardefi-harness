#!/usr/bin/env node
// Held-out evaluation of frozen engine GuardeFi-PRA-2.4.0-rc1: assembly UUPS upgrade authority,
// transparent-proxy deployment bindings (local anvil) and a Hardhat-layout project.
// Runs verifyUpgrade on every case twice and checks the verdicts reproduce.
//   node gauntlet/heldout-v2.4/run-heldout.js
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const { spawn, execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const { performance } = require('node:perf_hooks');
const { verifyFreeze } = require('../freeze-engine');
const { verifyUpgrade } = require('../../core/engine');

const DIR = __dirname;
const read = (f) => fs.readFileSync(path.join(DIR, f), 'utf8');
const sh = (cmd, args, opts = {}) => execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...opts }).trim();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function checkCaseFreeze() {
  for (const line of read('FROZEN').trim().split('\n')) {
    const [digest, file] = line.trim().split(/\s+/);
    if (createHash('sha256').update(fs.readFileSync(path.join(DIR, file))).digest('hex') !== digest) throw new Error(`Held-out input ${file} changed after freeze.`);
  }
}

// Hardhat project has no foundry.toml; compile it with forge using the same settings as hardhat.config.js.
const HARDHAT_ENV = { FOUNDRY_SRC: 'contracts', FOUNDRY_OUT: 'out', FOUNDRY_SOLC: '0.8.28', FOUNDRY_BYTECODE_HASH: 'none',
  FOUNDRY_CBOR_METADATA: 'false', FOUNDRY_AST: 'true', FOUNDRY_LIBS: '[]' };

function build(project) {
  const root = path.join(DIR, project);
  const env = project === 'hardhat' ? { ...process.env, ...HARDHAT_ENV } : process.env;
  sh('forge', ['build', '--root', root, '--extra-output', 'storageLayout'], { env });
}

const artifact = (project, file, name) => JSON.parse(fs.readFileSync(path.join(DIR, project, 'out', file, `${name}.json`), 'utf8'));

// ---------------------------------------------------------------- local chain
async function freePort() {
  return new Promise((resolve) => { const s = net.createServer().listen(0, () => { const p = s.address().port; s.close(() => resolve(p)); }); });
}

async function startAnvil() {
  const port = await freePort();
  const rpcUrl = `http://127.0.0.1:${port}`;
  const proc = spawn('anvil', ['--port', String(port), '--chain-id', '31337', '--silent'], { stdio: 'ignore' });
  for (let i = 0; i < 100; i++) {
    try { sh('cast', ['block-number', '--rpc-url', rpcUrl]); break; } catch { await sleep(100); }
  }
  const from = JSON.parse(sh('cast', ['rpc', 'eth_accounts', '--rpc-url', rpcUrl]))[0];
  return { proc, rpcUrl, from, chainId: 31337 };
}

// Deploys with anvil's unlocked default account; no key material is used.
function deploy(chain, art, sig, ...args) {
  const out = sh('cast', ['send', '--rpc-url', chain.rpcUrl, '--unlocked', '--from', chain.from, '--json',
    '--create', art.bytecode.object, ...(sig ? [sig, ...args] : [])]);
  const receipt = JSON.parse(out);
  if (receipt.status !== '0x1' && receipt.status !== 1) throw new Error(`deploy failed: ${out.slice(0, 200)}`);
  return receipt.contractAddress;
}

function deployTransparent(chain, c) {
  const a = (n) => artifact('.', 'Transparent.sol', n);
  const baseline = deploy(chain, a(c.deployment.baselineDeployed));
  const proxyAdmin = deploy(chain, a('HeldoutProxyAdmin'), 'constructor(address)', chain.from);
  const init = sh('cast', ['calldata', 'initialize(address)', chain.from]);
  const adminInSlot = c.deployment.admin === 'eoa' ? chain.from : proxyAdmin;
  const proxy = deploy(chain, a('HeldoutTransparentProxy'), 'constructor(address,address,bytes)', baseline, adminInSlot, init);
  const candidate = deploy(chain, a(c.candidate));
  const block = Number(sh('cast', ['block-number', '--rpc-url', chain.rpcUrl]));
  return { rpcUrl: chain.rpcUrl, chainId: chain.chainId, block, proxy, proxyAdmin, baselineImplementation: baseline, candidateImplementation: candidate };
}

// ---------------------------------------------------------------- scoring
function score(expect, report) {
  const verdict = report.verdict;
  const findings = (report.findings || []).length;
  if (expect === 'SHIP') return verdict === 'SHIP' ? 'correct-ship' : 'false-rejection';
  if (verdict === 'SHIP') return 'false-ship';
  if (expect === 'NO_SHIP') return verdict === 'NO_SHIP' && findings ? 'correct-no-ship' : 'missed';
  if (expect === 'REFUSE') return verdict === 'NO_SHIP' && findings ? 'detected' : 'refused-undetected';
  return 'correct-refusal'; // NOT_SHIP
}

async function runCase(c, chain) {
  const t0 = performance.now();
  const dir = path.join(DIR, c.project);
  let report;
  let deployment = null;
  try {
    const baseArtifact = artifact(c.project, c.file, c.baseline);
    const candArtifact = artifact(c.project, c.file, c.candidate);
    if (c.deployment) deployment = deployTransparent(chain, c);
    // TODO(lead): the deployment-binding API is being added in parallel. This runner assumes
    //   verifyUpgrade({ dir, artifact, baseArtifact, deployment: { rpcUrl, chainId, block, proxy, proxyAdmin,
    //                   baselineImplementation, candidateImplementation } }).
    // Adjust only the call shape here if the final API differs; do not change expectations.
    // TODO(lead): Hardhat cases pass dir = heldout-v2.4/hardhat with artifacts compiled by forge into hardhat/out
    //   (see HARDHAT_ENV). If 2.4 discovers/compiles Hardhat projects itself, point it at that dir instead.
    report = await verifyUpgrade({ dir, artifact: candArtifact, baseArtifact, ...(deployment ? { deployment } : {}) });
  } catch (error) {
    report = { verdict: 'ERROR', error: error.message, findings: [], properties: [] };
  }
  const ms = Math.round(performance.now() - t0);
  // A harness or engine error is never counted as a detection.
  const result = report.verdict === 'ERROR' ? (c.expect === 'SHIP' ? 'false-rejection' : 'error') : score(c.expect, report);
  const props = (report.properties || []).filter((p) => /upgrade|authority|deploy|proxy|init/i.test(p.name))
    .map((p) => ({ name: p.name, status: p.status }));
  return { id: c.id, group: c.group, expect: c.expect, verdict: report.verdict, result, ms,
    findings: (report.findings || []).map((f) => `${f.category ?? ''}/${f.rule ?? ''}: ${String(f.detail ?? '').slice(0, 160)}`),
    authorityProperties: props, error: report.error ?? null, deployment };
}

async function main() {
  const frozen = verifyFreeze();
  checkCaseFreeze();
  const spec = JSON.parse(read('cases.json'));
  for (const project of new Set(spec.cases.map((c) => c.project))) build(project);
  const chain = spec.cases.some((c) => c.deployment) ? await startAnvil() : null;
  const runs = [];
  try {
    for (const repeat of [1, 2]) {
      for (const c of spec.cases) {
        const r = { repeat, ...(await runCase(c, chain)) };
        runs.push(r);
        console.log(`${repeat} ${c.id.padEnd(30)} expect ${c.expect.padEnd(8)} got ${String(r.verdict).padEnd(10)} ${r.result} (${r.ms} ms)`);
      }
    }
  } finally {
    chain?.proc.kill();
  }
  const first = runs.filter((r) => r.repeat === 1);
  const count = (o) => first.filter((r) => r.result === o).length;
  const metrics = {
    engineVersion: frozen.engineVersion, engineDigest: frozen.engineDigest, cases: first.length,
    falseShips: count('false-ship'), falseRejections: count('false-rejection'), correctShips: count('correct-ship'),
    correctNoShips: count('correct-no-ship'), missed: count('missed'), detected: count('detected'),
    refusedUndetected: count('refused-undetected'), correctRefusals: count('correct-refusal'), errors: count('error'),
    reproducibleAcrossTwoRuns: first.every((r) => runs.find((x) => x.repeat === 2 && x.id === r.id).verdict === r.verdict),
    totalMs: first.reduce((a, r) => a + r.ms, 0), authoring: spec.authoring,
  };
  fs.writeFileSync(path.join(DIR, 'results.json'), JSON.stringify({ metrics, runs }, null, 2) + '\n');
  console.log(JSON.stringify(metrics, null, 2));
}

main().catch((error) => { console.error(error.stack || error.message); process.exitCode = 1; });
