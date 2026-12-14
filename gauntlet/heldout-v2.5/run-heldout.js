#!/usr/bin/env node
// Held-out evaluation of frozen engine 2.5: transparent-proxy deployment checks on a local anvil chain.
// Runs verifyUpgrade on every case twice and checks the verdicts reproduce.
//   node gauntlet/heldout-v2.5/run-heldout.js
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

const ADMIN_SLOT = '0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103';
const BEACON_SLOT = '0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50';
const NO_CODE_ADDRESS = '0x000000000000000000000000000000000000dEaD';

function checkCaseFreeze() {
  for (const line of read('FROZEN').trim().split('\n')) {
    const [digest, file] = line.trim().split(/\s+/);
    if (createHash('sha256').update(fs.readFileSync(path.join(DIR, file))).digest('hex') !== digest) throw new Error(`Held-out input ${file} changed after freeze.`);
  }
}

const artifact = (file, name) => JSON.parse(fs.readFileSync(path.join(DIR, 'out', file, `${name}.json`), 'utf8'));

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

const pad = (addr) => '0x' + addr.toLowerCase().replace(/^0x/, '').padStart(64, '0');
const setStorage = (chain, addr, slot, value) => sh('cast', ['rpc', 'anvil_setStorageAt', addr, slot, value, '--rpc-url', chain.rpcUrl]);
const mine = (chain) => sh('cast', ['rpc', 'anvil_mine', '--rpc-url', chain.rpcUrl]);
const blockNumber = (chain) => Number(sh('cast', ['block-number', '--rpc-url', chain.rpcUrl]));

// Deployment options in cases.json (all optional):
//   admin: proxyAdmin (default) | eoa | other | nocode      what the ERC-1967 admin slot holds
//   impl: baseline (default) | lookalike                    what the implementation slot holds
//   bound: real (default) | lookalike                        which address is bound as baselineImplementation
//   beacon: true                                             write a nonzero ERC-1967 beacon slot
//   candidateDeployed / candidateArgs / candidateCtor         on-chain candidate code (default: the artifact contract)
//   pin: set (default) | none                                 pin a block or leave it out
//   after: admin-eoa | admin-fixed                            mutate the admin slot after the pinned block
function deployTransparent(chain, c) {
  const o = c.deployment;
  const v = (n) => artifact('Vault.sol', n);
  const t = (n) => artifact('Transparent.sol', n);
  const baseline = deploy(chain, v(c.baseline));
  const lookalike = o.impl === 'lookalike' || o.bound === 'lookalike' ? deploy(chain, v('H5VaultV1Lookalike')) : null;
  const proxyAdmin = o.admin === 'nocode' ? NO_CODE_ADDRESS : deploy(chain, t('H5ProxyAdmin'), 'constructor(address)', chain.from);
  const otherAdmin = o.admin === 'other' ? deploy(chain, t('H5ProxyAdmin'), 'constructor(address)', chain.from) : null;
  const adminInSlot = { eoa: chain.from, other: otherAdmin }[o.admin] ?? proxyAdmin;
  const logic = o.impl === 'lookalike' ? lookalike : baseline;
  const init = sh('cast', ['calldata', 'initialize(address)', chain.from]);
  const proxy = deploy(chain, t('H5TransparentProxy'), 'constructor(address,address,bytes)', logic, adminInSlot, init);
  if (o.beacon) setStorage(chain, proxy, BEACON_SLOT, pad(chain.from));
  const candArt = artifact(c.file, o.candidateDeployed ?? c.candidate);
  const candidate = o.candidateCtor ? deploy(chain, candArt, o.candidateCtor, ...o.candidateArgs) : deploy(chain, candArt);
  mine(chain);
  const block = blockNumber(chain);
  // Post-pin mutations are real transactions (anvil_setStorageAt would also rewrite history at the pinned block).
  const send = (to, sig, ...args) => sh('cast', ['send', '--rpc-url', chain.rpcUrl, '--unlocked', '--from', chain.from, to, sig, ...args]);
  if (o.after === 'admin-eoa') send(proxyAdmin, 'changeProxyAdmin(address,address)', proxy, chain.from);
  if (o.after === 'admin-fixed') send(proxy, 'changeAdmin(address)', proxyAdmin);
  if (o.after) mine(chain);
  return { rpcUrl: chain.rpcUrl, chainId: String(chain.chainId), ...(o.pin === 'none' ? {} : { block: String(block) }),
    proxy, proxyAdmin, baselineImplementation: o.bound === 'lookalike' ? lookalike : baseline, candidateImplementation: candidate };
}

// ---------------------------------------------------------------- scoring
const deploymentFindings = (report) => (report.findings || []).filter((f) => f.rule === 'deployment');

function checkNamed(report, check) {
  const fs_ = deploymentFindings(report);
  const exact = fs_.some((f) => f.check === check || f.details?.check === check || f.id === check);
  return { exact, loose: exact || fs_.some((f) => JSON.stringify(f).includes(check)) };
}

function score(c, report) {
  const { expect } = c;
  const verdict = report.verdict;
  const findings = (report.findings || []).length;
  if (expect === 'SHIP') return verdict === 'SHIP' ? 'correct-ship' : 'false-rejection';
  if (verdict === 'SHIP') return 'false-ship';
  if (expect === 'NO_SHIP') {
    if (verdict !== 'NO_SHIP' || !findings) return 'missed';
    return deploymentFindings(report).length ? 'correct-no-ship' : 'no-ship-wrong-rule';
  }
  if (expect === 'REFUSE') return verdict === 'NO_SHIP' && findings ? 'detected' : 'refused-undetected';
  if (c.mustNotNoShip && verdict === 'NO_SHIP') return 'false-no-ship';
  return 'correct-refusal'; // NOT_SHIP
}

async function runCase(c, chain) {
  const t0 = performance.now();
  let report;
  let deployment = null;
  try {
    const baseArtifact = artifact(c.file, c.baseline);
    const candArtifact = artifact(c.file, c.candidate);
    deployment = deployTransparent(chain, c);
    report = await verifyUpgrade({ dir: DIR, artifact: candArtifact, baseArtifact, deployment });
  } catch (error) {
    report = { verdict: 'ERROR', error: error.message, findings: [], properties: [] };
  }
  const ms = Math.round(performance.now() - t0);
  // A harness or engine error is never counted as a detection or as a correct refusal.
  const result = report.verdict === 'ERROR' ? (c.expect === 'SHIP' ? 'false-rejection' : 'error') : score(c, report);
  const named = c.expectCheck && report.verdict !== 'ERROR' ? checkNamed(report, c.expectCheck) : null;
  return { id: c.id, group: c.group, expect: c.expect, expectCheck: c.expectCheck ?? null, verdict: report.verdict, result, ms,
    checkNamedExact: named?.exact ?? null, checkNamedLoose: named?.loose ?? null,
    deploymentFindings: deploymentFindings(report).map((f) => ({ check: f.check ?? f.details?.check ?? null, severity: f.severity ?? null, detail: String(f.detail ?? '').slice(0, 200) })),
    findings: (report.findings || []).map((f) => `${f.category ?? ''}/${f.rule ?? ''}: ${String(f.detail ?? '').slice(0, 160)}`),
    error: report.error ?? null, deployment };
}

async function main() {
  const frozen = verifyFreeze();
  checkCaseFreeze();
  const spec = JSON.parse(read('cases.json'));
  sh('forge', ['build', '--root', DIR, '--extra-output', 'storageLayout']);
  const chain = await startAnvil();
  const runs = [];
  try {
    for (const repeat of [1, 2]) {
      for (const c of spec.cases) {
        const r = { repeat, ...(await runCase(c, chain)) };
        runs.push(r);
        console.log(`${repeat} ${c.id.padEnd(30)} expect ${c.expect.padEnd(8)} got ${String(r.verdict).padEnd(10)} ${r.result}${r.expectCheck ? ` check:${r.checkNamedExact ? 'exact' : r.checkNamedLoose ? 'loose' : 'no'}` : ''} (${r.ms} ms)`);
      }
    }
  } finally {
    chain.proc.kill();
  }
  const first = runs.filter((r) => r.repeat === 1);
  const count = (o) => first.filter((r) => r.result === o).length;
  const correct = first.filter((r) => r.result === 'correct-no-ship');
  const metrics = {
    engineVersion: frozen.engineVersion, engineDigest: frozen.engineDigest, cases: first.length,
    falseShips: count('false-ship'), falseNoShips: count('false-no-ship'), falseRejections: count('false-rejection'),
    correctShips: count('correct-ship'), correctNoShips: count('correct-no-ship'), noShipWrongRule: count('no-ship-wrong-rule'),
    correctNoShipsNamingExpectedCheck: correct.filter((r) => r.checkNamedExact).length,
    correctNoShipsMentioningExpectedCheck: correct.filter((r) => r.checkNamedLoose).length,
    missed: count('missed'), detected: count('detected'), refusedUndetected: count('refused-undetected'),
    correctRefusals: count('correct-refusal'), errors: count('error'),
    reproducibleAcrossTwoRuns: first.every((r) => runs.find((x) => x.repeat === 2 && x.id === r.id).verdict === r.verdict),
    totalMs: first.reduce((a, r) => a + r.ms, 0), authoring: spec.authoring,
  };
  fs.writeFileSync(path.join(DIR, 'results.json'), JSON.stringify({ metrics, runs }, null, 2) + '\n');
  console.log(JSON.stringify(metrics, null, 2));
}

main().catch((error) => { console.error(error.stack || error.message); process.exitCode = 1; });
