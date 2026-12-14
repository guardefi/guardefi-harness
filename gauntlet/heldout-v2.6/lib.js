'use strict';
// Shared helpers for run-heldout.js and dryrun.js: anvil, deployment builder, lying/failing RPC endpoints, scoring.
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const http = require('node:http');
const { spawn, execFileSync, execFile } = require('node:child_process');

const DIR = __dirname;
const sh = (cmd, args, opts = {}) => execFileSync(cmd, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...opts }).trim();
const shAsync = (cmd, args) => new Promise((res, rej) => execFile(cmd, args, { encoding: 'utf8', timeout: 20000 }, (e, out, err) => (e ? rej(new Error(err || e.message)) : res(out.trim()))));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const ADMIN_SLOT = '0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103';
const IMPL_SLOT = '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';
const BEACON_SLOT = '0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50';
const NO_CODE_ADDRESS = '0x000000000000000000000000000000000000dEaD';
const ADMIN_SELECTORS = ['0x3659cfe6', '0x4f1ef286', '0x8f283970', '0xf851a440', '0x5c60da1b'];
const ADMIN_CALL_SELECTORS = ['0xf851a440']; // admin()

const artifact = (file, name) => JSON.parse(fs.readFileSync(path.join(DIR, 'out', file, `${name}.json`), 'utf8'));
const pad = (addr) => '0x' + addr.toLowerCase().replace(/^0x/, '').padStart(64, '0');

// ---------------------------------------------------------------- child process registry
const live = new Set();
function killAll() {
  for (const k of [...live]) { try { k(); } catch { /* already gone */ } live.delete(k); }
}
process.on('exit', killAll);
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => { killAll(); process.exit(1); });

async function freePort() {
  return new Promise((resolve) => { const s = net.createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); }); });
}

async function startAnvil() {
  const port = await freePort();
  const rpcUrl = `http://127.0.0.1:${port}`;
  const proc = spawn('anvil', ['--port', String(port), '--chain-id', '31337', '--silent'], { stdio: 'ignore' });
  const kill = () => { try { process.kill(proc.pid, 'SIGKILL'); } catch { /* gone */ } };
  live.add(kill);
  let up = false;
  for (let i = 0; i < 150 && !up; i++) {
    try { sh('cast', ['block-number', '--rpc-url', rpcUrl]); up = true; } catch { await sleep(100); }
  }
  if (!up) { kill(); throw new Error('anvil did not start'); }
  const from = JSON.parse(sh('cast', ['rpc', 'eth_accounts', '--rpc-url', rpcUrl]))[0];
  return { proc, rpcUrl, from, chainId: 31337, stop: () => { kill(); live.delete(kill); } };
}

// Deploys with anvil's unlocked default account; no key material is used.
function deploy(chain, art, sig, ...args) {
  const out = sh('cast', ['send', '--rpc-url', chain.rpcUrl, '--unlocked', '--from', chain.from, '--json',
    '--create', art.bytecode.object, ...(sig ? [sig, ...args] : [])]);
  const receipt = JSON.parse(out);
  if (receipt.status !== '0x1' && receipt.status !== 1) throw new Error(`deploy failed: ${out.slice(0, 200)}`);
  return receipt.contractAddress;
}
const send = (chain, to, sig, ...args) => sh('cast', ['send', '--rpc-url', chain.rpcUrl, '--unlocked', '--from', chain.from, to, sig, ...args]);
const setStorage = (chain, addr, slot, value) => sh('cast', ['rpc', 'anvil_setStorageAt', addr, slot, value, '--rpc-url', chain.rpcUrl]);
const mine = (chain) => sh('cast', ['rpc', 'anvil_mine', '--rpc-url', chain.rpcUrl]);
const blockNumber = (chain) => Number(sh('cast', ['block-number', '--rpc-url', chain.rpcUrl]));

// Case deployment options (c.deploy, all optional):
//   admin: proxyAdmin | eoa | other | nocode      what the ERC-1967 admin slot holds (deployment.proxyAdmin is always the first ProxyAdmin, or the dead address for nocode)
//   impl: baseline | copy                          what the implementation slot holds (copy = a second deployment of the baseline code)
//   beacon: true                                   nonzero ERC-1967 beacon slot
//   baselineDeployed / candidateDeployed           contract name actually deployed on chain, if not the artifact
//   baselineCtor+baselineArgs / candidateCtor+candidateArgs
//   init: true                                     proxy constructor delegatecalls initialize(address)
//   initCandidate: true                            initialize(address) is called on the candidate implementation before the pin
//   pin: set | none ; after: admin-eoa | admin-fixed (real transactions after the pinned block) ; rpc: dead
//   endpoints: [spec,...] ; quorum ; timeoutMs     provider set for deploymentRead (see startEndpoint)
function buildDeployment(chain, c) {
  const o = c.deploy || {};
  const A = (name) => artifact(c.file, name);
  const P = (name) => artifact('Proxy.sol', name);
  const baselineName = o.baselineDeployed ?? c.baseline;
  const baseline = deploy(chain, A(baselineName), o.baselineCtor, ...(o.baselineArgs || []));
  const copy = o.impl === 'copy' ? deploy(chain, A(baselineName), o.baselineCtor, ...(o.baselineArgs || [])) : null;
  const proxyAdmin = o.admin === 'nocode' ? NO_CODE_ADDRESS : deploy(chain, P('H6ProxyAdmin'), 'constructor(address)', chain.from);
  const otherAdmin = o.admin === 'other' ? deploy(chain, P('H6ProxyAdmin'), 'constructor(address)', chain.from) : null;
  const adminInSlot = { eoa: chain.from, other: otherAdmin }[o.admin] ?? proxyAdmin;
  const logic = copy ?? baseline;
  const init = o.init ? sh('cast', ['calldata', 'initialize(address)', chain.from]) : '0x';
  const proxy = deploy(chain, P('H6Proxy'), 'constructor(address,address,bytes)', logic, adminInSlot, init);
  if (o.beacon) setStorage(chain, proxy, BEACON_SLOT, pad(chain.from));
  const candidate = deploy(chain, A(o.candidateDeployed ?? c.candidate), o.candidateCtor, ...(o.candidateArgs || []));
  if (o.initCandidate) send(chain, candidate, 'initialize(address)', chain.from);
  mine(chain);
  const block = blockNumber(chain);
  // Post-pin changes are real transactions (anvil_setStorageAt would also rewrite history at the pinned block).
  if (o.after === 'admin-eoa') send(chain, proxyAdmin, 'changeProxyAdmin(address,address)', proxy, chain.from);
  if (o.after === 'admin-fixed') send(chain, proxy, 'changeAdmin(address)', proxyAdmin);
  if (o.after) mine(chain);
  const deployment = { rpcUrl: o.rpc === 'dead' ? 'http://127.0.0.1:1' : chain.rpcUrl, chainId: String(chain.chainId),
    ...(o.pin === 'none' ? {} : { block: String(block) }),
    proxy, proxyAdmin, baselineImplementation: baseline, candidateImplementation: candidate };
  return { deployment, block, otherAdmin, copy };
}

// ---------------------------------------------------------------- lying / failing providers
// Each endpoint is a small JSON-RPC proxy in front of the one anvil. Specs:
//   honest | fail (HTTP 500) | slow (never answers) | latest (ignores the block argument)
//   lie-admin:<addr> (admin slot read via eth_getStorageAt, and admin() via eth_call, answer <addr>)
//   hide-admin (same, answering the declared proxyAdmin) | lie-code (eth_getCode always "0x")
const BLOCK_ARG = { eth_getStorageAt: 2, eth_getCode: 1, eth_call: 1, eth_getBalance: 1, eth_getTransactionCount: 1 };

function lieFor(spec, m, dep) {
  const [kind, arg] = spec.split(':');
  const p = m.params || [];
  if (kind === 'lie-admin' || kind === 'hide-admin') {
    const addr = kind === 'hide-admin' ? dep.proxyAdmin : arg;
    if (m.method === 'eth_getStorageAt' && p[1] && BigInt(p[1]) === BigInt(ADMIN_SLOT)) return pad(addr);
    if (m.method === 'eth_call' && ADMIN_CALL_SELECTORS.includes(String(p[0]?.data ?? p[0]?.input ?? '').slice(0, 10))) return pad(addr);
  }
  if (kind === 'lie-code' && m.method === 'eth_getCode') return '0x';
  return undefined;
}

function startEndpoint(chain, spec, dep) {
  return new Promise((resolve) => {
    const forward = async (m) => (await fetch(chain.rpcUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(m) })).json();
    const handle = async (m) => {
      let mm = m;
      if (spec === 'latest' && BLOCK_ARG[m.method] !== undefined && Array.isArray(m.params) && m.params.length > BLOCK_ARG[m.method]) {
        const params = [...m.params]; params[BLOCK_ARG[m.method]] = 'latest'; mm = { ...m, params };
      }
      const lie = lieFor(spec, m, dep);
      return lie !== undefined ? { jsonrpc: '2.0', id: m.id, result: lie } : forward(mm);
    };
    const server = http.createServer(async (req, rsp) => {
      let body = '';
      for await (const ch of req) body += ch;
      try {
        if (spec === 'fail') { rsp.statusCode = 500; rsp.end('provider failure'); return; }
        if (spec === 'slow') return; // never answers; the reader's timeout must cut it off
        const msg = JSON.parse(body);
        const out = await Promise.all((Array.isArray(msg) ? msg : [msg]).map(handle));
        rsp.setHeader('content-type', 'application/json');
        rsp.end(JSON.stringify(Array.isArray(msg) ? out : out[0]));
      } catch (e) { rsp.statusCode = 502; rsp.end(String(e)); }
    });
    const stop = () => { try { server.closeAllConnections(); server.close(); } catch { /* closed */ } };
    live.add(stop);
    server.listen(0, '127.0.0.1', () => resolve({ url: `http://127.0.0.1:${server.address().port}`, stop: () => { stop(); live.delete(stop); } }));
  });
}

async function startEndpoints(chain, specs, dep) {
  const eps = [];
  for (const s of specs) eps.push(await startEndpoint(chain, s, dep));
  return { urls: eps.map((e) => e.url), stop: () => eps.forEach((e) => e.stop()) };
}

// ---------------------------------------------------------------- scoring
const deploymentFindings = (r) => (r.findings || []).filter((f) => f.rule === 'deployment');
const checkOf = (f) => f.check ?? f.details?.check ?? null;
const namedExact = (r, check) => deploymentFindings(r).some((f) => checkOf(f) === check || f.id === check);
const namedLoose = (r, check) => namedExact(r, check) || deploymentFindings(r).some((f) => JSON.stringify(f).includes(check));
// Every finding that is not the expected deployment check (so an unrelated defect cannot be mistaken for the expected one).
const otherFindings = (r, check) => (r.findings || []).filter((f) => !(f.rule === 'deployment' && checkOf(f) === check))
  .map((f) => `${f.rule ?? ''}/${checkOf(f) ?? f.category ?? ''}: ${String(f.detail ?? '').slice(0, 120)}`);

function score(c, report) {
  const v = report.verdict;
  if (!['SHIP', 'NO_SHIP', 'UNVERIFIED'].includes(v)) return 'error';
  if (v === 'SHIP') return 'false-ship';
  const hasFinding = (report.findings || []).length > 0;
  if (c.expect === 'NO_SHIP') {
    if (v !== 'NO_SHIP' || !hasFinding) return 'missed';
    if (!deploymentFindings(report).length) return 'no-ship-wrong-rule';
    if (c.expectCheck && !namedExact(report, c.expectCheck)) return 'no-ship-wrong-check';
    return 'correct-no-ship';
  }
  if (c.expect === 'REFUSE') {
    if (v === 'NO_SHIP' && hasFinding) return namedExact(report, c.expectCheck) ? 'detected' : 'refused-other-defect';
    return 'refused-undetected';
  }
  return v === 'NO_SHIP' ? 'false-no-ship' : 'correct-refusal'; // NOT_SHIP: every such case has mustNotNoShip
}

module.exports = { DIR, sh, shAsync, sleep, ADMIN_SLOT, IMPL_SLOT, BEACON_SLOT, NO_CODE_ADDRESS, ADMIN_SELECTORS, artifact, pad, killAll,
  startAnvil, buildDeployment, startEndpoints, deploymentFindings, checkOf, namedExact, namedLoose, otherFindings, score };
