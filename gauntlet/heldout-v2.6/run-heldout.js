#!/usr/bin/env node
// Held-out suite v2.6: transparent-proxy deployment checks, initializer locks and provider quorum on local anvil chains.
//   node gauntlet/heldout-v2.6/run-heldout.js
// Every case runs twice, each on its own fresh anvil. Engine errors are never credited.
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { performance } = require('node:perf_hooks');
const { verifyFreeze } = require('../freeze-engine');
const { verifyUpgrade } = require('../../core/engine');
const { consensusReader } = require('../../assurance/consensus');
const H = require('./lib');

const DIR = __dirname;
const read = (f) => fs.readFileSync(path.join(DIR, f), 'utf8');
const INPUTS = ['foundry.toml', 'cases.json', 'run-heldout.js', 'lib.js', 'dryrun.js'];

function checkCaseFreeze() {
  if (!fs.existsSync(path.join(DIR, 'FROZEN'))) throw new Error('FROZEN is missing.');
  const listed = new Map();
  for (const line of read('FROZEN').trim().split('\n')) {
    const [digest, file] = line.trim().split(/\s+/);
    listed.set(file, digest);
  }
  const expected = [...INPUTS, ...fs.readdirSync(path.join(DIR, 'src')).filter((f) => f.endsWith('.sol')).map((f) => `src/${f}`)];
  for (const f of expected) if (!listed.has(f)) throw new Error(`Held-out input ${f} is not in FROZEN.`);
  for (const [file, digest] of listed) {
    if (createHash('sha256').update(fs.readFileSync(path.join(DIR, file))).digest('hex') !== digest) throw new Error(`Held-out input ${file} changed after freeze.`);
  }
}

const withTimeout = (p, ms) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(`engine timeout after ${ms} ms`)), ms))]);

async function runCase(c) {
  const t0 = performance.now();
  let report;
  let deployment = null;
  let chain = null;
  let eps = null;
  try {
    chain = await H.startAnvil();
    const baseArtifact = H.artifact(c.file, c.baseline);
    const candArtifact = H.artifact(c.file, c.candidate);
    const built = H.buildDeployment(chain, c);
    deployment = built.deployment;
    const args = { dir: DIR, artifact: candArtifact, baseArtifact, deployment };
    if (c.deploy?.endpoints) {
      eps = await H.startEndpoints(chain, c.deploy.endpoints, deployment);
      deployment.rpcUrl = eps.urls[0];
      args.deploymentRead = consensusReader(eps.urls, { quorum: c.deploy.quorum, timeoutMs: c.deploy.timeoutMs });
    }
    report = await withTimeout(verifyUpgrade(args), 180000);
  } catch (error) {
    report = { verdict: 'ERROR', error: error.message, findings: [], properties: [] };
  } finally {
    if (eps) eps.stop();
    if (chain) chain.stop();
  }
  const ms = Math.round(performance.now() - t0);
  const result = report.verdict === 'ERROR' ? 'error' : H.score(c, report);
  const named = c.expectCheck && report.verdict !== 'ERROR';
  return { id: c.id, claim: c.claim, expect: c.expect, expectCheck: c.expectCheck ?? null, mustNotNoShip: !!c.mustNotNoShip, disputed: !!c.disputed,
    verdict: report.verdict, result, ms,
    checkNamedExact: named ? H.namedExact(report, c.expectCheck) : null, checkNamedLoose: named ? H.namedLoose(report, c.expectCheck) : null,
    otherFindingsReported: named ? H.otherFindings(report, c.expectCheck) : null,
    deploymentFindings: H.deploymentFindings(report).map((f) => ({ check: H.checkOf(f), severity: f.severity ?? null, detail: String(f.detail ?? '').slice(0, 200) })),
    allFindings: (report.findings || []).map((f) => `${f.category ?? ''}/${f.rule ?? ''}/${H.checkOf(f) ?? ''}: ${String(f.detail ?? '').slice(0, 160)}`),
    error: report.error ?? null, deployment };
}

async function main() {
  const frozen = verifyFreeze();
  checkCaseFreeze();
  const spec = JSON.parse(read('cases.json'));
  H.sh('forge', ['build', '--root', DIR, '--extra-output', 'storageLayout']);
  const runs = [];
  for (const repeat of [1, 2]) {
    for (const c of spec.cases) {
      const r = { repeat, ...(await runCase(c)) };
      runs.push(r);
      console.log(`${repeat} ${c.id.padEnd(40)} ${c.claim} expect ${c.expect.padEnd(8)} got ${String(r.verdict).padEnd(10)} ${r.result}${r.expectCheck ? ` check:${r.checkNamedExact ? 'exact' : r.checkNamedLoose ? 'loose' : 'no'}` : ''} (${r.ms} ms)`);
    }
  }
  const first = runs.filter((r) => r.repeat === 1);
  const count = (o, rs = first) => rs.filter((r) => r.result === o).length;
  const correct = first.filter((r) => r.result === 'correct-no-ship');
  const RESULTS = ['correct-no-ship', 'no-ship-wrong-rule', 'no-ship-wrong-check', 'missed', 'detected', 'refused-other-defect', 'refused-undetected', 'correct-refusal', 'false-no-ship', 'false-ship', 'error'];
  const byClaim = {};
  for (const claim of [...new Set(first.map((r) => r.claim))].sort()) {
    const rs = first.filter((r) => r.claim === claim);
    byClaim[claim] = { cases: rs.length, ...Object.fromEntries(RESULTS.map((o) => [o, count(o, rs)]).filter(([, n]) => n)) };
  }
  const metrics = {
    engineVersion: frozen.engineVersion, engineDigest: frozen.engineDigest, cases: first.length,
    falseShips: count('false-ship'), falseNoShips: count('false-no-ship'),
    correctNoShips: count('correct-no-ship'), noShipWrongRule: count('no-ship-wrong-rule'), noShipWrongCheck: count('no-ship-wrong-check'),
    correctNoShipsNamingExpectedCheck: correct.filter((r) => r.checkNamedExact).length,
    correctNoShipsMentioningExpectedCheck: correct.filter((r) => r.checkNamedLoose).length,
    correctNoShipsWithOtherFindings: correct.filter((r) => r.otherFindingsReported?.length).length,
    missed: count('missed'), detected: count('detected'), refusedUndetected: count('refused-undetected'), refusedOtherDefect: count('refused-other-defect'),
    correctRefusals: count('correct-refusal'), errors: count('error'),
    disputedCases: first.filter((r) => r.disputed).map((r) => ({ id: r.id, result: r.result })),
    byClaim,
    reproducibleAcrossTwoRuns: first.every((r) => runs.find((x) => x.repeat === 2 && x.id === r.id).verdict === r.verdict),
    totalMs: first.reduce((a, r) => a + r.ms, 0), authoring: spec.authoring,
  };
  fs.writeFileSync(path.join(DIR, 'results.json'), JSON.stringify({ metrics, runs }, null, 2) + '\n');
  console.log(JSON.stringify(metrics, null, 2));
}

main().catch((error) => { console.error(error.stack || error.message); process.exitCode = 1; }).finally(() => H.killAll());
