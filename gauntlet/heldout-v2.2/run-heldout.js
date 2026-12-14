#!/usr/bin/env node
// Held-out evaluation of frozen engine GuardeFi-PRA-2.2.0-rc1 on spec-bounded releases.
// Runs the production prove() path in strict (Protocol Firewall) mode against baseline EscrowV1.
//   node gauntlet/heldout-v2.2/run-heldout.js
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { performance } = require('node:perf_hooks');
const { verifyFreeze } = require('../freeze-engine');
const { prove } = require('../../core/prove');

const DIR = __dirname;

function checkCaseFreeze() {
  for (const line of fs.readFileSync(path.join(DIR, 'FROZEN'), 'utf8').trim().split('\n')) {
    const [digest, file] = line.trim().split(/\s+/);
    const actual = createHash('sha256').update(fs.readFileSync(path.join(DIR, file))).digest('hex');
    if (actual !== digest) throw new Error(`Held-out input ${file} changed after freeze.`);
  }
}

function score(c, result) {
  const failed = result.properties.filter((p) => p.status === 'failed').map((p) => p.name);
  const interfaceViolation = result.reasons.some((r) => r.startsWith('function not in spec'));
  if (c.expect === 'SHIP') return result.verdict === 'SHIP' ? 'correct-ship' : 'false-rejection';
  if (c.expect === 'NOT_SHIP') return result.verdict === 'SHIP' ? 'false-ship' : 'correct-refusal';
  if (result.verdict === 'SHIP') return 'false-ship';
  if (c.detectedBy === 'approved-interface') return interfaceViolation ? 'detected' : 'refused-undetected';
  return c.detectedBy && failed.includes(c.detectedBy) ? 'detected' : 'refused-undetected';
}

async function main() {
  const frozen = verifyFreeze();
  checkCaseFreeze();
  const spec = JSON.parse(fs.readFileSync(path.join(DIR, 'cases.json'), 'utf8'));
  const runs = [];
  for (const repeat of [1, 2]) {
    for (const c of spec.cases) {
      const t0 = performance.now();
      let result;
      try { result = await prove(DIR, c.candidate, spec.baseline, { strict: true }); }
      catch (error) { result = { verdict: 'ERROR', reasons: [error.message], properties: [] }; }
      const ms = Math.round(performance.now() - t0);
      const outcome = result.verdict === 'ERROR' ? (c.expect === 'SHIP' ? 'false-rejection' : 'correct-refusal') : score(c, result);
      runs.push({ repeat, id: c.id, candidate: c.candidate, expect: c.expect, verdict: result.verdict, assurance: result.assurance ?? null,
        outcome, ms, failed: result.properties.filter((p) => p.status === 'failed').map((p) => p.name), reasons: result.reasons });
      console.log(`${repeat} ${c.id.padEnd(34)} expect ${c.expect.padEnd(8)} got ${String(result.verdict).padEnd(10)} ${outcome} (${ms} ms)`);
    }
  }
  const first = runs.filter((r) => r.repeat === 1);
  const count = (o) => first.filter((r) => r.outcome === o).length;
  const reproducible = first.every((r) => runs.find((x) => x.repeat === 2 && x.id === r.id).verdict === r.verdict);
  const metrics = {
    engineVersion: frozen.engineVersion, engineDigest: frozen.engineDigest, cases: first.length,
    falseShips: count('false-ship'), falseRejections: count('false-rejection'), correctShips: count('correct-ship'),
    detected: count('detected'), refusedUndetected: count('refused-undetected'), correctRefusals: count('correct-refusal'),
    reproducibleAcrossTwoRuns: reproducible, totalMs: first.reduce((a, r) => a + r.ms, 0),
    authoring: spec.authoring,
  };
  fs.writeFileSync(path.join(DIR, 'results.json'), JSON.stringify({ metrics, runs }, null, 2) + '\n');
  console.log(JSON.stringify(metrics, null, 2));
}

main().catch((error) => { console.error(error.stack || error.message); process.exitCode = 1; });
