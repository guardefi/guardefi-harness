#!/usr/bin/env node
// Held-out evaluation of frozen engine GuardeFi-PRA-2.3.0-rc1 ISL behavior verification through the
// production Intent Firewall, in both modes: without a project adapter (any-state) and with one (full).
//   node gauntlet/heldout-v2.3/run-heldout.js
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { verifyFreeze } = require('../freeze-engine');
const { run } = require('../../core/tools');
const { verifyIntentFirewall } = require('../../core/isl-firewall');

const DIR = __dirname;
const read = (f) => fs.readFileSync(path.join(DIR, f), 'utf8');

function checkCaseFreeze() {
  for (const line of read('FROZEN').trim().split('\n')) {
    const [digest, file] = line.trim().split(/\s+/);
    if (createHash('sha256').update(fs.readFileSync(path.join(DIR, file))).digest('hex') !== digest) throw new Error(`${file} changed after freeze.`);
  }
}

function score(expect, outcome) {
  if (expect === 'SATISFIED') return outcome === 'satisfied' ? 'correct' : outcome === 'violated' ? 'false-violation' : 'conservative-unresolved';
  if (expect === 'VIOLATED') return outcome === 'violated' ? 'correct' : outcome === 'satisfied' ? 'false-pass' : 'missed-unresolved';
  return outcome === 'satisfied' ? 'false-pass' : 'correct';
}

async function main() {
  const frozen = verifyFreeze();
  checkCaseFreeze();
  const spec = JSON.parse(read('cases.json'));
  const template = read('FeeVault.sol');
  const policy = read(spec.policy);
  const adapter = read(spec.adapter);
  const rows = [];
  for (const mode of ['any-state', 'full']) {
    for (const c of spec.cases) {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gf-h23-'));
      try {
        fs.mkdirSync(path.join(dir, 'src'));
        fs.writeFileSync(path.join(dir, 'src', 'FeeVault.sol'), template.replace('        /*WD*/', '        ' + c.withdrawBody.trim()).replace('    /*EXTRA*/', '    ' + c.extra));
        fs.writeFileSync(path.join(dir, 'foundry.toml'), '[profile.default]\nsrc = "src"\nout = "out"\nsolc = "0.8.28"\nast = true\nbytecode_hash = "none"\ncbor_metadata = false\n');
        const b = await run('forge', ['build', '--root', dir, '--extra-output', 'storageLayout']);
        if (b.code) throw new Error(`build failed: ${(b.stderr || b.stdout).slice(0, 300)}`);
        const artifact = JSON.parse(fs.readFileSync(path.join(dir, 'out/FeeVault.sol/FeeVault.json'), 'utf8'));
        const t0 = Date.now();
        const report = await verifyIntentFirewall({ dir, candidate: 'FeeVault', candidateArtifact: artifact,
          islSpecs: [{ name: spec.policy, source: policy, adapter: mode === 'full' ? adapter : null }] });
        const claim = report.claims.find((x) => x.id === 'isl.behavior.withdraw') || report.claims.find((x) => x.id.startsWith('isl.'));
        const outcome = claim?.outcome ?? 'missing';
        rows.push({ mode, id: c.id, expect: c.expect, outcome, epistemic: claim?.epistemicClass ?? null, decision: report.decision,
          result: score(c.expect, outcome), ms: Date.now() - t0, detail: claim?.detail?.slice(0, 240) ?? null });
      } catch (error) {
        // A harness or build error is never counted as a detection.
        rows.push({ mode, id: c.id, expect: c.expect, outcome: 'error', result: 'error', detail: error.message.slice(0, 240) });
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
      const r = rows.at(-1);
      console.log(`${mode.padEnd(9)} ${c.id.padEnd(24)} expect ${c.expect.padEnd(11)} got ${String(r.outcome).padEnd(10)} ${String(r.epistemic).padEnd(8)} ${r.result} (${r.ms ?? '-'} ms)`);
    }
  }
  const count = (mode, result) => rows.filter((r) => r.mode === mode && r.result === result).length;
  const metrics = Object.fromEntries(['any-state', 'full'].map((mode) => [mode, {
    cases: rows.filter((r) => r.mode === mode).length, correct: count(mode, 'correct'), falsePasses: count(mode, 'false-pass'),
    falseViolations: count(mode, 'false-violation'), conservativeUnresolved: count(mode, 'conservative-unresolved'),
    missedUnresolved: count(mode, 'missed-unresolved'), errors: count(mode, 'error'), totalMs: rows.filter((r) => r.mode === mode).reduce((a, r) => a + (r.ms || 0), 0),
  }]));
  const out = { engineVersion: frozen.engineVersion, engineDigest: frozen.engineDigest, authoring: spec.authoring, metrics, rows };
  fs.writeFileSync(path.join(DIR, 'results.json'), JSON.stringify(out, null, 2) + '\n');
  console.log(JSON.stringify(metrics, null, 2));
}

main().catch((error) => { console.error(error.stack || error.message); process.exitCode = 1; });
