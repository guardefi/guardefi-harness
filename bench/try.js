#!/usr/bin/env node
// Run the engine on one benchmark case and print the report.
//   node bench/try.js <case id> [--policy file]
const fs = require('node:fs');
const path = require('node:path');
const { cast, run } = require('../core/tools');
const { verifyUpgrade } = require('../core/engine');
const { loadPolicy } = require('../core/engine/policy');

function artifact(dir, name) {
  const out = path.join(dir, 'out');
  for (const d of fs.readdirSync(out)) {
    const f = path.join(out, d, `${name}.json`);
    if (d !== 'build-info' && fs.existsSync(f)) {
      const a = JSON.parse(fs.readFileSync(f, 'utf8'));
      if (String(a.ast?.absolutePath || '').startsWith('src/')) return a;
    }
  }
  throw new Error(`no artifact for ${name}`);
}

async function runCase(c, policyFile) {
  const dir = path.join(__dirname, c.project);
  if (!process.env.GUARDEFI_BENCH_PREBUILT) {
    const built = await run('forge', ['build', '--root', dir, '--extra-output', 'storageLayout']);
    if (built.code !== 0) throw new Error('forge build failed: ' + built.stderr.slice(-400));
  }
  const init = c.init ? await cast(['calldata', c.init.signature, ...c.init.args]) : '';
  const policy = policyFile && fs.existsSync(policyFile) ? loadPolicy(policyFile) : null;
  return verifyUpgrade({ dir, artifact: artifact(dir, c.candidate), baseArtifact: artifact(dir, c.baseline), init, policy, mode: process.env.GUARDEFI_MODE || 'gate' });
}

module.exports = { runCase, artifact };

if (require.main === module) {
  const cases = JSON.parse(fs.readFileSync(process.env.GUARDEFI_BENCH_CASES_FILE || path.join(__dirname, 'cases.json'), 'utf8')).cases;
  const c = cases.find((x) => x.id === process.argv[2]);
  if (!c) throw new Error('unknown case');
  const i = process.argv.indexOf('--policy');
  runCase(c, i > 0 ? process.argv[i + 1] : null).then((r) => console.log(JSON.stringify(r, null, 1)));
}
