const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { readFoundry, readHalmos, verifyFreeze } = require('./run');
const protocol = require('./protocol.json');
const oracle = require('./oracle.json');

// Grade only measured classifications. Setup errors, missing tools, contradictory
// results and missing tests cannot count as detections or correct clean verdicts.
function grade(rows) {
  if (!Array.isArray(rows) || rows.length !== protocol.caseOrder.length * protocol.arms.length) {
    throw new Error('Supply exactly one row for every registered arm and case.');
  }
  const seen = new Set();
  const scores = Object.fromEntries(protocol.arms.map((arm) => [arm, {
    cleanCorrect: 0, changesDetected: 0, falsePositives: 0, changesMissed: 0, inconclusive: 0,
    scored: 0, total: protocol.caseOrder.length,
  }]));
  for (const { arm, caseId, verdict } of rows) {
    const key = arm + ':' + caseId;
    if (!protocol.arms.includes(arm) || !protocol.caseOrder.includes(caseId) || seen.has(key) ||
        !['satisfied', 'violated', 'inconclusive'].includes(verdict)) throw new Error('Invalid benchmark row.');
    seen.add(key);
    const score = scores[arm];
    if (verdict === 'inconclusive') { score.inconclusive++; continue; }
    score.scored++;
    const clean = oracle.observedByConstruction[caseId] === oracle.expectedDecimals;
    if (clean) score[verdict === 'satisfied' ? 'cleanCorrect' : 'falsePositives']++;
    else score[verdict === 'violated' ? 'changesDetected' : 'changesMissed']++;
  }
  return scores;
}

function gradeBundle(file) {
  verifyFreeze();
  const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
  const report = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (report.schema !== 'guardefi.isl-comparison-observations.v1' ||
      report.registrationSha256 !== digest(fs.readFileSync(path.join(__dirname, 'preregistered.sha256')))) throw new Error('Protocol digest mismatch.');
  grade(report.rows); // Reject unregistered IDs, missing rows and duplicates before resolving file paths.
  for (const row of report.rows) {
    const expected = row.arm === 'foundry' ? ['foundry'] : row.arm === 'cvl' ? [] : ['foundry', 'halmos'];
    const verdicts = expected.map((engine) => {
      const records = row.observations.filter((item) => item.engine === engine);
      if (records.length !== 1 || !records[0].evidenceSha256) return 'inconclusive';
      const record = records[0];
      const raw = fs.readFileSync(path.join(path.dirname(file), row.caseId, row.arm, engine + '.json'));
      if (digest(raw) !== record.evidenceSha256) throw new Error('Raw evidence checksum mismatch.');
      const forge = engine === 'foundry';
      const contract = row.arm === 'isl' ? (forge ? 'BenchmarkFoundry' : 'BenchmarkHalmos') : 'NativeChecks';
      const check = (forge ? 'test_' : 'check_') + (row.arm === 'isl' ? 'isl_1' : 'decimals');
      const result = (forge ? readFoundry : readHalmos)(JSON.parse(raw), contract, check);
      if ((record.code === 0 && result === 'satisfied') || (record.code === 1 && result === 'violated')) return result;
      return 'inconclusive';
    });
    const unanimous = verdicts.length > 0 && verdicts.every((value) => value === verdicts[0]);
    const withinBudget = Number.isSafeInteger(row.wallMs) && row.wallMs >= 0 && row.wallMs <= protocol.wallBudgetMsPerArmCase;
    const verdict = unanimous && withinBudget ? verdicts[0] : 'inconclusive';
    if (row.verdict !== verdict) throw new Error('Claimed verdict differs from engine records for ' + row.caseId + '/' + row.arm);
  }
  return grade(report.rows);
}

if (require.main === module) {
  try { console.log(JSON.stringify(gradeBundle(process.argv[2]), null, 2)); }
  catch (error) { console.error(error.message); process.exitCode = 1; }
}
module.exports = { grade, gradeBundle };
