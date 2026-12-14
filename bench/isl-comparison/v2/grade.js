// Grades the v2 corpus per (case, arm, property) against the frozen labels. Verdicts are re-derived
// from the archived engine files, so an edited observations.json cannot change the score.
//   node bench/isl-comparison/v2/grade.js <output-dir>/observations.json
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { verifyFreeze, readEngine, combine, enginesFor } = require('./run');
const protocol = require('./protocol.json');
const oracle = require('./oracle.json');

const VERDICTS = ['satisfied', 'violated', 'inconclusive'];

function grade(rows) {
  if (!Array.isArray(rows) || rows.length !== protocol.caseOrder.length * protocol.arms.length) {
    throw new Error('Supply exactly one row for every registered arm and case.');
  }
  const total = protocol.caseOrder.length * protocol.properties.length;
  const scores = Object.fromEntries(protocol.arms.map((arm) => [arm, {
    cleanCorrect: 0, changesDetected: 0, falsePositives: 0, changesMissed: 0, inconclusive: 0, scored: 0, total,
  }]));
  const seen = new Set();
  for (const { arm, caseId, verdicts } of rows) {
    const key = arm + ':' + caseId;
    if (!protocol.arms.includes(arm) || !protocol.caseOrder.includes(caseId) || seen.has(key) ||
        !protocol.properties.every(({ id }) => VERDICTS.includes(verdicts?.[id]))) throw new Error('Invalid benchmark row.');
    seen.add(key);
    const score = scores[arm];
    for (const { id } of protocol.properties) {
      const verdict = verdicts[id];
      if (verdict === 'inconclusive') { score.inconclusive++; continue; }
      score.scored++;
      if (oracle.labels[caseId][id] === 'holds') score[verdict === 'satisfied' ? 'cleanCorrect' : 'falsePositives']++;
      else score[verdict === 'violated' ? 'changesDetected' : 'changesMissed']++;
    }
  }
  return scores;
}

function gradeBundle(file) {
  verifyFreeze();
  const digest = (bytes) => createHash('sha256').update(bytes).digest('hex');
  const report = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (report.schema !== 'guardefi.isl-comparison-observations.v2' ||
      report.registrationSha256 !== digest(fs.readFileSync(path.join(__dirname, 'preregistered.sha256')))) throw new Error('Protocol digest mismatch.');
  grade(report.rows); // Reject unregistered IDs, missing rows and duplicates before resolving file paths.
  for (const row of report.rows) {
    const perEngine = enginesFor(row.arm).map((engine) => {
      const records = row.observations.filter((item) => item.engine === engine);
      if (records.length !== 1 || !records[0].evidenceSha256) return Object.fromEntries(protocol.properties.map((p) => [p.id, 'inconclusive']));
      const bytes = fs.readFileSync(path.join(path.dirname(file), row.caseId, row.arm, engine + '.json'));
      if (digest(bytes) !== records[0].evidenceSha256) throw new Error('Raw evidence checksum mismatch.');
      return readEngine(engine, row.arm, JSON.parse(bytes), records[0].code);
    });
    const withinBudget = Number.isSafeInteger(row.wallMs) && row.wallMs >= 0 && row.wallMs <= protocol.wallBudgetMsPerArmCase;
    const expected = combine(perEngine, withinBudget);
    for (const { id } of protocol.properties) {
      if (row.verdicts[id] !== expected[id]) throw new Error(`Claimed verdict differs from engine records for ${row.caseId}/${row.arm}/${id}`);
    }
  }
  return grade(report.rows);
}

if (require.main === module) {
  try { console.log(JSON.stringify(gradeBundle(process.argv[2]), null, 2)); }
  catch (error) { console.error(error.message); process.exitCode = 1; }
}
module.exports = { grade, gradeBundle };
