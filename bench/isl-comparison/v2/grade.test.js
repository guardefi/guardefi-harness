const test = require('node:test');
const assert = require('node:assert/strict');
const { grade } = require('./grade');
const { verifyFreeze, readEngine, combine } = require('./run');
const protocol = require('./protocol.json');
const oracle = require('./oracle.json');

const all = (verdict) => Object.fromEntries(protocol.properties.map((p) => [p.id, verdict]));

test('v2 frozen inputs and per-property scorer', () => {
  verifyFreeze();
  const holds = Object.values(oracle.labels).flatMap(Object.values).filter((label) => label === 'holds').length;
  const rows = protocol.caseOrder.flatMap((caseId) => protocol.arms.map((arm) => ({
    caseId, arm, verdicts: arm === 'foundry' ? all('satisfied') : arm === 'isl' ? all('violated') : all('inconclusive'),
  })));
  const scores = grade(rows);
  assert.deepEqual(scores.foundry, {
    cleanCorrect: holds, changesDetected: 0, falsePositives: 0, changesMissed: 96 - holds, inconclusive: 0, scored: 96, total: 96,
  });
  assert.equal(scores.isl.falsePositives, holds);
  assert.equal(scores.cvl.inconclusive, 96);
  assert.throws(() => grade(rows.slice(1)), /exactly one/);
  assert.throws(() => grade([rows[1], ...rows.slice(1)]), /Invalid benchmark row/);
  assert.throws(() => grade([{ ...rows[0], verdicts: { decimals: 'satisfied' } }, ...rows.slice(1)]), /Invalid benchmark row/);
});

test('a clean exit code cannot carry a violation, and engines must agree', () => {
  const fail = 'panic: assertion failed (0x01)';
  const suite = { 'test/Checks.t.sol:NativeChecks': { test_results: {
    'test_decimals()': { status: 'Failure', reason: fail }, 'test_feeBps()': { status: 'Success' },
    'test_paused()': { status: 'Success' }, 'test_maxSupply()': { status: 'Success' },
  } } };
  assert.equal(readEngine('foundry', 'foundry', suite, 1).decimals, 'violated');
  assert.equal(readEngine('foundry', 'foundry', suite, 0).decimals, 'inconclusive');
  assert.equal(readEngine('foundry', 'foundry', suite, 0).feeBps, 'inconclusive');
  const split = combine([{ ...all('satisfied'), paused: 'violated' }, all('satisfied')], true);
  assert.equal(split.paused, 'inconclusive');
  assert.equal(split.decimals, 'satisfied');
  assert.equal(combine([all('satisfied')], false).decimals, 'inconclusive');
});

test('v2 offline grader validates archived engine outputs and detects an altered result', (t) => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const { gradeBundle } = require('./grade');
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-isl-v2-grader-'));
  t.after(() => fs.rmSync(temp, { recursive: true, force: true }));
  fs.cpSync(path.join(__dirname, 'recorded'), temp, { recursive: true });
  const file = path.join(temp, 'observations.json');
  const scores = gradeBundle(file);
  assert.equal(scores.isl.changesDetected, 14);
  assert.equal(scores.foundry.inconclusive, 1);
  fs.appendFileSync(path.join(temp, 'c16/isl/halmos.json'), ' ');
  assert.throws(() => gradeBundle(file), /checksum mismatch/);
});
