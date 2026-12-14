const test = require('node:test');
const assert = require('node:assert/strict');
const { grade } = require('./grade');
const { readFoundry, readHalmos, verifyFreeze } = require('./run');
const protocol = require('./protocol.json');

test('frozen inputs and scorer account for wrong, missing and inconclusive results', () => {
  verifyFreeze();
  const rows = protocol.caseOrder.flatMap((caseId) => protocol.arms.map((arm) => ({
    caseId, arm, verdict: arm === 'foundry' ? 'satisfied' : arm === 'isl' ? 'violated' : 'inconclusive',
  })));
  const scores = grade(rows);
  assert.deepEqual(scores.foundry, { cleanCorrect: 2, changesDetected: 0, falsePositives: 0, changesMissed: 2, inconclusive: 0, scored: 4, total: 4 });
  assert.equal(scores.isl.falsePositives, 2);
  assert.equal(scores.cvl.inconclusive, 4);
  assert.throws(() => grade(rows.slice(1)), /exactly one/);
  assert.throws(() => grade([rows[1], ...rows.slice(1)]), /Invalid benchmark row/);
});

test('missing result or wrong failure class is inconclusive', () => {
  const suite = (status, reason) => ({ 'test.sol:A': { test_results: { 'test_x()': { status, reason } } } });
  assert.equal(readFoundry(suite('Success'), 'B', 'test_x'), 'inconclusive');
  assert.equal(readFoundry(suite('Failure', 'setup failed'), 'A', 'test_x'), 'inconclusive');
  assert.equal(readFoundry(suite('Failure', 'panic: assertion failed (0x01)'), 'A', 'test_x'), 'violated');
  const symbolic = (extra) => ({ test_results: { 'test.sol:B': [{ name: 'check_x()', exitcode: 0, num_paths: [1, 1, 0], num_bounded_loops: 0, ...extra }] } });
  assert.equal(readHalmos(symbolic({ num_paths: [0, 0, 0] }), 'B', 'check_x'), 'inconclusive');
  assert.equal(readHalmos(symbolic({ num_bounded_loops: 1 }), 'B', 'check_x'), 'inconclusive');
  assert.equal(readHalmos(symbolic({ exitcode: 1, models: [{ is_valid: false }] }), 'B', 'check_x'), 'inconclusive');
  assert.equal(readHalmos(symbolic({}), 'B', 'check_x'), 'satisfied');
});

test('offline grader validates archived engine outputs and detects an altered result', (t) => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');
  const { gradeBundle } = require('./grade');
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-isl-grader-'));
  t.after(() => fs.rmSync(temp, { recursive: true, force: true }));
  fs.cpSync(path.join(__dirname, 'recorded'), temp, { recursive: true });
  const file = path.join(temp, 'observations.json');
  assert.equal(gradeBundle(file).isl.changesDetected, 2);
  const target = path.join(temp, 'held-02/isl/foundry.json');
  fs.appendFileSync(target, ' ');
  assert.throws(() => gradeBundle(file), /checksum mismatch/);
});
