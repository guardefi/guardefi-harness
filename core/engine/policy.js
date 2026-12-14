// Policy: the intended permission and behaviour changes of one upgrade,
// written down so they can be told apart from regressions.
//
//   {
//     "version": 1,
//     "exceptions": [
//       { "rule": "capability", "function": "burn(uint256)", "target": "...", "class": "...", "reason": "..." }
//     ]
//   }
//
// An exception names one finding by its rule plus the function, target and
// kind of caller the finding reports. A field left out matches anything, but
// at least one of function and class must be given, and so must a reason.
// Only behavioural findings can be accepted; a broken layout, a new dangerous
// opcode, an outsider reaching the proxy slots, an opened implementation and
// anything unverified cannot.
//
// The file is plain data on purpose: it can be written by hand today and
// emitted from an ISL contract later without the engine changing.
const fs = require('node:fs');
const { cast } = require('../tools');

const RULES = ['guard', 'mutation', 'value', 'capability', 'upgrade-lost'];
const KEYS = ['rule', 'function', 'target', 'class', 'reason'];

function parsePolicy(text) {
  const policy = JSON.parse(text);
  if (policy.version !== 1 || !Array.isArray(policy.exceptions)) throw new Error('policy must have "version": 1 and an "exceptions" list');
  for (const e of policy.exceptions) {
    if (!RULES.includes(e.rule)) throw new Error(`policy exception has an unknown or unacceptable rule: ${e.rule}`);
    if (!e.function && !e.class) throw new Error('policy exception must name a function or a kind of caller');
    if (!e.reason || !String(e.reason).trim()) throw new Error('policy exception must give a reason');
    for (const k of Object.keys(e)) if (!KEYS.includes(k)) throw new Error(`policy exception has an unknown field: ${k}`);
  }
  return policy;
}

function loadPolicy(file) {
  return parsePolicy(fs.readFileSync(file, 'utf8'));
}

function matchException(e, finding) {
  if (e.rule !== finding.rule) return false;
  return ['function', 'target', 'class'].every((k) => e[k] === undefined || e[k] === finding[k]);
}

/** Stable text of a policy: keys sorted, exceptions sorted, no whitespace. */
function canonical(policy) {
  const rows = (policy?.exceptions || []).map((e) => JSON.stringify(Object.fromEntries(KEYS.filter((k) => e[k] !== undefined).map((k) => [k, e[k]]))));
  return `{"version":1,"exceptions":[${rows.sort().join(',')}]}`;
}

/** What the chain binds: zero for "no exceptions", else keccak256 of the canonical text. */
async function policyHash(policy) {
  if (!policy || policy.exceptions.length === 0) return '0x' + '0'.repeat(64);
  return cast(['keccak', '0x' + Buffer.from(canonical(policy), 'utf8').toString('hex')]);
}

module.exports = { parsePolicy, loadPolicy, matchException, canonical, policyHash, RULES };
