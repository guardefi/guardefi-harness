#!/usr/bin/env node
// Print a results file as Markdown, with each question kept separate:
// verification coverage, proof bounds, unresolved properties, false approvals,
// false refusals and execution time.
//   node bench/summarize.js [results.json]
const fs = require('node:fs');
const path = require('node:path');

const file = path.resolve(process.argv[2] || path.join(__dirname, 'results.json'));
const r = JSON.parse(fs.readFileSync(file, 'utf8'));
const cases = r.cases;
const out = [];
const line = (s = '') => out.push(s);
const pct = (n, d) => (d ? `${Math.round((100 * n) / d)}%` : '-');
const q = (xs, p) => (xs.length ? [...xs].sort((a, b) => a - b)[Math.min(xs.length - 1, Math.floor(p * xs.length))] : 0);
const s1 = (x) => `${x.toFixed(1)}s`;
const verdict = (c) => c.report.verdict || (c.report.error ? 'none' : '?');
// Reports before the assurance block: derive it from property statuses.
const assurance = (c) => {
  if (c.report.assurance) return c.report.assurance;
  const by = (statuses) => (c.report.properties || []).filter((p) => p.mandatory && statuses.includes(p.status)).map((p) => p.name);
  return { bounded: by(['bounded']), unresolved: by(['unresolved']), unverified: by(['timeout', 'error', 'unsupported']) };
};

line(`Suite \`${r.suite || 'main'}\`, frozen \`${r.frozen}\`, source \`${r.source.sha256}\`.`);
line(`Mode ${r.mode || 'gate'}; ${r.workers} worker(s); ${r.limitSeconds}s per case${r.maxLoad ? `; each case started when the 1-minute load average was at most ${r.maxLoad}` : ''}; ${r.cpus || '?'} CPUs.`);
const loads = cases.map((c) => c.load?.start).filter((x) => x !== undefined);
if (loads.length) line(`Load at case start: median ${q(loads, 0.5).toFixed(1)}, max ${Math.max(...loads).toFixed(1)}; gate missed for ${cases.filter((c) => c.load && c.load.gateMet === false).length} case(s).`);
line();

// ---- outcome table
const kinds = [...new Set(cases.map((c) => c.expect))];
line('## Outcomes');
line();
line('| Expected | Cases | Matched | False approval | False refusal | Unsupported |');
line('| --- | ---: | ---: | ---: | ---: | ---: |');
for (const k of kinds) {
  const mine = cases.filter((c) => c.expect === k);
  const n = (s) => mine.filter((c) => c.score === s).length;
  line(`| ${k} | ${mine.length} | ${n('pass')} | ${n('false-SHIP')} | ${n('false-positive') + n('miss')} | ${n('unsupported')} |`);
}
line();

// ---- false approvals and refusals
const falseShip = cases.filter((c) => c.expect !== 'SHIP' && verdict(c) === 'SHIP');
const matchedCases = cases.filter((c) => c.score === 'pass').length;
const scoredCases = cases.filter((c) => c.score !== 'unsupported').length;
line(`Agreement with oracle: ${matchedCases}/${cases.length} overall (${pct(matchedCases, cases.length)}), ${matchedCases}/${scoredCases} among scored decisions (${pct(matchedCases, scoredCases)}).`);
line(`Cases with a scored decision: ${scoredCases}/${cases.length} (${pct(scoredCases, cases.length)}).`);
line();
line('## False approvals');
line();
line(falseShip.length ? falseShip.map((c) => `- \`${c.id}\` (${c.expect}): SHIP`).join('\n') : 'None: no defective or permission-changing upgrade received SHIP.');
line();
const shipNo = cases.filter((c) => c.expect === 'SHIP' && verdict(c) !== 'SHIP');
const withFinding = shipNo.filter((c) => verdict(c) === 'NO_SHIP' && (c.report.findings || []).length);
line('## False refusals');
line();
line(`Expected SHIP cases blocked: ${shipNo.length}, including ${shipNo.filter((c) => verdict(c) === 'UNVERIFIED').length} UNVERIFIED.`);
line(`A safe upgrade refused with a finding is a false refusal. One refused only because verification was incomplete is inconclusive and listed under coverage.`);
line();
line(withFinding.length ? withFinding.map((c) => `- \`${c.id}\`: ${c.report.findings.map((f) => `${f.rule}/${f.category}${f.function ? ` ${f.function}` : ''}`).join(', ')}`).join('\n') : 'None.');
line();

// ---- coverage
line('## Verification coverage');
line();
const decided = cases.filter((c) => c.report.properties && !(assurance(c).unverified || []).length && !(assurance(c).unresolved || []).length);
line(`Every mandatory property decided (proven, bounded, accepted or violated): ${decided.length} of ${cases.length} (${pct(decided.length, cases.length)}).`);
const early = cases.filter((c) => (c.report.properties || []).some((p) => p.name === 'remaining'));
line(`Stopped at a confirmed rejection before checking the rest (gate mode): ${early.length}.`);
const none = cases.filter((c) => c.report.error);
line(`No report (case time limit or crash): ${none.length}${none.length ? ` — ${none.map((c) => `\`${c.id}\``).join(', ')}` : ''}.`);
line();
line('| Case | Expected | Verdict | Unverified properties | Score |');
line('| --- | --- | --- | --- | --- |');
for (const c of cases.filter((c) => c.score !== 'pass' || (assurance(c).unverified || []).length)) {
  const un = c.report.error ? c.report.error : [...(assurance(c).unverified || []), ...(assurance(c).unresolved || []).map((x) => `${x} (unresolved)`)].join(', ') || '-';
  line(`| \`${c.id}\` | ${c.expect} | ${verdict(c)} | ${un} | ${c.score} |`);
}
line();

// ---- bounds
line('## Proof bounds');
line();
const boundedProps = cases.filter((c) => (assurance(c).bounded || []).length);
line(`Cases with a property proven only within Halmos loop bounds: ${boundedProps.length}${boundedProps.length ? ` (${boundedProps.map((c) => `\`${c.id}\`: ${assurance(c).bounded.join(', ')}`).join('; ')})` : ''}.`);
const notes = new Map();
for (const c of cases) for (const n of c.report.notes?.bounded || []) notes.set(n.replace(/^[^:]+\(.*?\): /, '').replace(/^\S+\(.*?\): /, ''), (notes.get(n) || 0) + 1);
line();
line('Model bounds declared in reports (number of cases):');
line();
for (const [n, k] of [...notes].sort((a, b) => b[1] - a[1])) line(`- ${n} (${k})`);
line();

// ---- unresolved
line('## Unresolved properties');
line();
const unresolved = cases.filter((c) => (c.report.notes?.unresolved || []).length);
line(unresolved.length ? unresolved.map((c) => `- \`${c.id}\`: ${c.report.notes.unresolved.join('; ')}`).join('\n') : 'None.');
line();
const obligations = new Map();
for (const entry of cases) {
  const pending = new Set((entry.report.integrity?.obligations || []).map((obligation) => obligation.assumption || obligation.property));
  for (const key of pending) obligations.set(key, (obligations.get(key) || 0) + 1);
}
if (obligations.size) {
  line('Open proof integrity obligations by case count');
  line();
  for (const [name, count] of [...obligations].sort()) line(`- ${name}: ${count}`);
  line();
}

// ---- time
line('## Execution time');
line();
line('| Expected | Median | 90th percentile | Max | Hit the case limit |');
line('| --- | ---: | ---: | ---: | ---: |');
for (const k of kinds) {
  const t = cases.filter((c) => c.expect === k).map((c) => c.seconds);
  const capped = cases.filter((c) => c.expect === k && /timeout after/.test(c.report.error || '')).length;
  line(`| ${k} | ${s1(q(t, 0.5))} | ${s1(q(t, 0.9))} | ${s1(Math.max(...t))} | ${capped} |`);
}
const matched = cases.filter((c) => c.score === 'pass').map((c) => c.seconds);
line();
line(`Matched cases: median ${s1(q(matched, 0.5))}, max ${s1(Math.max(0, ...matched))}. Total wall time of cases: ${s1(cases.reduce((a, c) => a + c.seconds, 0))}.`);
if (Number.isFinite(r.runWallSeconds)) line(`Elapsed run wall time: ${s1(r.runWallSeconds)}.`);
const resources = cases.map((c) => c.resources).filter(Boolean);
if (resources.length) {
  const cpu = resources.map((c) => c.cpuSeconds);
  const memory = resources.map((c) => c.peakMemoryBytes);
  line(`Process-tree resource measurements (${resources.length}/${cases.length} cases, ${r.resourceAccounting}): CPU ${s1(cpu.reduce((total, value) => total + value, 0))} total, ${s1(q(cpu, 0.5))} median per case. Peak cgroup memory ${Math.max(...memory)} bytes maximum, ${q(memory, 0.5)} bytes median per case.`);
} else {
  line('Process-tree CPU and peak memory measurements unavailable.');
}

console.log(out.join('\n'));
