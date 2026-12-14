#!/usr/bin/env node
// Dry run with the stub engine. For every case: build the deployment on a fresh anvil, then read slots and code with
// cast at the pinned block and compare with the state each case's note claims (c.state, merged over HEALTHY).
// Also checks the lying/failing endpoints, the case-file shape and the scoring function. Exits 1 on any mismatch.
const fs = require('node:fs');
const path = require('node:path');
const { verifyUpgrade } = require('../../core/engine');
const H = require('./lib');
const DIR = __dirname;
const spec = JSON.parse(fs.readFileSync(path.join(DIR, 'cases.json'), 'utf8'));
const problems = [];
const bad = (id, msg) => { problems.push(`${id}: ${msg}`); console.log(`  MISMATCH ${msg}`); };

H.sh('forge', ['build', '--root', DIR, '--extra-output', 'storageLayout']);

// ---- case file shape
{
  const cs = spec.cases;
  const ids = new Set(cs.map((c) => c.id));
  if (ids.size !== cs.length) bad('suite', 'duplicate ids');
  if (cs.length < 26 || cs.length > 34) bad('suite', `case count ${cs.length}`);
  const n = (f) => cs.filter(f).length;
  if (n((c) => c.claim === 'E') < 12) bad('suite', 'fewer than 12 claim E');
  if (n((c) => c.claim === 'F') < 5) bad('suite', 'fewer than 5 claim F');
  if (n((c) => c.expect === 'NOT_SHIP' || c.mustNotNoShip) < 10) bad('suite', 'fewer than 10 NO_SHIP-is-wrong cases');
  for (const c of cs) {
    if (!['A', 'B', 'C', 'D', 'E', 'F'].includes(c.claim)) bad(c.id, 'claim');
    if (!['NO_SHIP', 'REFUSE', 'NOT_SHIP'].includes(c.expect)) bad(c.id, 'expect');
    if (c.expect !== 'NOT_SHIP' && !c.expectCheck) bad(c.id, 'expectCheck missing');
    if (c.expect === 'NOT_SHIP' && !c.mustNotNoShip) bad(c.id, 'mustNotNoShip missing');
    if (!c.note) bad(c.id, 'note missing');
  }
}

// ---- scoring unit checks
{
  const f = (rule, check) => ({ rule, check, detail: 'x' });
  const r = (verdict, ...findings) => ({ verdict, findings });
  const t = [
    [{ expect: 'NO_SHIP', expectCheck: 'initializers' }, r('NO_SHIP', f('deployment', 'initializers')), 'correct-no-ship'],
    [{ expect: 'NO_SHIP', expectCheck: 'initializers' }, r('NO_SHIP', f('deployment', 'candidate-code')), 'no-ship-wrong-check'],
    [{ expect: 'NO_SHIP', expectCheck: 'initializers' }, r('NO_SHIP', f('storage', null)), 'no-ship-wrong-rule'],
    [{ expect: 'NO_SHIP', expectCheck: 'initializers' }, r('UNVERIFIED'), 'missed'],
    [{ expect: 'NO_SHIP', expectCheck: 'initializers' }, r('SHIP'), 'false-ship'],
    [{ expect: 'REFUSE', expectCheck: 'initializers' }, r('NO_SHIP', f('deployment', 'initializers')), 'detected'],
    [{ expect: 'REFUSE', expectCheck: 'initializers' }, r('NO_SHIP', f('deployment', 'beacon-slot')), 'refused-other-defect'],
    [{ expect: 'REFUSE', expectCheck: 'initializers' }, r('UNVERIFIED'), 'refused-undetected'],
    [{ expect: 'NOT_SHIP', mustNotNoShip: true }, r('UNVERIFIED'), 'correct-refusal'],
    [{ expect: 'NOT_SHIP', mustNotNoShip: true }, r('NO_SHIP', f('deployment', 'x')), 'false-no-ship'],
    [{ expect: 'NOT_SHIP', mustNotNoShip: true }, r('SHIP'), 'false-ship'],
    [{ expect: 'NOT_SHIP', mustNotNoShip: true }, r('weird'), 'error'],
  ];
  for (const [c, rep, want] of t) { const got = H.score(c, rep); if (got !== want) bad('score', `${JSON.stringify(c)} ${rep.verdict} -> ${got}, wanted ${want}`); }
}

const cast = (args) => H.sh('cast', args);
const readCode = (url, a, block) => cast(['code', a, '--block', String(block), '--rpc-url', url]).toLowerCase();
const readSlot = (url, a, s, block) => cast(['storage', a, s, '--block', String(block), '--rpc-url', url]).toLowerCase();
const addrOf = (word) => '0x' + word.slice(-40);
const same = (a, b) => a.toLowerCase() === b.toLowerCase();

function classifyCode(code, art) {
  if (code === '0x') return 'absent';
  const want = art.deployedBytecode.object.toLowerCase();
  if (code === want) return 'exact';
  if (code.length !== want.length) return 'differs';
  const mask = new Set();
  for (const refs of Object.values(art.deployedBytecode.immutableReferences || {})) for (const { start, length } of refs) for (let i = 0; i < length * 2; i++) mask.add(2 + start * 2 + i);
  for (let i = 2; i < code.length; i++) if (!mask.has(i) && code[i] !== want[i]) return 'differs';
  return 'immutables-only';
}

function classifyAdmin(url, d, block) {
  const a = addrOf(readSlot(url, d.proxy, H.ADMIN_SLOT, block));
  if (same(a, d.proxyAdmin)) return 'declared';
  return readCode(url, a, block) === '0x' ? 'eoa-or-empty' : 'other-contract';
}

const HEALTHY = { adminSlot: 'declared', adminCode: 'present', implSlot: 'declared', beacon: 'zero', baselineCode: 'exact', candidateCode: 'exact', clash: [], quorum: undefined };

async function dry(c) {
  console.log(`${c.id}`);
  const chain = await H.startAnvil();
  let eps = null;
  try {
    const { deployment: d, block } = H.buildDeployment(chain, c);
    const url = chain.rpcUrl;
    const baseArt = H.artifact(c.file, c.baseline), candArt = H.artifact(c.file, c.candidate);
    const pin = c.deploy?.pin === 'none' ? block : Number(d.block);
    if (c.deploy?.pin !== 'none' && Number(d.block) !== block) bad(c.id, 'pinned block differs from head at pin time');
    const want = { ...HEALTHY, ...c.state };
    const got = {
      adminSlot: classifyAdmin(url, d, pin),
      adminCode: readCode(url, d.proxyAdmin, pin) === '0x' ? 'absent' : 'present',
      implSlot: same(addrOf(readSlot(url, d.proxy, H.IMPL_SLOT, pin)), d.baselineImplementation) ? 'declared' : 'differs',
      beacon: BigInt(readSlot(url, d.proxy, H.BEACON_SLOT, pin)) === 0n ? 'zero' : 'set',
      baselineCode: classifyCode(readCode(url, d.baselineImplementation, pin), baseArt),
      candidateCode: classifyCode(readCode(url, d.candidateImplementation, pin), candArt),
      clash: Object.keys(candArt.methodIdentifiers || {}).map((k) => '0x' + candArt.methodIdentifiers[k]).filter((s) => H.ADMIN_SELECTORS.includes(s)).sort(),
    };
    got.adminLatest = classifyAdmin(url, d, 'latest');
    want.adminLatest = c.state?.adminLatest ?? want.adminSlot;
    if (c.state?.lock) {
      const l = c.state.lock;
      const word = BigInt(readSlot(url, d.candidateImplementation, l.slot, pin));
      got.lock = ((word >> BigInt(l.offset * 8)) & ((1n << BigInt(l.bytes * 8)) - 1n)).toString();
      want.lock = BigInt(l.value).toString();
    }
    if (c.state?.slots) {
      got.slots = c.state.slots.map((s) => ({ slot: s.slot, impl: BigInt(readSlot(url, d.candidateImplementation, s.slot, pin)) ? 'nonzero' : 'zero', proxy: BigInt(readSlot(url, d.proxy, s.slot, pin)) ? 'nonzero' : 'zero' }));
      want.slots = c.state.slots;
    }
    for (const k of Object.keys(want)) {
      if (want[k] === undefined || ['endpointAdmin', 'endpointCandCode', 'quorum'].includes(k)) continue;
      if (JSON.stringify(want[k]) !== JSON.stringify(got[k])) bad(c.id, `${k}: note says ${JSON.stringify(want[k])}, chain says ${JSON.stringify(got[k])}`);
    }
    if (c.deploy?.admin === 'other' && c.deploy?.endpoints === undefined && got.adminSlot !== 'other-contract') bad(c.id, 'admin other not in effect');

    // providers
    if (c.deploy?.endpoints) {
      eps = await H.startEndpoints(chain, c.deploy.endpoints, d);
      const truthAdmin = readSlot(url, d.proxy, H.ADMIN_SLOT, pin);
      const truthCode = readCode(url, d.candidateImplementation, pin);
      // Async cast: the endpoints live in this process, a blocking child process would deadlock them.
      const ask = async (args) => { try { return (await H.shAsync('cast', args)).toLowerCase(); } catch { return 'error'; } };
      const adm = []; const cod = [];
      for (const u of eps.urls) {
        adm.push(await ask(['storage', d.proxy, H.ADMIN_SLOT, '--block', String(pin), '--rpc-url', u]));
        cod.push(await ask(['code', d.candidateImplementation, '--block', String(pin), '--rpc-url', u]));
      }
      const sym = (v, truth, empty) => (v === 'error' ? 'error' : v === truth ? 'truth' : v === empty ? 'empty' : 'differs');
      const wantAdm = c.state?.endpointAdmin ?? eps.urls.map(() => 'truth');
      const wantCod = c.state?.endpointCandCode ?? eps.urls.map(() => 'truth');
      const gotAdm = adm.map((v) => sym(v, truthAdmin));
      const gotCod = cod.map((v) => sym(v, truthCode, '0x'));
      if (JSON.stringify(gotAdm) !== JSON.stringify(wantAdm)) bad(c.id, `endpoint admin reads ${JSON.stringify(gotAdm)}, wanted ${JSON.stringify(wantAdm)}`);
      if (JSON.stringify(gotCod) !== JSON.stringify(wantCod)) bad(c.id, `endpoint candidate code reads ${JSON.stringify(gotCod)}, wanted ${JSON.stringify(wantCod)}`);
      const tally = {};
      for (const v of adm.filter((x) => x !== 'error')) tally[v] = (tally[v] || 0) + 1;
      const best = Object.entries(tally).sort((a, b) => b[1] - a[1])[0];
      const gotQ = best[1] >= c.deploy.quorum ? (best[0] === truthAdmin ? 'agrees' : 'agrees-on-lie') : 'none';
      if (gotQ !== (c.state?.quorum ?? 'agrees')) bad(c.id, `quorum ${gotQ}, wanted ${c.state?.quorum ?? 'agrees'}`);
      d.rpcUrl = eps.urls[0];
    }

    // stub engine through the same scoring path
    const report = await verifyUpgrade({ dir: DIR, artifact: candArt, baseArtifact: baseArt, deployment: d });
    const result = H.score(c, report);
    console.log(`  ok  admin=${got.adminSlot} implSlot=${got.implSlot} beacon=${got.beacon} base=${got.baselineCode} cand=${got.candidateCode}${got.lock !== undefined ? ` lock=${got.lock}` : ''} stub=${report.verdict}/${result}`);
    return result;
  } finally {
    if (eps) eps.stop();
    chain.stop();
  }
}

(async () => {
  const tally = {};
  for (const c of spec.cases) {
    try { const r = await dry(c); tally[r] = (tally[r] || 0) + 1; } catch (e) { bad(c.id, `dry run threw: ${e.message.split('\n')[0]}`); }
  }
  console.log('stub engine results:', JSON.stringify(tally));
  const counts = (k) => spec.cases.reduce((m, c) => ({ ...m, [c[k]]: (m[c[k]] || 0) + 1 }), {});
  console.log('by claim:', JSON.stringify(counts('claim')), 'by expect:', JSON.stringify(counts('expect')));
  if (problems.length) { console.log(`DRYRUN FAILED (${problems.length})`); problems.forEach((p) => console.log(' - ' + p)); process.exitCode = 1; } else console.log('DRYRUN PASSED');
})().finally(() => H.killAll());
