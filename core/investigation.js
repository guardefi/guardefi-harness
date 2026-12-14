const { digestOf, verifyEvidence } = require('./evidence');
const { readTimeline, UPGRADED } = require('./timeline');
const { HASH } = require('./rpc');

const schema = 'guardefi.upgrade-investigation.v1';
const address = /^0x[0-9a-f]{40}$/;
const natural = /^(0|[1-9][0-9]{0,77})$/;
const checksum = /^[0-9a-f]{64}$/;
const valid = (value, re) => typeof value === 'string' && re.test(value);

function observation(snapshot) {
  const { chainId, proxy, start, end, endHash } = snapshot;
  const events = snapshot.events.map(({ block, logIndex, transaction, implementation, bytecodeHash }) =>
    ({ block, logIndex, transaction, implementation, bytecodeHash }));
  return { chainId, proxy, start, end, endHash, topic: UPGRADED, events };
}

function createInvestigation(snapshot, getEvidence) {
  const evidence = new Map();
  for (const event of snapshot.events) {
    for (const { id } of event.evidence) {
      if (evidence.has(id)) {
        if (evidence.get(id).bytecodeHash !== event.bytecodeHash) throw new Error('Evidence hash differs from the upgrade log.');
        continue;
      }
      const packet = getEvidence(id);
      const digest = verifyEvidence(packet);
      if (packet.run.id !== id || packet.run.candidate.bytecodeHash.toLowerCase() !== event.bytecodeHash) throw new Error('Evidence hash differs from the upgrade log.');
      evidence.set(id, { digest, bytecodeHash: event.bytecodeHash, verdict: packet.run.verdict, completedAt: packet.run.completedAt });
    }
  }
  const body = { schema, observedAt: snapshot.observedAt, confirmation: snapshot.confirmation, observation: observation(snapshot),
    releaseEvidence: [...evidence.values()], scope: 'GuardeFi Upgraded(address,bytes32) logs in the recorded inclusive block range. Hashes are event data. Matching local evidence does not establish historical approvals, audit scope, or active enforcement.' };
  const report = { ...body, integrity: { algorithm: 'SHA-256', canonicalization: 'sorted-json-v1', digest: digestOf(body) } };
  verifyInvestigation(report);
  return report;
}

function verifyInvestigation(report, expected) {
  if (report?.schema !== schema) throw new Error('Unsupported investigation schema.');
  const { integrity, ...body } = report;
  if (integrity?.algorithm !== 'SHA-256' || integrity.canonicalization !== 'sorted-json-v1' ||
      !valid(integrity.digest, checksum) || digestOf(body) !== integrity.digest || (expected !== undefined && expected !== integrity.digest))
    throw new Error('Investigation checksum mismatch.');
  const o = body.observation;
  if (!Number.isFinite(Date.parse(body.observedAt)) || !['finalized', '12-block depth'].includes(body.confirmation) ||
      !o || o.topic !== UPGRADED || !valid(o.proxy, address) || !valid(o.chainId, natural) || !valid(o.endHash, HASH) ||
      !valid(o.start, natural) || !valid(o.end, natural) || BigInt(o.start) > BigInt(o.end) || BigInt(o.end) - BigInt(o.start) >= 1000n ||
      !Array.isArray(o.events) || !Array.isArray(body.releaseEvidence)) throw new Error('Invalid investigation scope.');
  const hashes = new Set();
  const seen = new Set();
  for (const event of o.events) {
    if (!event || !valid(event.block, natural) || !valid(event.logIndex, natural) || !valid(event.transaction, HASH) ||
        !valid(event.implementation, address) || !valid(event.bytecodeHash, HASH) ||
        BigInt(event.block) < BigInt(o.start) || BigInt(event.block) > BigInt(o.end)) throw new Error('Invalid investigation event.');
    const key = event.block + '/' + event.logIndex;
    if (seen.has(key)) throw new Error('Duplicate investigation event.');
    seen.add(key);
    hashes.add(event.bytecodeHash);
  }
  const references = new Set();
  for (const ref of body.releaseEvidence) {
    if (!ref || references.has(ref.digest) || !hashes.has(ref.bytecodeHash) || !valid(ref.digest, checksum) ||
        !['SHIP', 'NO_SHIP', 'UNVERIFIED'].includes(ref.verdict) || !Number.isFinite(Date.parse(ref.completedAt))) throw new Error('Invalid evidence reference.');
    references.add(ref.digest);
  }
  return integrity.digest;
}

async function replayInvestigation(report, rpcUrl) {
  const digest = verifyInvestigation(report);
  const { proxy, start, end } = report.observation;
  const snapshot = await readTimeline({ rpcUrl, proxy, fromBlock: start, toBlock: end });
  if (report.confirmation === 'finalized' && snapshot.confirmation !== 'finalized') throw new Error('Replay RPC could not confirm finality for this investigation.');
  if (digestOf(observation(snapshot)) !== digestOf(report.observation)) throw new Error('Replay differs from the recorded chain, block hash, or upgrade events.');
  return { digest, chainId: snapshot.chainId, endHash: snapshot.endHash, matchedEvents: snapshot.events.length };
}

module.exports = { createInvestigation, verifyInvestigation, replayInvestigation };
