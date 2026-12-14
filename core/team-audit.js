'use strict';

const { createHash } = require('node:crypto');
const fs = require('node:fs/promises');
const { canonical } = require('./canonical-json');
const { trustedAuditKeys, verifyCheckpointSignature } = require('./audit-signature');

const MAX_EVENTS = 10000;
const MAX_BYTES = 32 * 1024 * 1024;
const TEAM = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
const DIGEST = /^[0-9a-f]{64}$/;
const fail = message => { throw new Error(message); };

function checkpointFor(team, head) {
  if (typeof team !== 'string' || !TEAM.test(team) ||
      typeof head?.seq !== 'string' || !/^[1-9]\d{0,17}$/.test(head.seq) ||
      typeof head.digest !== 'string' || !DIGEST.test(head.digest)) {
    fail('Missing or invalid team audit checkpoint. Check the Cloud service version.');
  }
  if (BigInt(head.seq) > BigInt(MAX_EVENTS)) fail('More than 10,000 audit events. Use the paginated Cloud API.');
  return [team, head.seq, head.digest].join(':');
}

function verifyTeamAudit(packet, expected, keys = trustedAuditKeys()) {
  const { team, events, checkpoint } = packet || {};
  if (typeof expected !== 'string' || checkpointFor(team, checkpoint) !== expected) {
    fail('This export does not match the supplied team checkpoint.');
  }
  const signer = verifyCheckpointSignature(team, checkpoint, keys);
  if (Object.keys(packet).length !== 3 || Object.keys(checkpoint).length !== (signer ? 3 : 2)) {
    fail('Unexpected fields in the team audit export.');
  }
  if (!Array.isArray(events) || events.length !== Number(checkpoint.seq)) {
    fail('The event count differs from the checkpoint.');
  }
  let previous = '0'.repeat(64);
  for (const [index, item] of events.entries()) {
    const { digest, ...event } = item || {};
    if (event.seq !== String(index + 1) || event.prevDigest !== previous || Object.hasOwn(event, 'orgId') ||
        digest !== createHash('sha256').update(canonical({ ...event, orgId: team })).digest('hex')) {
      fail(`Audit integrity check failed at event ${index + 1}.`);
    }
    previous = digest;
  }
  if (previous !== checkpoint.digest) fail('The final event differs from the checkpoint.');
  return { team, count: events.length, checkpoint: expected, signer };
}

// Freeze the first page's boundary. New writes belong to the next export.
async function collectTeamAudit(team, fetchPage, keys = trustedAuditKeys()) {
  const events = [];
  let checkpoint, expected;
  let bytes = 0;
  do {
    const page = await fetchPage(events.at(-1)?.seq);
    if (page?.teamId !== team || !Array.isArray(page.events) || !page.events.length || page.events.length > 100) {
      fail('Missing or unexpected team audit page.');
    }
    if (!checkpoint) {
      expected = checkpointFor(team, page.checkpoint);
      checkpoint = { ...page.checkpoint };
      verifyCheckpointSignature(team, checkpoint, keys);
    }
    for (const event of page.events) {
      if (event?.seq !== String(events.length + 1)) fail('Unexpected team audit sequence.');
      bytes += Buffer.byteLength(JSON.stringify(event));
      if (bytes > MAX_BYTES) fail('Export exceeds 32 MiB. Use the paginated Cloud API.');
      events.push(event);
      if (events.length === Number(checkpoint.seq)) break;
    }
  } while (events.length < Number(checkpoint.seq));
  const packet = { team, checkpoint, events };
  const result = verifyTeamAudit(packet, expected, keys);
  const json = JSON.stringify(packet, null, 2);
  if (Buffer.byteLength(json) > MAX_BYTES) fail('Export exceeds 32 MiB. Use the paginated Cloud API.');
  return { json, result };
}

async function verifyAuditFile(file, expected) {
  const handle = await fs.open(file, 'r');
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > MAX_BYTES) fail('Choose a team audit JSON file up to 32 MiB.');
    let packet;
    try { packet = JSON.parse(await handle.readFile('utf8')); }
    catch { fail('Could not read the team audit JSON file.'); }
    return verifyTeamAudit(packet, expected);
  } finally { await handle.close(); }
}

module.exports = { collectTeamAudit, verifyTeamAudit, verifyAuditFile };

if (require.main === module) {
  if (process.argv.length !== 4) {
    console.error('Usage: node core/team-audit.js FILE TEAM:SEQUENCE:SHA256');
    process.exitCode = 2;
  } else {
    verifyAuditFile(process.argv[2], process.argv[3])
      .then(result => console.log(JSON.stringify(result)))
      .catch(error => { console.error(error.message); process.exitCode = 1; });
  }
}
