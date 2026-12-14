// Review and bind canonical ISL independently of the project that proposed it.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createPrivateKey, createPublicKey, sign, verify } = require('node:crypto');
const { canonical } = require('../core/canonical-json');
const { compileISL, compileBehaviorISL } = require('../core/isl-compiler');
const { detectISLProfile } = require('../core/isl-firewall');
const { recognizePackage } = require('../core/isl/packages');
const { keccak256 } = require('../core/keccak');
const { sha256 } = require('./source-binding');

const schema = 'guardefi.approved-constitution.v1';
const domain = 'GuardeFi.ConstitutionApproval.v1\0';
const hex = /^[a-f0-9]{64}$/;
const digest = value => sha256(canonical(value));
const cmp = (a,b) => a < b ? -1 : a > b ? 1 : 0;

const { bytes, read, saveNew, keyOf } = require('./constitution-io');

function compileRule(source, abi) {
  recognizePackage(source);
  const profile = detectISLProfile(source);
  const compiled = profile === 'getter' ? compileISL(source, abi) : compileBehaviorISL(source, abi);
  if (compiled.properties.length !== 1) throw new Error('Each reviewed rule must declare exactly one property.');
  return { compiler: compiled.compiler, profile, property: compiled.properties[0] };
}

function inspectDraft(draftFile, artifactFile, evidenceRoot) {
  const { digest: declared, ...draft } = read(draftFile);
  if (!hex.test(declared) || digest(draft) !== declared || draft.schema !== 'guardefi.constitution-draft.v1' ||
      draft.status !== 'draft' || draft.authorized !== false || !Array.isArray(draft.rules) || !draft.rules.length || draft.rules.length > 64) {
    throw new Error('Invalid draft checksum or no bounded set of proposed rules.');
  }
  if (draft.reviewInputs?.unresolved?.some(i=>i.requiresDecision)) throw new Error('Resolve conflicting or unsupported declared constraints in project evidence before approval.');
  const root = fs.realpathSync(evidenceRoot || path.dirname(path.resolve(draftFile)));
  const artifact = bytes(artifactFile, 32 * 1024 * 1024);
  const parsed = JSON.parse(artifact);
  const abi = parsed.abi;
  if (!Array.isArray(abi) || abi.length > 4096) throw new Error('Supply a built artifact containing its ABI.');
  const artifactDigest = sha256(artifact);
  if (draft.suppliedArtifact && draft.suppliedArtifact.sha256 !== artifactDigest) throw new Error('Artifact changed since generation.');
  const names = new Set(draft.rules.map(rule => rule.contract));
  const [name] = names;
  if (names.size !== 1 || !/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(name) || (parsed.contractName || path.basename(artifactFile, '.json')) !== name) {
    throw new Error('Select one contract, with a matching named artifact, for independent review.');
  }
  const ids = new Set();
  const rules = draft.rules.map(rule => {
    if (typeof rule.source !== 'string' || sha256(rule.source) !== rule.sourceSha256 || rule.status !== 'inferred' ||
        !Array.isArray(rule.sources) || !rule.sources.length || !rule.sources.every(s => s?.path && hex.test(s.sha256)) ||
        !rule.rationale || !rule.confidence || !rule.verificationStrategy || !rule.limitations?.length) throw new Error('Incomplete rule provenance.');
    const binding = compileRule(rule.source, abi);
    if (binding.property.id !== rule.id || ids.has(rule.id.toLowerCase()) || rule.id.length > 95) throw new Error('Ambiguous or inconsistent property identifier.');
    ids.add(rule.id.toLowerCase());
    const reviewed = { ...rule, binding };
    require('./developer-project').checkCitations(reviewed,root,abi);
    return reviewed;
  }).sort((a,b) => cmp(a.id, b.id));
  const proxyPolicy = require('./constitution-proxy').policyFromRules(rules);
  const templateProfile = /^(uups|transparent|beacon)-proxy@1\.0\.0$/.exec(draft.template || '')?.[1];
  if (templateProfile && proxyPolicy?.profile !== templateProfile) throw new Error('Proxy constitution template lacks its required deployment identity.');
  return { draftDigest: declared, artifactDigest, authoringContract: name, rules };
}

function readApproved(file, expected, trusted) {
  if (!file || !hex.test(expected) || !trusted) throw new Error('A protected constitution digest and independent reviewer key are required.');
  const record = read(file);
  const { body, digest: recorded, signature } = record;
  if (body?.schema !== schema || recorded !== expected || digest(body) !== expected) throw new Error('Approved constitution digest differs from pinned revision.');
  const key = keyOf(trusted);
  const signer = key.export({ format: 'der', type: 'spki' }).toString('base64');
  if (signature?.algorithm !== 'Ed25519' || signature.publicKey !== signer ||
      !verify(null, Buffer.from(domain + recorded), key, Buffer.from(signature.value, 'base64'))) throw new Error('Constitution signature does not match trusted reviewer.');
  if (!Number.isSafeInteger(body.revision) || body.revision < 1 || !(body.revision === 1 ? body.parentDigest === null : hex.test(body.parentDigest)) ||
      !Array.isArray(body.rules) || !body.rules.length || body.rules.length > 64 || !body.protocol || !hex.test(body.draftDigest) ||
      !hex.test(body.artifactDigest) || !body.rules.every(r => r.sourceSha256 === sha256(r.source) && r.binding?.property?.id === r.id)) {
    throw new Error('Invalid approved constitution contents.');
  }
  return record;
}

function ruleChange(prev, next) {
  if (canonical(prev.proxyIdentity || null) !== canonical(next.proxyIdentity || null)) return 'changed';
  if (prev.sourceSha256 === next.sourceSha256 && canonical(prev.binding) === canonical(next.binding)) {
    const context = r => ({ rationale: r.rationale, verificationStrategy: r.verificationStrategy,
      limitations: r.limitations, finding: r.finding || null, confidence: r.confidence });
    return canonical(context(prev)) === canonical(context(next)) ? null : 'changed';
  }
  const a = prev.binding.property, b = next.binding.property;
  if (a.kind === 'uint' && b.kind === 'uint' && a.op === b.op && a.abiType === b.abiType && a.signature === b.signature && a.literal !== b.literal) {
    if (['<', '<=', '>', '>='].includes(a.op)) {
      const larger = BigInt(b.literal) > BigInt(a.literal);
      return larger === a.op.startsWith('<') ? 'weakened' : 'strengthened';
    }
  }
  return 'changed';
}

function compareRevision(prior, proposal) {
  const old = new Map(prior.body.rules.map(r => [r.id, r]));
  const next = new Map(proposal.rules.map(r => [r.id, r]));
  const changes = [];
  for (const id of [...new Set([...old.keys(), ...next.keys()])].sort()) {
    const a = old.get(id), b = next.get(id);
    const kind = !a ? 'added' : !b ? 'removed' : ruleChange(a,b);
    if (kind) changes.push({ id, kind, before: a?.sourceSha256 ?? null, after: b?.sourceSha256 ?? null,
      beforeBinding: a?.binding ?? null, afterBinding: b?.binding ?? null,
      ...(a?.proxyIdentity || b?.proxyIdentity ? { beforeProxy: a?.proxyIdentity ?? null, afterProxy: b?.proxyIdentity ?? null } : {}) });
  }
  const report = { parentDigest: prior.digest, draftDigest: proposal.draftDigest, artifactDigest: proposal.artifactDigest, changes };
  return { ...report, changeDigest: digest(report), acknowledgmentRequired: changes.some(c => ['removed','weakened','changed'].includes(c.kind)) };
}

function runConstitutionCommand({ pos, opt, one }) {
  if (pos[0] === 'finding') return require('./constitution-assist-finding').findingCommand({pos,opt,one});
  if (pos[0] === 'templates') return require('./constitution-templates').templateCommand({ pos, opt, one }, { bytes, saveNew });
  const allowed = {
    approve: ['auditor-key','evidence-root','protocol','artifact','expected-draft','sign','out','previous','parent-digest','reviewer-key','accept-change'],
    diff: ['evidence-root','artifact','parent-digest','reviewer-key'],
    verify: ['constitution-digest','reviewer-key'],
  }[pos[0]];
  if (!Array.isArray(allowed) || pos.length !== (pos[0] === 'diff' ? 3 : 2) ||
      Object.entries(opt).some(([k,v]) => (k !== 'json' && !allowed.includes(k)) || v.length !== 1)) throw new Error('Invalid constitution command or options.');
  if (pos[0] === 'verify') {
    const record = readApproved(pos[1], one('constitution-digest'), one('reviewer-key'));
    return { report: { verified: true, ...summary(record), executionAuthorized: false }, exitCode: 0 };
  }
  if (!one('artifact')) throw new Error('Supply the reviewed contract artifact with --artifact.');
  const proposal = inspectDraft(pos[pos.length - 1], one('artifact'), one('evidence-root'));
  const previous = pos[0] === 'diff' ? pos[1] : one('previous');
  const parent = previous ? readApproved(previous, one('parent-digest'), one('reviewer-key')) : null;
  if (!parent && ['parent-digest','reviewer-key','accept-change'].some(k => opt[k])) throw new Error('Revision options require a verified --previous revision.');
  const comparison = parent ? compareRevision(parent, proposal) : null;
  if (pos[0] === 'diff') return { report: comparison, exitCode: comparison.acknowledgmentRequired ? 3 : 0 };
  if (one('expected-draft') !== proposal.draftDigest) throw new Error('Supply the exact draft digest independently reviewed.');
  if (!one('sign') || !one('out')) throw new Error('Approval requires local --sign and new --out paths.');
  if (comparison?.acknowledgmentRequired && one('accept-change') !== comparison.changeDigest) throw new Error('Changed guarantees need explicit --accept-change ' + comparison.changeDigest);
  const protocol = one('protocol');
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}$/.test(protocol || '') || (parent && protocol !== parent.body.protocol)) throw new Error('Invalid or changed protocol identity.');
  const key = createPrivateKey(bytes(one('sign'), 16384));
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('Approval needs an Ed25519 private key.');
  require('./constitution-assist-finding').assertFindingRules(proposal.rules, one('auditor-key'), createPublicKey(key).export({type:'spki',format:'der'}).toString('base64'));
  const body = { schema, protocol, revision: parent ? parent.body.revision + 1 : 1, parentDigest: parent?.digest ?? null,
    acceptedChange: comparison?.acknowledgmentRequired ? comparison.changeDigest : null, ...proposal };
  const id = digest(body);
  const record = { body, digest: id, signature: { algorithm: 'Ed25519', publicKey: createPublicKey(key).export({ type: 'spki', format: 'der' }).toString('base64'),
    value: sign(null, Buffer.from(domain + id), key).toString('base64') } };
  saveNew(one('out'), record);
  return { report: { ...summary(record), file: one('out'), executionAuthorized: false }, exitCode: 0 };
}

function summary(record) {
  const { protocol, revision, parentDigest, rules } = record.body;
  return { protocol, revision, digest: record.digest, parentDigest,
    rules: rules.map(r => ({ id: r.id, sourceSha256: r.sourceSha256, profile: r.binding.profile })) };
}

function assertConstitutionBinding(binding, args, gate) {
  const record = approvedFromArgs(args);
  if (!record || !binding || canonical(summary(record)) !== canonical(binding)) throw new Error('Certificate constitution binding differs from trusted revision.');
  require('./constitution-proxy').assertProxyReceipt(record.body.rules, gate);
  return true;
}

function approvedFromArgs({ opt, one }) {
  const keys = ['constitution', 'constitution-digest', 'reviewer-key'];
  if (!keys.some(k => Object.hasOwn(opt,k))) return null;
  if (!keys.every(k => opt[k]?.length === 1)) throw new Error('Supply one each of --constitution, --constitution-digest and --reviewer-key.');
  return readApproved(...keys.map(one));
}

function intentPolicy(constitution) {
  const { POLICY_SCHEMA } = require('./release-policy');
  return { schema: POLICY_SCHEMA, name: 'Approved constitution ' + constitution.protocol, version: String(constitution.revision),
    guarantees: constitution.rules.map(({ id, profile }) => ({
      id: 'constitution.' + id.toLowerCase(), statement: 'The modeled ' + (profile === 'getter' ? 'getter invariant transition' : 'behavior') + ' preserves ' + id,
      evidence: ['spec:isl.' + (profile === 'getter' ? 'transition' : 'behavior') + '.' + id.toLowerCase()], mandatory: true, accepts: ['bounded', 'proven'],
    })) };
}

async function proveRelease({ dir, candidate, baseline, deployment, deploymentRead = null, args }) {
  const { prove } = require('../core/prove');
  const record = approvedFromArgs(args);
  if (!record) {
    if (Object.keys(args.opt).some(k => k.startsWith("constitution-"))) throw new Error("Constitution state options require a pinned approved constitution.");
    return { proof: await prove(dir, candidate, baseline, { deployment, deploymentRead }), constitution: null, constitutionGate: null };
  }
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-intent-'));
  try {
    const specDir = path.join(dir, 'spec');
    const existing = fs.existsSync(specDir) ? fs.readdirSync(specDir).filter(f => f.endsWith('.isl')).sort().map(f => path.join(specDir,f)) : [];
    const existingDigests = existing.map(file => sha256(bytes(file, 24 * 1024)));
    const files = [...existing], hashes = [...existingDigests];
    for (const rule of record.body.rules) {
      if (hashes.includes(rule.sourceSha256)) continue;
      const file = path.join(tmp, rule.sourceSha256 + '.isl');
      fs.writeFileSync(file, rule.source, { flag: 'wx' });
      files.push(file);
      hashes.push(rule.sourceSha256);
    }
    const proof = await prove(dir, candidate, baseline, { deployment, deploymentRead, islFiles: files });
    const report = proof.intentReport;
    const expected = hashes.length === 1 ? hashes[0] : sha256(hashes.join(':'));
    if (report?.islSha256 !== expected || report?.receipt?.subject?.candidate?.bytecodeHash !== proof.codehash) throw new Error('Verifier did not bind all named ISL inputs to the release candidate.');
    const { findArtifact, loadArtifacts } = require('./artifacts');
    const artifact = findArtifact((await loadArtifacts(dir, { build: false })).artifacts, candidate);
    if (!artifact.deployedBytecode || keccak256(artifact.deployedBytecode) !== proof.codehash) throw new Error('Candidate artifact differs from the verified runtime.');
    for (const rule of record.body.rules) {
      const binding = compileRule(rule.source, artifact.abi);
      if (canonical(binding) !== canonical(rule.binding)) throw new Error('Candidate reinterprets the reviewed ABI or compiler binding for ' + rule.id);
      if (report.decision === 'SHIP' && (!report.declaredInvariants.includes(rule.id) || !report.claims.some(c =>
          c.id === 'isl.' + (binding.profile === 'getter' ? 'transition' : 'behavior') + '.' + rule.id && c.mandatory && c.outcome === 'satisfied'))) {
        throw new Error('Intent report lacks mandatory proof coverage for ' + rule.id);
      }
    }
    const constitutionGate = await require('./constitution-state').getterState(record, proof, deployment, args);
    return { proof, constitution: summary(record), constitutionGate };
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
}

module.exports = { approvedFromArgs, runConstitutionCommand, proveRelease, assertConstitutionBinding, intentPolicy };
