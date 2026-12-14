// A finding-to-ISL mapping has a separate signature from the protocol constitution.
const path = require('node:path');
const crypto = require('node:crypto');
const { canonical } = require('../core/canonical-json');
const { sha256 } = require('./source-binding');
const { compileISL, compileBehaviorISL } = require('../core/isl-compiler');
const { detectISLProfile } = require('../core/isl-firewall');
const { recognizePackage } = require('../core/isl/packages');
const { evaluateGetter } = require('../core/isl/getter-reading');
const { bytes, read, saveNew, keyOf } = require('./constitution-io');

const domain = 'GuardeFi.AuditFindingMapping.v1\0';
const schema = 'guardefi.audit-finding-mapping.v1';
const digestOf = (obj) => sha256(canonical(obj));
const spki = (key) => key.export({ format: 'der', type: 'spki' }).toString('base64');
const exact = /^[a-f0-9]{64}$/;
const utf8 = (data) => new TextDecoder('utf-8', { fatal: true }).decode(data);

function bind(source, abi) {
  recognizePackage(source);
  const profile = detectISLProfile(source);
  const compiled = profile === 'getter' ? compileISL(source, abi) : compileBehaviorISL(source, abi);
  if (compiled.properties.length !== 1) throw new Error('Map one audit finding to exactly one executable property.');
  return { profile, compiler: compiled.compiler, property: compiled.properties[0] };
}

function cite(file, lines) {
  const raw = bytes(file, 2 * 1024 * 1024),
    text = utf8(raw).split(/\r?\n/);
  const m = /^([1-9][0-9]{0,5})-([1-9][0-9]{0,5})$/.exec(lines);
  if (!m || +m[2] < +m[1] || +m[2] - +m[1] > 39 || +m[2] > text.length)
    throw new Error('Choose an existing finding excerpt of 1–40 lines (e.g. --lines 2-4).');
  const excerpt = text.slice(+m[1] - 1, +m[2]).join('\n');
  if (!excerpt.trim() || Buffer.byteLength(excerpt) > 8192)
    throw new Error('Finding excerpt is empty or exceeds 8192 bytes.');
  return { path: path.basename(file), sha256: sha256(raw), lines, excerpt };
}

function checkBody(body) {
  if (
    body?.schema !== schema ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(body.id) ||
    !/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(body.contract) ||
    !exact.test(body.report?.sha256) ||
    !exact.test(body.artifact?.sha256) ||
    typeof body.report.excerpt !== 'string' ||
    !body.report.excerpt.trim() ||
    !body.binding?.property?.id ||
    typeof body.source !== 'string' ||
    sha256(body.source) !== body.sourceSha256 ||
    typeof body.reason !== 'string' ||
    !body.reason.trim() ||
    body.reason.length > 2000 ||
    typeof body.limitation !== 'string' ||
    !body.limitation.trim() ||
    body.limitation.length > 2000
  )
    throw new Error('Incomplete finding mapping.');
  return body;
}

function verified(record, expected, trusted) {
  const body = checkBody(record?.body);
  if (!trusted || !exact.test(expected) || record.digest !== expected || digestOf(body) !== expected)
    throw new Error('Audit mapping differs from its independently pinned digest.');
  const key = keyOf(trusted),
    signature = record.signature;
  if (
    signature?.algorithm !== 'Ed25519' ||
    signature.publicKey !== spki(key) ||
    !crypto.verify(null, Buffer.from(domain + expected), key, Buffer.from(signature.value, 'base64'))
  )
    throw new Error('Audit attestation differs from the pinned auditor.');
  return body;
}

function findingRule(file, expected, trusted, contract, abi, artifact) {
  const record = read(file),
    body = verified(record, expected, trusted);
  const binding = bind(body.source, abi);
  if (body.contract !== contract.name || canonical(binding) !== canonical(body.binding))
    throw new Error('Audit mapping differs from current contract or ABI semantics.');
  return {
    contract: contract.name,
    status: 'inferred',
    id: binding.property.id,
    source: body.source,
    sourceSha256: body.sourceSha256,
    sources: [
      { path: contract.file, sha256: contract.sha256 },
      artifact,
      { ...body.report, basis: 'signed-audit-finding' },
      body.artifact,
    ],
    finding: record,
    template: null,
    confidence: 'auditor-attested-mapping',
    rationale: body.reason,
    verificationStrategy: { compiler: binding.compiler, binding: 'supplied-artifact-abi', profile: binding.profile },
    limitations: [
      body.limitation,
      'The reviewer must verify whether this property covers the reported issue. An attestation alone cannot establish remediation.',
    ],
  };
}

function assertFindingRules(rules, trusted, signer) {
  const findings = rules.filter((r) => r.finding);
  if (trusted && !findings.length) throw new Error('No signed finding in this draft.');
  for (const rule of findings) {
    const record = rule.finding,
      body = verified(record, record.digest, trusted);
    if (spki(keyOf(trusted)) === signer)
      throw new Error('Auditor and protocol reviewer must use distinct keys for finding adjudication.');
    if (
      body.sourceSha256 !== rule.sourceSha256 ||
      body.contract !== rule.contract ||
      canonical(body.binding) !== canonical(rule.binding)
    ) {
      throw new Error('Protocol rule differs from the auditor-attested mapping.');
    }
  }
}

function findingStatus(file, options, one) {
  const { approvedFromArgs, assertConstitutionBinding } = require('./constitution');
  const constitution = approvedFromArgs({ opt: options, one });
  const receipt = read(file),
    trust = spki(keyOf(one('trust')));
  const result = require('./receipt').verifyReceipt(receipt, { trustedKeys: [trust] });
  if (!constitution || result.status !== 'VALID' || receipt.kind !== 'release' || !receipt.subject.evidenceDigest)
    throw new Error('A valid, trusted engine release receipt with its approved constitution is required.');
  const gate = receipt.engineGate?.constitutionGate;
  assertConstitutionBinding(receipt.subject.constitution, { opt: options, one }, gate);
  const matching = constitution.body.rules.filter((rule) => rule.finding?.digest === one('finding-digest'));
  if (matching.length !== 1) throw new Error('The signed constitution does not contain this finding digest.');
  const [rule] = matching;
  const body = verified(rule.finding, one('finding-digest'), one('auditor-key'));
  if (
    canonical(body.binding) !== canonical(rule.binding) ||
    body.sourceSha256 !== rule.sourceSha256 ||
    rule.finding.signature.publicKey === constitution.signature.publicKey
  )
    throw new Error('Finding and constitution adjudication differ.');
  const prop = body.binding.property;
  const source =
    'spec:isl.' + (body.binding.profile === 'getter' ? 'transition' : 'behavior') + '.' + prop.id.toLowerCase();
  const checks = receipt.guarantees
    .flatMap((g) => g.evidence)
    .concat(receipt.unclaimedEvidence)
    .filter((e) => e.source === source);
  let observation = null;
  if (body.binding.profile === 'getter' && gate?.blockHash) {
    const matches = gate.observations.filter((v) => v.id === prop.id && v.signature === prop.signature);
    if (matches.length !== 1) throw new Error('Receipt lacks one exact mapped getter observation.');
    [observation] = matches;
    let num;
    if (prop.abiType === 'bool' && ['true', 'false'].includes(observation.value))
      num = observation.value === 'true' ? 1n : 0n;
    else if (
      prop.abiType !== 'bool' &&
      typeof observation.value === 'string' &&
      /^(0|[1-9][0-9]{0,77})$/.test(observation.value)
    )
      num = BigInt(observation.value);
    const word = num === undefined ? null : '0x' + num.toString(16).padStart(64, '0');
    if (canonical(observation) !== canonical(evaluateGetter(prop, word)))
      throw new Error('Recorded getter result differs from the signed finding predicate.');
  }
  const packet = receipt.witnesses.find((w) => w.evidencePacket)?.evidencePacket;
  const modeled = packet?.run?.checks?.filter((c) => ('spec:' + c.name).toLowerCase() === source) || [];
  const modelSatisfied =
    modeled.length === 1 &&
    ['proven', 'bounded'].includes(modeled[0].status) &&
    checks.length > 0 &&
    checks.every((c) => c.status === 'pass' && ['bounded', 'proven'].includes(c.assurance));
  const violated =
    observation?.status === 'violated' ||
    modeled.some((c) => ['failed', 'violated'].includes(c.status)) ||
    checks.some((c) => c.status === 'fail');
  const established = modelSatisfied && (body.binding.profile !== 'getter' || observation?.status === 'satisfied');
  const disposition = violated ? 'VIOLATED' : established ? 'MAPPED_CHECKS_SATISFIED' : 'PENDING';
  return {
    report: {
      disposition,
      findingId: body.id,
      findingDigest: rule.finding.digest,
      rule: prop.id,
      releaseVerdict: receipt.verdict,
      receiptDigest: result.digest,
      constitutionDigest: constitution.digest,
      modelEvidence: checks,
      engineChecks: modeled,
      observation,
      blockHash: gate?.blockHash || null,
      executionAuthorized: false,
      scope: 'Only the signed mapped property and recorded release evidence are evaluated.',
    },
    exitCode: violated ? 1 : established ? 0 : 3,
  };
}

function findingCommand({ pos, opt, one }) {
  const action = pos[1];
  const allowed = {
    prepare: ['id', 'lines', 'isl', 'artifact', 'reason', 'limitation', 'out'],
    attest: ['expected', 'sign', 'out'],
    verify: ['expected', 'auditor-key', 'report'],
    status: ['trust', 'constitution', 'constitution-digest', 'reviewer-key', 'finding-digest', 'auditor-key'],
  }[action];
  if (
    !Array.isArray(allowed) ||
    pos.length !== 3 ||
    Object.entries(opt).some(([k, v]) => (k !== 'json' && !allowed.includes(k)) || v.length !== 1) ||
    !allowed.filter((k) => !(action === 'verify' && k === 'report')).every((k) => typeof one(k) === 'string' && one(k))
  )
    throw new Error('Invalid finding command or missing required input. See docs/constitution-findings.md.');
  const file = pos[2];
  if (action === 'status') return findingStatus(file, opt, one);
  if (action === 'prepare') {
    const raw = bytes(one('artifact'), 32 * 1024 * 1024),
      artifact = JSON.parse(raw);
    if (!Array.isArray(artifact.abi) || artifact.abi.length > 4096)
      throw new Error('Use a bounded built artifact ABI.');
    const source = utf8(bytes(one('isl'), 24 * 1024)),
      binding = bind(source, artifact.abi);
    const body = checkBody({
      schema,
      id: one('id'),
      reason: one('reason'),
      limitation: one('limitation'),
      source,
      sourceSha256: sha256(source),
      binding,
      contract: artifact.contractName || path.basename(one('artifact'), '.json'),
      report: cite(file, one('lines')),
      artifact: { path: path.basename(one('artifact')), sha256: sha256(raw) },
    });
    const draft = { body, digest: digestOf(body) };
    saveNew(one('out'), draft);
    return { report: { ...draft, authorized: false }, exitCode: 0 };
  }
  const record = read(file);
  if (action === 'verify') {
    const body = verified(record, one('expected'), one('auditor-key'));
    if (one('report')) {
      const selected = cite(one('report'), body.report.lines);
      if (selected.sha256 !== body.report.sha256 || selected.excerpt !== body.report.excerpt)
        throw new Error('Original report bytes differ from the signed finding.');
    }
    return {
      report: {
        verified: true,
        digest: record.digest,
        id: body.id,
        property: body.binding.property.id,
        executionAuthorized: false,
      },
      exitCode: 0,
    };
  }
  checkBody(record.body);
  if (record.signature || digestOf(record.body) !== record.digest || one('expected') !== record.digest)
    throw new Error('Supply the exact independently reviewed finding draft digest.');
  const key = crypto.createPrivateKey(bytes(one('sign'), 16384));
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('An Ed25519 auditor key is required.');
  const signature = {
    algorithm: 'Ed25519',
    publicKey: spki(crypto.createPublicKey(key)),
    value: crypto.sign(null, Buffer.from(domain + record.digest), key).toString('base64'),
  };
  saveNew(one('out'), { body: record.body, digest: record.digest, signature });
  return { report: { id: record.body.id, digest: record.digest, signature, executionAuthorized: false }, exitCode: 0 };
}

module.exports = { findingCommand, findingRule, assertFindingRules };
