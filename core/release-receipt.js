// Open Protocol Release Receipt Standard (v1 & v2 execution-bound profile).
// Zero external dependencies: third parties (auditors, Safe signers, exchanges,
// insurers) can validate receipt integrity, full transaction execution bindings,
// expiration/revocation, epistemic scope, and Ed25519 attestations offline.
const { createHash, createPrivateKey, createPublicKey, sign, verify } = require('node:crypto');
const { canonical } = require('./canonical-json');
const { keccak256 } = require('./keccak');
const { evaluateAuthoritativeReleaseGate } = require('./verdict-policy');

const SCHEMA_V1 = 'guardefi.release-receipt.v1';
const SCHEMA_V2 = 'guardefi.release-receipt.v2';
const SCHEMA = SCHEMA_V1; // Default schema constant preserved for v1 callers; v2 opted in when execution/policy/assumptions supplied or schemaVersion=2
const SUPPORTED_SCHEMAS = new Set([SCHEMA_V1, SCHEMA_V2]);

const ALGORITHM = 'SHA-256';
const CANONICALIZATION = 'sorted-json-v1';
const SIGNING_DOMAIN = 'GuardeFi.ReleaseReceipt.v1\0';
const ONCHAIN_DOMAIN = 'GuardeFi.ReleaseReceiptCommitment.v1\0';

const EPISTEMIC_CLASSES = Object.freeze(['PROVEN', 'BOUNDED', 'OBSERVED', 'UNKNOWN']);
const CLAIM_OUTCOMES = Object.freeze(['satisfied', 'violated', 'unresolved']);
const RELEASE_DECISIONS = Object.freeze(['SHIP', 'REVIEW', 'NO_SHIP']);

const HEX32 = /^0x[0-9a-f]{64}$/i;
const DIGEST = /^[0-9a-f]{64}$/;
const ADDRESS = /^0x[0-9a-f]{40}$/i;
const HEX_BYTES = /^0x(?:[0-9a-f]{2})*$/i;

function sha256Hex(input) {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

function digestBody(body) {
  return sha256Hex(canonical(body));
}

function onChainReceiptCommitment(bodyDigest) {
  if (typeof bodyDigest !== 'string' || !DIGEST.test(bodyDigest)) {
    throw new Error('Receipt body digest must be a 64-character lowercase hex SHA-256.');
  }
  return '0x' + sha256Hex(ONCHAIN_DOMAIN + bodyDigest);
}

function classifyCheck(check = {}) {
  const status = String(check.status || (check.proven ? 'proven' : 'unknown')).toLowerCase();
  const source = String(check.source || check.group || 'engine');
  const mandatory = check.mandatory !== false;
  const hasBounds = Boolean(
    (typeof check.bounded === 'number' && check.bounded > 0) ||
    (typeof check.boundedLoops === 'number' && check.boundedLoops > 0) ||
    (Array.isArray(check.bounds) && check.bounds.length > 0) ||
    status === 'bounded'
  );

  if (status === 'failed' || status === 'violated') {
    const epistemicClass = source === 'rpc-observation' || check.epistemicClass === 'OBSERVED'
      ? 'OBSERVED'
      : hasBounds || check.epistemicClass === 'BOUNDED' ? 'BOUNDED' : 'PROVEN';
    return { epistemicClass, outcome: 'violated', mandatory };
  }

  if (source === 'rpc-observation' || check.epistemicClass === 'OBSERVED' || status === 'observed') {
    return {
      epistemicClass: 'OBSERVED',
      outcome: status === 'inconclusive' || status === 'unknown' ? 'unresolved' : 'satisfied',
      mandatory,
    };
  }

  if (status === 'bounded' || (status === 'proven' && hasBounds) || status === 'accepted') {
    return { epistemicClass: 'BOUNDED', outcome: 'satisfied', mandatory };
  }

  if (status === 'proven' || status === 'satisfied') {
    return {
      epistemicClass: check.epistemicClass === 'BOUNDED' ? 'BOUNDED' : 'PROVEN',
      outcome: 'satisfied',
      mandatory,
    };
  }

  return { epistemicClass: 'UNKNOWN', outcome: 'unresolved', mandatory };
}

function computeEpistemicSummary(claims, openObligations = 0) {
  if (!Array.isArray(claims) || claims.length === 0) {
    throw new Error('A release receipt requires at least one verification claim.');
  }
  if (!Number.isSafeInteger(openObligations) || openObligations < 0) {
    throw new Error('openObligations must be a non-negative integer.');
  }
  const summary = {
    total: claims.length,
    proven: 0,
    bounded: 0,
    observed: 0,
    unknown: 0,
    violated: 0,
    boundedMandatory: 0,
    openObligations,
  };

  for (const claim of claims) {
    if (!EPISTEMIC_CLASSES.includes(claim.epistemicClass) || !CLAIM_OUTCOMES.includes(claim.outcome)) {
      throw new Error(`Invalid claim classification on ${claim.id || 'unnamed claim'}.`);
    }
    if (claim.epistemicClass === 'PROVEN') summary.proven++;
    else if (claim.epistemicClass === 'BOUNDED') summary.bounded++;
    else if (claim.epistemicClass === 'OBSERVED') summary.observed++;
    else if (claim.epistemicClass === 'UNKNOWN') summary.unknown++;

    if (claim.outcome === 'violated') summary.violated++;
    if (claim.epistemicClass === 'BOUNDED' && claim.mandatory && claim.outcome === 'satisfied') {
      summary.boundedMandatory++;
    }
  }
  return summary;
}

function deriveReleaseDecision(epistemicSummary) {
  return evaluateAuthoritativeReleaseGate({ epistemicSummary }).decision;
}

function buildScopeNotice(decision, summary) {
  const parts = [
    'Receipt digest proves byte integrity of recorded evidence, not whole-protocol correctness outside declared checks.',
  ];
  if (decision === 'SHIP') {
    parts.push(`All ${summary.total} recorded checks satisfied (${summary.proven} proven, ${summary.observed} observed) with 0 open obligations.`);
  } else if (decision === 'REVIEW') {
    parts.push(
      `Unresolved or bounded scope requires human review before release: ${summary.bounded} bounded, ${summary.unknown} unknown, ${summary.openObligations} open obligations.`
    );
  } else {
    parts.push(`Release blocked: ${summary.violated} check violation(s) detected.`);
  }
  return parts.join(' ');
}

function normalizeContractBinding(contract, label, allowNull = false) {
  if (contract === null && allowNull) return null;
  if (!contract || typeof contract.name !== 'string' || !contract.name.trim()) {
    throw new Error(`Receipt ${label} binding requires a contract name.`);
  }
  if (typeof contract.bytecodeHash !== 'string' || !HEX32.test(contract.bytecodeHash)) {
    throw new Error(`Receipt ${label} binding requires a 32-byte 0x bytecodeHash.`);
  }
  const address = contract.address ? String(contract.address).toLowerCase() : null;
  if (address !== null && !ADDRESS.test(address)) {
    throw new Error(`Receipt ${label} address must be a 20-byte hex EVM address.`);
  }
  return {
    name: contract.name.trim(),
    bytecodeHash: contract.bytecodeHash.toLowerCase(),
    address,
  };
}

function normalizeExecutionBinding(execution) {
  if (execution === null || execution === undefined) return null;
  if (typeof execution !== 'object' || Array.isArray(execution)) {
    throw new Error('Receipt execution envelope must be an object.');
  }
  if (!ADDRESS.test(execution.target || '')) {
    throw new Error('Execution binding requires a 20-byte target address.');
  }
  let calldataHash = execution.calldataHash ? String(execution.calldataHash).toLowerCase() : null;
  if (execution.calldata !== undefined) {
    if (!HEX_BYTES.test(execution.calldata)) throw new Error('Execution calldata must be 0x-hex bytes.');
    const computed = keccak256(execution.calldata);
    if (calldataHash && calldataHash !== computed) {
      throw new Error('Execution calldataHash does not match supplied calldata.');
    }
    calldataHash = computed;
  }
  if (!calldataHash || !HEX32.test(calldataHash)) {
    throw new Error('Execution binding requires calldata or a 32-byte 0x calldataHash.');
  }
  const value = BigInt(execution.value ?? 0);
  if (value < 0n) throw new Error('Execution value must be non-negative.');
  const operation = Number(execution.operation ?? 0);
  if (operation !== 0 && operation !== 1) {
    throw new Error('Execution operation must be 0 (Call) or 1 (DelegateCall).');
  }
  if (operation === 1) {
    throw new Error('DelegateCall execution envelopes are forbidden in Protocol Release Receipts.');
  }
  const safeNonce = execution.safeNonce === null || execution.safeNonce === undefined
    ? null : Number(execution.safeNonce);
  const guardNonce = execution.guardNonce === null || execution.guardNonce === undefined
    ? null : Number(execution.guardNonce);
  if (safeNonce !== null && (!Number.isSafeInteger(safeNonce) || safeNonce < 0)) {
    throw new Error('Execution safeNonce must be a non-negative integer.');
  }
  if (guardNonce !== null && (!Number.isSafeInteger(guardNonce) || guardNonce < 0)) {
    throw new Error('Execution guardNonce must be a non-negative integer.');
  }
  return {
    target: execution.target.toLowerCase(),
    calldataHash,
    value: value.toString(),
    operation,
    safeNonce,
    guardNonce,
  };
}

function normalizeStateAssumptions(assumptions) {
  if (assumptions === null || assumptions === undefined) return null;
  if (typeof assumptions !== 'object' || Array.isArray(assumptions)) {
    throw new Error('Receipt stateAssumptions must be an object.');
  }
  if (!Number.isSafeInteger(Number(assumptions.block)) || Number(assumptions.block) < 0) {
    throw new Error('stateAssumptions requires a non-negative block number.');
  }
  if (!HEX32.test(assumptions.blockHash || '')) {
    throw new Error('stateAssumptions requires a 32-byte 0x blockHash.');
  }
  if (assumptions.proxyImplementation && !ADDRESS.test(assumptions.proxyImplementation)) {
    throw new Error('stateAssumptions.proxyImplementation must be a valid address.');
  }
  if (assumptions.proxyImplementationHash && !HEX32.test(assumptions.proxyImplementationHash)) {
    throw new Error('stateAssumptions.proxyImplementationHash must be a 32-byte 0x hash.');
  }
  if (assumptions.dependencyReportDigest && !DIGEST.test(assumptions.dependencyReportDigest)) {
    throw new Error('stateAssumptions.dependencyReportDigest must be a 64-char SHA-256 hex digest.');
  }
  const normalized = {
    block: Number(assumptions.block),
    blockHash: assumptions.blockHash.toLowerCase(),
    proxyImplementation: assumptions.proxyImplementation ? assumptions.proxyImplementation.toLowerCase() : null,
    proxyImplementationHash: assumptions.proxyImplementationHash ? assumptions.proxyImplementationHash.toLowerCase() : null,
    dependencyReportDigest: assumptions.dependencyReportDigest ? assumptions.dependencyReportDigest.toLowerCase() : null,
    dependencies: Array.isArray(assumptions.dependencies) ? assumptions.dependencies.map((d) => ({
      id: String(d.id),
      address: String(d.address).toLowerCase(),
      codehash: d.codehash ? String(d.codehash).toLowerCase() : null,
      implementation: d.implementation ? String(d.implementation).toLowerCase() : null,
      getters: d.getters || {},
    })) : [],
  };
  return {
    ...normalized,
    assumptionRoot: '0x' + sha256Hex('GuardeFi.StateAssumptions.v1\0' + canonical(normalized)),
  };
}

function normalizePolicyBinding(policy, issuedAt) {
  if (policy === null || policy === undefined) return null;
  if (typeof policy !== 'object' || Array.isArray(policy)) {
    throw new Error('Receipt policy binding must be an object.');
  }
  const expiresAt = policy.expiresAt || null;
  if (expiresAt !== null) {
    if (!Number.isFinite(Date.parse(expiresAt))) throw new Error('policy.expiresAt must be ISO-8601.');
    if (Date.parse(expiresAt) <= Date.parse(issuedAt)) {
      throw new Error('policy.expiresAt must be strictly after issuedAt.');
    }
  }
  const policyHash = policy.policyHash ? String(policy.policyHash).toLowerCase() : null;
  if (policyHash !== null && !HEX32.test(policyHash)) {
    throw new Error('policy.policyHash must be a 32-byte 0x hash.');
  }
  return {
    orgPolicyId: policy.orgPolicyId ? String(policy.orgPolicyId) : 'default-strict',
    policyHash: policyHash || keccak256('GuardeFi.DefaultOrgPolicy.v1'),
    expiresAt,
  };
}

function createReleaseReceipt({
  schemaVersion = null,
  id,
  issuedAt = new Date().toISOString(),
  expiresAt = null,
  protocol,
  chainId = null,
  proxy = null,
  block = null,
  blockHash = null,
  baseline = null,
  candidate,
  initCalldataHash = '0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470',
  intent = {},
  execution = null,
  stateAssumptions = null,
  policy = null,
  claims = [],
  openObligations = 0,
  behavioralSummary = null,
  behavioralDiff = null,
  sourceEvidenceDigest = null,
} = {}) {
  if (typeof id !== 'string' || !id.trim()) throw new Error('Receipt requires a non-empty id.');
  if (typeof issuedAt !== 'string' || !Number.isFinite(Date.parse(issuedAt))) {
    throw new Error('Receipt requires an ISO-8601 issuedAt timestamp.');
  }
  if (typeof protocol !== 'string' || !protocol.trim()) {
    throw new Error('Receipt requires a protocol name.');
  }
  if (chainId !== null && !/^[1-9][0-9]*$/.test(String(chainId))) {
    throw new Error('Receipt chainId must be a positive integer string when present.');
  }
  if (proxy !== null && (typeof proxy !== 'string' || !ADDRESS.test(proxy))) {
    throw new Error('Receipt proxy must be a valid 20-byte EVM address when present.');
  }
  if (block !== null && (!Number.isSafeInteger(Number(block)) || Number(block) < 0)) {
    throw new Error('Receipt block must be a non-negative integer when present.');
  }
  if (blockHash !== null && (typeof blockHash !== 'string' || !HEX32.test(blockHash))) {
    throw new Error('Receipt blockHash must be a 32-byte 0x hash when present.');
  }
  if (typeof initCalldataHash !== 'string' || !HEX32.test(initCalldataHash)) {
    throw new Error('Receipt initCalldataHash must be a 32-byte 0x hash.');
  }
  if (sourceEvidenceDigest !== null && (typeof sourceEvidenceDigest !== 'string' || !DIGEST.test(sourceEvidenceDigest))) {
    throw new Error('sourceEvidenceDigest must be a 64-char SHA-256 hex digest when present.');
  }

  const normalizedClaims = claims.map((raw, index) => {
    const idValue = String(raw.id || raw.name || `claim_${index + 1}`).trim();
    if (!idValue) throw new Error('Every receipt claim must have an id.');
    const classified = raw.epistemicClass && raw.outcome
      ? { epistemicClass: raw.epistemicClass, outcome: raw.outcome, mandatory: raw.mandatory !== false }
      : classifyCheck(raw);
    if (!EPISTEMIC_CLASSES.includes(classified.epistemicClass) || !CLAIM_OUTCOMES.includes(classified.outcome)) {
      throw new Error(`Invalid classification for claim ${idValue}.`);
    }
    if (classified.epistemicClass === 'UNKNOWN' && classified.outcome === 'satisfied') {
      throw new Error(`Claim ${idValue} cannot be UNKNOWN and satisfied simultaneously.`);
    }
    return {
      id: idValue,
      category: String(raw.category || 'verification'),
      source: String(raw.source || 'guardefi-engine'),
      epistemicClass: classified.epistemicClass,
      outcome: classified.outcome,
      mandatory: Boolean(classified.mandatory),
      detail: raw.detail ? String(raw.detail) : null,
      bounds: Array.isArray(raw.bounds) ? raw.bounds.map(String) : [],
    };
  });

  const epistemicSummary = computeEpistemicSummary(normalizedClaims, openObligations);
  const decision = deriveReleaseDecision(epistemicSummary);

  const specHash = intent.specHash ? String(intent.specHash).toLowerCase() : null;
  if (!specHash || !HEX32.test(specHash)) {
    throw new Error('Receipt intent.specHash must be a 32-byte 0x hash.');
  }
  const islSha256 = intent.islSha256 ? String(intent.islSha256).toLowerCase() : null;
  if (islSha256 !== null && !DIGEST.test(islSha256)) {
    throw new Error('Receipt intent.islSha256 must be a 64-char SHA-256 hex digest when present.');
  }

  const normalizedExecution = normalizeExecutionBinding(execution);
  const normalizedAssumptions = normalizeStateAssumptions(stateAssumptions);
  const mergedPolicy = policy || (expiresAt ? { expiresAt } : null);
  const normalizedPolicy = normalizePolicyBinding(mergedPolicy, issuedAt);

  const useV2 = schemaVersion === 2 || Boolean(normalizedExecution || normalizedAssumptions || normalizedPolicy);
  const chosenSchema = useV2 ? SCHEMA_V2 : SCHEMA_V1;

  const body = JSON.parse(JSON.stringify({
    schema: chosenSchema,
    id: id.trim(),
    issuedAt,
    subject: {
      protocol: protocol.trim(),
      chainId: chainId === null ? null : String(chainId),
      proxy: proxy === null ? null : proxy.toLowerCase(),
      block: block === null ? (normalizedAssumptions?.block ?? null) : Number(block),
      blockHash: blockHash === null ? (normalizedAssumptions?.blockHash ?? null) : blockHash.toLowerCase(),
      baseline: normalizeContractBinding(baseline, 'baseline', true),
      candidate: normalizeContractBinding(candidate, 'candidate', false),
      initCalldataHash: initCalldataHash.toLowerCase(),
    },
    intent: {
      format: ['isl', 'spec-json', 'generic'].includes(intent.format) ? intent.format : 'generic',
      specHash,
      islSha256,
      declaredInvariants: Array.isArray(intent.declaredInvariants) ? intent.declaredInvariants.map(String) : [],
    },
    ...(useV2 ? {
      execution: normalizedExecution,
      stateAssumptions: normalizedAssumptions,
      policy: normalizedPolicy,
    } : {}),
    decision,
    epistemicSummary,
    claims: normalizedClaims,
    ...(behavioralDiff ? { behavioralDiff } : {}),
    behavioralSummary: behavioralSummary ? {
      privilegeChanges: Number(behavioralSummary.privilegeChanges || 0),
      guardWeakeningCount: Number(behavioralSummary.guardWeakeningCount || 0),
      fundSurfaceChanges: Number(behavioralSummary.fundSurfaceChanges || 0),
      externalCallChanges: Number(behavioralSummary.externalCallChanges || 0),
      storageCompatible: typeof behavioralSummary.storageCompatible === 'boolean' ? behavioralSummary.storageCompatible : null,
    } : null,
    sourceEvidenceDigest,
    scopeNotice: buildScopeNotice(decision, epistemicSummary),
  }));

  const digest = digestBody(body);
  const receipt = {
    ...body,
    integrity: {
      algorithm: ALGORITHM,
      canonicalization: CANONICALIZATION,
      digest,
      onChainCommitment: onChainReceiptCommitment(digest),
    },
    attestations: [],
  };
  verifyReleaseReceipt(receipt, { skipExpirationCheck: true }); // structural self-check; expiry is checked at verify time
  return receipt;
}

function receiptFromEvidence(evidencePacket, options = {}) {
  if (!evidencePacket?.run || evidencePacket.schema !== 'guardefi.release-evidence.v1') {
    throw new Error('Expected a guardefi.release-evidence.v1 packet.');
  }
  const { run, integrity } = evidencePacket;
  const proposal = run.proposal || null;
  const engineBounds = [];
  if (run.engine?.limits?.boundedCount > 0) engineBounds.push(`${run.engine.limits.boundedCount} bounded model assumption(s)`);

  const claims = [];
  if (proposal) {
    claims.push({
      id: 'deployment.snapshot',
      category: 'deployment',
      source: 'rpc-observation',
      epistemicClass: 'OBSERVED',
      outcome: 'satisfied',
      mandatory: true,
      detail: `Pinned chain ${proposal.chainId} proxy ${proposal.proxy} at block ${proposal.block}.`,
      bounds: [`block:${proposal.block}`],
    });
  }

  for (const check of run.checks || []) {
    claims.push({
      id: `prover.${check.name}`,
      category: 'prover',
      source: 'guardefi-prover',
      status: check.status,
      mandatory: true,
      bounds: check.status === 'bounded' ? ['bounded-loops'] : [],
    });
  }

  for (const check of run.engine?.checks || []) {
    const status = check.unverified > 0 && check.status === 'proven' ? 'unresolved' : check.status;
    claims.push({
      id: `engine.${check.name}`,
      category: 'differential',
      source: run.engine.id || 'guardefi-engine',
      status,
      bounded: check.bounded || 0,
      mandatory: check.mandatory !== false,
      bounds: check.bounded > 0 ? [...engineBounds, `${check.bounded} bounded solver check(s)`] : [],
    });
  }

  if (claims.length === 0) {
    claims.push({
      id: 'prover.summary',
      category: 'prover',
      source: 'guardefi-prover',
      status: run.verdict === 'SHIP' ? 'proven' : run.verdict === 'NO_SHIP' ? 'violated' : 'unresolved',
      mandatory: true,
    });
  }

  const openObligations = options.openObligations ?? (
    run.proofIntegrity?.obligations?.length ??
    (run.verdict === 'UNVERIFIED' ? Math.max(1, run.blockingReasonCount || 1) : 0)
  );

  return createReleaseReceipt({
    schemaVersion: options.schemaVersion || null,
    id: options.id || `rcpt-${run.id}`,
    issuedAt: options.issuedAt || run.completedAt,
    expiresAt: options.expiresAt || null,
    protocol: options.protocol || run.project,
    chainId: proposal?.chainId || options.chainId || null,
    proxy: proposal?.proxy || options.proxy || null,
    block: proposal?.block ?? options.block ?? null,
    blockHash: proposal?.blockHash || options.blockHash || null,
    baseline: run.baseline ? {
      name: run.baseline.name,
      bytecodeHash: run.baseline.bytecodeHash,
      address: proposal?.baseline?.address || options.baselineAddress || null,
    } : null,
    candidate: {
      name: run.candidate.name,
      bytecodeHash: run.candidate.bytecodeHash,
      address: proposal?.candidate?.address || options.candidateAddress || null,
    },
    initCalldataHash: proposal?.initCall ? keccak256(proposal.initCall) : options.initCalldataHash,
    intent: {
      format: options.intentFormat || (run.specHash === '0x7109fc92f9ef857cd9d08bf6659e8d01bd706b8d726397b9c31be82e12ba8d4a' ? 'generic' : 'spec-json'),
      specHash: run.specHash,
      islSha256: options.islSha256 || null,
      declaredInvariants: options.declaredInvariants || [],
    },
    execution: options.execution || null,
    stateAssumptions: options.stateAssumptions || null,
    policy: options.policy || null,
    claims,
    openObligations,
    behavioralDiff: options.behavioralDiff,
    behavioralSummary: options.behavioralSummary || null,
    sourceEvidenceDigest: integrity?.digest || null,
  });
}

function signingMessage(bodyDigest) {
  return Buffer.from(SIGNING_DOMAIN + bodyDigest, 'utf8');
}

function signReleaseReceipt(receipt, { signer, role = 'verifier', privateKey, publicKey, signExternal, signedAt = new Date().toISOString() }) {
  const checked = verifyReleaseReceipt(receipt, { skipExpirationCheck: true });
  if (typeof signer !== 'string' || !signer.trim()) throw new Error('Attestation requires a signer identifier.');
  if (typeof role !== 'string' || !role.trim()) throw new Error('Attestation requires a signer role.');
  if (!Number.isFinite(Date.parse(signedAt))) throw new Error('Attestation requires a valid ISO-8601 signedAt.');

  if (signExternal && privateKey) throw Error('Choose one signing method.');
  const keyObj = signExternal ? createPublicKey(publicKey) : privateKey?.type === 'private' ? privateKey : createPrivateKey(privateKey);
  if (keyObj.asymmetricKeyType !== 'ed25519') {
    throw new Error('Release receipt attestations require an Ed25519 private key.');
  }
  const pubDer = (signExternal ? keyObj : createPublicKey(keyObj)).export({ format: 'der', type: 'spki' }).toString('base64');
  const message = signingMessage(checked.digest);
  const raw = signExternal ? signExternal(message) : sign(null, message, keyObj);
  if (!Buffer.isBuffer(raw) || raw.length !== 64) throw Error('Expected 64 raw Ed25519 signature bytes.');
  const sig = raw.toString('base64');

  const attestation = {
    signer: signer.trim(),
    role: role.trim(),
    algorithm: 'Ed25519',
    publicKey: pubDer,
    signedAt,
    signature: sig,
  };

  const next = {
    ...receipt,
    attestations: [...(receipt.attestations || []), attestation],
  };
  verifyReleaseReceipt(next, { skipExpirationCheck: true });
  return next;
}

function verifyAttestation(attestation, bodyDigest, trustedPublicKey = null) {
  if (!attestation || attestation.algorithm !== 'Ed25519' ||
      typeof attestation.signer !== 'string' || !attestation.signer.trim() ||
      typeof attestation.role !== 'string' || !attestation.role.trim() ||
      typeof attestation.publicKey !== 'string' || typeof attestation.signature !== 'string' ||
      !Number.isFinite(Date.parse(attestation.signedAt))) {
    throw new Error('Invalid receipt attestation structure.');
  }
  const embeddedKey = createPublicKey({
    key: Buffer.from(attestation.publicKey, 'base64'),
    format: 'der',
    type: 'spki',
  });
  if (embeddedKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('Receipt attestation key is not Ed25519.');
  }
  if (trustedPublicKey) {
    const trusted = trustedPublicKey?.type === 'public' ? trustedPublicKey : createPublicKey(trustedPublicKey);
    const trustedDer = trusted.export({ format: 'der', type: 'spki' }).toString('base64');
    if (trustedDer !== attestation.publicKey) {
      throw new Error(`Attestation from ${attestation.signer} does not match the trusted public key.`);
    }
  }
  const sigBytes = Buffer.from(attestation.signature, 'base64');
  if (sigBytes.length !== 64 || sigBytes.toString('base64') !== attestation.signature) {
    throw new Error('Invalid Ed25519 signature encoding.');
  }
  if (!verify(null, signingMessage(bodyDigest), embeddedKey, sigBytes)) {
    throw new Error(`Ed25519 signature verification failed for ${attestation.signer}.`);
  }
  return { signer: attestation.signer, role: attestation.role, publicKey: attestation.publicKey, signedAt: attestation.signedAt };
}

/**
 * Verify that an exact candidate transaction envelope matches a verified receipt.
 * Returns `{ valid: boolean, mismatches: string[] }`.
 */
function verifyReceiptExecutionBinding(receipt, tx = {}) {
  const mismatches = [];
  const exec = receipt.execution;
  if (!exec) {
    mismatches.push('Receipt has no bound execution envelope (v2 execution binding required for transaction authorization).');
    return { valid: false, mismatches };
  }
  if (tx.chainId !== undefined && receipt.subject?.chainId !== String(tx.chainId)) {
    mismatches.push(`chainId mismatch: receipt=${receipt.subject?.chainId}, tx=${tx.chainId}`);
  }
  if (!tx.to || String(tx.to).toLowerCase() !== exec.target) {
    mismatches.push(`target mismatch: receipt=${exec.target}, tx=${tx.to}`);
  }
  const txValue = BigInt(tx.value ?? 0).toString();
  if (txValue !== exec.value) {
    mismatches.push(`value mismatch: receipt=${exec.value}, tx=${txValue}`);
  }
  const txOp = Number(tx.operation ?? 0);
  if (txOp !== exec.operation || txOp !== 0) {
    mismatches.push(`operation mismatch or forbidden DelegateCall: receipt=${exec.operation}, tx=${txOp}`);
  }
  const actualDataHash = tx.dataHash
    ? String(tx.dataHash).toLowerCase()
    : HEX_BYTES.test(tx.data || '') ? keccak256(tx.data) : null;
  if (!actualDataHash || actualDataHash !== exec.calldataHash) {
    mismatches.push(`calldataHash mismatch: receipt=${exec.calldataHash}, tx=${actualDataHash}`);
  }
  if (exec.safeNonce !== null && tx.safeNonce !== undefined && Number(tx.safeNonce) !== exec.safeNonce) {
    mismatches.push(`safeNonce mismatch: receipt=${exec.safeNonce}, tx=${tx.safeNonce}`);
  }
  if (exec.guardNonce !== null && tx.guardNonce !== undefined && Number(tx.guardNonce) !== exec.guardNonce) {
    mismatches.push(`guardNonce mismatch: receipt=${exec.guardNonce}, tx=${tx.guardNonce}`);
  }
  if (tx.candidateAddress && receipt.subject?.candidate?.address &&
      String(tx.candidateAddress).toLowerCase() !== receipt.subject.candidate.address) {
    mismatches.push(`candidate address mismatch: receipt=${receipt.subject.candidate.address}, tx=${tx.candidateAddress}`);
  }
  if (tx.candidateCodehash && String(tx.candidateCodehash).toLowerCase() !== receipt.subject.candidate.bytecodeHash) {
    mismatches.push(`candidate bytecodeHash mismatch: receipt=${receipt.subject.candidate.bytecodeHash}, tx=${tx.candidateCodehash}`);
  }
  if (tx.baselineCodehash && receipt.subject?.baseline?.bytecodeHash &&
      String(tx.baselineCodehash).toLowerCase() !== receipt.subject.baseline.bytecodeHash) {
    mismatches.push(`baseline bytecodeHash mismatch: receipt=${receipt.subject.baseline.bytecodeHash}, tx=${tx.baselineCodehash}`);
  }
  if (tx.specHash && String(tx.specHash).toLowerCase() !== receipt.intent.specHash) {
    mismatches.push(`specHash mismatch: receipt=${receipt.intent.specHash}, tx=${tx.specHash}`);
  }
  if (tx.policyHash && receipt.policy?.policyHash && String(tx.policyHash).toLowerCase() !== receipt.policy.policyHash) {
    mismatches.push(`policyHash mismatch: receipt=${receipt.policy.policyHash}, tx=${tx.policyHash}`);
  }

  return { valid: mismatches.length === 0, mismatches };
}

function verifyReleaseReceipt(receipt, {
  expectedDigest,
  trustedPublicKey,
  requireDecision,
  now = null,
  skipExpirationCheck = false,
  isRevoked = null,
  transaction = null,
} = {}) {
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) {
    throw new Error('Invalid release receipt packet.');
  }
  const { integrity, attestations = [], ...body } = receipt;
  if (!SUPPORTED_SCHEMAS.has(body.schema)) throw new Error(`Unsupported receipt schema: ${body.schema}`);
  if (!RELEASE_DECISIONS.includes(body.decision)) {
    throw new Error(`Invalid release decision: ${body.decision}`);
  }
  if (!integrity || integrity.algorithm !== ALGORITHM || integrity.canonicalization !== CANONICALIZATION ||
      typeof integrity.digest !== 'string' || !DIGEST.test(integrity.digest)) {
    throw new Error('Invalid release receipt integrity header.');
  }

  const computedDigest = digestBody(body);
  if (computedDigest !== integrity.digest) {
    throw new Error('Release receipt checksum mismatch.');
  }
  if (integrity.onChainCommitment !== onChainReceiptCommitment(computedDigest)) {
    throw new Error('Release receipt on-chain commitment mismatch.');
  }
  if (expectedDigest !== undefined && computedDigest !== String(expectedDigest).toLowerCase()) {
    throw new Error('Release receipt does not match the expected digest.');
  }

  normalizeContractBinding(body.subject?.baseline ?? null, 'baseline', true);
  normalizeContractBinding(body.subject?.candidate, 'candidate', false);
  if (!HEX32.test(body.intent?.specHash || '')) {
    throw new Error('Release receipt is missing a valid intent.specHash.');
  }
  if (body.execution !== undefined && body.execution !== null) {
    const normExec = normalizeExecutionBinding(body.execution);
    if (canonical(normExec) !== canonical(body.execution)) {
      throw new Error('Release receipt execution binding is non-canonical or invalid.');
    }
  }
  if (body.stateAssumptions !== undefined && body.stateAssumptions !== null) {
    const { assumptionRoot: _r, ...rawAssumptions } = body.stateAssumptions;
    const normAssump = normalizeStateAssumptions(rawAssumptions);
    if (canonical(normAssump) !== canonical(body.stateAssumptions)) {
      throw new Error('Release receipt stateAssumptions or assumptionRoot mismatch.');
    }
  }
  if (body.policy !== undefined && body.policy !== null) {
    const normPolicy = normalizePolicyBinding(body.policy, body.issuedAt);
    if (canonical(normPolicy) !== canonical(body.policy)) {
      throw new Error('Release receipt policy binding is invalid.');
    }
  }

  if (!Array.isArray(body.claims) || body.claims.length === 0) {
    throw new Error('Release receipt contains no claims.');
  }
  for (const claim of body.claims) {
    if (claim.epistemicClass === 'UNKNOWN' && claim.outcome === 'satisfied') {
      throw new Error(`Claim ${claim.id} illegally marks UNKNOWN evidence as satisfied.`);
    }
  }

  const recomputedSummary = computeEpistemicSummary(body.claims, body.epistemicSummary?.openObligations ?? 0);
  if (canonical(recomputedSummary) !== canonical(body.epistemicSummary)) {
    throw new Error('Release receipt epistemicSummary does not match its claims.');
  }

  const intrinsicDecision = deriveReleaseDecision(recomputedSummary);
  if (body.decision !== intrinsicDecision) {
    throw new Error(`Invalid release decision: claimed ${body.decision}, but epistemic evidence requires ${intrinsicDecision}.`);
  }

  let expired = false;
  // Fail closed: an omitted `now` means the current time. Only skipExpirationCheck skips this.
  if (!skipExpirationCheck && body.policy?.expiresAt) {
    const refMs = now === null || now === undefined ? Date.now() : typeof now === 'number' ? now : Date.parse(String(now));
    if (!Number.isFinite(refMs)) throw new Error('Invalid verification reference time `now`.');
    expired = refMs > Date.parse(body.policy.expiresAt);
    if (expired) throw new Error(`Release receipt expired at ${body.policy.expiresAt}.`);
  }

  if (typeof isRevoked === 'function') {
    const rev = isRevoked(receipt, computedDigest);
    if (rev?.revoked) {
      throw new Error(`Release receipt is revoked: ${rev.reason || 'revoked by authority'}.`);
    }
  }

  if (transaction) {
    const envCheck = verifyReceiptExecutionBinding(body, transaction);
    if (!envCheck.valid) {
      throw new Error(`Transaction substitution or binding mismatch: ${envCheck.mismatches.join('; ')}`);
    }
  }

  if (!Array.isArray(attestations)) throw new Error('Receipt attestations must be an array.');
  const verifiedAttestations = attestations.map((att) => verifyAttestation(att, computedDigest));
  if (trustedPublicKey) {
    const matched = attestations.some((att) => {
      try {
        verifyAttestation(att, computedDigest, trustedPublicKey);
        return true;
      } catch {
        return false;
      }
    });
    if (!matched) throw new Error('No receipt attestation matched the required trusted public key.');
  }

  if (requireDecision && body.decision !== requireDecision) {
    throw new Error(`Receipt decision is ${body.decision}, required ${requireDecision}.`);
  }

  return {
    valid: true,
    schema: body.schema,
    id: body.id,
    protocol: body.subject.protocol,
    decision: body.decision,
    digest: computedDigest,
    onChainCommitment: integrity.onChainCommitment,
    epistemicSummary: recomputedSummary,
    hasExecutionBinding: Boolean(body.execution),
    hasStateAssumptions: Boolean(body.stateAssumptions),
    expiresAt: body.policy?.expiresAt || null,
    attestationCount: verifiedAttestations.length,
    attestations: verifiedAttestations,
    scopeNotice: body.scopeNotice,
  };
}

module.exports = {
  SCHEMA,
  SCHEMA_V1,
  SCHEMA_V2,
  EPISTEMIC_CLASSES,
  CLAIM_OUTCOMES,
  RELEASE_DECISIONS,
  classifyCheck,
  computeEpistemicSummary,
  deriveReleaseDecision,
  createReleaseReceipt,
  receiptFromEvidence,
  signReleaseReceipt,
  verifyReleaseReceipt,
  verifyReceiptExecutionBinding,
  onChainReceiptCommitment,
};
