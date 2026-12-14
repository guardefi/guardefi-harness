// Verified Multisig Signing for Safe (P0) & Execution-Bound Bundle Verifier (Phase 1).
// Produces Safe Transaction Builder v1.0 bundles, EIP-712 typed consequence
// authorizations for hardware-wallet signers, and enforces full execution-envelope
// binding against Protocol Release Receipts (`guardefi.release-receipt.v1|v2`).
const { createHash } = require('node:crypto');
const { canonical } = require('./canonical-json');
const { keccak256 } = require('./keccak');
const { verifyReleaseReceipt, verifyReceiptExecutionBinding } = require('./release-receipt');
const { evaluateAuthoritativeReleaseGate } = require('./verdict-policy');

const ADDRESS = /^0x[0-9a-f]{40}$/i;
const BYTES32 = /^0x[0-9a-f]{64}$/i;
const HEX_BYTES = /^0x(?:[0-9a-f]{2})*$/i;

const GUARD_EIP712_DOMAIN_NAME = 'GuardeFi SafeReleaseGuard';
const GUARD_EIP712_DOMAIN_VERSION = '3';
const GUARD_RELEASE_APPROVAL_TYPE_STRING =
  'ReleaseApproval(address safe,bytes32 specHash,address callTarget,address proxy,address baseline,' +
  'bytes32 baselineCodehash,address candidate,bytes32 candidateCodehash,uint256 value,bytes32 calldataHash,' +
  'bytes32 receiptCommitment,bytes32 policyHash,uint256 safeNonce,uint256 guardNonce,uint256 expiresAt)';
const GUARD_GOVERNANCE_APPROVAL_TYPE_STRING =
  'GovernanceApproval(address safe,address target,bytes32 calldataHash,uint256 safeNonce,uint256 govNonce,' +
  'uint256 expiresAt)';

const GUARD_DOMAIN_TYPEHASH = keccak256(
  'EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'
);
const GUARD_DOMAIN_NAME_HASH = keccak256(GUARD_EIP712_DOMAIN_NAME);
const GUARD_DOMAIN_VERSION_HASH = keccak256(GUARD_EIP712_DOMAIN_VERSION);
const GUARD_RELEASE_APPROVAL_TYPEHASH = keccak256(GUARD_RELEASE_APPROVAL_TYPE_STRING);
const GUARD_GOVERNANCE_APPROVAL_TYPEHASH = keccak256(GUARD_GOVERNANCE_APPROVAL_TYPE_STRING);

const SELECTORS = {
  upgradeTo: '3659cfe6',
  upgradeToAndCall: '4f1ef286',
  upgradeAndCall: '9623609d',
};

function padAddressWord(address) {
  if (typeof address !== 'string' || !ADDRESS.test(address)) {
    throw new Error(`Invalid EVM address: ${address}`);
  }
  return address.slice(2).toLowerCase().padStart(64, '0');
}

function padBytes32Word(hash, field = 'bytes32') {
  if (typeof hash !== 'string' || !BYTES32.test(hash)) {
    throw new Error(`Invalid ${field} bytes32: ${hash}`);
  }
  return hash.slice(2).toLowerCase();
}

function padUintWord(value) {
  const n = BigInt(value);
  if (n < 0n || n >= (1n << 256n)) throw new Error('Invalid uint256 word.');
  return n.toString(16).padStart(64, '0');
}

function encodeBytesTail(hexBytes) {
  if (typeof hexBytes !== 'string' || !HEX_BYTES.test(hexBytes)) {
    throw new Error('Invalid hex calldata bytes.');
  }
  const raw = hexBytes.slice(2).toLowerCase();
  const byteLength = raw.length / 2;
  const lenWord = padUintWord(byteLength);
  if (byteLength === 0) return lenWord;
  const paddedLen = Math.ceil(raw.length / 64) * 64;
  return lenWord + raw.padEnd(paddedLen, '0');
}

function encodeUpgradeCalldata({ upgradeKind, proxy, candidateAddress, initCalldata = '0x' }) {
  if (!HEX_BYTES.test(initCalldata)) throw new Error('Initializer calldata must be 0x-prefixed hex bytes.');
  if (upgradeKind === 'erc1967-upgradeTo') {
    if (initCalldata !== '0x') throw new Error('upgradeTo(address) does not accept non-empty initCalldata.');
    return '0x' + SELECTORS.upgradeTo + padAddressWord(candidateAddress);
  }
  if (upgradeKind === 'erc1967-uups') {
    return (
      '0x' +
      SELECTORS.upgradeToAndCall +
      padAddressWord(candidateAddress) +
      padUintWord(64) +
      encodeBytesTail(initCalldata)
    );
  }
  if (upgradeKind === 'transparent-proxy-admin') {
    if (!ADDRESS.test(proxy || '')) throw new Error('ProxyAdmin upgradeAndCall requires the target proxy address.');
    return (
      '0x' +
      SELECTORS.upgradeAndCall +
      padAddressWord(proxy) +
      padAddressWord(candidateAddress) +
      padUintWord(96) +
      encodeBytesTail(initCalldata)
    );
  }
  throw new Error(`Unsupported upgradeKind: ${upgradeKind}`);
}

function buildSafeSignerSummary({ receipt, behavioralDiff = null }) {
  const verified = verifyReleaseReceipt(receipt, { skipExpirationCheck: true });
  const { epistemicSummary } = verified;

  const headline = verified.decision === 'SHIP'
    ? `SHIP — All ${epistemicSummary.total} required checks satisfied (${epistemicSummary.proven} proven, ${epistemicSummary.observed} observed)`
    : verified.decision === 'REVIEW'
      ? `REVIEW — 0 violations, but ${epistemicSummary.bounded} bounded and ${epistemicSummary.unknown} unknown check(s) require explicit signer review`
      : `NO_SHIP — Release blocked (${epistemicSummary.violated} violation(s) detected)`;

  const consequences = [];
  if (behavioralDiff?.deltas?.length) {
    for (const d of behavioralDiff.deltas) {
      if (d.impact !== 'compatible') {
        consequences.push(`[${d.epistemicClass}] (${d.category}) ${d.change}`);
      }
    }
  } else {
    for (const claim of receipt.claims) {
      if (claim.outcome !== 'satisfied' || claim.epistemicClass === 'BOUNDED') {
        consequences.push(`[${claim.epistemicClass}] ${claim.id}: ${claim.detail || claim.outcome}`);
      }
    }
  }
  if (consequences.length === 0) {
    consequences.push('No newly introduced privileges, guard weakenings, or unverified fund-movement paths in checked scope.');
  }

  return {
    protocol: receipt.subject.protocol,
    decision: verified.decision,
    headline,
    transition: `${receipt.subject.baseline?.name || 'Initial'} -> ${receipt.subject.candidate.name}`,
    consequences,
    epistemicDisclosure: {
      proven: epistemicSummary.proven,
      bounded: epistemicSummary.bounded,
      observed: epistemicSummary.observed,
      unknown: epistemicSummary.unknown,
      violated: epistemicSummary.violated,
      openObligations: epistemicSummary.openObligations,
      scopeNotice: receipt.scopeNotice,
    },
    cryptographicBindings: {
      receiptDigest: verified.digest,
      onChainCommitment: verified.onChainCommitment,
      chainId: receipt.subject.chainId,
      proxy: receipt.subject.proxy,
      baselineCodehash: receipt.subject.baseline?.bytecodeHash || null,
      candidateCodehash: receipt.subject.candidate.bytecodeHash,
      specHash: receipt.intent.specHash,
      execution: receipt.execution || null,
      expiresAt: receipt.policy?.expiresAt || null,
    },
  };
}

function clearSigningDescriptor({ types, primaryType, domain }) {
  const fields = types[primaryType];
  const signature = primaryType + '(' + fields.map(f => f.type + ' ' + f.name).join(',') + ')';
  return {
    $schema: 'https://eips.ethereum.org/assets/eip-7730/erc7730-v1.schema.json',
    context: { eip712: { domain: { ...domain }, schemas: [{ primaryType, types: structuredClone(types) }] } },
    metadata: { owner: 'GuardeFi' },
    display: { formats: { [signature]: {
      intent: 'Review upgrade authorization',
      fields: fields.map(({ name }) => ({ path: name, label: name.replace(/([A-Z])/g, ' $1').replace(/^./, c => c.toUpperCase()), format: 'raw' })),
      required: fields.map(f => f.name),
    } } },
  };
}

function buildSafeEip712ReleaseTypedData({ chainId, verifyingContract, receipt }) {
  const verified = verifyReleaseReceipt(receipt, { skipExpirationCheck: true });
  const resolvedChain = Number(chainId || receipt.subject.chainId || 1);
  if (!Number.isSafeInteger(resolvedChain) || resolvedChain <= 0) {
    throw new Error('EIP-712 typed data requires a positive integer chainId.');
  }
  if (!ADDRESS.test(verifyingContract || '')) {
    throw new Error('EIP-712 typed data requires a valid verifyingContract address (Safe or SafeReleaseGuard).');
  }
  const zeroHash = '0x' + '00'.repeat(32);
  const zeroAddr = '0x' + '00'.repeat(20);

  return {
    types: {
      EIP712Domain: [
        { name: 'name', type: 'string' },
        { name: 'version', type: 'string' },
        { name: 'chainId', type: 'uint256' },
        { name: 'verifyingContract', type: 'address' },
      ],
      GuardeFiReleaseAuthorization: [
        { name: 'protocol', type: 'string' },
        { name: 'proxy', type: 'address' },
        { name: 'candidate', type: 'address' },
        { name: 'baselineCodehash', type: 'bytes32' },
        { name: 'candidateCodehash', type: 'bytes32' },
        { name: 'specHash', type: 'bytes32' },
        { name: 'calldataHash', type: 'bytes32' },
        { name: 'value', type: 'uint256' },
        { name: 'receiptCommitment', type: 'bytes32' },
        { name: 'decision', type: 'string' },
        { name: 'provenChecks', type: 'uint32' },
        { name: 'boundedChecks', type: 'uint32' },
        { name: 'unknownChecks', type: 'uint32' },
      ],
    },
    primaryType: 'GuardeFiReleaseAuthorization',
    domain: {
      name: 'GuardeFi Protocol Release Assurance',
      version: '1',
      chainId: resolvedChain,
      verifyingContract: verifyingContract.toLowerCase(),
    },
    message: {
      protocol: receipt.subject.protocol,
      proxy: (receipt.subject.proxy || zeroAddr).toLowerCase(),
      candidate: (receipt.subject.candidate.address || zeroAddr).toLowerCase(),
      baselineCodehash: receipt.subject.baseline?.bytecodeHash || zeroHash,
      candidateCodehash: receipt.subject.candidate.bytecodeHash,
      specHash: receipt.intent.specHash,
      calldataHash: receipt.execution?.calldataHash || zeroHash,
      value: receipt.execution?.value || '0',
      receiptCommitment: verified.onChainCommitment,
      decision: verified.decision,
      provenChecks: verified.epistemicSummary.proven,
      boundedChecks: verified.epistemicSummary.bounded,
      unknownChecks: verified.epistemicSummary.unknown,
    },
  };
}

/**
 * Compute `SafeReleaseGuard` v3 EIP-712 `domainSeparator()` locally without RPC trust.
 */
function computeGuardDomainSeparator({ chainId, guardAddress }) {
  const n = BigInt(chainId);
  if (n <= 0n || n >= (1n << 256n)) {
    throw new Error('SafeReleaseGuard EIP-712 domain requires a positive chainId.');
  }
  return keccak256(
    '0x' +
      GUARD_DOMAIN_TYPEHASH.slice(2) +
      GUARD_DOMAIN_NAME_HASH.slice(2) +
      GUARD_DOMAIN_VERSION_HASH.slice(2) +
      padUintWord(n) +
      padAddressWord(guardAddress)
  );
}

/**
 * Build ERC-7730-compatible EIP-712 typed data for `SafeReleaseGuard` v3 `ReleaseApproval`.
 * Matches `upgrade-gate/erc7730/safe-release-guard.eip712.json` and `SafeReleaseGuard.approvalDigest`.
 */
function buildGuardReleaseApprovalTypedData({
  chainId,
  guardAddress,
  safeAddress,
  specHash,
  callTarget,
  proxy,
  baseline,
  baselineCodehash,
  candidate,
  candidateCodehash,
  value = '0',
  calldataHash,
  receiptCommitment,
  policyHash,
  safeNonce,
  guardNonce,
  expiresAt,
}) {
  const chainBig = BigInt(chainId);
  if (chainBig <= 0n || chainBig >= (1n << 256n)) {
    throw new Error('SafeReleaseGuard EIP-712 typed data requires a positive chainId.');
  }
  if (!ADDRESS.test(guardAddress || '')) throw new Error(`Invalid SafeReleaseGuard address: ${guardAddress}`);
  if (!ADDRESS.test(safeAddress || '')) throw new Error(`Invalid Safe address: ${safeAddress}`);
  if (!ADDRESS.test(callTarget || '')) throw new Error(`Invalid callTarget address: ${callTarget}`);
  if (!ADDRESS.test(proxy || '')) throw new Error(`Invalid proxy address: ${proxy}`);
  if (!ADDRESS.test(baseline || '')) throw new Error(`Invalid baseline address: ${baseline}`);
  if (!ADDRESS.test(candidate || '')) throw new Error(`Invalid candidate address: ${candidate}`);
  padBytes32Word(specHash, 'specHash');
  padBytes32Word(baselineCodehash, 'baselineCodehash');
  padBytes32Word(candidateCodehash, 'candidateCodehash');
  padBytes32Word(calldataHash, 'calldataHash');
  padBytes32Word(receiptCommitment, 'receiptCommitment');
  padBytes32Word(policyHash, 'policyHash');
  padUintWord(value);
  padUintWord(safeNonce);
  padUintWord(guardNonce);
  padUintWord(expiresAt);

  const chainOut = chainBig <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(chainBig) : chainBig.toString();

  return {
    types: {
      EIP712Domain: [
        { name: 'name', type: 'string' },
        { name: 'version', type: 'string' },
        { name: 'chainId', type: 'uint256' },
        { name: 'verifyingContract', type: 'address' },
      ],
      ReleaseApproval: [
        { name: 'safe', type: 'address' },
        { name: 'specHash', type: 'bytes32' },
        { name: 'callTarget', type: 'address' },
        { name: 'proxy', type: 'address' },
        { name: 'baseline', type: 'address' },
        { name: 'baselineCodehash', type: 'bytes32' },
        { name: 'candidate', type: 'address' },
        { name: 'candidateCodehash', type: 'bytes32' },
        { name: 'value', type: 'uint256' },
        { name: 'calldataHash', type: 'bytes32' },
        { name: 'receiptCommitment', type: 'bytes32' },
        { name: 'policyHash', type: 'bytes32' },
        { name: 'safeNonce', type: 'uint256' },
        { name: 'guardNonce', type: 'uint256' },
        { name: 'expiresAt', type: 'uint256' },
      ],
    },
    primaryType: 'ReleaseApproval',
    domain: {
      name: GUARD_EIP712_DOMAIN_NAME,
      version: GUARD_EIP712_DOMAIN_VERSION,
      chainId: chainOut,
      verifyingContract: guardAddress.toLowerCase(),
    },
    message: {
      safe: safeAddress.toLowerCase(),
      specHash: specHash.toLowerCase(),
      callTarget: callTarget.toLowerCase(),
      proxy: proxy.toLowerCase(),
      baseline: baseline.toLowerCase(),
      baselineCodehash: baselineCodehash.toLowerCase(),
      candidate: candidate.toLowerCase(),
      candidateCodehash: candidateCodehash.toLowerCase(),
      value: BigInt(value).toString(),
      calldataHash: calldataHash.toLowerCase(),
      receiptCommitment: receiptCommitment.toLowerCase(),
      policyHash: policyHash.toLowerCase(),
      safeNonce: BigInt(safeNonce).toString(),
      guardNonce: BigInt(guardNonce).toString(),
      expiresAt: BigInt(expiresAt).toString(),
    },
  };
}

/**
 * Compute exact offline EIP-712 digest for `SafeReleaseGuard` v3 `ReleaseApproval`.
 */
function hashGuardReleaseApproval(params) {
  const typedData = buildGuardReleaseApprovalTypedData(params);
  const m = typedData.message;
  const domainSeparator = computeGuardDomainSeparator({
    chainId: typedData.domain.chainId,
    guardAddress: typedData.domain.verifyingContract,
  });
  const structHash = keccak256(
    '0x' +
      GUARD_RELEASE_APPROVAL_TYPEHASH.slice(2) +
      padAddressWord(m.safe) +
      padBytes32Word(m.specHash, 'specHash') +
      padAddressWord(m.callTarget) +
      padAddressWord(m.proxy) +
      padAddressWord(m.baseline) +
      padBytes32Word(m.baselineCodehash, 'baselineCodehash') +
      padAddressWord(m.candidate) +
      padBytes32Word(m.candidateCodehash, 'candidateCodehash') +
      padUintWord(m.value) +
      padBytes32Word(m.calldataHash, 'calldataHash') +
      padBytes32Word(m.receiptCommitment, 'receiptCommitment') +
      padBytes32Word(m.policyHash, 'policyHash') +
      padUintWord(m.safeNonce) +
      padUintWord(m.guardNonce) +
      padUintWord(m.expiresAt)
  );
  const digest = keccak256('0x1901' + domainSeparator.slice(2) + structHash.slice(2));
  return { domainSeparator, structHash, digest, typedData };
}

/**
 * Build ERC-7730-compatible EIP-712 typed data for `SafeReleaseGuard` v3 `GovernanceApproval`.
 * Matches `upgrade-gate/erc7730/safe-release-guard.eip712.json` and `SafeReleaseGuard.governanceDigest`.
 */
function buildGuardGovernanceApprovalTypedData({
  chainId,
  guardAddress,
  safeAddress,
  target,
  calldataHash,
  safeNonce,
  govNonce,
  expiresAt,
}) {
  const chainBig = BigInt(chainId);
  if (chainBig <= 0n || chainBig >= (1n << 256n)) {
    throw new Error('SafeReleaseGuard EIP-712 typed data requires a positive chainId.');
  }
  if (!ADDRESS.test(guardAddress || '')) throw new Error(`Invalid SafeReleaseGuard address: ${guardAddress}`);
  if (!ADDRESS.test(safeAddress || '')) throw new Error(`Invalid Safe address: ${safeAddress}`);
  if (!ADDRESS.test(target || '')) throw new Error(`Invalid governance target address: ${target}`);
  padBytes32Word(calldataHash, 'calldataHash');
  padUintWord(safeNonce);
  padUintWord(govNonce);
  padUintWord(expiresAt);

  const chainOut = chainBig <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(chainBig) : chainBig.toString();

  return {
    types: {
      EIP712Domain: [
        { name: 'name', type: 'string' },
        { name: 'version', type: 'string' },
        { name: 'chainId', type: 'uint256' },
        { name: 'verifyingContract', type: 'address' },
      ],
      GovernanceApproval: [
        { name: 'safe', type: 'address' },
        { name: 'target', type: 'address' },
        { name: 'calldataHash', type: 'bytes32' },
        { name: 'safeNonce', type: 'uint256' },
        { name: 'govNonce', type: 'uint256' },
        { name: 'expiresAt', type: 'uint256' },
      ],
    },
    primaryType: 'GovernanceApproval',
    domain: {
      name: GUARD_EIP712_DOMAIN_NAME,
      version: GUARD_EIP712_DOMAIN_VERSION,
      chainId: chainOut,
      verifyingContract: guardAddress.toLowerCase(),
    },
    message: {
      safe: safeAddress.toLowerCase(),
      target: target.toLowerCase(),
      calldataHash: calldataHash.toLowerCase(),
      safeNonce: BigInt(safeNonce).toString(),
      govNonce: BigInt(govNonce).toString(),
      expiresAt: BigInt(expiresAt).toString(),
    },
  };
}

/**
 * Compute exact offline EIP-712 digest for `SafeReleaseGuard` v3 `GovernanceApproval`.
 */
function hashGuardGovernanceApproval(params) {
  const typedData = buildGuardGovernanceApprovalTypedData(params);
  const m = typedData.message;
  const domainSeparator = computeGuardDomainSeparator({
    chainId: typedData.domain.chainId,
    guardAddress: typedData.domain.verifyingContract,
  });
  const structHash = keccak256(
    '0x' +
      GUARD_GOVERNANCE_APPROVAL_TYPEHASH.slice(2) +
      padAddressWord(m.safe) +
      padAddressWord(m.target) +
      padBytes32Word(m.calldataHash, 'calldataHash') +
      padUintWord(m.safeNonce) +
      padUintWord(m.govNonce) +
      padUintWord(m.expiresAt)
  );
  const digest = keccak256('0x1901' + domainSeparator.slice(2) + structHash.slice(2));
  return { domainSeparator, structHash, digest, typedData };
}

function createSafeTransactionBundle({
  safeAddress,
  chainId,
  proxy,
  proxyAdmin = null,
  candidateAddress,
  baselineAddress = null,
  guardAddress = null,
  policyHash = null,
  expiresAt = null,
  initCalldata = '0x',
  value = '0',
  operation = 0,
  safeNonce = null,
  guardNonce = null,
  upgradeKind = 'erc1967-uups',
  receipt,
  behavioralDiff = null,
  allowReview = false,
  now = null,
  isRevoked = null,
  createdAt = Date.now(),
} = {}) {
  const verified = verifyReleaseReceipt(receipt, { now, isRevoked });
  if (Number(operation) !== 0) {
    throw new Error('DelegateCall (operation=1) is forbidden in Safe upgrade bundles.');
  }
  const gate = evaluateAuthoritativeReleaseGate({
    epistemicSummary: verified.epistemicSummary,
    orgPolicy: allowReview ? { allowBoundedReviewWaiver: true, forbidUnknownInWaiver: false } : null,
    hasValidReviewWaiver: Boolean(allowReview),
  });
  if (verified.decision === 'NO_SHIP') {
    throw new Error('Refusing Safe transaction bundle generation: receipt decision is NO_SHIP.');
  }
  if (!gate.executionAuthorized) {
    throw new Error(
      'Receipt decision is REVIEW (unresolved or bounded checks remain). Pass allowReview: true only after human review sign-off.'
    );
  }
  if (!ADDRESS.test(safeAddress || '')) throw new Error('Enter a valid Safe multisig address.');
  if (!ADDRESS.test(proxy || '')) throw new Error('Enter a valid proxy address.');
  if (!ADDRESS.test(candidateAddress || '')) throw new Error('Enter a valid candidate implementation address.');

  const resolvedChainId = String(chainId || receipt.subject.chainId || '');
  if (!/^[1-9][0-9]*$/.test(resolvedChainId)) {
    throw new Error('Safe transaction bundle requires a positive integer chainId.');
  }
  if (receipt.subject.chainId && receipt.subject.chainId !== resolvedChainId) {
    throw new Error(`Chain mismatch: receipt bound to chain ${receipt.subject.chainId}, requested ${resolvedChainId}.`);
  }
  if (receipt.subject.proxy && receipt.subject.proxy.toLowerCase() !== proxy.toLowerCase()) {
    throw new Error(`Proxy mismatch: receipt bound to ${receipt.subject.proxy}, requested ${proxy}.`);
  }
  if (receipt.subject.candidate.address && receipt.subject.candidate.address.toLowerCase() !== candidateAddress.toLowerCase()) {
    throw new Error(`Candidate address mismatch: receipt bound to ${receipt.subject.candidate.address}, requested ${candidateAddress}.`);
  }

  const targetAddress = upgradeKind === 'transparent-proxy-admin'
    ? (() => {
        if (!ADDRESS.test(proxyAdmin || '')) throw new Error('transparent-proxy-admin requires proxyAdmin address.');
        return proxyAdmin.toLowerCase();
      })()
    : proxy.toLowerCase();

  const data = encodeUpgradeCalldata({
    upgradeKind,
    proxy: proxy.toLowerCase(),
    candidateAddress: candidateAddress.toLowerCase(),
    initCalldata,
  });

  // If the receipt carries a v2 execution envelope, verify exact match (catches substitution at bundle creation!)
  if (receipt.execution) {
    const check = verifyReceiptExecutionBinding(receipt, {
      chainId: resolvedChainId,
      to: targetAddress,
      data,
      value,
      operation: 0,
      safeNonce: safeNonce ?? undefined,
      guardNonce: guardNonce ?? undefined,
      candidateAddress,
    });
    if (!check.valid) {
      throw new Error(`Safe bundle violates receipt execution binding: ${check.mismatches.join('; ')}`);
    }
  }

  const signerSummary = buildSafeSignerSummary({ receipt, behavioralDiff });
  const eip712Authorization = buildSafeEip712ReleaseTypedData({
    chainId: Number(resolvedChainId),
    verifyingContract: safeAddress,
    receipt,
  });

  const txCalldataHash = keccak256(data);
  let guardReleaseApproval = null;
  if (guardAddress !== null) {
    const resolvedBaseline = baselineAddress || receipt.subject.baseline?.address || null;
    const resolvedBaselineHash = receipt.subject.baseline?.bytecodeHash || null;
    const resolvedPolicyHash = policyHash || receipt.policy?.policyHash || null;
    const resolvedSafeNonce = safeNonce ?? receipt.execution?.safeNonce ?? null;
    const resolvedGuardNonce = guardNonce ?? receipt.execution?.guardNonce ?? null;
    if (
      !resolvedBaseline ||
      !resolvedBaselineHash ||
      !resolvedPolicyHash ||
      resolvedSafeNonce === null ||
      resolvedGuardNonce === null ||
      expiresAt === null
    ) {
      throw new Error(
        'SafeReleaseGuard v3 bundle binding requires baselineAddress, baseline bytecodeHash, policyHash, safeNonce, guardNonce, and expiresAt.'
      );
    }
    guardReleaseApproval = hashGuardReleaseApproval({
      chainId: resolvedChainId,
      guardAddress,
      safeAddress,
      specHash: receipt.intent.specHash,
      callTarget: targetAddress,
      proxy: proxy.toLowerCase(),
      baseline: resolvedBaseline,
      baselineCodehash: resolvedBaselineHash,
      candidate: candidateAddress.toLowerCase(),
      candidateCodehash: receipt.subject.candidate.bytecodeHash,
      value: BigInt(value).toString(),
      calldataHash: txCalldataHash,
      receiptCommitment: verified.onChainCommitment,
      policyHash: resolvedPolicyHash,
      safeNonce: resolvedSafeNonce,
      guardNonce: resolvedGuardNonce,
      expiresAt,
    });
  }

  const contractMethod = upgradeKind === 'transparent-proxy-admin'
    ? {
        name: 'upgradeAndCall',
        payable: false,
        inputs: [
          { name: 'proxy', type: 'address' },
          { name: 'implementation', type: 'address' },
          { name: 'data', type: 'bytes' },
        ],
      }
    : upgradeKind === 'erc1967-upgradeTo'
      ? {
          name: 'upgradeTo',
          payable: false,
          inputs: [{ name: 'newImplementation', type: 'address' }],
        }
      : {
          name: 'upgradeToAndCall',
          payable: true,
          inputs: [
            { name: 'newImplementation', type: 'address' },
            { name: 'data', type: 'bytes' },
          ],
        };

  const contractInputsValues = upgradeKind === 'transparent-proxy-admin'
    ? { proxy: proxy.toLowerCase(), implementation: candidateAddress.toLowerCase(), data: initCalldata.toLowerCase() }
    : upgradeKind === 'erc1967-upgradeTo'
      ? { newImplementation: candidateAddress.toLowerCase() }
      : { newImplementation: candidateAddress.toLowerCase(), data: initCalldata.toLowerCase() };

  const transactions = [
    {
      to: targetAddress,
      value: BigInt(value).toString(),
      data,
      operation: 0,
      contractMethod,
      contractInputsValues,
    },
  ];

  const coreBundle = {
    version: '1.0',
    chainId: resolvedChainId,
    createdAt: Number(createdAt),
    meta: {
      name: `GuardeFi Verified Upgrade: ${receipt.subject.protocol} (${receipt.subject.candidate.name})`,
      description: `${signerSummary.headline} | Receipt SHA-256: ${verified.digest}`,
      txBuilderVersion: '1.16.5',
      createdFromSafeAddress: safeAddress.toLowerCase(),
      createdFromOwnerAddress: '',
    },
    transactions,
  };

  const bundleChecksum = '0x' + createHash('sha256').update(canonical(coreBundle), 'utf8').digest('hex');

  return {
    ...coreBundle,
    meta: { ...coreBundle.meta, checksum: bundleChecksum },
    guardefi: {
      schema: 'guardefi.safe-release-bundle.v1',
      authorizationMode: verified.decision === 'REVIEW' ? 'REVIEW_OVERRIDE_REQUIRED' : 'VERIFIED_SHIP',
      receiptId: receipt.id,
      receiptDigest: verified.digest,
      onChainCommitment: verified.onChainCommitment,
      calldataHash: txCalldataHash,
      decision: verified.decision,
      signerSummary,
      eip712Authorization,
      erc7730: clearSigningDescriptor(guardReleaseApproval?.typedData || eip712Authorization),
      ...(guardReleaseApproval ? { guardReleaseApproval } : {}),
    },
  };
}

/**
 * Independently verify a Safe Transaction Builder bundle against its Release Receipt
 * to detect any post-generation transaction substitution before a Safe signer signs.
 */
function verifySafeBundleAgainstReceipt(bundle, receipt, options = {}) {
  const verified = verifyReleaseReceipt(receipt, options);
  if (!bundle || !Array.isArray(bundle.transactions) || bundle.transactions.length !== 1) {
    throw new Error('Expected a Safe bundle with exactly one upgrade transaction.');
  }
  const { guardefi, ...rest } = bundle;
  const { checksum, ...metaWithoutChecksum } = rest.meta || {};
  const expectedChecksum = '0x' + createHash('sha256').update(
    canonical({ ...rest, meta: metaWithoutChecksum }),
    'utf8',
  ).digest('hex');
  if (checksum !== expectedChecksum) {
    throw new Error('Safe bundle checksum mismatch (bundle tampered after export).');
  }
  if (guardefi?.receiptDigest !== verified.digest || guardefi?.onChainCommitment !== verified.onChainCommitment) {
    throw new Error('Safe bundle does not match the supplied Release Receipt digest.');
  }
  const tx = bundle.transactions[0];
  if (Number(tx.operation ?? 0) !== 0) {
    throw new Error('Safe bundle attempts forbidden DelegateCall operation.');
  }
  if (guardefi.calldataHash && keccak256(tx.data) !== guardefi.calldataHash) {
    throw new Error('Safe bundle transaction calldata was substituted.');
  }
  if (receipt.execution) {
    const check = verifyReceiptExecutionBinding(receipt, {
      chainId: bundle.chainId,
      to: tx.to,
      data: tx.data,
      value: tx.value,
      operation: tx.operation ?? 0,
      safeNonce: options.safeNonce,
      guardNonce: options.guardNonce,
    });
    if (!check.valid) {
      throw new Error(`Safe bundle execution mismatch: ${check.mismatches.join('; ')}`);
    }
  }
  if (guardefi.guardReleaseApproval) {
    const ga = guardefi.guardReleaseApproval;
    const td = ga.typedData;
    const m = td?.message;
    if (!td?.domain || !m) {
      throw new Error('Safe bundle guardReleaseApproval is malformed.');
    }
    const recomputed = hashGuardReleaseApproval({
      chainId: td.domain.chainId,
      guardAddress: td.domain.verifyingContract,
      safeAddress: m.safe,
      specHash: m.specHash,
      callTarget: m.callTarget,
      proxy: m.proxy,
      baseline: m.baseline,
      baselineCodehash: m.baselineCodehash,
      candidate: m.candidate,
      candidateCodehash: m.candidateCodehash,
      value: m.value,
      calldataHash: m.calldataHash,
      receiptCommitment: m.receiptCommitment,
      policyHash: m.policyHash,
      safeNonce: m.safeNonce,
      guardNonce: m.guardNonce,
      expiresAt: m.expiresAt,
    });
    if (
      recomputed.digest !== ga.digest ||
      String(td.domain.chainId) !== String(bundle.chainId) ||
      m.safe !== String(bundle.meta?.createdFromSafeAddress || '').toLowerCase() ||
      m.callTarget !== String(tx.to).toLowerCase() ||
      m.value !== BigInt(tx.value ?? 0).toString() ||
      m.calldataHash !== keccak256(tx.data) ||
      m.receiptCommitment !== verified.onChainCommitment ||
      m.candidateCodehash !== receipt.subject.candidate.bytecodeHash.toLowerCase() ||
      m.specHash !== receipt.intent.specHash.toLowerCase()
    ) {
      throw new Error('Safe bundle guardReleaseApproval does not match transaction or receipt bindings.');
    }
  }
  return { valid: true, decision: verified.decision, receiptDigest: verified.digest, txCalldataHash: keccak256(tx.data) };
}

module.exports = {
  GUARD_EIP712_DOMAIN_NAME,
  GUARD_EIP712_DOMAIN_VERSION,
  GUARD_RELEASE_APPROVAL_TYPE_STRING,
  GUARD_GOVERNANCE_APPROVAL_TYPE_STRING,
  encodeUpgradeCalldata,
  buildSafeSignerSummary,
  buildSafeEip712ReleaseTypedData,
  computeGuardDomainSeparator,
  buildGuardReleaseApprovalTypedData,
  hashGuardReleaseApproval,
  buildGuardGovernanceApprovalTypedData,
  hashGuardGovernanceApproval,
  createSafeTransactionBundle,
  verifySafeBundleAgainstReceipt,
};
