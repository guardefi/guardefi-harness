const { cast, isAddress, isName } = require('./tools');
const { rpcReader, blockRef, hex, HASH } = require('./rpc');
const { readDeployment, observeCode } = require('./coverage');
const { contractByCodehash, prove } = require('./prove');
const { authorizationCommitment, hasBoundEvidence } = require('./evidence');
const { certificateDigest, writeCertificate } = require('./chain');

// Selectors for the version-2 GuardeFi gate's fixed read interface.
const selectors = {
  specHash: '0x839ea776', nonce: '0xaffed0e0', policyVersion: '0xc1bb9bb6', admin: '0xf851a440',
  attester0: '0x0a1be302', attester1: '0x102449ae', attester2: '0x9d11dec8', threshold: '0x785ffb37',
};

function addressWord(value) {
  if (!/^0x0{24}[0-9a-f]{40}$/.test(value) || /^0x0{64}$/.test(value)) {
    throw new Error('The proxy returned an invalid authority address.');
  }
  return '0x' + value.slice(-40);
}

async function readProposal({ rpcUrl, proxy, candidateAddress, contract, initCall }) {
  if (!isAddress(proxy) || !isAddress(candidateAddress)) throw new Error('Enter valid proxy and candidate deployment addresses.');
  if (!isName(contract)) throw new Error('Choose the candidate contract from this project.');
  if (typeof initCall !== 'string' || !/^0x(?:[0-9a-f]{2})*$/i.test(initCall) || initCall.length > 48_002) {
    throw new Error('Enter initializer calldata as hex bytes, or 0x for an empty initializer.');
  }
  const live = await readDeployment({ rpcUrl, address: proxy });
  const baseline = live.components.find(({ role }) => role === 'implementation');
  if (live.resolution !== 'implementation' || baseline?.observation !== 'observed' || !live.components[0]?.bytecodeHash) {
    throw new Error('Could not resolve the proxy and its current implementation bytecode.');
  }
  const read = rpcReader(rpcUrl);
  const block = hex(BigInt(live.block));
  const values = await Promise.all(Object.values(selectors).map((data) => read('eth_call', [{ to: live.address, data }, block])));
  if (values.some((value) => typeof value !== 'string' || !HASH.test(value))) {
    throw new Error('The address did not return the GuardeFi gate interface.');
  }
  const [specHash, nonceWord, versionWord, admin, a0, a1, a2, thresholdWord] = values.map((word) => word.toLowerCase());
  const attesters = [a0, a1, a2].map(addressWord);
  if (BigInt(versionWord) !== 2n || BigInt(thresholdWord) !== 2n || new Set(attesters).size !== 3) {
    throw new Error('Protocol Firewall requires the version-2 GuardeFi gate with three distinct attesters.');
  }
  const candidate = await observeCode(read, 'candidate', candidateAddress.toLowerCase(), block);
  if (candidate.observation !== 'observed') throw new Error('Could not read runtime bytecode from the proposed deployment.');
  const anchor = blockRef(await read('eth_getBlockByNumber', [block, false]), BigInt(live.block));
  if (anchor.hash !== live.blockHash || BigInt(await read('eth_chainId')).toString() !== live.chainId) {
    throw new Error('Chain changed while reading the proposal. Review it again.');
  }
  return {
    version: 1, chainId: live.chainId, proxy: live.address, gateCodehash: live.components[0].bytecodeHash,
    admin: addressWord(admin), attesters, threshold: 2, specHash, nonce: BigInt(nonceWord).toString(), policyVersion: '2',
    baseline: { address: baseline.address, bytecodeHash: baseline.bytecodeHash },
    candidate: { address: candidate.address, bytecodeHash: candidate.bytecodeHash, contract },
    initCall: initCall.toLowerCase(), block: live.block, blockHash: live.blockHash,
  };
}

function sameProposal(reviewed, current) {
  const { block: _block, blockHash: _blockHash, ...reviewedFields } = reviewed;
  const { block, blockHash, ...currentFields } = current;
  return JSON.stringify(reviewedFields) === JSON.stringify(currentFields);
}

async function reviewProposal({ dir, rpcUrl, proxy, candidateAddress, contract, initCall = '0x' }) {
  const proposal = await readProposal({ rpcUrl, proxy, candidateAddress, contract, initCall });
  const checks = [];
  checks.push({
    name: 'Initializer calldata',
    status: proposal.initCall === '0x' ? 'proven' : 'unknown',
    detail: proposal.initCall === '0x' ? 'Empty calldata pinned to the proposal.' : 'Verification of nonempty initializer calldata is unsupported.',
  });
  const baseline = await contractByCodehash(dir, proposal.baseline.bytecodeHash);
  checks.push({
    name: 'Live baseline artifact', status: baseline ? 'proven' : 'unknown',
    detail: baseline || 'No project artifact matches the live implementation.',
  });
  if (!baseline || proposal.initCall !== '0x') return { proposal, checks, verdict: 'UNVERIFIED' };
  if (proposal.baseline.bytecodeHash === proposal.candidate.bytecodeHash) {
    checks.push({ name: 'Proposed runtime', status: 'failed', detail: 'The same runtime bytecode is already live.' });
    return { proposal, checks, verdict: 'NO_SHIP' };
  }
  const result = await prove(dir, contract, baseline, { strict: true });
  const specMatches = result.specHash === proposal.specHash;
  const artifactsMatch = result.codehash === proposal.candidate.bytecodeHash && result.baselineCodehash === proposal.baseline.bytecodeHash;
  checks.push({ name: 'Proxy-approved spec', status: specMatches ? 'proven' : 'failed' });
  checks.push({ name: 'Runtime bytecode binds to artifacts', status: artifactsMatch ? 'proven' : 'failed' });
  const current = await readProposal({ rpcUrl, proxy, candidateAddress, contract, initCall });
  const stillCurrent = sameProposal(proposal, current);
  checks.push({ name: 'Proposal unchanged during review', status: stillCurrent ? 'proven' : 'failed' });
  const bindingsMatch = specMatches && artifactsMatch && stillCurrent;
  const verdict = !specMatches || !artifactsMatch ? 'NO_SHIP' : stillCurrent ? result.verdict : 'UNVERIFIED';
  return {
    proposal, verdict,
    checks: [...checks, ...result.properties.map(({ name, status, proven }) => ({ name, status: status || (proven ? 'proven' : 'failed') }))],
    unlistedBlockers: result.reasons.filter((reason) => !reason.startsWith('not proven: ')).length,
    proof: bindingsMatch ? {
      ...result,
      properties: [...checks.map(({ name, status }) => ({ name, status, proven: status === 'proven' })), ...result.properties],
    } : null,
  };
}

async function attestProposal({ dir, rpcUrl, evidence, account, password }) {
  const policyHash = authorizationCommitment(evidence);
  const { run } = evidence;
  const proposal = run.proposal;
  if (!proposal || proposal.initCall !== '0x' || !hasBoundEvidence({
    evidence, policyHash, chainId: proposal.chainId, proxy: proposal.proxy, nonce: proposal.nonce,
    initCall: proposal.initCall, specHash: run.specHash, codehash: run.candidate.bytecodeHash,
    baselineCodehash: run.baseline?.bytecodeHash,
  })) {
    throw new Error('A successful Firewall review is required before signing.');
  }
  const current = await readProposal({ rpcUrl, proxy: proposal.proxy, candidateAddress: proposal.candidate.address,
    contract: proposal.candidate.contract, initCall: proposal.initCall });
  if (!sameProposal(proposal, current)) throw new Error('The proposal changed after review. Review it again.');
  const proof = await prove(dir, proposal.candidate.contract, run.baseline.name, { strict: true });
  // Fresh re-verification must reproduce the reviewed result: the same PCU certificate when one was issued,
  // or (engine 2.2 spec-bounded release) no certificate on both sides.
  if (proof.verdict !== 'SHIP' || (proof.certificate?.digest ?? null) !== (run.proofCertificate?.digest ?? null) ||
      proof.codehash !== run.candidate.bytecodeHash || proof.baselineCodehash !== run.baseline.bytecodeHash ||
      proof.specHash !== run.specHash) {
    throw new Error('Fresh verification did not establish an identical deployment proof.');
  }
  const fresh = {
    contract: run.candidate.name, chainId: proposal.chainId, proxy: proposal.proxy, specHash: run.specHash,
    baselineCodehash: run.baseline.bytecodeHash, codehash: run.candidate.bytecodeHash, policyHash,
    initCall: proposal.initCall, nonce: proposal.nonce,
  };
  const digest = await certificateDigest({ ...fresh, policyVersion: proposal.policyVersion });
  const data = await cast(['calldata', 'certDigest(bytes32,bytes32,bytes)', fresh.codehash, policyHash, fresh.initCall]);
  const onChain = await rpcReader(rpcUrl)('eth_call', [{ to: proposal.proxy, data }, 'latest']);
  if (typeof onChain !== 'string' || digest.toLowerCase() !== onChain.toLowerCase()) {
    throw new Error('The proxy digest changed or does not match the reviewed proposal.');
  }
  return writeCertificate({ dir, account, password, fresh: { ...fresh, digest, evidence, proofCertificate: proof.certificate || null }, allowedSigners: proposal.attesters });
}

module.exports = { reviewProposal, attestProposal, authorizationCommitment };
