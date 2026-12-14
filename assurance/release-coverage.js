const { verifyReceipt, verifyWaiver } = require('./receipt');
const { HASH } = require('../core/rpc');
const address = /^0x[0-9a-f]{40}$/i;

// Only an issuer-trusted, deployment-bound release (or a REVIEW release accompanied by a valid
// dual-control second-key waiver) can cover observed code. NO_SHIP is never waivable.
function deploymentCoverage(receipt, trustedKeys, now = new Date(), waivers = []) {
  const result = verifyReceipt(receipt, { trustedKeys, now });
  if (result.status !== 'VALID') throw new Error('Release receipt is ' + result.status + '.');
  const dep = receipt.subject.deployment;
  const candidates = (receipt.subject.contracts || []).filter(c => c.role === 'candidate');
  const candidate = candidates[0];
  let matchingWaiver = null;
  if (receipt.verdict === 'REVIEW' && Array.isArray(waivers) && waivers.length > 0 &&
      Array.isArray(receipt.blocking) && receipt.blocking.length === 0) {
    matchingWaiver = waivers.find(w => w?.receiptDigest === result.digest && verifyWaiver(w, receipt, { trustedKeys, now }).valid) || null;
  }
  const decisionSatisfied =
    (receipt.verdict === 'SHIP' && receipt.engineGate?.decision === 'SHIP' &&
      receipt.engineGate.epistemicSummary?.openObligations === 0 &&
      Array.isArray(receipt.unresolved) && receipt.unresolved.length === 0) ||
    Boolean(matchingWaiver && receipt.engineGate?.decision !== 'NO_SHIP');

  if (receipt.kind !== 'release' || !decisionSatisfied ||
      !receipt.subject.evidenceDigest || dep?.status !== 'supported' ||
      String(receipt.subject.chainId) !== dep.chainId || !/^[1-9][0-9]*$/.test(dep.chainId) ||
      !/^(0|[1-9][0-9]*)$/.test(dep.block) || !HASH.test(dep.blockHash || '') ||
      !address.test(dep.proxy || '') || !address.test(dep.candidateImplementation || '') ||
      candidates.length !== 1 || candidate.address?.toLowerCase() !== dep.candidateImplementation.toLowerCase()) {
    throw new Error('A trusted SHIP release (or dual-key waived REVIEW release) with complete engine evidence, chain, proxy, candidate and block is required.');
  }
  return {
    digest: result.digest,
    chainId: dep.chainId,
    proxy: dep.proxy.toLowerCase(),
    implementation: dep.candidateImplementation.toLowerCase(),
    bytecodeHash: candidate.bytecodeHash,
    block: String(dep.block),
    blockHash: dep.blockHash.toLowerCase(),
    waived: Boolean(matchingWaiver),
    waiverDigest: matchingWaiver?.integrity?.digest || null,
  };
}
function matchesDeployment(c, chainId, proxy, implementation, runtimeHash) {
  return c.chainId === String(chainId) && c.proxy === proxy?.toLowerCase() && c.implementation === implementation?.toLowerCase() && c.bytecodeHash === runtimeHash;
}
module.exports = { deploymentCoverage, matchesDeployment };
