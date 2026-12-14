const { cast, isAddress } = require('./tools');
const { HASH, blockRef, hex, quantity, rpcReader } = require('./rpc');
const { hash, digest } = require('./engine/replay-runtime');
const { inspectProofPackage, replayProofPackage } = require('./engine/proof-package');

const SCHEMA = 'guardefi.deployment-review.v1';
const IMPLEMENTATION_SLOT = '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';
const ZERO = '0x' + '0'.repeat(64);

function reviewTarget(target) {
  const { chainId, authority, proxy, candidate, authorityCodehash, proxyCodehash, atBlock } = target ?? {};
  const addresses = [authority, proxy, candidate];
  if (typeof chainId !== 'string' || !/^[1-9][0-9]{0,77}$/.test(chainId) || BigInt(chainId) >= 2n ** 256n ||
      !addresses.every((address) => isAddress(address) && !/^0x0{40}$/i.test(address)) ||
      new Set(addresses.map((address) => address.toLowerCase())).size !== addresses.length ||
      ![authorityCodehash, proxyCodehash].every((value) => typeof value === 'string' && HASH.test(value) && value.toLowerCase() !== ZERO) ||
      (atBlock !== undefined && (typeof atBlock !== 'string' || !/^(0|[1-9][0-9]{0,77})$/.test(atBlock) || BigInt(atBlock) >= 2n ** 256n))) {
    throw new Error('Review requires an exact chain ID, distinct authority, proxy and candidate addresses, and independently trusted authority and proxy code hashes. An optional block must be a decimal string.');
  }
  return { chainId, authority: authority.toLowerCase(), proxy: proxy.toLowerCase(), candidate: candidate.toLowerCase(),
    authorityCodehash: authorityCodehash.toLowerCase(), proxyCodehash: proxyCodehash.toLowerCase(), atBlock };
}

function addressWord(word) {
  if (!/^0x0{24}[0-9a-f]{40}$/.test(word) || word === ZERO) throw new Error('Gate returned an invalid address.');
  return '0x' + word.slice(-40);
}

async function observeGate(rpcUrl, target) {
  const { chainId, authority, proxy, candidate, authorityCodehash, proxyCodehash, atBlock } = reviewTarget(target);
  const read = rpcReader(rpcUrl);
  if (quantity(await read('eth_chainId')).toString() !== chainId) throw new Error('RPC chain differs from trusted chain ID.');
  const requested = atBlock === undefined ? undefined : BigInt(atBlock);
  const header = await read('eth_getBlockByNumber', [requested === undefined ? 'latest' : hex(requested), false]);
  const anchor = blockRef(header, requested);
  const blockTimestamp = quantity(header.timestamp).toString();
  const block = { blockHash: anchor.hash, requireCanonical: true };
  const code = async (address) => {
    const runtime = await read('eth_getCode', [address, block]);
    if (typeof runtime !== 'string' || !/^0x(?:[0-9a-f]{2})+$/i.test(runtime) || /^0xef0100[0-9a-f]{40}$/i.test(runtime)) {
      throw new Error('Expected a direct contract runtime at the pinned block.');
    }
    const codehash = await cast(['keccak'], { input: runtime + '\n', timeout: 15_000 });
    if (!HASH.test(codehash)) throw new Error('Cast returned an invalid runtime hash.');
    return { address, codehash: codehash.toLowerCase(), sha256: hash(Buffer.from(runtime.slice(2), 'hex')) };
  };
  const [liveAuthority, liveProxy] = await Promise.all([code(authority), code(proxy)]);
  if (liveAuthority.codehash !== authorityCodehash || liveProxy.codehash !== proxyCodehash) {
    throw new Error('Live authority or proxy runtime differs from its trusted identity.');
  }
  const call = async (to, signature) => {
    const data = await cast(['sig', signature]);
    const value = await read('eth_call', [{ to, data }, block]);
    if (typeof value !== 'string' || !HASH.test(value)) throw new Error('Gate returned an invalid ABI word.');
    return value.toLowerCase();
  };
  const [gateProxy, proxyAuthority, version, implementation, implementationHash, specHash, coverageRoot, nonce, mirror] = await Promise.all([
    call(authority, 'proxy()'), call(proxy, 'authority()'), call(authority, 'POLICY_VERSION()'),
    call(authority, 'implementation()'), call(authority, 'implementationHash()'), call(authority, 'specHash()'),
    call(authority, 'requiredCoverage()'), call(authority, 'nonce()'), read('eth_getStorageAt', [proxy, IMPLEMENTATION_SLOT, block]),
  ]);
  if (addressWord(gateProxy) !== proxy || addressWord(proxyAuthority) !== authority || BigInt(version) !== 3n ||
      typeof mirror !== 'string' || implementation !== mirror.toLowerCase() || specHash === ZERO || coverageRoot === ZERO) {
    throw new Error('Authority, proxy, implementation mirror or policy do not identify a supported version-3 gate.');
  }
  const baselineAddress = addressWord(implementation);
  if ([authority, proxy, candidate].includes(baselineAddress)) throw new Error('Choose a candidate distinct from the live implementation.');
  const [baseline, liveCandidate] = await Promise.all([code(baselineAddress), code(candidate)]);
  if (baseline.codehash !== implementationHash) throw new Error('Live implementation runtime differs from its authority binding.');
  return {
    observation: { chainId, block: anchor.number.toString(), blockHash: anchor.hash, blockTimestamp,
      authority: liveAuthority, proxy: liveProxy, baseline, candidate: liveCandidate, policyVersion: '3',
      nonce: BigInt(nonce).toString(), specHash, coverageRoot },
    async confirmAnchor() {
      const current = blockRef(await read('eth_getBlockByNumber', [hex(anchor.number), false]), anchor.number);
      if (current.hash !== anchor.hash || quantity(await read('eth_chainId')).toString() !== chainId) {
        throw new Error('RPC chain or pinned block changed during deployment review.');
      }
    },
  };
}

function compareArtifact(runtime, live) {
  if (runtime.status !== 'compiled-bytes') return 'UNBOUND';
  return runtime.sha256 === live.sha256 ? 'MATCHED' : 'MISMATCH';
}

async function reviewProofDeployment({ packet, expected, target, rpcUrl }) {
  const body = inspectProofPackage(packet, expected);
  const { observation, confirmAnchor } = await observeGate(rpcUrl, target);
  const bindings = {
    specification: observation.specHash === '0x' + body.isl.sha256 ? 'MATCHED' : 'MISMATCH',
    baseline: compareArtifact(body.compilation.baseline.runtime, observation.baseline),
    candidate: compareArtifact(body.compilation.candidate.runtime, observation.candidate),
  };
  let replay = null;
  if (Object.values(bindings).every((status) => status === 'MATCHED')) {
    try {
      ({ replay } = await replayProofPackage(packet, expected));
    } catch (error) {
      replay = { status: 'INCONCLUSIVE', reason: error.message };
    }
  }
  await confirmAnchor();
  const receipt = {
    schema: SCHEMA, packageDigest: expected, archiveDigest: body.archive.digest, observation, bindings,
    initializer: body.archive.recipe.init, specificationEvaluation: body.isl.evaluation, replay,
    verdict: replay?.status === 'MATCHED' && replay.verdict === 'NO_SHIP' ? 'NO_SHIP' : 'INCONCLUSIVE',
    authorization: 'BLOCKED',
  };
  return { ...receipt, digest: digest(receipt) };
}

module.exports = { reviewProofDeployment };
