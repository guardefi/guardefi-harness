const { readDeployment } = require('../core/coverage');
const { evaluateGetter } = require('../core/isl/getter-reading');
const { rpcReader, blockRef, hex, quantity } = require('../core/rpc');
const { keccak256 } = require('../core/keccak');

// An inductive transition check assumes the invariant initially holds.
async function observeGetters(record, proof, deployment, { opt, one }) {
  const getters = record.body.rules.filter(r => r.binding.profile === 'getter').map(r => r.binding.property);
  const keys = ['constitution-rpc','constitution-address','constitution-chain','constitution-block'];
  const configured = keys.some(k => opt[k]);
  if (configured && !keys.every(k => opt[k]?.length === 1)) throw new Error('Supply all four constitution state options together.');
  if (!getters.length) {
    if (configured) throw new Error('This constitution declares no getter invariants to observe.');
    return { decision: 'SHIP', observations: [], scope: 'No getter base-state obligation.' };
  }
  if (!configured) return { decision: 'REVIEW', observations: [], reason: 'No pinned state establishing the approved getter predicates.' };
  const [rpcUrl, address, chainId, block] = keys.map(one);
  if (!/^0x[0-9a-f]{40}$/i.test(address) || !/^[1-9][0-9]*$/.test(chainId) || !/^(0|[1-9][0-9]*)$/.test(block)) throw new Error('Invalid constitution state coordinates.');
  if (deployment && (deployment.proxy.toLowerCase() !== address.toLowerCase() || deployment.chainId !== chainId || deployment.block !== block)) {
    throw new Error('Constitution observation must use the reviewed proxy, chain and block.');
  }
  const live = await readDeployment({ rpcUrl, address, atBlock: block });
  if (live.chainId !== chainId || live.block !== block || !['unrecognized','clone','implementation','beacon'].includes(live.resolution)) throw new Error('Reviewed deployment could not be resolved at supplied state.');
  if (deployment && (!proof.deployment?.evidence?.blockHash || proof.deployment.evidence.blockHash !== live.blockHash)) {
    throw new Error('Deployment and constitution state anchors differ.');
  }
  const role = live.resolution === 'unrecognized' ? 'deployment' : 'implementation';
  const implementation = live.components.find(c => c.role === role && c.observation === 'observed');
  const hash = implementation?.bytecodeHash;
  if (!hash || (hash !== proof.codehash && hash !== proof.baselineCodehash)) throw new Error('Observed implementation differs from reviewed bytecode.');
  if (hash !== proof.codehash && !getters.every(p => proof.intentReport.claims.some(c => c.id === 'isl.preserve.' + p.id &&
    c.outcome === 'satisfied' && c.epistemicClass === 'PROVEN'))) {
    return { decision: 'REVIEW', observations: [], reason: 'Baseline observation requires proven preservation for every getter.' };
  }
  const read = rpcReader(rpcUrl);
  const tag = hex(BigInt(block));
  const caller = '0x' + '0'.repeat(40);
  const observations = [];
  for (const property of getters) {
    const data = keccak256(property.signature).slice(0,10);
    let value;
    try { value = await read('eth_call', [{ from: caller, to: address, data, gas: '0xf4240' }, tag]); }
    catch { /* Leave the observation inconclusive. */ }
    observations.push(evaluateGetter(property, value));
  }
  if (blockRef(await read('eth_getBlockByNumber', [tag, false]), BigInt(block)).hash !== live.blockHash ||
      quantity(await read('eth_chainId', [])).toString() !== chainId) throw new Error('Constitution state changed during observation.');
  const decision = observations.some(p => p.status === 'violated') ? 'NO_SHIP' : observations.every(p => p.status === 'satisfied') ? 'SHIP' : 'REVIEW';
  return { decision, observations, chainId, block, blockHash: live.blockHash, address: address.toLowerCase(), implementation,
    caller, gas: '1000000', rpcTrust: 'single-provider', scope: 'Getter results at this deployment and block under the recorded read-only call context.' };
}

async function getterState(record, proof, deployment, args) {
  const result = await observeGetters(record, proof, deployment, args);
  const { policyFromRules, observeProxy, assertProxyReceipt } = require('./constitution-proxy');
  const policy = policyFromRules(record.body.rules);
  if (!policy) return result;
  const read = args.one('constitution-rpc');
  const proxyIdentity = read ? await observeProxy(policy, read, args.one('constitution-chain'),
    args.one('constitution-address').toLowerCase(), args.one('constitution-block')) :
    { profile: policy.profile, decision: 'REVIEW', reason: 'Signed proxy identity awaits a pinned observation.' };
  const decision = require('./release-policy').stricter(result.decision, proxyIdentity.decision);
  const gate = { ...result, decision, proxyIdentity };
  assertProxyReceipt(record.body.rules, gate);
  return gate;
}

module.exports = { getterState };
