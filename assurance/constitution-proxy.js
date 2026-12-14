// Published @openzeppelin/contracts 4.9.6 npm runtimes. Other builds need an independently reviewed profile.
const { canonical } = require('../core/canonical-json');
const { keccak256 } = require('../core/keccak');
const { blockRef, hex, quantity, rpcReader } = require('../core/rpc');

const profiles = {
  uups: { proxyHash: '0x29c3f7ad385c2b0425f15c31480e625cc2610bc80d9cd4af656d0b29c3f51d88' },
  transparent: { proxyHash: '0x269482c6c6a958dead1eb2ae6f69372016ebc93ee36b731808be550f0994e12e',
    controllerHash: '0xb48f10b24609c5a32b45d255f6bae8e9a7a5d6514dd8c72ec6f7ef97ecc7243d' },
  beacon: { proxyHash: '0x1cc72fa0793e1b1cfb66e99f2cb58f85f8eafa3bdda5886d5007a72a4bcd2adc',
    controllerHash: '0xd5712efcee4f3f46d7a41e210cebc68cb7e6059c01e29a723e09a7dba91ef27c' },
};
const slot = id => '0x' + (BigInt(keccak256('eip1967.proxy.' + id)) - 1n).toString(16).padStart(64, '0');
const implSlot = slot('implementation');
const zero = '0x' + '0'.repeat(40);
const address = /^0x[0-9a-f]{40}$/;
const hash = /^0x[0-9a-f]{64}$/;

function proxyPolicy(profile, input) {
  if (!Object.hasOwn(profiles, profile) || !input || typeof input !== 'object') throw new Error('Invalid proxy identity profile.');
  const addresses = ['proxy', 'implementation', 'owner'];
  if (profile !== 'uups') addresses.push('controller');
  const keys = ['chainId', 'implementationHash', ...addresses].sort();
  if (canonical(Object.keys(input).sort()) !== canonical(keys) || !/^[1-9][0-9]{0,76}$/.test(input.chainId) || typeof input.chainId !== 'string' ||
      (typeof input.implementationHash !== 'string' || !hash.test(input.implementationHash)) || !addresses.every(k => typeof input[k] === 'string' && address.test(input[k]) && input[k] !== zero) ||
      input.proxy === input.implementation || [input.proxy, input.implementation].includes(input.controller)) {
    throw new Error('Invalid reviewed proxy identity. Supply exactly ' + keys.join(', ') + ' with lowercase hex hashes and addresses.');
  }
  return { profile, ...input };
}

function policyFromRules(rules) {
  const rows = rules.filter(r => r.proxyIdentity).map(({ proxyIdentity: { profile, ...input } }) => proxyPolicy(profile, input));
  if (rows.some(row => canonical(row) !== canonical(rows[0]))) throw new Error('A constitution may bind only one proxy identity.');
  return rows[0];
}

function expectedFacts(p) {
  const known = profiles[p.profile];
  return { chainId: p.chainId, proxy: p.proxy, proxyHash: known.proxyHash,
    implementation: p.implementation, implementationHash: p.implementationHash, owner: p.owner,
    implementationSlot: p.profile === 'beacon' ? zero : p.implementation,
    beaconSlot: p.profile === 'beacon' ? p.controller : zero, adminSlot: p.profile === 'transparent' ? p.controller : zero,
    ...(known.controllerHash ? { controllerHash: known.controllerHash } : { implementationUUID: implSlot }) };
}

function decisionFor(p, facts) {
  let decision = 'SHIP';
  for (const [key,expected] of Object.entries(expectedFacts(p))) {
    if (facts[key] === null || facts[key] === undefined) decision = 'REVIEW';
    else if (facts[key] !== expected) return 'NO_SHIP';
  }
  return decision;
}

async function observeProxy(p, rpcUrl, chainId, proxy, block) {
  const read = rpcReader(rpcUrl);
  const tag = hex(BigInt(block));
  const anchor = blockRef(await read('eth_getBlockByNumber', [tag, false]), BigInt(block));
  const at = { blockHash: anchor.hash, requireCanonical: true };
  const chain = async () => quantity(await read('eth_chainId')).toString();
  const actualChain = await chain();
  if (chainId !== actualChain) throw new Error('Proxy observation chain differs from requested chain.');
  async function word(method, args) {
    try { const value = await read(method, [...args, at]); return hash.test(value) ? value : null; }
    catch { return null; }
  }
  const addr = value => typeof value === 'string' && /^0x0{24}[0-9a-f]{40}$/.test(value) ? '0x' + value.slice(26) : null;
  const getSlot = async name => addr(await word('eth_getStorageAt', [proxy, slot(name)]));
  const call = (to, signature, from = zero) => word('eth_call', [{ from, to, data: keccak256(signature).slice(0,10), gas:'0xf4240' }]);
  async function code(to) {
    if (!to) return null;
    try { const value = await read('eth_getCode',[to,at]); return /^0x([0-9a-f]{2})*$/.test(value) ? keccak256(value) : null; }
    catch { return null; }
  }
  const [implementationSlot, beaconSlot, adminSlot, proxyHash] = await Promise.all([getSlot('implementation'),getSlot('beacon'),getSlot('admin'),code(proxy)]);
  const controller = p.profile === 'beacon' ? beaconSlot : adminSlot;
  const implementation = p.profile === 'beacon' ? (controller && addr(await call(controller, 'implementation()', proxy))) : implementationSlot;
  const ownerTarget = p.profile === 'uups' ? proxy : controller;
  const facts = { chainId: actualChain, proxy, proxyHash, implementation, implementationHash: await code(implementation),
    implementationSlot, beaconSlot, adminSlot, owner: ownerTarget && addr(await call(ownerTarget, 'owner()')) };
  if (p.profile === 'uups') facts.implementationUUID = implementation && await call(implementation, 'proxiableUUID()');
  else facts.controllerHash = await code(controller);
  if (blockRef(await read('eth_getBlockByNumber',[tag,false]),BigInt(block)).hash !== anchor.hash || await chain() !== actualChain) {
    throw new Error('Proxy observation anchor changed during reads.');
  }
  return { profile: p.profile, block, blockHash: anchor.hash, facts, decision: decisionFor(p, facts) };
}

function assertProxyReceipt(rules, gate) {
  const policy = policyFromRules(rules);
  if (!policy) return;
  const observed = gate?.proxyIdentity;
  if (!['SHIP','REVIEW','NO_SHIP'].includes(gate?.decision) || !observed || observed.profile !== policy.profile) throw new Error('Missing signed proxy identity obligation.');
  if (!observed.facts && observed.decision === 'REVIEW' && gate.decision !== 'SHIP') return;
  if ((gate.decision === 'SHIP' && !gate.blockHash) || !observed.facts || !hash.test(observed.blockHash) || !/^(0|[1-9][0-9]*)$/.test(observed.block) ||
      decisionFor(policy, observed.facts) !== observed.decision ||
      (gate.blockHash && (gate.blockHash !== observed.blockHash || gate.block !== observed.block || gate.chainId !== observed.facts.chainId ||
        gate.address !== observed.facts.proxy)) ||
      (observed.decision !== 'SHIP' && gate.decision === 'SHIP') || (observed.decision === 'NO_SHIP' && gate.decision !== 'NO_SHIP')) {
    throw new Error('Proxy identity observations disagree with the signed policy or release gate.');
  }
}

module.exports = { proxyPolicy, policyFromRules, observeProxy, assertProxyReceipt };
