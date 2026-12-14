const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { digestOf } = require('./evidence');
const { evaluateGetter } = require('./isl/getter-reading');

const address = /^0x[0-9a-f]{40}$/;
const hash = /^0x[0-9a-f]{64}$/;
const checksum = /^[0-9a-f]{64}$/;
const uint = value => typeof value === 'string' && /^(0|[1-9][0-9]{0,77})$/.test(value) && BigInt(value) < 2n ** 256n;
const exactKeys = (obj, keys) => obj && typeof obj === 'object' && !Array.isArray(obj) &&
  Object.keys(obj).length === keys.length && keys.every(key => Object.hasOwn(obj, key));

function reviewReference(revision) {
  if (typeof revision.id !== 'string' || !revision.id) throw new Error('Missing saved revision identity.');
  return digestOf({ id: revision.id, revision: revision.revision, sourceSha256: revision.digest });
}

function evaluatorDigest() {
  return createHash('sha256').update(readFileSync(require.resolve('./isl/getter-reading'))).digest('hex');
}

// Called by the main process immediately after the read-only comparison, before persistence.
function bindObservation(snapshot, revision, abi, compiled) {
  const { digest, ...record } = snapshot;
  if (digestOf(record) !== digest || record.sourceSha256 !== revision.digest || compiled.sourceSha256 !== revision.digest)
    throw new Error('Comparison has a different source or checksum.');
  const body = { ...record, revisionBinding: { revision: revision.revision, reference: reviewReference(revision),
    abiDigest: digestOf(abi), compiler: compiled.compiler, propertiesDigest: digestOf(compiled.properties), evaluatorSha256: evaluatorDigest() } };
  return { ...body, digest: digestOf(body) };
}

function validateSnapshot(snapshot, { source, approval, inputs, compilation }) {
  function check(condition, reason) { if (!condition) throw new Error('Saved deployment comparison ' + reason + '. Run a new comparison for this revision and ABI.'); }
  check(exactKeys(snapshot, ['schema','sourceSha256','revisionBinding','chainId','block','blockHash','caller','gas','at','bindings','current','proposed','digest']), 'is incomplete or has unsupported fields');
  const { digest, ...body } = snapshot;
  check(snapshot.schema === 'guardefi.isl-observation.v1' && digestOf(body) === digest, 'checksum or schema differs');
  check(snapshot.sourceSha256 === source.sha256 && uint(snapshot.chainId) && uint(snapshot.block) && hash.test(snapshot.blockHash) &&
    snapshot.gas === '1000000' && snapshot.caller === '0x' + '0'.repeat(40) && typeof snapshot.at === 'string' &&
    Number.isFinite(Date.parse(snapshot.at)) && new Date(snapshot.at).toISOString() === snapshot.at, 'has invalid chain, time or call bounds');
  const binding = snapshot.revisionBinding;
  check(exactKeys(binding, ['revision','reference','abiDigest','compiler','propertiesDigest','evaluatorSha256']) &&
    binding.revision === approval.revision && checksum.test(approval.reference) && binding.reference === approval.reference &&
    binding.abiDigest === inputs.abiDigest && binding.compiler === compilation.compiler &&
    binding.propertiesDigest === digestOf(compilation.properties) && checksum.test(binding.evaluatorSha256), 'belongs to a different revision, ABI or compiler');
  const properties = compilation.properties;
  check(Array.isArray(properties) && properties.length > 0 && properties.length <= 32 && Array.isArray(snapshot.bindings) &&
    snapshot.bindings.length === properties.length, 'has an incomplete predicate set');
  for (const [i, property] of properties.entries()) {
    const b = snapshot.bindings[i];
    check(exactKeys(b, ['id','signature','abiType','selector']) && b.id === property.id && b.signature === property.signature &&
      b.abiType === property.abiType && /^0x[0-9a-f]{8}$/.test(b.selector), 'has a different ABI getter binding');
  }
  for (const side of [snapshot.current, snapshot.proposed]) {
    check(exactKeys(side, ['address','resolution','components','results']) && address.test(side.address) && Array.isArray(side.components) &&
      Array.isArray(side.results) && side.results.length === properties.length, 'is missing deployment identity or results');
    const roles = { unrecognized: ['deployment'], clone: ['deployment','implementation'], implementation: ['deployment','implementation'],
      beacon: ['deployment','beacon','implementation'] };
    check(Object.hasOwn(roles, side.resolution) && side.components.length === roles[side.resolution].length, 'has unresolved runtime components');
    for (const [i, component] of side.components.entries()) {
      check(exactKeys(component, ['role','address','bytecodeHash','observation']) && component.role === roles[side.resolution][i] &&
        address.test(component.address) && (!i ? component.address === side.address : true) &&
        component.observation === 'observed' && hash.test(component.bytecodeHash), 'has incomplete runtime hashes');
    }
    for (const [i, property] of properties.entries()) {
      const result = side.results[i];
      check(exactKeys(result, ['id','signature','value','status']) && (property.abiType === 'bool' ?
        ['true','false'].includes(result.value) : uint(result.value)), 'has an inconclusive getter value');
      const value = property.abiType === 'bool' ? BigInt(result.value === 'true') : BigInt(result.value);
      const evaluated = evaluateGetter(property, '0x' + value.toString(16).padStart(64, '0'));
      check(digestOf(evaluated) === digestOf(result), 'contains an inconsistent predicate result');
    }
  }
  check(snapshot.current.address !== snapshot.proposed.address, 'requires two distinct deployments');
}

async function replayObservation(snapshot, compiled, rpcUrl) {
  const { observeISL } = require('./isl-observation');
  const { rpcReader, blockRef, quantity, hex } = require('./rpc');
  const args = { before: snapshot.current.address, after: snapshot.proposed.address, rpcUrl };
  const result = { historicalReplay: 'unknown', currentDeployment: 'unknown', currentAnchor: null };
  function facts(read) {
    const { sourceSha256, bindings, caller, gas, chainId, current, proposed } = read;
    return { sourceSha256, bindings, caller, gas, chainId, current, proposed };
  }
  const complete = read => [read.current, read.proposed].every(side => side.results.every(r => r.status !== 'inconclusive') &&
    side.components.every(c => c.observation !== 'unknown'));
  const same = read => digestOf(facts(read)) === digestOf(facts(snapshot));
  try {
    const read = rpcReader(rpcUrl);
    if (quantity(await read('eth_chainId')).toString() !== snapshot.chainId) return { ...result, historicalReplay: 'changed' };
    const historic = await observeISL(compiled, { ...args, atBlock: snapshot.block });
    if (historic.blockHash !== snapshot.blockHash) return { ...result, historicalReplay: 'changed' };
    if (!complete(historic)) return result;
    if (!same(historic)) return { ...result, historicalReplay: 'changed' };
    result.historicalReplay = 'matches';
    const latest = await observeISL(compiled, args);
    const pinnedHeight = BigInt(snapshot.block);
    if (latest.chainId !== snapshot.chainId || BigInt(latest.block) < pinnedHeight ||
        blockRef(await read('eth_getBlockByNumber', [hex(pinnedHeight), false]), pinnedHeight).hash !== snapshot.blockHash ||
        quantity(await read('eth_chainId')).toString() !== snapshot.chainId) return { ...result, historicalReplay: 'changed' };
    result.currentAnchor = { chainId: latest.chainId, block: latest.block, blockHash: latest.blockHash };
    if (complete(latest)) result.currentDeployment = same(latest) ? 'matches' : 'changed';
  } catch { /* Missing archive access, unreadable getters and RPC failures cannot confirm a deployment. */ }
  return result;
}

module.exports = { bindObservation, validateSnapshot, reviewReference, evaluatorDigest, replayObservation };
