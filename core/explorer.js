const { readDeployment } = require('./coverage');
const { HASH, blockRef, hex, quantity, rpcReader } = require('./rpc');

const ADMIN_SLOT = '0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103';
// These are read-only getter selectors exposed by Guardefi's v2 proxy.
const GATE_GETTERS = ['0xc1bb9bb6', '0x785ffb37', '0x839ea776', '0xf851a440', '0x0a1be302', '0x102449ae', '0x9d11dec8'];
const TITLES = { deployment: 'Entered contract', beacon: 'Beacon', implementation: 'Implementation' };

function addressWord(value) {
  if (typeof value !== 'string' || !/^0x0{24}[0-9a-f]{40}$/i.test(value)) return null;
  const address = value.slice(-40).toLowerCase();
  return /^0+$/.test(address) ? null : '0x' + address;
}

async function readAuthority(read, live, block) {
  if (!['implementation', 'beacon'].includes(live.resolution)) return { admin: null, gate: null, partial: false };
  const slots = read('eth_getStorageAt', [live.address, ADMIN_SLOT, block]);
  const getters = live.resolution === 'implementation'
    ? Promise.all(GATE_GETTERS.map((data) => read('eth_call', [{ to: live.address, data }, block])))
    : Promise.resolve(null);
  const [slotResult, gateResult] = await Promise.allSettled([slots, getters]);
  const admin = slotResult.status === 'fulfilled' ? addressWord(slotResult.value) : null;
  const words = gateResult.status === 'fulfilled' ? gateResult.value : null;
  if (!words || !words.every((word) => typeof word === 'string' && HASH.test(word))) {
    return { admin, gate: null, partial: slotResult.status === 'rejected' };
  }
  const [version, threshold, specHash, reportedAdmin, ...reportedAttesters] = words;
  const gateAdmin = addressWord(reportedAdmin);
  const attesters = reportedAttesters.map(addressWord);
  const gate = BigInt(version) === 2n && BigInt(threshold) === 2n && gateAdmin &&
    attesters.every(Boolean) && new Set(attesters).size === 3
    ? { admin: gateAdmin, attesters, specHash: specHash.toLowerCase(), threshold: 2 }
    : null;
  return { admin, gate, partial: slotResult.status === 'rejected' };
}

async function exploreProtocol(input, { evidenceByCodehash = () => new Map() } = {}) {
  const live = await readDeployment(input);
  const read = rpcReader(input.rpcUrl);
  const block = hex(BigInt(live.block));
  const authority = await readAuthority(read, live, block);
  const [snapshot, chain] = await Promise.all([read('eth_getBlockByNumber', [block, false]), read('eth_chainId')]);
  if (blockRef(snapshot, BigInt(live.block)).hash !== live.blockHash || quantity(chain).toString() !== live.chainId) {
    throw new Error('Chain changed while building the topology. Run discovery again.');
  }
  const hashes = new Set(live.components.map(({ bytecodeHash }) => bytecodeHash).filter(Boolean));
  const evidence = await evidenceByCodehash(hashes);
  const nodes = live.components.map(({ role, ...component }) => ({
    id: role, kind: role, title: TITLES[role], ...component,
    evidence: component.bytecodeHash ? evidence.get(component.bytecodeHash) || [] : [],
  }));
  const edges = [];
  const addEdge = (from, to, label, source, provenance = 'observed') => {
    edges.push({ from, to, label, source, provenance });
  };
  if (live.resolution === 'beacon') addEdge('deployment', 'beacon', 'Beacon slot', 'ERC-1967 beacon storage slot');
  if (nodes.some(({ id, address }) => id === 'implementation' && address)) {
    if (live.resolution === 'beacon') addEdge('beacon', 'implementation', 'Implementation returned', 'Beacon implementation() at the pinned block');
    if (live.resolution === 'implementation') addEdge('deployment', 'implementation', 'Implementation slot', 'ERC-1967 implementation storage slot');
    if (live.resolution === 'clone') addEdge('deployment', 'implementation', 'Clone delegates to', 'Exact ERC-1167 runtime pattern');
  }
  const addAuthority = (id, title, address, label, source) => {
    nodes.push({ id, kind: 'authority', title, address, observation: 'observed', bytecodeHash: null, evidence: [] });
    addEdge(id, 'deployment', label, source);
  };
  if (authority.admin) addAuthority('slot-admin', 'Admin slot', authority.admin, 'Admin slot points to', 'ERC-1967 admin storage slot');
  if (authority.gate) {
    addAuthority('gate-admin', 'Reported gate admin', authority.gate.admin, 'Admin reported by', 'Gate-compatible admin() getter');
    authority.gate.attesters.forEach((address, index) => {
      addAuthority(`attester-${index}`, `Reported attester ${index + 1}`, address, 'Attester reported by', `Gate-compatible attester${index}() getter`);
    });
    const id = 'reported-policy';
    nodes.push({ id, kind: 'policy', title: 'Reported gate policy', address: null, observation: 'observed',
      bytecodeHash: null, specHash: authority.gate.specHash, threshold: authority.gate.threshold, evidence: [] });
    addEdge('deployment', id, 'Gate interface suggests', 'Compatible version, spec and threshold getters. Review trusted gate code for enforcement guarantees.', 'inferred');
  }

  const gaps = ['Topology covers the entered address and supported proxy metadata. Dependency, ownership and execution paths need separate evidence.'];
  if (input.atBlock) gaps.push('Historical bytecode and storage depend on the RPC retaining state for this block.');
  if (authority.partial) gaps.push('The RPC did not return the admin slot.');
  if (live.resolution === 'unrecognized') gaps.push('No supported proxy pattern was found at the entered address.');
  if (live.resolution === 'absent') gaps.push('The entered address has no runtime bytecode at the pinned block.');
  if (nodes.some(({ observation }) => observation === 'unknown')) gaps.push('Some deployment details could not be resolved from the RPC.');
  if (authority.gate) gaps.push('Reported role getters describe interface values. Verified authorization requires independent gate evidence.');
  return { rootId: 'deployment', chainId: live.chainId, block: live.block, blockHash: live.blockHash,
    resolution: live.resolution, nodes, edges, gaps };
}

module.exports = { exploreProtocol };
