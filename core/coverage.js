const { HASH, quantity, hex, rpcReader, blockRef } = require('./rpc');
const { cast, isAddress } = require('./tools');

const IMPLEMENTATION_SLOT = '0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc';
const BEACON_SLOT = '0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50';
const CLONE = /^0x363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3$/i;
const ROLES = ['deployment', 'implementation', 'beacon'];

function parseAuditBaseline(text) {
  let input;
  try {
    input = JSON.parse(text);
  } catch {
    throw new Error('Choose a valid audit baseline JSON file.');
  }
  if (input?.schema !== 'guardefi.audit-baseline.v1' || typeof input.title !== 'string' ||
      !input.title.trim() || input.title.length > 200 || typeof input.chainId !== 'string' ||
      !/^[1-9]\d{0,77}$/.test(input.chainId) || !isAddress(input.address)) {
    throw new Error('The audit baseline needs a title, chain ID, and contract address.');
  }

  const components = Object.entries(input.components || {});
  if (!components.length) throw new Error('The audit baseline must include at least one component hash.');
  for (const [role, value] of components) {
    if (!ROLES.includes(role) || typeof value?.bytecodeHash !== 'string' || !HASH.test(value.bytecodeHash) ||
        (value.address !== undefined && !isAddress(value.address)) ||
        (role === 'deployment' && value.address && value.address.toLowerCase() !== input.address.toLowerCase())) {
      throw new Error('The audit baseline has an invalid component address or runtime bytecode hash.');
    }
  }
  return {
    title: input.title.trim(), chainId: input.chainId, address: input.address.toLowerCase(),
    components: Object.fromEntries(components.map(([role, value]) => [role, {
      bytecodeHash: value.bytecodeHash.toLowerCase(), address: value.address?.toLowerCase() ?? null,
    }])),
  };
}

async function runtime(read, address, block) {
  const code = await read('eth_getCode', [address, block]);
  if (typeof code !== 'string' || !/^0x(?:[0-9a-f]{2})*$/i.test(code)) throw new Error('RPC returned invalid runtime bytecode.');
  return code;
}

async function describeCode(role, address, code) {
  if (code === '0x') return { role, address, observation: 'absent', bytecodeHash: null };
  try {
    const bytecodeHash = await cast(['keccak'], { input: code + '\n', timeout: 15_000 });
    if (!HASH.test(bytecodeHash)) throw new Error();
    return { role, address, observation: 'observed', bytecodeHash: bytecodeHash.toLowerCase() };
  } catch {
    throw new Error('Could not hash runtime bytecode. Check that Foundry Cast is installed.');
  }
}

async function observeCode(read, role, address, block) {
  let code;
  try {
    code = await runtime(read, address, block);
  } catch {
    return { role, address, bytecodeHash: null, observation: 'unknown' };
  }
  return describeCode(role, address, code);
}

function wordAddress(word) {
  if (typeof word !== 'string' || !/^0x0{24}[0-9a-f]{40}$/i.test(word)) throw new Error('Invalid proxy address word.');
  const address = word.slice(26).toLowerCase();
  return /^0+$/.test(address) ? null : '0x' + address;
}

async function detectProxy(read, address, code, block) {
  const clone = CLONE.exec(code);
  if (clone) return { resolution: 'clone', implementation: '0x' + clone[1].toLowerCase() };
  let beacon;
  try {
    const implementation = wordAddress(await read('eth_getStorageAt', [address, IMPLEMENTATION_SLOT, block]));
    if (implementation) return { resolution: 'implementation', implementation };
    beacon = wordAddress(await read('eth_getStorageAt', [address, BEACON_SLOT, block]));
    if (!beacon) return { resolution: 'unrecognized' };
    // The proxy is the caller when it asks its beacon for the current implementation.
    const implementationResult = await read('eth_call', [{ from: address, to: beacon, data: '0x5c60da1b' }, block]);
    return { resolution: 'beacon', beacon, implementation: wordAddress(implementationResult) };
  } catch {
    return beacon ? { resolution: 'beacon', beacon, implementation: null } : { resolution: 'unresolved' };
  }
}

function deploymentBlock(value) {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string' || !/^(0|[1-9][0-9]{0,77})$/.test(value) || BigInt(value) >= 2n ** 256n) {
    throw new Error('Enter an exact, non-negative decimal block number.');
  }
  return BigInt(value);
}

async function readDeployment({ rpcUrl, address, atBlock }) {
  if (!isAddress(address)) throw new Error('Enter a valid contract address.');
  const requested = deploymentBlock(atBlock);
  address = address.toLowerCase();
  const read = rpcReader(rpcUrl);
  const [chain, latest] = await Promise.all([read('eth_chainId'), read('eth_getBlockByNumber', ['latest', false])]);
  const chainId = quantity(chain).toString();
  const head = blockRef(latest);
  if (requested !== null && requested > head.number) throw new Error('Requested block is ahead of the RPC head.');
  let anchor = head;
  if (requested !== null && requested !== head.number) {
    try {
      anchor = blockRef(await read('eth_getBlockByNumber', [hex(requested), false]), requested);
    } catch (error) {
      throw new Error('Requested block is unavailable. Check that the RPC retains this history.', { cause: error });
    }
  }
  const block = hex(anchor.number);
  let code;
  try {
    code = await runtime(read, address, block);
  } catch (error) {
    if (requested !== null) throw new Error('Runtime bytecode is unavailable at the requested block. Try an archival RPC.', { cause: error });
    throw error;
  }
  const proxy = code === '0x' ? { resolution: 'absent' } : await detectProxy(read, address, code, block);
  const observations = [describeCode('deployment', address, code)];
  if (proxy.beacon) observations.push(observeCode(read, 'beacon', proxy.beacon, block));
  if (proxy.implementation) observations.push(observeCode(read, 'implementation', proxy.implementation, block));
  const components = await Promise.all(observations);
  if (proxy.resolution === 'unresolved' || (proxy.beacon && !proxy.implementation)) {
    components.push({ role: 'implementation', address: null, observation: 'unknown', bytecodeHash: null });
  }
  const after = blockRef(await read('eth_getBlockByNumber', [block, false]), anchor.number);
  if (anchor.hash !== after.hash || quantity(await read('eth_chainId')).toString() !== chainId) {
    throw new Error('The chain changed during the check. Run it again.');
  }
  return { address, chainId, block: anchor.number.toString(), blockHash: anchor.hash, resolution: proxy.resolution, components };
}

function compare(component, reference) {
  if (!reference || component.observation === 'unknown') return 'unknown';
  if (component.observation === 'absent' || (reference.address && component.address !== reference.address)) return 'changed';
  return component.bytecodeHash === reference.bytecodeHash ? 'matches' : 'changed';
}

function assessCoverage(live, audit, selectedRun, exactMatches) {
  const auditApplies = Boolean(audit && audit.chainId === live.chainId && audit.address === live.address);
  const comparisonRole = ['implementation', 'clone', 'beacon', 'unresolved'].includes(live.resolution)
    ? 'implementation' : 'deployment';
  const components = [...live.components];
  if (auditApplies) {
    for (const role of Object.keys(audit.components)) {
      if (!components.some((component) => component.role === role)) {
        components.push({ role, address: null, observation: 'unknown', bytecodeHash: null });
      }
    }
  }
  return {
    ...live,
    auditApplies,
    components: components.map((component) => {
      const auditReference = auditApplies ? audit.components[component.role] || null : null;
      const runReference = component.role === comparisonRole ? selectedRun : null;
      const matches = exactMatches.get(component.bytecodeHash) || [];
      return {
        ...component, auditReference, auditStatus: compare(component, auditReference),
        releaseStatus: runReference ? compare(component, runReference) : matches.length ? 'matches' : 'unknown',
        releaseReference: runReference, matches,
      };
    }),
  };
}

module.exports = { parseAuditBaseline, readDeployment, assessCoverage, observeCode };
