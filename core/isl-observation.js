const { rpcReader, quantity, hex, blockRef } = require('./rpc');
const { decodeGetter, evaluateGetter } = require('./isl/getter-reading');
const { cast, isAddress } = require('./tools');
const { readDeployment } = require('./coverage');
const { digestOf } = require('./evidence');

const caller = '0x' + '0'.repeat(40);
async function observeISL(compiled, { rpcUrl, before, after, atBlock }) {
  if (!isAddress(before) || !isAddress(after)) throw new Error('Enter valid current and proposed deployment addresses.');
  before = before.toLowerCase(); after = after.toLowerCase();
  if (before === after) throw new Error('Choose two different deployment addresses.');
  if (!compiled.properties.length || compiled.properties.length > 32) throw new Error('A snapshot supports 1–32 properties.');
  const read = rpcReader(rpcUrl);
  if (atBlock !== undefined && (typeof atBlock !== 'string' || !/^(0|[1-9][0-9]{0,77})$/.test(atBlock) || BigInt(atBlock) >= 2n ** 256n)) throw new Error('Invalid observation block number.');
  const requested = atBlock === undefined ? undefined : BigInt(atBlock);
  const tag = requested === undefined ? 'latest' : hex(requested);
  const [chain, record] = await Promise.all([read('eth_chainId'), read('eth_getBlockByNumber', [tag, false])]);
  const anchor = blockRef(record, requested);
  const chainId = quantity(chain).toString();
  const block = anchor.number.toString();
  const selectors = new Map();
  for (const { signature } of compiled.properties) {
    if (!selectors.has(signature)) {
      const selector = await cast(['sig', signature], { timeout: 4000 });
      if (!/^0x[0-9a-f]{8}$/i.test(selector)) throw new Error('Could not bind getter selector.');
      selectors.set(signature, selector);
    }
  }
  async function take(address) {
    const deployment = await readDeployment({ rpcUrl, address, atBlock: block });
    if (deployment.chainId !== chainId || deployment.blockHash !== anchor.hash) throw new Error('Deployment snapshot changed. Retry both observations.');
    const hasCode = deployment.components.some(c => c.role === 'deployment' && c.observation === 'observed' && c.bytecodeHash);
    const words = new Map();
    if (hasCode) for (const [signature, data] of selectors) {
      try { words.set(signature, await read('eth_call', [{ from: caller, to: address, gas: '0xf4240', data }, hex(anchor.number)])); }
      catch { /* A failed read cannot establish a property. */ }
    }
    const results = compiled.properties.map(property => evaluateGetter(property, words.get(property.signature)));
    return { address, resolution: deployment.resolution, components: deployment.components, results };
  }
  const [current, proposed] = await Promise.all([take(before), take(after)]);
  const [end, finalChain] = await Promise.all([read('eth_getBlockByNumber', [hex(anchor.number), false]), read('eth_chainId')]);
  if (blockRef(end, anchor.number).hash !== anchor.hash || quantity(finalChain).toString() !== chainId) throw new Error('Chain or block changed during observation. Retry.');
  const bindings = compiled.properties.map(({ id, signature, abiType }) => ({ id, signature, abiType, selector: selectors.get(signature) }));
  const body = { schema: 'guardefi.isl-observation.v1', bindings, sourceSha256: compiled.sourceSha256, chainId, block, blockHash: anchor.hash,
    caller, gas: '1000000', at: new Date().toISOString(), current, proposed };
  return { ...body, digest: digestOf(body) };
}
function eligibleGetters(abi) {
  if (!Array.isArray(abi) || abi.length > 4096) throw new Error('Choose a contract artifact with a supported ABI.');
  const getters = new Map();
  for (const fn of abi) {
    if (fn?.type !== 'function' || typeof fn.name !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(fn.name) ||
        !Array.isArray(fn.inputs) || fn.inputs.length) continue;
    if (getters.has(fn.name)) { getters.set(fn.name, null); continue; }
    const type = Array.isArray(fn.outputs) && fn.outputs.length === 1 ? fn.outputs[0]?.type : null;
    const bits = Number(typeof type === 'string' && /^uint([1-9][0-9]{0,2})$/.exec(type)?.[1]);
    const valid = ['view', 'pure'].includes(fn.stateMutability) && (type === 'bool' || bits >= 8 && bits <= 256 && bits % 8 === 0);
    getters.set(fn.name, valid ? { name: fn.name, type } : null);
  }
  return [...getters.values()].filter(Boolean);
}

async function proposeFromGetter({ abi, contract, getter, address, rpcUrl }) {
  const field = eligibleGetters(abi).find(item => item.name === getter);
  if (!field || !isAddress(address)) throw new Error('Choose a supported read-only getter and a deployment address.');
  const deployment = await readDeployment({ rpcUrl, address });
  if (!deployment.components[0]?.bytecodeHash) throw new Error('Deployment has no observed runtime bytecode.');
  const read = rpcReader(rpcUrl);
  const selector = await cast(['sig', field.name + '()'], { timeout: 4000 });
  if (!/^0x[0-9a-f]{8}$/i.test(selector)) throw new Error('Could not bind getter selector.');
  const block = hex(BigInt(deployment.block));
  const word = await read('eth_call', [{ from: caller, to: deployment.address, gas: '0xf4240', data: selector }, block]);
  const value = decodeGetter(field.type, word);
  if (field.type !== 'bool' && BigInt(value) > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error('Observed value exceeds the ISL profile’s exact integer literal range. Author a supported bound in the editor.');
  }
  const [anchor, chain] = await Promise.all([read('eth_getBlockByNumber', [block, false]), read('eth_chainId')]);
  if (blockRef(anchor, BigInt(deployment.block)).hash !== deployment.blockHash || quantity(chain).toString() !== deployment.chainId)
    throw new Error('Chain or block changed during the read. Retry.');
  const source = `// Proposed from a getter observation. Review whether equality should hold in future states.
// Chain ${deployment.chainId}, block ${deployment.block} (${deployment.blockHash}).
// Contract ${deployment.address}, selector ${selector}, caller ${caller}.
domain ${contract} {
  version: "1.0.0"
  entity State {
    ${getter}: ${field.type === 'bool' ? 'Boolean' : 'Int'}
    invariants {
      - ${getter} == ${value}
    }
  }
}
`;
  require('./isl-compiler').compileISL(source, abi);
  return { source };
}
module.exports = { observeISL, decodeGetter, evaluateGetter, eligibleGetters, proposeFromGetter };
