const { isAddress } = require('./tools');

const WINDOW = 1000n;
const FALLBACK_DEPTH = 12n;
// keccak256('Upgraded(address,bytes32)') in GatedProxy.sol.
const UPGRADED = '0x11c6abb55a3bd05090b1083a25b65dff352c9d9b7368a3c2846ba5d3896cc0a2';
const { HASH, quantity, hex, rpcReader, blockRef } = require('./rpc');

function blockInput(value) {
  if (value === '' || value === undefined) return null;
  if (typeof value !== 'string' || !/^\d{1,78}$/.test(value) || BigInt(value) >= 2n ** 256n) throw new Error('Enter block numbers as whole numbers.');
  return BigInt(value);
}

async function confirmedHead(read) {
  const finalized = await read('eth_getBlockByNumber', ['finalized', false]).catch((error) => {
    if ([-32601, -32602, -32000].includes(error.rpcCode)) return null;
    throw error;
  });
  if (finalized) return { ...blockRef(finalized), confirmation: 'finalized' };
  const latest = blockRef(await read('eth_getBlockByNumber', ['latest', false]));
  if (latest.number < FALLBACK_DEPTH) return { number: null };
  const number = latest.number - FALLBACK_DEPTH;
  return { ...blockRef(await read('eth_getBlockByNumber', [hex(number), false]), number), confirmation: '12-block depth' };
}

function decodeLogs(logs, proxy, start, end) {
  if (!Array.isArray(logs)) throw new Error('RPC returned an invalid log list.');
  const unique = new Map();
  for (const log of logs) {
    if (log?.removed) throw new Error('The chain changed during the query. Reload the timeline.');
    const block = quantity(log?.blockNumber);
    const order = quantity(log?.logIndex);
    const [signature, indexedAddress] = Array.isArray(log.topics) && log.topics.length === 2 ? log.topics : [];
    if (block < start || block > end || !isAddress(log.address) || log.address.toLowerCase() !== proxy ||
        typeof signature !== 'string' || signature.toLowerCase() !== UPGRADED || typeof indexedAddress !== 'string' ||
        !/^0x0{24}[0-9a-f]{40}$/i.test(indexedAddress) ||
        typeof log.data !== 'string' || !HASH.test(log.data) ||
        typeof log.transactionHash !== 'string' || !HASH.test(log.transactionHash)) {
      throw new Error('RPC returned an invalid GuardeFi upgrade log.');
    }
    const event = {
      block: block.toString(),
      logIndex: order.toString(),
      transaction: log.transactionHash.toLowerCase(),
      implementation: '0x' + indexedAddress.slice(-40).toLowerCase(),
      bytecodeHash: log.data.toLowerCase(),
    };
    const key = `${block}:${order}`;
    const previous = unique.get(key);
    if (previous && JSON.stringify(previous.event) !== JSON.stringify(event)) throw new Error('RPC returned conflicting upgrade logs.');
    unique.set(key, { block, order, event });
  }
  return [...unique.values()]
    .sort((left, right) => left.block !== right.block ? (left.block > right.block ? -1 : 1)
      : left.order === right.order ? 0 : left.order > right.order ? -1 : 1)
    .map(({ event }) => event);
}

async function readTimeline({ rpcUrl, proxy, fromBlock, toBlock }) {
  if (!isAddress(proxy)) throw new Error('Enter a valid proxy address.');
  proxy = proxy.toLowerCase();
  const startInput = blockInput(fromBlock);
  const endInput = blockInput(toBlock);
  if (startInput !== null && endInput !== null && startInput > endInput) {
    throw new Error('The start block must be at or before the end block.');
  }
  const read = rpcReader(rpcUrl);
  const [chain, head] = await Promise.all([read('eth_chainId'), confirmedHead(read)]);
  if (head.number === null) throw new Error('This RPC does not report finalized blocks and the chain has fewer than 12 blocks.');
  const chainId = quantity(chain).toString();
  const end = endInput ?? head.number;
  if (end > head.number) throw new Error(`The latest confirmed block is ${head.number}. Choose an earlier end block.`);
  const start = startInput ?? (end >= WINDOW ? end - WINDOW + 1n : 0n);
  if (start > end) throw new Error('The start block must be at or before the end block.');
  if (end - start >= WINDOW) throw new Error(`Choose a range of at most ${WINDOW} blocks.`);
  const before = end === head.number ? head : blockRef(await read('eth_getBlockByNumber', [hex(end), false]), end);
  const logs = await read('eth_getLogs', [{ address: proxy, topics: [UPGRADED], fromBlock: hex(start), toBlock: hex(end) }]);
  const after = blockRef(await read('eth_getBlockByNumber', [hex(end), false]), end);
  if (after.hash !== before.hash || quantity(await read('eth_chainId')).toString() !== chainId) throw new Error('The chain changed during the query. Reload the timeline.');
  return {
    chainId, proxy, confirmation: head.confirmation, start: start.toString(), end: end.toString(), endHash: after.hash,
    events: decodeLogs(logs, proxy, start, end),
  };
}

module.exports = { readTimeline, UPGRADED };
