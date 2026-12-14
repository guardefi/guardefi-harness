'use strict';
/**
 * GuardeFi Consensus Witness: read the chain through several independent RPC providers and accept a result only
 * when at least `quorum` of them return byte-identical (canonical) answers.
 *
 * What this gives: one lying, stale or forked provider cannot by itself change a verdict.
 * What it does not give: a cryptographic proof. Providers that collude, or that all share one upstream, can agree on
 * a false answer. The witness log is therefore labeled kind 'provider-agreement', never 'proof'.
 */
const crypto = require('node:crypto');
const { HASH, hex, rpcEndpoint, rpcReader } = require('../core/rpc');

const RESPONSE_LIMIT = 8 * 1024 * 1024;
const QUANTITY = /^0x(?:0|[1-9a-f][0-9a-f]*)$/i;
const BLOCK_TAGS = new Set(['latest', 'safe', 'finalized', 'earliest']);
// Index of the block argument for state reads. Every one of these must name a block number or hash.
const BLOCK_ARG = {
  eth_getCode: 1, eth_getBalance: 1, eth_getTransactionCount: 1, eth_getStorageAt: 2, eth_getProof: 2,
  eth_call: 1, eth_estimateGas: 1, eth_createAccessList: 1, debug_traceCall: 1, debug_traceBlockByNumber: 0,
};
// debug_* methods whose first argument is a block hash.
const HASH_FIRST = new Set(['debug_traceBlockByHash', 'debug_storageRangeAt']);
const NOTE = 'Independent RPC providers agreed on these results. This is agreement between providers, not a cryptographic proof of chain state.';

class ConsensusError extends Error {
  constructor(code, message, { method = null, outcomes = [], rpcCode } = {}) {
    super(message);
    this.name = 'ConsensusError';
    this.code = code;
    this.method = method;
    this.outcomes = outcomes;
    if (rpcCode !== undefined) this.rpcCode = rpcCode;
  }
}

/** Sorted keys, lowercase hex: two answers that mean the same thing serialize identically. */
function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === 'object') return Object.fromEntries(Object.keys(value).sort().map((k) => [k, canonical(value[k])]));
  return typeof value === 'string' && /^0x[0-9a-f]*$/i.test(value) ? value.toLowerCase() : value;
}
/**
 * Provider formatting differences that are not chain state, removed from results before they are compared and before
 * they are returned (so nothing downstream can depend on an uncompared field). Each one is listed with why it is safe;
 * anything not listed here is compared byte for byte.
 *   blockTimestamp on a transaction or log object: newer clients copy the containing block's header `timestamp` into
 *     each transaction and log; others omit it (seen live: 1rpc.io, rpc.flashbots.net, Nov 2026). It is not part of the
 *     transaction or log, so no transaction hash or receipts root commits to it. The block header's own `timestamp`
 *     (committed by the block hash) is kept and compared; callers take the time from the header.
 */
const DERIVED_TX_FIELDS = ['blockTimestamp'];
const TX_METHODS = new Set(['eth_getTransactionByHash', 'eth_getTransactionByBlockHashAndIndex', 'eth_getTransactionByBlockNumberAndIndex']);
const strip = (o) => {
  if (!o || typeof o !== 'object' || Array.isArray(o)) return o;
  const copy = { ...o };
  for (const k of DERIVED_TX_FIELDS) delete copy[k];
  return copy;
};
const withLogs = (receipt) => (receipt && Array.isArray(receipt.logs) ? { ...receipt, logs: receipt.logs.map(strip) } : receipt);
function normalize(method, result) {
  if (TX_METHODS.has(method)) return strip(result);
  if (method === 'eth_getLogs') return Array.isArray(result) ? result.map(strip) : result;
  if (method === 'eth_getTransactionReceipt') return withLogs(result);
  if (method === 'eth_getBlockReceipts') return Array.isArray(result) ? result.map(withLogs) : result;
  if ((method === 'eth_getBlockByNumber' || method === 'eth_getBlockByHash') && result && Array.isArray(result.transactions)) {
    return { ...result, transactions: result.transactions.map(strip) };
  }
  return result;
}
const digest = (value) => crypto.createHash('sha256').update(JSON.stringify(canonical(value) ?? null)).digest('hex');

/** One JSON-RPC exchange. Never throws: returns { status: 'ok' | 'error' | 'timeout', result?, detail?, rpcCode? }. */
async function exchange(fetchImpl, url, method, params, timeoutMs, id) {
  const signal = AbortSignal.timeout(timeoutMs);
  const expired = new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason), { once: true }));
  expired.catch(() => {});
  const run = async () => {
    const response = await fetchImpl(url, {
      method: 'POST',
      redirect: 'error',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
      signal,
    });
    if (!response.ok || Number(response.headers.get('content-length')) > RESPONSE_LIMIT || !response.body) {
      await response.body?.cancel();
      return { status: 'error', detail: `HTTP ${response.status}` };
    }
    const chunks = [];
    let size = 0;
    for await (const chunk of response.body) {
      size += chunk.byteLength;
      if (size > RESPONSE_LIMIT) return { status: 'error', detail: 'response too large' };
      chunks.push(chunk);
    }
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (body?.id !== id || body.jsonrpc !== '2.0') return { status: 'error', detail: 'invalid JSON-RPC response' };
    if (body.error) return { status: 'error', detail: `RPC error ${body.error.code}`, rpcCode: body.error.code };
    if (!Object.hasOwn(body, 'result')) return { status: 'error', detail: 'response is missing a result' };
    return { status: 'ok', result: body.result };
  };
  try {
    return await Promise.race([run(), expired]);
  } catch (error) {
    if (error?.name === 'TimeoutError' || error?.name === 'AbortError') return { status: 'timeout', detail: `no answer within ${timeoutMs} ms` };
    return { status: 'error', detail: 'unreachable or malformed response' };
  }
}

function unpinned(method, value) {
  return new ConsensusError('unpinned-block', `${method} must name a block number or hash, not ${JSON.stringify(value ?? 'latest')}.`, { method });
}

/** A state read's block: a bigint number to pin, or null when it is already named by hash. Tags are refused. */
function blockOf(method, value) {
  if (typeof value === 'string' && QUANTITY.test(value)) return BigInt(value);
  if (typeof value === 'string' && HASH.test(value)) return null;
  if (value && typeof value === 'object') {
    if (typeof value.blockHash === 'string' && HASH.test(value.blockHash)) return null;
    if (typeof value.blockNumber === 'string' && QUANTITY.test(value.blockNumber)) return BigInt(value.blockNumber);
  }
  throw unpinned(method, value);
}

/** The `rank`-th highest number: a block at least `rank` providers report having reached. */
function rankHighest(numbers, rank) {
  const sorted = [...numbers].sort((a, b) => (a > b ? -1 : a < b ? 1 : 0));
  return sorted.length >= rank ? sorted[rank - 1] : null;
}

function consensusReader(endpoints, { quorum, timeoutMs = 12_000, fetchImpl } = {}) {
  if (!Array.isArray(endpoints) || endpoints.length === 0) throw new Error('Consensus needs at least one RPC provider.');
  const urls = endpoints.map((e) => rpcEndpoint(e));
  if (new Set(urls.map((u) => u.href)).size !== urls.length) throw new Error('RPC providers must be distinct; the same endpoint is listed twice.');
  const need = quorum ?? Math.floor(urls.length / 2) + 1;
  if (!Number.isInteger(need) || need < 1 || need > urls.length) throw new Error(`Quorum must be an integer from 1 to ${urls.length}.`);
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1) throw new Error('timeoutMs must be a positive integer.');

  // Hosts only: provider URLs often carry API keys in the path, and the witness becomes shareable evidence.
  const providers = urls.map((url, i) => ({ id: `p${i + 1}`, host: url.host, url }));
  const observations = [];
  const pinLog = [];
  const pins = new Map();
  let identity = null;
  let nextId = 0;

  // A public provider's rate limit (HTTP 429) is retried twice after a short pause; any other failure is final.
  const ask = (subset, method, params) => Promise.all(subset.map(async (p) => {
    let r;
    for (let attempt = 0; attempt < 3; attempt++) {
      if (attempt) await new Promise((done) => setTimeout(done, 500 * attempt));
      r = await exchange(fetchImpl ?? globalThis.fetch, p.url, method, params, timeoutMs, ++nextId);
      if (!(r.status === 'error' && r.detail === 'HTTP 429')) break;
    }
    return { provider: p, ...r };
  }));

  const outcome = (r, status) => ({ provider: r.provider.id, host: r.provider.host, status, ...(r.key ? { resultSha256: r.key } : {}), ...(r.detail ? { detail: r.detail } : {}) });

  /**
   * Group ok answers by key. A winner is the single group of at least `need` identical answers.
   * An answer outside the winner is 'disagree' only when a different answer exists; a lone answer that too few
   * providers could confirm (the rest failed) is 'unconfirmed', so the witness never reports a conflict that did not happen.
   */
  function tally(responses, keyOf = digest) {
    const groups = new Map();
    for (const r of responses) {
      if (r.status !== 'ok') continue;
      r.key = keyOf(r.result);
      groups.set(r.key, [...(groups.get(r.key) || []), r]);
    }
    const winners = [...groups.values()].filter((g) => g.length >= need);
    const winner = winners.length === 1 ? winners[0] : null;
    const label = (r) => (winner ? (r.key === winner[0].key ? 'agree' : 'disagree') : groups.size > 1 ? 'disagree' : 'unconfirmed');
    const outcomes = responses.map((r) => outcome(r, r.status !== 'ok' ? r.status : label(r)));
    return { winner, outcomes };
  }

  function observe(method, params, block, winner, outcomes, extra = {}) {
    observations.push({
      method, params, block, quorum: need,
      agreed: Boolean(winner), resultSha256: winner ? winner[0].key : null,
      ...extra, providers: outcomes,
    });
  }

  function noQuorum(method, outcomes, responses) {
    const codes = responses.filter((r) => r.rpcCode !== undefined).map((r) => r.rpcCode);
    const shared = codes.find((c) => codes.filter((x) => x === c).length >= need);
    const summary = outcomes.map((o) => `${o.provider}:${o.status}`).join(', ');
    return new ConsensusError('no-quorum', `${method}: fewer than ${need} providers returned the same result (${summary}).`, { method, outcomes, rpcCode: shared });
  }

  /** Chain identity, checked once before any other read. Any disagreeing chain id refuses the whole reader. */
  function chainIdentity() {
    identity ??= (async () => {
      const responses = await ask(providers, 'eth_chainId', []);
      for (const r of responses) if (r.status === 'ok' && !(typeof r.result === 'string' && QUANTITY.test(r.result))) Object.assign(r, { status: 'error', detail: 'invalid chain id' });
      const { winner, outcomes } = tally(responses, (v) => BigInt(v).toString());
      observe('eth_chainId', [], null, winner, outcomes);
      const ids = [...new Set(responses.filter((r) => r.status === 'ok').map((r) => r.key))];
      if (ids.length > 1) {
        throw new ConsensusError('chain-mismatch', `Providers report different chains (${ids.join(', ')}); refusing to read.`, { method: 'eth_chainId', outcomes });
      }
      if (!winner) { identity = null; throw noQuorum('eth_chainId', outcomes, responses); }
      const members = new Set(winner.map((r) => r.provider.id));
      return {
        chainId: winner[0].result,
        members: providers.filter((p) => members.has(p.id)),
        excluded: outcomes.filter((o) => o.status !== 'agree').map((o) => ({ ...o, status: 'unverified', detail: `chain id not confirmed (${o.status})` })),
      };
    })();
    return identity;
  }

  /** Resolve block `number` once and require a quorum to agree on its hash. Null = stale, other hash = forked. */
  function pin(number) {
    const key = number.toString();
    if (!pins.has(key)) {
      const pending = (async () => {
        const { members, excluded } = await chainIdentity();
        const responses = await ask(members, 'eth_getBlockByNumber', [hex(number), false]);
        for (const r of responses) {
          if (r.status !== 'ok') continue;
          if (r.result === null) Object.assign(r, { status: 'stale', detail: `has not seen block ${number}` });
          else if (!r.result || typeof r.result.hash !== 'string' || !HASH.test(r.result.hash)
            || typeof r.result.number !== 'string' || !QUANTITY.test(r.result.number) || BigInt(r.result.number) !== number) {
            Object.assign(r, { status: 'error', detail: 'returned a malformed or different block' });
          }
        }
        const { winner, outcomes } = tally(responses, (b) => b.hash.toLowerCase());
        const marked = outcomes.map((o) => (o.status === 'disagree' ? { ...o, status: 'forked', detail: 'different hash for this block number (reorg or forked view)' } : o));
        const entry = { number: number.toString(), hash: winner ? winner[0].key : null, providers: [...marked, ...excluded] };
        pinLog.push(entry);
        if (!winner) {
          throw new ConsensusError('pin-failed', `Providers do not agree on the hash of block ${number}.`, { method: 'eth_getBlockByNumber', outcomes: entry.providers });
        }
        const agreeing = new Set(winner.map((r) => r.provider.id));
        return {
          number, hash: entry.hash,
          members: members.filter((p) => agreeing.has(p.id)),
          excluded: entry.providers.filter((o) => o.status !== 'agree').map((o) => ({ ...o, detail: `excluded at pinned block: ${o.detail || o.status}` })),
        };
      })();
      pins.set(key, pending);
      pending.catch(() => pins.delete(key));
    }
    return pins.get(key);
  }

  async function consensus(method, params, subset, excluded, block) {
    const responses = await ask(subset, method, params);
    for (const r of responses) if (r.status === 'ok') r.result = normalize(method, r.result);
    const { winner, outcomes } = tally(responses);
    const all = [...outcomes, ...excluded];
    observe(method, params, block, winner, all);
    if (!winner) throw noQuorum(method, all, responses);
    return winner[0].result;
  }

  async function pinnedRead(method, params, number) {
    const pinned = await pin(number);
    return consensus(method, params, pinned.members, pinned.excluded, { number: number.toString(), hash: pinned.hash });
  }

  /** Resolve a moving tag to a block number at least `need` providers have reached; it is pinned by the next read. */
  async function resolveTag(method, params, numberOf) {
    const { members, excluded } = await chainIdentity();
    const responses = await ask(members, method, params);
    const numbers = new Map();
    for (const r of responses) {
      const n = r.status === 'ok' ? numberOf(r.result) : null;
      if (r.status === 'ok' && n === null) Object.assign(r, { status: 'error', detail: 'invalid block number' });
      if (n !== null) numbers.set(r, n);
    }
    const chosen = rankHighest(numbers.values(), need);
    const outcomes = responses.map((r) => {
      if (!numbers.has(r)) return outcome(r, r.status);
      return chosen !== null && numbers.get(r) >= chosen
        ? outcome(r, 'agree')
        : { ...outcome(r, 'stale'), detail: `reports block ${numbers.get(r)}` };
    });
    const all = [...outcomes, ...excluded];
    observe(method, params, chosen === null ? null : { number: chosen.toString(), hash: null }, chosen !== null ? [{ key: null }] : null, all,
      { rule: `highest block reached by at least ${need} providers` });
    if (chosen === null) throw noQuorum(method, all, responses);
    return chosen;
  }

  async function read(method, params = []) {
    const { chainId, members, excluded } = await chainIdentity();
    if (method === 'eth_chainId') return chainId;
    if (method === 'eth_blockNumber') {
      return hex(await resolveTag(method, params, (v) => (typeof v === 'string' && QUANTITY.test(v) ? BigInt(v) : null)));
    }
    if (method === 'eth_getBlockByNumber') {
      const [tag, full = false] = params;
      let number;
      if (typeof tag === 'string' && QUANTITY.test(tag)) number = BigInt(tag);
      else if (tag === 'earliest') number = 0n;
      else if (BLOCK_TAGS.has(tag)) {
        number = await resolveTag(method, [tag, false], (b) => (b && typeof b.number === 'string' && QUANTITY.test(b.number) ? BigInt(b.number) : null));
      } else throw unpinned(method, tag);
      return pinnedRead(method, [hex(number), full], number);
    }
    if (method === 'eth_getLogs') {
      const filter = params[0] || {};
      if (filter.blockHash !== undefined) {
        if (!(typeof filter.blockHash === 'string' && HASH.test(filter.blockHash))) throw unpinned(method, filter.blockHash);
        return consensus(method, params, members, excluded, { number: null, hash: filter.blockHash.toLowerCase() });
      }
      blockOf(method, filter.fromBlock);
      // The hash of toBlock commits to every ancestor, so pinning it pins the whole range.
      return pinnedRead(method, params, blockOf(method, filter.toBlock));
    }
    if (Object.hasOwn(BLOCK_ARG, method)) {
      const number = blockOf(method, params[BLOCK_ARG[method]]);
      if (number !== null) return pinnedRead(method, params, number);
      const value = params[BLOCK_ARG[method]];
      return consensus(method, params, members, excluded, { number: null, hash: (value.blockHash || value).toLowerCase() });
    }
    if (method.startsWith('debug_')) {
      if (!HASH_FIRST.has(method) || !(typeof params[0] === 'string' && HASH.test(params[0]))) throw unpinned(method, params[0]);
      return consensus(method, params, members, excluded, { number: null, hash: params[0].toLowerCase() });
    }
    // Not block-dependent (eth_getTransactionReceipt, eth_getBlockByHash, ...): plain agreement.
    return consensus(method, params, members, excluded, null);
  }

  read.trust = need >= 2 ? 'quorum' : 'single-provider';
  read.witness = () => structuredClone({
    kind: 'provider-agreement',
    trust: read.trust,
    note: NOTE,
    quorum: need,
    providers: providers.map(({ id, host }) => ({ id, host })),
    pins: pinLog,
    observations,
  });
  return read;
}

/**
 * `config` is a URL string (one provider, legacy behavior) or { providers: [urls], quorum, timeoutMs }.
 * Either way the result is a read(method, params) with .trust and .witness().
 */
function readerFor(config, { fetchImpl } = {}) {
  if (typeof config === 'string') {
    const inner = rpcReader(config);
    const host = rpcEndpoint(config).host;
    const observations = [];
    const read = async (method, params = []) => {
      const result = normalize(method, await inner(method, params));
      observations.push({ method, params, resultSha256: digest(result), providers: [{ provider: 'p1', host, status: 'unchecked' }] });
      return result;
    };
    read.trust = 'single-provider';
    read.witness = () => structuredClone({
      kind: 'provider-agreement', trust: 'single-provider',
      note: 'One provider answered every read; nothing was cross-checked.',
      quorum: 1, providers: [{ id: 'p1', host }], pins: [], observations,
    });
    return read;
  }
  if (!config || typeof config !== 'object' || !Array.isArray(config.providers)) {
    throw new Error('RPC config must be a URL or { providers: [urls], quorum }.');
  }
  return consensusReader(config.providers, { quorum: config.quorum, timeoutMs: config.timeoutMs, fetchImpl });
}

module.exports = { consensusReader, readerFor, ConsensusError, canonical, normalize, DERIVED_TX_FIELDS };
