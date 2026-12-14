// Core Defensive MEV & Economic Assurance Primitives:
// - Exact 256-bit BigInt AMM sandwich, ERC-4626 share-inflation, and Aave V3 health-factor / liquidation cliff math
// - Loopback 127.0.0.1 read-only JSON-RPC proxy (blocking eth_sendRawTransaction and state mutation, scrubbing secrets)
// - Privileged governance/admin/oracle selector decoder and mempool surface classifier
// - Deterministic broken-twin Solidity mutator for non-vacuity verification
const http = require('node:http');
const { keccak256 } = require('./keccak');

const WAD = 10n ** 18n;
const HALF_WAD = WAD / 2n;
const RAY = 10n ** 27n;
const HALF_RAY = RAY / 2n;
const BPS = 10_000n;
const HALF_BPS = 5_000n;
const MAX_UINT256 = (1n << 256n) - 1n;

const CLOSE_FACTOR_HF_THRESHOLD = (WAD * 95n) / 100n; // 0.95 WAD
const DEFAULT_LIQUIDATION_CLOSE_FACTOR_BPS = 5_000n; // 50%
const MAX_LIQUIDATION_CLOSE_FACTOR_BPS = 10_000n; // 100%
const NEAR_CLIFF_UPPER_HF_WAD = (WAD * 105n) / 100n; // 1.05 WAD

const PROXY_BODY_LIMIT = 2 * 1024 * 1024;

// Strict read-only JSON-RPC methods permitted to traverse the loopback research proxy.
// Transaction broadcast, signing, account unlock, and node mutation methods are unconditionally blocked.
const UPSTREAM_ALLOWED_METHODS = Object.freeze(new Set([
  'eth_chainId',
  'eth_blockNumber',
  'eth_getBlockByNumber',
  'eth_getBlockByHash',
  'eth_getBlockTransactionCountByNumber',
  'eth_getBlockTransactionCountByHash',
  'eth_getTransactionByHash',
  'eth_getTransactionByBlockHashAndIndex',
  'eth_getTransactionByBlockNumberAndIndex',
  'eth_getTransactionReceipt',
  'eth_getTransactionCount',
  'eth_getBalance',
  'eth_getCode',
  'eth_getStorageAt',
  'eth_getProof',
  'eth_call',
  'eth_estimateGas',
  'eth_createAccessList',
  'eth_gasPrice',
  'eth_blobBaseFee',
  'eth_maxPriorityFeePerGas',
  'eth_feeHistory',
  'eth_getLogs',
  'eth_syncing',
  'net_version',
  'net_listening',
  'web3_clientVersion',
]));

const DEBUG_READ_METHODS = Object.freeze(new Set([
  'debug_traceCall',
  'debug_traceTransaction',
  'debug_traceBlockByNumber',
  'debug_traceBlockByHash',
]));

// ---- Exact BigInt Arithmetic ----

function toBigInt(value, label = 'value') {
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error(`${label} must be a safe integer or BigInt.`);
    return BigInt(value);
  }
  if (typeof value === 'string' && /^(?:0x[0-9a-fA-F]+|-?\d+)$/.test(value.trim())) {
    return BigInt(value.trim());
  }
  throw new Error(`Invalid integer for ${label}: ${String(value)}`);
}

function isqrt(n) {
  const v = toBigInt(n, 'isqrt');
  if (v < 0n) throw new Error('Square root of negative integer.');
  if (v < 2n) return v;
  let x0 = v;
  let x1 = (x0 + 1n) >> 1n;
  while (x1 < x0) {
    x0 = x1;
    x1 = (x0 + v / x0) >> 1n;
  }
  return x0;
}

function mulDivFloor(a, b, denom) {
  const d = toBigInt(denom, 'denom');
  if (d <= 0n) throw new Error('Division by non-positive denominator.');
  return (toBigInt(a, 'a') * toBigInt(b, 'b')) / d;
}

function mulDivCeil(a, b, denom) {
  const d = toBigInt(denom, 'denom');
  if (d <= 0n) throw new Error('Division by non-positive denominator.');
  const prod = toBigInt(a, 'a') * toBigInt(b, 'b');
  return prod === 0n ? 0n : (prod + d - 1n) / d;
}

function percentMul(value, bps) {
  const v = toBigInt(value, 'value');
  const p = toBigInt(bps, 'bps');
  if (v === 0n || p === 0n) return 0n;
  return (v * p + HALF_BPS) / BPS;
}

function percentMulFloor(value, bps) {
  return mulDivFloor(value, bps, BPS);
}

function percentDiv(value, bps) {
  const p = toBigInt(bps, 'bps');
  if (p <= 0n) throw new Error('percentDiv by zero.');
  return (toBigInt(value, 'value') * BPS + p / 2n) / p;
}

function wadDiv(a, b) {
  const denom = toBigInt(b, 'b');
  if (denom <= 0n) throw new Error('wadDiv by zero.');
  return (toBigInt(a, 'a') * WAD + denom / 2n) / denom;
}

function rayMul(a, b) {
  return (toBigInt(a, 'a') * toBigInt(b, 'b') + HALF_RAY) / RAY;
}

// ---- Secret & Upstream URL Scrubbing ----

const SENSITIVE_QUERY_KEYS = /^(?:api[_-]?key|key|token|access[_-]?token|auth|secret|password|jwt)$/i;
const PROVIDER_HOST_FRAGMENT = /(?:alchemy\.com|infura\.io|quiknode\.pro|quicknode\.com|tenderly\.co|helius-rpc\.com|ankr\.com|chainstack\.com|blastapi\.io|drpc\.org)/i;

function extractSensitiveTokens(urls = []) {
  const tokens = new Set();
  for (const raw of urls) {
    if (typeof raw !== 'string' || !raw.trim()) continue;
    tokens.add(raw.trim());
    try {
      const parsed = new URL(raw.trim());
      if (parsed.username) tokens.add(decodeURIComponent(parsed.username));
      if (parsed.password) tokens.add(decodeURIComponent(parsed.password));
      if (parsed.hostname && parsed.hostname !== '127.0.0.1' && parsed.hostname !== 'localhost') {
        tokens.add(parsed.hostname);
        tokens.add(parsed.host);
      }
      for (const seg of parsed.pathname.split('/').filter(Boolean)) {
        if (seg.length >= 12 && !/^v[1-9]\d*$/i.test(seg)) tokens.add(seg);
      }
      for (const [k, v] of parsed.searchParams.entries()) {
        if (v && (SENSITIVE_QUERY_KEYS.test(k) || v.length >= 8)) tokens.add(v);
      }
    } catch {
      // Malformed URL strings are still scrubbed verbatim via tokens.add(raw.trim()).
    }
  }
  return [...tokens].filter((t) => t.length >= 4).sort((a, b) => b.length - a.length);
}

function scrubRpcText(text, forbiddenUrls = []) {
  if (typeof text !== 'string' || !text) return text;
  let out = text;
  for (const token of extractSensitiveTokens(forbiddenUrls)) {
    out = out.split(token).join('[REDACTED_RPC]');
  }
  // 1. Scrub non-loopback HTTP(S) URLs bearing credentials, provider hostnames, path keys, or query params
  out = out.replace(/https?:\/\/(?!(?:127\.0\.0\.1|localhost)(?::\d+)?(?:\/|\?|$))[^\s"'<>()]+/gi, (match) => {
    try {
      const u = new URL(match);
      if (u.username || u.password || PROVIDER_HOST_FRAGMENT.test(u.hostname) || u.pathname.length > 8 || u.search) {
        return `${u.protocol}//[REDACTED_UPSTREAM]`;
      }
    } catch {
      return '[REDACTED_UPSTREAM]';
    }
    return match;
  });
  // 2. Scrub embedded URL credentials on any remaining URLs (including loopback HTTP URLs)
  out = out.replace(/(https?:\/\/)([^/\s@]+)@/gi, '$1[REDACTED_AUTH]@');
  // 3. Scrub common RPC provider path keys (/v2/<token>, /v3/<token>, /apikey/<token>)
  out = out.replace(/(\/(?:v2|v3|apikey|rpc|token)\/)[A-Za-z0-9._~-]{8,}/gi, '$1[REDACTED_KEY]');
  // 4. Scrub query-string API keys/tokens
  out = out.replace(/([?&](?:api[_-]?key|key|token|access[_-]?token|auth|secret)=)[^&\s"']+/gi, '$1[REDACTED_KEY]');
  // 5. Scrub bare provider hostnames even if printed without URL scheme
  out = out.replace(/\b[A-Za-z0-9.-]*(?:alchemy\.com|infura\.io|quiknode\.pro|quicknode\.com|tenderly\.co|helius-rpc\.com|ankr\.com|chainstack\.com|blastapi\.io|drpc\.org)\b/gi, '[REDACTED_PROVIDER_HOST]');
  return out;
}

function scrubRpcObject(value, forbiddenUrls = []) {
  if (typeof value === 'string') return scrubRpcText(value, forbiddenUrls);
  if (Array.isArray(value)) return value.map((item) => scrubRpcObject(item, forbiddenUrls));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = scrubRpcObject(v, forbiddenUrls);
    return out;
  }
  return value;
}

function assertRedactedWitness(payload, forbiddenUrls = []) {
  const serialized = typeof payload === 'string' ? payload : JSON.stringify(payload);
  for (const token of extractSensitiveTokens(forbiddenUrls)) {
    if (serialized.includes(token)) {
      throw new Error('Witness redaction check failed: upstream RPC identifier or credential leaked.');
    }
  }
  if (/https?:\/\/[^/\s"']+:[^/\s"']+@/i.test(serialized)) {
    throw new Error('Witness redaction check failed: embedded URL credentials detected.');
  }
  if (PROVIDER_HOST_FRAGMENT.test(serialized)) {
    throw new Error('Witness redaction check failed: upstream provider hostname leaked.');
  }
  if (/[?&](?:api[_-]?key|access[_-]?token|secret)=(?!\[REDACTED)[A-Za-z0-9._~-]{4,}/i.test(serialized)) {
    throw new Error('Witness redaction check failed: unredacted query secret detected.');
  }
  return true;
}

// ---- Loopback Read-Only JSON-RPC Proxy ----

class LoopbackReadOnlyProxy {
  constructor(upstreamUrl, {
    allowDebugTrace = false,
    allowHttpUpstream = false,
    timeoutMs = 20_000,
    transport = null,
  } = {}) {
    if (typeof upstreamUrl !== 'string' || !upstreamUrl.trim()) {
      throw new Error('LoopbackReadOnlyProxy requires an upstream RPC URL.');
    }
    let parsed;
    try {
      parsed = new URL(upstreamUrl);
    } catch {
      throw new Error('LoopbackReadOnlyProxy upstream URL is malformed.');
    }
    const isLoopback = parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
    if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && (isLoopback || allowHttpUpstream))) {
      throw new Error('LoopbackReadOnlyProxy requires an https:// upstream URL (or loopback http:// for local tests).');
    }
    this._upstreamUrl = upstreamUrl;
    this.allowDebugTrace = Boolean(allowDebugTrace);
    this.timeoutMs = timeoutMs;
    this._transport = transport || ((bodyBytes) => this._defaultTransport(bodyBytes));
    this.blockedMethods = {};
    this.allowedMethods = {};
    this.blockedRequests = 0;
    this.allowedRequests = 0;
    this.server = null;
    this.port = null;
    this.url = null;
  }

  isMethodAllowed(method) {
    if (typeof method !== 'string' || !method) return false;
    if (UPSTREAM_ALLOWED_METHODS.has(method)) return true;
    if (this.allowDebugTrace && DEBUG_READ_METHODS.has(method)) return true;
    return false;
  }

  async _defaultTransport(bodyBytes) {
    const targetUrl = new URL(this._upstreamUrl);
    const headers = { 'Content-Type': 'application/json' };
    if (targetUrl.username || targetUrl.password) {
      const creds = `${decodeURIComponent(targetUrl.username)}:${decodeURIComponent(targetUrl.password)}`;
      headers.Authorization = `Basic ${Buffer.from(creds, 'utf8').toString('base64')}`;
      targetUrl.username = '';
      targetUrl.password = '';
    }
    const response = await fetch(targetUrl, {
      method: 'POST',
      redirect: 'error',
      headers,
      body: bodyBytes,
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const chunks = [];
    let total = 0;
    if (response.body) {
      for await (const chunk of response.body) {
        total += chunk.byteLength;
        if (total > 8 * 1024 * 1024) throw new Error('Upstream RPC response exceeded 8 MiB limit.');
        chunks.push(chunk);
      }
    }
    const rawText = Buffer.concat(chunks).toString('utf8');
    const scrubbed = scrubRpcText(rawText, [this._upstreamUrl]);
    return { status: response.status, body: Buffer.from(scrubbed, 'utf8') };
  }

  async handlePayload(bodyBytes) {
    let payload;
    try {
      payload = JSON.parse(bodyBytes.toString('utf8'));
    } catch {
      return {
        status: 400,
        body: Buffer.from(JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'read-only rpc proxy: malformed JSON payload' },
        })),
      };
    }

    const isBatch = Array.isArray(payload);
    const items = isBatch ? payload : [payload];
    if (!items.length || items.some((item) => !item || typeof item !== 'object' || Array.isArray(item))) {
      return {
        status: 400,
        body: Buffer.from(JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'read-only rpc proxy: invalid JSON-RPC request' },
        })),
      };
    }

    // Reject the ENTIRE request/batch before touching upstream if ANY method is outside the read-only allowlist.
    for (const item of items) {
      const method = item.method;
      if (!this.isMethodAllowed(method)) {
        const key = typeof method === 'string' && method ? method : '<invalid>';
        this.blockedMethods[key] = (this.blockedMethods[key] || 0) + 1;
        this.blockedRequests += 1;
        return {
          status: 403,
          body: Buffer.from(JSON.stringify({
            jsonrpc: '2.0',
            id: item.id ?? null,
            error: {
              code: -32601,
              message: `read-only rpc proxy: method '${key}' is blocked; transaction broadcast and state mutation are forbidden`,
            },
          })),
        };
      }
    }

    for (const item of items) {
      this.allowedMethods[item.method] = (this.allowedMethods[item.method] || 0) + 1;
    }
    this.allowedRequests += 1;

    try {
      return await this._transport(bodyBytes);
    } catch (error) {
      const safeMsg = scrubRpcText(error?.message || 'upstream transport error', [this._upstreamUrl]).slice(0, 240);
      return {
        status: 502,
        body: Buffer.from(JSON.stringify({
          jsonrpc: '2.0',
          id: isBatch ? null : (items[0].id ?? null),
          error: { code: -32603, message: `read-only rpc proxy: upstream unavailable (${safeMsg})` },
        })),
      };
    }
  }

  async start() {
    if (this.server) return { url: this.url, port: this.port };
    this.server = http.createServer(async (req, res) => {
      if (req.method !== 'POST') {
        res.writeHead(405, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'POST required' } }));
        return;
      }
      const expectedHost = `127.0.0.1:${this.port}`;
      const actualHost = String(req.headers.host || '').trim().toLowerCase();
      if (actualHost !== expectedHost || req.headers.origin) {
        res.writeHead(403, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'read-only rpc proxy: forbidden Host or Origin header' },
        }));
        return;
      }
      const contentType = String(req.headers['content-type'] || '').trim();
      if (!/^application\/json(?:\s*;|$)/i.test(contentType)) {
        res.writeHead(415, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'read-only rpc proxy: Content-Type application/json required' },
        }));
        return;
      }
      const chunks = [];
      let size = 0;
      try {
        for await (const chunk of req) {
          size += chunk.byteLength;
          if (size > PROXY_BODY_LIMIT) {
            res.writeHead(413, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Request body too large' } }));
            return;
          }
          chunks.push(chunk);
        }
        const { status, body } = await this.handlePayload(Buffer.concat(chunks));
        res.writeHead(status, {
          'Content-Type': 'application/json',
          'Content-Length': String(body.byteLength),
        });
        res.end(body);
      } catch {
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32603, message: 'read-only rpc proxy internal error' } }));
      }
    });

    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(0, '127.0.0.1', resolve);
    });
    this.port = this.server.address().port;
    this.url = `http://127.0.0.1:${this.port}`;
    return { url: this.url, port: this.port };
  }

  stats() {
    return {
      proxyBind: this.url || '127.0.0.1:unbound',
      upstreamRedacted: true,
      allowDebugTrace: this.allowDebugTrace,
      allowedRequests: this.allowedRequests,
      blockedRequests: this.blockedRequests,
      allowedMethods: { ...this.allowedMethods },
      blockedMethods: { ...this.blockedMethods },
    };
  }

  async stop() {
    if (!this.server) return;
    const srv = this.server;
    this.server = null;
    await new Promise((resolve) => srv.close(() => resolve()));
  }
}

async function startReadOnlyRpcProxy(upstreamUrl, options = {}) {
  const proxy = new LoopbackReadOnlyProxy(upstreamUrl, options);
  await proxy.start();
  return proxy;
}

// ---- Constant-Product Sandwich Exposure & Slippage Math ----

/**
 * Exact Uniswap V2 constant-product output:
 *   amountOut = floor((amountIn * (10000 - feeBps) * reserveOut) / (reserveIn * 10000 + amountIn * (10000 - feeBps)))
 */
function constantProductOut(amountIn, reserveIn, reserveOut, feeBps = 30n) {
  const dx = toBigInt(amountIn, 'amountIn');
  const rIn = toBigInt(reserveIn, 'reserveIn');
  const rOut = toBigInt(reserveOut, 'reserveOut');
  const fee = toBigInt(feeBps, 'feeBps');
  if (dx <= 0n || rIn <= 0n || rOut <= 0n) return 0n;
  if (fee < 0n || fee >= BPS) throw new Error('feeBps must be in [0, 9999].');
  const keep = BPS - fee;
  const amountInWithFee = dx * keep;
  const numerator = amountInWithFee * rOut;
  const denominator = rIn * BPS + amountInWithFee;
  return numerator / denominator;
}

/**
 * Simulate one [frontrun(dx), victim(victimAmountIn), backrun(dy_front)] constant-product bracket.
 */
function simulateConstantProductSandwich({
  frontrunIn,
  victimAmountIn,
  amountOutMin = 0n,
  reserveIn,
  reserveOut,
  feeBps = 30n,
  gasCostInToken = 0n,
}) {
  const dx = toBigInt(frontrunIn, 'frontrunIn');
  const vIn = toBigInt(victimAmountIn, 'victimAmountIn');
  const minOut = toBigInt(amountOutMin, 'amountOutMin');
  const rIn = toBigInt(reserveIn, 'reserveIn');
  const rOut = toBigInt(reserveOut, 'reserveOut');
  const fee = toBigInt(feeBps, 'feeBps');
  const gasCost = toBigInt(gasCostInToken, 'gasCostInToken');

  const unmanipulatedVictimOut = constantProductOut(vIn, rIn, rOut, fee);
  if (dx === 0n) {
    const reverted = unmanipulatedVictimOut < minOut;
    return {
      frontrunIn: '0',
      frontrunOut: '0',
      unmanipulatedVictimOut: unmanipulatedVictimOut.toString(),
      victimOut: reverted ? '0' : unmanipulatedVictimOut.toString(),
      victimReverted: reverted,
      backrunOut: '0',
      adversaryGrossProfitIn: '0',
      adversaryNetProfitIn: '0',
      victimLossOut: '0',
      victimLossBps: 0,
    };
  }

  const frontrunOut = constantProductOut(dx, rIn, rOut, fee);
  const rIn1 = rIn + dx;
  const rOut1 = rOut - frontrunOut;
  const victimOut = constantProductOut(vIn, rIn1, rOut1, fee);
  const victimReverted = victimOut < minOut || victimOut === 0n;
  if (victimReverted) {
    return {
      frontrunIn: dx.toString(),
      frontrunOut: frontrunOut.toString(),
      unmanipulatedVictimOut: unmanipulatedVictimOut.toString(),
      victimOut: victimOut.toString(),
      victimReverted: true,
      backrunOut: '0',
      adversaryGrossProfitIn: '0',
      adversaryNetProfitIn: '0',
      victimLossOut: '0',
      victimLossBps: 0,
    };
  }

  const rIn2 = rIn1 + vIn;
  const rOut2 = rOut1 - victimOut;
  const backrunOut = constantProductOut(frontrunOut, rOut2, rIn2, fee);
  const grossProfit = backrunOut > dx ? backrunOut - dx : 0n;
  const netProfit = grossProfit > gasCost ? grossProfit - gasCost : 0n;
  const victimLoss = unmanipulatedVictimOut > victimOut ? unmanipulatedVictimOut - victimOut : 0n;
  const victimLossBps = unmanipulatedVictimOut > 0n ? Number((victimLoss * BPS) / unmanipulatedVictimOut) : 0;

  return {
    frontrunIn: dx.toString(),
    frontrunOut: frontrunOut.toString(),
    unmanipulatedVictimOut: unmanipulatedVictimOut.toString(),
    victimOut: victimOut.toString(),
    victimReverted: false,
    backrunOut: backrunOut.toString(),
    adversaryGrossProfitIn: grossProfit.toString(),
    adversaryNetProfitIn: netProfit.toString(),
    victimLossOut: victimLoss.toString(),
    victimLossBps,
  };
}

/**
 * Closed-form + exact integer constant-product sandwich sizer & slippage-bound analyzer.
 * Computes both:
 *   1. Closed-form analytical frontrun ceiling from constant-product invariant k = x*y, refined to exact integer wei
 *   2. Exact integer profit-maximizing [frontrun, victim, backrun] bracket within victim's slippage tolerance
 */
function analyzeSandwichExposure({
  reserveIn,
  reserveOut,
  victimAmountIn,
  amountOutMin = 0n,
  feeBps = 30n,
  gasCostInToken = 0n,
  maxAllowedLossBps = 100,
}) {
  const rIn = toBigInt(reserveIn, 'reserveIn');
  const rOut = toBigInt(reserveOut, 'reserveOut');
  const vIn = toBigInt(victimAmountIn, 'victimAmountIn');
  const minOut = toBigInt(amountOutMin, 'amountOutMin');
  const fee = toBigInt(feeBps, 'feeBps');
  const gasCost = toBigInt(gasCostInToken, 'gasCostInToken');
  if (rIn <= 0n || rOut <= 0n || vIn <= 0n) {
    throw new Error('reserveIn, reserveOut, and victimAmountIn must be positive integers.');
  }

  const unmanipulatedOut = constantProductOut(vIn, rIn, rOut, fee);
  if (unmanipulatedOut === 0n) {
    return {
      status: 'dust-swap',
      unprotectedSlippage: minOut === 0n,
      unmanipulatedVictimOut: '0',
      configuredSlippageBps: minOut === 0n ? 10_000 : 0,
      closedFormFrontrunEstimateIn: '0',
      maxToleratedFrontrunIn: '0',
      optimalSandwich: simulateConstantProductSandwich({ frontrunIn: 0n, victimAmountIn: vIn, amountOutMin: minOut, reserveIn: rIn, reserveOut: rOut, feeBps: fee, gasCostInToken: gasCost }),
      worstCaseWithinSlippage: null,
      sandwichable: false,
      victimLossBps: 0,
      exceedsPolicy: minOut === 0n,
    };
  }

  if (minOut > unmanipulatedOut) {
    return {
      status: 'reverts-unmanipulated',
      unprotectedSlippage: false,
      unmanipulatedVictimOut: unmanipulatedOut.toString(),
      configuredSlippageBps: 0,
      closedFormFrontrunEstimateIn: '0',
      maxToleratedFrontrunIn: '0',
      optimalSandwich: simulateConstantProductSandwich({ frontrunIn: 0n, victimAmountIn: vIn, amountOutMin: minOut, reserveIn: rIn, reserveOut: rOut, feeBps: fee, gasCostInToken: gasCost }),
      worstCaseWithinSlippage: null,
      sandwichable: false,
      victimLossBps: 0,
      exceedsPolicy: false,
    };
  }

  const effectiveMinOut = minOut > 0n ? minOut : 1n;
  const configuredSlippageBps = minOut === 0n
    ? 10_000
    : Number(((unmanipulatedOut - minOut) * BPS) / unmanipulatedOut);

  // Closed-form constant-product analytical estimate for max frontrun input dx:
  // Under zero-fee approximation, post-frontrun reserve rIn1 = rIn + dx satisfies:
  //   rIn1 * (rIn1 + γ*vIn) ≈ γ * vIn * rIn * rOut / effectiveMinOut  where γ = (10000 - fee)/10000
  // Solving the quadratic rIn1^2 + (γ*vIn)*rIn1 - (γ*vIn*rIn*rOut / effectiveMinOut) = 0:
  const keep = BPS - fee;
  const gammaV = (vIn * keep) / BPS;
  const cTerm = (gammaV * rIn * rOut) / effectiveMinOut;
  const discriminant = gammaV * gammaV + 4n * cTerm;
  const rIn1Approx = (isqrt(discriminant) > gammaV ? (isqrt(discriminant) - gammaV) / 2n : rIn);
  const closedFormEstimate = rIn1Approx > rIn ? rIn1Approx - rIn : 0n;

  const victimOutAt = (dx) => {
    if (dx <= 0n) return unmanipulatedOut;
    const dyFront = constantProductOut(dx, rIn, rOut, fee);
    if (dyFront >= rOut) return 0n;
    return constantProductOut(vIn, rIn + dx, rOut - dyFront, fee);
  };

  // Exact monotone binary search for largest dx where victimOutAt(dx) >= effectiveMinOut
  let hi = closedFormEstimate > 0n ? closedFormEstimate * 2n + rIn : rIn;
  const cap = rIn * 1_000n;
  while (hi < cap && victimOutAt(hi) >= effectiveMinOut) hi *= 2n;
  if (hi > cap) hi = cap;
  let lo = 0n;
  while (lo < hi) {
    const mid = (lo + hi + 1n) >> 1n;
    if (victimOutAt(mid) >= effectiveMinOut) lo = mid;
    else hi = mid - 1n;
  }
  const maxToleratedFrontrunIn = lo;

  // Signed net return backrunOut(dx) - dx is unimodal on [0, maxToleratedFrontrunIn].
  // Use exact integer ternary search + neighborhood refinement to find the exact maximizer.
  const signedProfitAt = (dx) => {
    if (dx <= 0n) return -gasCost;
    const dyFront = constantProductOut(dx, rIn, rOut, fee);
    if (dyFront === 0n || dyFront >= rOut) return -dx - gasCost;
    const dyVictim = constantProductOut(vIn, rIn + dx, rOut - dyFront, fee);
    if (dyVictim < effectiveMinOut) return -dx - gasCost;
    const dxBack = constantProductOut(dyFront, rOut - dyFront - dyVictim, rIn + dx + vIn, fee);
    return dxBack - dx - gasCost;
  };

  let tLo = 0n;
  let tHi = maxToleratedFrontrunIn;
  while (tHi - tLo > 16n) {
    const m1 = tLo + (tHi - tLo) / 3n;
    const m2 = tHi - (tHi - tLo) / 3n;
    if (signedProfitAt(m1) <= signedProfitAt(m2)) tLo = m1;
    else tHi = m2;
  }
  let bestDx = 0n;
  let bestProfit = 0n;
  for (let cand = tLo; cand <= tHi; cand += 1n) {
    const p = signedProfitAt(cand);
    if (p > bestProfit) {
      bestProfit = p;
      bestDx = cand;
    }
  }
  // Also check boundary maxToleratedFrontrunIn explicitly
  if (maxToleratedFrontrunIn > 0n) {
    const boundaryProfit = signedProfitAt(maxToleratedFrontrunIn);
    if (boundaryProfit > bestProfit) {
      bestProfit = boundaryProfit;
      bestDx = maxToleratedFrontrunIn;
    }
  }

  const optimalSandwich = simulateConstantProductSandwich({
    frontrunIn: bestDx,
    victimAmountIn: vIn,
    amountOutMin: minOut,
    reserveIn: rIn,
    reserveOut: rOut,
    feeBps: fee,
    gasCostInToken: gasCost,
  });

  const worstCaseWithinSlippage = simulateConstantProductSandwich({
    frontrunIn: maxToleratedFrontrunIn,
    victimAmountIn: vIn,
    amountOutMin: minOut,
    reserveIn: rIn,
    reserveOut: rOut,
    feeBps: fee,
    gasCostInToken: gasCost,
  });

  const sandwichable = BigInt(optimalSandwich.adversaryNetProfitIn) > 0n;
  const realizedLossBps = sandwichable ? optimalSandwich.victimLossBps : 0;
  const unprotectedSlippage = minOut === 0n;
  const exceedsPolicy = unprotectedSlippage ||
    realizedLossBps > maxAllowedLossBps ||
    worstCaseWithinSlippage.victimLossBps > maxAllowedLossBps;

  return {
    status: exceedsPolicy ? 'exposed' : 'bounded',
    unprotectedSlippage,
    unmanipulatedVictimOut: unmanipulatedOut.toString(),
    configuredSlippageBps,
    closedFormFrontrunEstimateIn: closedFormEstimate.toString(),
    maxToleratedFrontrunIn: maxToleratedFrontrunIn.toString(),
    optimalSandwich,
    worstCaseWithinSlippage,
    sandwichable,
    victimLossBps: realizedLossBps,
    worstCaseLossBps: worstCaseWithinSlippage.victimLossBps,
    exceedsPolicy,
  };
}

// ---- ERC-4626 Share-Inflation & Donation Rounding Math ----

function convertToSharesMath(assets, totalSupply, totalAssets, { virtualShares = 0n, virtualAssets = 0n } = {}) {
  const a = toBigInt(assets, 'assets');
  const s = toBigInt(totalSupply, 'totalSupply') + toBigInt(virtualShares, 'virtualShares');
  const ta = toBigInt(totalAssets, 'totalAssets') + toBigInt(virtualAssets, 'virtualAssets');
  if (a === 0n) return 0n;
  if (s === 0n || ta === 0n) return a;
  return (a * s) / ta;
}

function convertToAssetsMath(shares, totalSupply, totalAssets, { virtualShares = 0n, virtualAssets = 0n } = {}) {
  const sh = toBigInt(shares, 'shares');
  const s = toBigInt(totalSupply, 'totalSupply') + toBigInt(virtualShares, 'virtualShares');
  const ta = toBigInt(totalAssets, 'totalAssets') + toBigInt(virtualAssets, 'virtualAssets');
  if (sh === 0n || s === 0n) return 0n;
  return (sh * ta) / s;
}

function analyzeVaultInflationMath({
  decimalsOffset = 0,
  virtualShares = null,
  virtualAssets = null,
  victimDeposit = 10n ** 18n,
  donations = [10n ** 6n, 10n ** 9n, 10n ** 12n, 10n ** 15n, 10n ** 18n],
  maxAllowedLossBps = 10,
} = {}) {
  const offset = Number(decimalsOffset);
  const vShares = virtualShares !== null ? toBigInt(virtualShares, 'virtualShares') : (offset > 0 ? 10n ** BigInt(offset) : 0n);
  const vAssets = virtualAssets !== null ? toBigInt(virtualAssets, 'virtualAssets') : (offset > 0 || vShares > 0n ? 1n : 0n);
  const vDep = toBigInt(victimDeposit, 'victimDeposit');

  const tiers = donations.map((donRaw) => {
    const donation = toBigInt(donRaw, 'donation');
    const attackerSeed = 1n;
    // Step 1: attacker deposits 1 wei into empty vault
    const attackerShares = convertToSharesMath(attackerSeed, 0n, 0n, { virtualShares: vShares, virtualAssets: vAssets });
    let supply = attackerShares;
    let assets = attackerSeed;

    // Step 2: attacker donates `donation` directly to vault
    assets += donation;

    // Step 3: victim deposits `victimDeposit` (or `donation / 2` when victimDeposit > donation * 100 to test classic zero-share cliff)
    const testVictimDeposit = vDep;
    const victimShares = convertToSharesMath(testVictimDeposit, supply, assets, { virtualShares: vShares, virtualAssets: vAssets });
    supply += victimShares;
    assets += testVictimDeposit;

    // Step 4: victim redeems all minted shares, attacker redeems initial shares
    const victimRedeemed = convertToAssetsMath(victimShares, supply, assets, { virtualShares: vShares, virtualAssets: vAssets });
    const supplyAfterVictim = supply - victimShares;
    const assetsAfterVictim = assets - victimRedeemed;
    const attackerRedeemed = convertToAssetsMath(attackerShares, supplyAfterVictim, assetsAfterVictim, { virtualShares: vShares, virtualAssets: vAssets });

    const attackerCost = attackerSeed + donation;
    const attackerNetProfit = attackerRedeemed > attackerCost ? attackerRedeemed - attackerCost : 0n;
    const victimLoss = testVictimDeposit > victimRedeemed ? testVictimDeposit - victimRedeemed : 0n;
    const victimLossBps = testVictimDeposit > 0n ? Number((victimLoss * BPS) / testVictimDeposit) : 0;

    return {
      donationWei: donation.toString(),
      victimDepositWei: testVictimDeposit.toString(),
      attackerShares: attackerShares.toString(),
      victimShares: victimShares.toString(),
      zeroSharesMinted: victimShares === 0n && testVictimDeposit > 0n,
      victimRedeemedWei: victimRedeemed.toString(),
      victimLossWei: victimLoss.toString(),
      victimLossBps,
      attackerRedeemedWei: attackerRedeemed.toString(),
      attackerNetProfitWei: attackerNetProfit.toString(),
    };
  });

  const maxVictimLossBps = tiers.reduce((m, t) => Math.max(m, t.victimLossBps), 0);
  const zeroShareTiers = tiers.filter((t) => t.zeroSharesMinted).length;
  const profitableAttackTiers = tiers.filter((t) => BigInt(t.attackerNetProfitWei) > 0n).length;

  return {
    virtualShares: vShares.toString(),
    virtualAssets: vAssets.toString(),
    tiers,
    zeroShareTiers,
    profitableAttackTiers,
    maxVictimLossBps,
    vulnerable: zeroShareTiers > 0 || maxVictimLossBps > maxAllowedLossBps,
  };
}

// ---- Aave-Style Health Factor, Close Factor & Liquidation Cliff Analysis ----

/**
 * Compute Aave V3-compatible health factor, collateral/debt base values, and exact price-drop % to HF = 1.0 cliff.
 * Prices and base currency share a consistent scale (e.g. 1e8 USD base or 1e18 ETH base).
 */
function computePositionHealth({
  id = 'position-0',
  collateralAmount,
  collateralPrice,
  collateralDecimals = 18,
  debtAmount,
  debtPrice,
  debtDecimals = 18,
  liquidationThresholdBps = 8_250,
  ltvBps = 8_000,
  liquidationBonusBps = 10_500,
  protocolFeeBps = 1_000,
}) {
  const collAmt = toBigInt(collateralAmount, 'collateralAmount');
  const collPrice = toBigInt(collateralPrice, 'collateralPrice');
  const collUnit = 10n ** BigInt(collateralDecimals);
  const dAmt = toBigInt(debtAmount, 'debtAmount');
  const dPrice = toBigInt(debtPrice, 'debtPrice');
  const dUnit = 10n ** BigInt(debtDecimals);
  const lt = toBigInt(liquidationThresholdBps, 'liquidationThresholdBps');
  const ltv = toBigInt(ltvBps, 'ltvBps');
  const bonus = toBigInt(liquidationBonusBps, 'liquidationBonusBps');
  const protoFee = toBigInt(protocolFeeBps, 'protocolFeeBps');

  const collateralBase = mulDivFloor(collAmt, collPrice, collUnit);
  const debtBase = mulDivFloor(dAmt, dPrice, dUnit);
  const weightedCollateralBase = percentMulFloor(collateralBase, lt);
  const healthFactorWad = debtBase === 0n ? MAX_UINT256 : wadDiv(weightedCollateralBase, debtBase);
  const healthFactorBps = debtBase === 0n ? 1_000_000 : Number((healthFactorWad * BPS) / WAD);

  // Exact collateral price drop (bps) required to push HF below 1.00:
  // collateralBase * (10000 - dropBps) / 10000 * lt / 10000 < debtBase
  let priceDropToCliffBps = 0;
  if (debtBase === 0n) {
    priceDropToCliffBps = 10_000;
  } else if (weightedCollateralBase > debtBase && collateralBase > 0n && lt > 0n) {
    const minRetainedBps = mulDivCeil(debtBase * BPS, BPS, collateralBase * lt);
    priceDropToCliffBps = minRetainedBps >= BPS ? 0 : Number(BPS - minRetainedBps) + 1;
    if (priceDropToCliffBps > 10_000) priceDropToCliffBps = 10_000;
  }

  const isLiquidatable = debtBase > 0n && healthFactorWad < WAD;
  const isNearCliff = debtBase > 0n && healthFactorWad >= WAD && healthFactorWad <= NEAR_CLIFF_UPPER_HF_WAD;
  const isUnderwater = debtBase > collateralBase;

  return {
    id,
    collateralAmount: collAmt.toString(),
    collateralPrice: collPrice.toString(),
    collateralDecimals,
    debtAmount: dAmt.toString(),
    debtPrice: dPrice.toString(),
    debtDecimals,
    liquidationThresholdBps: Number(lt),
    ltvBps: Number(ltv),
    liquidationBonusBps: Number(bonus),
    protocolFeeBps: Number(protoFee),
    collateralBase: collateralBase.toString(),
    debtBase: debtBase.toString(),
    healthFactorWad: healthFactorWad.toString(),
    healthFactorBps,
    priceDropToCliffBps,
    isLiquidatable,
    isNearCliff,
    isUnderwater,
  };
}

/**
 * Faithful port of Aave V3 `_calculateDebt` + `_calculateAvailableCollateralToLiquidate`,
 * plus underwater collateral exit / residual bad-debt detection.
 */
function simulateLiquidationStep(position, { collateralPriceOverride = null } = {}) {
  const effectivePrice = collateralPriceOverride !== null
    ? toBigInt(collateralPriceOverride, 'collateralPriceOverride')
    : toBigInt(position.collateralPrice, 'collateralPrice');

  const state = computePositionHealth({
    ...position,
    collateralPrice: effectivePrice,
  });

  const hf = BigInt(state.healthFactorWad);
  if (hf >= WAD) {
    return {
      ...state,
      liquidatable: false,
      closeFactorBps: 0,
      debtRepaid: '0',
      collateralSeizedTotal: '0',
      collateralToLiquidator: '0',
      protocolFeeCollateral: '0',
      underwaterCollateralExit: false,
      residualBadDebtBase: '0',
    };
  }

  const closeFactorBps = hf > CLOSE_FACTOR_HF_THRESHOLD
    ? DEFAULT_LIQUIDATION_CLOSE_FACTOR_BPS
    : MAX_LIQUIDATION_CLOSE_FACTOR_BPS;

  const userDebt = BigInt(state.debtAmount);
  const userCollateral = BigInt(state.collateralAmount);
  const debtPrice = BigInt(state.debtPrice);
  const collUnit = 10n ** BigInt(state.collateralDecimals);
  const debtUnit = 10n ** BigInt(state.debtDecimals);
  const bonusBps = BigInt(state.liquidationBonusBps);
  const feeBps = BigInt(state.protocolFeeBps);

  const maxDebtToCover = percentMul(userDebt, closeFactorBps);
  const baseCollateral = (debtPrice * maxDebtToCover * collUnit) / (effectivePrice * debtUnit);
  const maxCollateralWithBonus = percentMul(baseCollateral, bonusBps);

  let collateralSeizedTotal;
  let actualDebtRepaid;
  let underwaterCollateralExit = false;

  if (maxCollateralWithBonus > userCollateral) {
    // Collateral exhausted before covering maxDebtToCover + bonus: underwater exit!
    underwaterCollateralExit = true;
    collateralSeizedTotal = userCollateral;
    const rawDebtCovered = (effectivePrice * collateralSeizedTotal * debtUnit) / (collUnit * debtPrice);
    actualDebtRepaid = percentDiv(rawDebtCovered, bonusBps);
    if (actualDebtRepaid > userDebt) actualDebtRepaid = userDebt;
  } else {
    collateralSeizedTotal = maxCollateralWithBonus;
    actualDebtRepaid = maxDebtToCover;
  }

  const basePart = percentDiv(collateralSeizedTotal, bonusBps);
  const bonusPart = collateralSeizedTotal > basePart ? collateralSeizedTotal - basePart : 0n;
  const protocolFeeCollateral = feeBps > 0n ? percentMul(bonusPart, feeBps) : 0n;
  const collateralToLiquidator = collateralSeizedTotal - protocolFeeCollateral;

  const remainingCollateral = userCollateral - collateralSeizedTotal;
  const remainingDebt = userDebt - actualDebtRepaid;
  const remainingCollBase = mulDivFloor(remainingCollateral, effectivePrice, collUnit);
  const remainingDebtBase = mulDivFloor(remainingDebt, debtPrice, debtUnit);
  const residualBadDebtBase = remainingDebtBase > remainingCollBase ? remainingDebtBase - remainingCollBase : 0n;

  return {
    ...state,
    liquidatable: true,
    closeFactorBps: Number(closeFactorBps),
    debtRepaid: actualDebtRepaid.toString(),
    collateralSeizedTotal: collateralSeizedTotal.toString(),
    collateralToLiquidator: collateralToLiquidator.toString(),
    protocolFeeCollateral: protocolFeeCollateral.toString(),
    underwaterCollateralExit: underwaterCollateralExit || residualBadDebtBase > 0n,
    residualBadDebtBase: residualBadDebtBase.toString(),
  };
}

/**
 * Multi-position liquidation cliff, shock sweep, and optional AMM cascade analyzer.
 */
function analyzeLiquidationInstability({
  positions = [],
  shockDropBpsGrid = [500, 1000, 2000, 3000, 5000],
  ammPool = null, // optional { reserveCollateral, reserveDebt, feeBps } for cascade feedback
  minCliffBps = 500,
} = {}) {
  if (!Array.isArray(positions) || !positions.length) {
    throw new Error('analyzeLiquidationInstability requires at least one position.');
  }

  const baseline = positions.map((p, idx) => computePositionHealth({ id: p.id || `pos-${idx}`, ...p }));
  const nearCliffPositions = baseline.filter((p) => p.isNearCliff);
  const alreadyLiquidatable = baseline.filter((p) => p.isLiquidatable);
  const minObservedCliffBps = baseline.reduce((min, p) => Math.min(min, p.priceDropToCliffBps), 10_000);
  const minObservedHealthFactorBps = baseline.reduce((min, p) => Math.min(min, p.healthFactorBps), 1_000_000);

  const shockResults = shockDropBpsGrid.map((dropBps) => {
    const factor = BPS - BigInt(dropBps);
    let currentFactor = factor;
    let poolColl = ammPool ? toBigInt(ammPool.reserveCollateral, 'reserveCollateral') : 0n;
    let poolDebt = ammPool ? toBigInt(ammPool.reserveDebt, 'reserveDebt') : 0n;
    const poolFee = ammPool ? toBigInt(ammPool.feeBps ?? 30n, 'feeBps') : 30n;

    const liquidatedIds = new Set();
    let totalSeizedCollateral = 0n;
    let totalResidualBadDebtBase = 0n;
    let underwaterCount = 0;
    let cascadeRounds = 0;

    // Iterate cascade rounds if AMM liquidity absorbs seized collateral and depresses spot price further
    for (let round = 0; round < 5; round++) {
      let roundSeized = 0n;
      for (const pos of baseline) {
        if (liquidatedIds.has(pos.id)) continue;
        const shockedPrice = (BigInt(pos.collateralPrice) * currentFactor) / BPS;
        if (shockedPrice <= 0n) continue;
        const step = simulateLiquidationStep(pos, { collateralPriceOverride: shockedPrice });
        if (step.liquidatable) {
          liquidatedIds.add(pos.id);
          roundSeized += BigInt(step.collateralToLiquidator);
          totalSeizedCollateral += BigInt(step.collateralSeizedTotal);
          totalResidualBadDebtBase += BigInt(step.residualBadDebtBase);
          if (step.underwaterCollateralExit) underwaterCount += 1;
        }
      }
      if (roundSeized === 0n) break;
      cascadeRounds += 1;
      if (!ammPool || poolColl <= 0n || poolDebt <= 0n) break;

      // Selling roundSeized collateral into the AMM pool depresses marginal price:
      const debtOut = constantProductOut(roundSeized, poolColl, poolDebt, poolFee);
      const preSpotScaled = (poolDebt * WAD) / poolColl;
      poolColl += roundSeized;
      poolDebt = poolDebt > debtOut ? poolDebt - debtOut : 1n;
      const postSpotScaled = (poolDebt * WAD) / poolColl;
      if (preSpotScaled > 0n && postSpotScaled < preSpotScaled) {
        currentFactor = (currentFactor * postSpotScaled) / preSpotScaled;
        if (currentFactor === 0n) currentFactor = 1n;
      } else {
        break;
      }
    }

    return {
      initialDropBps: dropBps,
      finalEffectivePriceFactorBps: Number(currentFactor),
      liquidatedCount: liquidatedIds.size,
      liquidatedPositions: [...liquidatedIds],
      cascadeRounds,
      totalSeizedCollateral: totalSeizedCollateral.toString(),
      underwaterExits: underwaterCount,
      totalResidualBadDebtBase: totalResidualBadDebtBase.toString(),
    };
  });

  const anyUnderwaterAtModerateShock = shockResults
    .filter((s) => s.initialDropBps <= 2000)
    .some((s) => s.underwaterExits > 0 || BigInt(s.totalResidualBadDebtBase) > 0n);

  const unstable = alreadyLiquidatable.length > 0 ||
    nearCliffPositions.length > 0 ||
    minObservedCliffBps < minCliffBps ||
    anyUnderwaterAtModerateShock;

  return {
    positions: baseline,
    nearCliffCount: nearCliffPositions.length,
    nearCliffPositionIds: nearCliffPositions.map((p) => p.id),
    alreadyLiquidatableCount: alreadyLiquidatable.length,
    minObservedCliffBps,
    minObservedHealthFactorBps,
    shockResults,
    anyUnderwaterAtModerateShock,
    unstable,
  };
}

// ---- Privileged Governance/Admin/Oracle Selectors & Mempool Classifier ----

const sel = (sig) => keccak256(sig).slice(0, 10);

const PRIVILEGED_SIGNATURES = [
  ['transferOwnership(address)', 'ownership', 'critical', ['newOwner']],
  ['acceptOwnership()', 'ownership', 'high', []],
  ['renounceOwnership()', 'ownership', 'critical', []],
  ['grantRole(bytes32,address)', 'access-control', 'critical', ['role', 'account']],
  ['revokeRole(bytes32,address)', 'access-control', 'high', ['role', 'account']],
  ['setAdmin(address)', 'ownership', 'critical', ['newAdmin']],
  ['changeAdmin(address)', 'proxy-admin', 'critical', ['newAdmin']],
  ['upgradeTo(address)', 'proxy-upgrade', 'critical', ['newImplementation']],
  ['upgradeToAndCall(address,bytes)', 'proxy-upgrade', 'critical', ['newImplementation']],
  ['setImplementation(address)', 'proxy-upgrade', 'critical', ['newImplementation']],
  ['pause()', 'emergency', 'high', []],
  ['unpause()', 'emergency', 'high', []],
  ['emergencyWithdraw(address,uint256)', 'treasury', 'critical', ['recipient', 'amount']],
  ['sweep(address,address)', 'treasury', 'critical', ['token', 'recipient']],
  ['setOracle(address)', 'oracle-config', 'critical', ['newOracle']],
  ['setPriceFeed(address)', 'oracle-config', 'critical', ['newPriceFeed']],
  ['setPrice(uint256)', 'oracle-update', 'high', ['newPrice']],
  ['updatePrice(uint256)', 'oracle-update', 'high', ['newPrice']],
  ['setFee(uint256)', 'parameter-tuning', 'medium', ['newFee']],
  ['setPerformanceFee(uint256)', 'parameter-tuning', 'medium', ['newFee']],
  ['setLiquidationBonus(uint256)', 'risk-parameter', 'high', ['newBonus']],
  ['setLiquidationThreshold(uint256)', 'risk-parameter', 'high', ['newThreshold']],
  ['setCloseFactor(uint256)', 'risk-parameter', 'high', ['newCloseFactor']],
  ['schedule(address,uint256,bytes,bytes32,bytes32,uint256)', 'timelock', 'high', ['target', 'value']],
  ['execute(address,uint256,bytes,bytes32,bytes32)', 'timelock', 'critical', ['target', 'value']],
  ['updateDelay(uint256)', 'timelock', 'critical', ['newDelay']],
  ['addOwnerWithThreshold(address,uint256)', 'multisig', 'critical', ['owner', 'threshold']],
  ['removeOwner(address,address,uint256)', 'multisig', 'critical', ['prevOwner', 'owner', 'threshold']],
  ['changeThreshold(uint256)', 'multisig', 'high', ['threshold']],
  ['setGuard(address)', 'multisig', 'critical', ['guard']],
  ['enableModule(address)', 'multisig', 'critical', ['module']],
];

const PRIVILEGED_SELECTORS = Object.freeze(Object.fromEntries(
  PRIVILEGED_SIGNATURES.map(([signature, category, severity, argNames]) => {
    const inside = signature.slice(signature.indexOf('(') + 1, -1);
    const argTypes = inside ? inside.split(',') : [];
    return [sel(signature), {
      selector: sel(signature),
      signature,
      name: signature.slice(0, signature.indexOf('(')),
      category,
      severity,
      argTypes,
      argNames,
    }];
  }),
));

const DEX_SWAP_SELECTORS = Object.freeze(Object.fromEntries([
  ['swapExactETHForTokens(uint256,address[],address,uint256)', 0],
  ['swapExactTokensForETH(uint256,uint256,address[],address,uint256)', 1],
  ['swapExactTokensForTokens(uint256,uint256,address[],address,uint256)', 1],
  ['swapTokensForExactTokens(uint256,uint256,address[],address,uint256)', null],
  ['swapETHForExactTokens(uint256,address[],address,uint256)', null],
  ['swapTokensForExactETH(uint256,uint256,address[],address,uint256)', null],
  ['swapExactTokensForTokensSupportingFeeOnTransferTokens(uint256,uint256,address[],address,uint256)', 1],
  ['swapExactTokensForETHSupportingFeeOnTransferTokens(uint256,uint256,address[],address,uint256)', 1],
  ['swapExactETHForTokensSupportingFeeOnTransferTokens(uint256,address[],address,uint256)', 0],
  ['swap(uint256,uint256,address)', 1],
  ['swapAForB(uint256,uint256)', 1],
  ['swapBForA(uint256,uint256)', 1],
  ['exactInputSingle((address,address,uint24,address,uint256,uint256,uint256,uint160))', 5],
  ['exactInput((bytes,address,uint256,uint256,uint256))', null],
].map(([signature, minOutWordIndex]) => [sel(signature), {
  selector: sel(signature),
  signature,
  name: signature.slice(0, signature.indexOf('(')),
  minOutWordIndex,
}])));

const LIQUIDITY_SELECTORS = Object.freeze(Object.fromEntries([
  'addLiquidity(address,address,uint256,uint256,uint256,uint256,address,uint256)',
  'addLiquidityETH(address,uint256,uint256,uint256,address,uint256)',
  'removeLiquidity(address,address,uint256,uint256,uint256,address,uint256)',
  'removeLiquidityETH(address,uint256,uint256,uint256,address,uint256)',
].map((signature) => [sel(signature), { selector: sel(signature), signature, name: signature.slice(0, signature.indexOf('(')) }])));

const FLASHLOAN_SELECTORS = Object.freeze(Object.fromEntries([
  'flashLoan(address,address[],uint256[],uint256[],address,bytes,uint16)',
  'flashLoanSimple(address,address,uint256,bytes,uint16)',
  'flashLoan(address,address,uint256,bytes)',
].map((signature) => [sel(signature), { selector: sel(signature), signature, name: signature.slice(0, signature.indexOf('(')) }])));

function decodeStaticWord(wordHex, abiType) {
  const v = BigInt('0x' + wordHex);
  if (abiType === 'address') return '0x' + (v & ((1n << 160n) - 1n)).toString(16).padStart(40, '0');
  if (abiType === 'bool') return v !== 0n;
  if (abiType === 'bytes32') return '0x' + wordHex.toLowerCase();
  if (/^uint\d*$/.test(abiType)) return v.toString();
  return '0x' + wordHex.toLowerCase();
}

function decodePrivilegedCall(data) {
  const hexData = String(data || '0x').toLowerCase();
  if (!hexData.startsWith('0x') || hexData.length < 10) return null;
  const selector = hexData.slice(0, 10);
  const meta = PRIVILEGED_SELECTORS[selector];
  if (!meta) return null;
  const payload = hexData.slice(10);
  const args = {};
  for (let i = 0; i < meta.argNames.length; i++) {
    const word = payload.slice(i * 64, (i + 1) * 64);
    if (word.length < 64) break;
    const argType = meta.argTypes[i];
    if (argType === 'bytes') continue;
    args[meta.argNames[i]] = decodeStaticWord(word, argType);
  }
  return {
    selector: meta.selector,
    signature: meta.signature,
    name: meta.name,
    category: meta.category,
    severity: meta.severity,
    args,
  };
}

function classifyTransactionSurface(tx = {}) {
  const input = String(tx.input ?? tx.data ?? '0x').toLowerCase();
  const to = tx.to ? String(tx.to).toLowerCase() : null;
  const from = tx.from ? String(tx.from).toLowerCase() : null;
  const valueWei = tx.value !== undefined && tx.value !== null ? toBigInt(tx.value, 'value').toString() : '0';
  const gasPriceWei = tx.maxFeePerGas !== undefined && tx.maxFeePerGas !== null
    ? toBigInt(tx.maxFeePerGas, 'maxFeePerGas').toString()
    : tx.gasPrice !== undefined && tx.gasPrice !== null
      ? toBigInt(tx.gasPrice, 'gasPrice').toString()
      : '0';

  if (!to) {
    return { kind: 'contract-creation', selector: null, signature: null, privileged: null, swap: null, to: null, from, valueWei, gasPriceWei };
  }
  if (input.length < 10) {
    return { kind: 'native-transfer', selector: null, signature: null, privileged: null, swap: null, to, from, valueWei, gasPriceWei };
  }

  const selector = input.slice(0, 10);
  const privileged = decodePrivilegedCall(input);
  if (privileged) {
    return { kind: 'privileged', selector, signature: privileged.signature, privileged, swap: null, to, from, valueWei, gasPriceWei };
  }

  const swapMeta = DEX_SWAP_SELECTORS[selector];
  if (swapMeta) {
    let decodedAmountOutMin = null;
    if (swapMeta.minOutWordIndex !== null) {
      const start = 10 + swapMeta.minOutWordIndex * 64;
      const word = input.slice(start, start + 64);
      if (word.length === 64) decodedAmountOutMin = BigInt('0x' + word).toString();
    }
    return {
      kind: 'swap',
      selector,
      signature: swapMeta.signature,
      privileged: null,
      swap: {
        name: swapMeta.name,
        amountOutMin: decodedAmountOutMin,
        zeroSlippage: decodedAmountOutMin === '0',
      },
      to,
      from,
      valueWei,
      gasPriceWei,
    };
  }

  const liqMeta = LIQUIDITY_SELECTORS[selector];
  if (liqMeta) {
    return { kind: 'liquidity', selector, signature: liqMeta.signature, privileged: null, swap: null, to, from, valueWei, gasPriceWei };
  }

  const flashMeta = FLASHLOAN_SELECTORS[selector];
  if (flashMeta) {
    return { kind: 'flashloan', selector, signature: flashMeta.signature, privileged: null, swap: null, to, from, valueWei, gasPriceWei };
  }

  return { kind: 'contract-call', selector, signature: null, privileged: null, swap: null, to, from, valueWei, gasPriceWei };
}

/**
 * Pure block/mempool structural pattern detector (sandwich brackets, calldata-copy frontruns, two-leg arbitrage).
 */
function detectBlockMevPatterns(rawTxs = []) {
  const classified = rawTxs.map((tx, idx) => ({
    index: idx,
    hash: String(tx.hash || `tx-${idx}`).toLowerCase(),
    rawInput: String(tx.input ?? tx.data ?? '0x').toLowerCase(),
    ...classifyTransactionSurface(tx),
  }));

  const findings = [];
  const swaps = classified.filter((t) => t.kind === 'swap' && t.to && t.from);

  // 1. Sandwich pattern: [front (actor, higher gas), victim (other, lower gas), back (actor)] on same target
  for (let i = 0; i < swaps.length; i++) {
    const front = swaps[i];
    for (let j = i + 1; j < swaps.length; j++) {
      const victim = swaps[j];
      if (victim.to !== front.to || victim.from === front.from) continue;
      if (BigInt(front.gasPriceWei) < BigInt(victim.gasPriceWei)) continue;
      for (let k = j + 1; k < swaps.length; k++) {
        const back = swaps[k];
        if (back.to !== front.to || back.from !== front.from) continue;
        findings.push({
          kind: 'sandwich-pattern',
          target: front.to,
          actor: front.from,
          victim: victim.from,
          txHashes: [front.hash, victim.hash, back.hash],
          indices: [front.index, victim.index, back.index],
        });
        break;
      }
    }
  }

  // 2. Generalized frontrun pattern: identical target + non-trivial calldata from distinct sender with higher gas
  for (let i = 0; i < classified.length; i++) {
    const front = classified[i];
    if (!front.to || !front.from || front.rawInput.length <= 10) continue;
    for (let j = i + 1; j < classified.length; j++) {
      const victim = classified[j];
      if (victim.to !== front.to || victim.from === front.from) continue;
      if (victim.rawInput !== front.rawInput) continue;
      if (BigInt(front.gasPriceWei) <= BigInt(victim.gasPriceWei)) continue;
      findings.push({
        kind: 'frontrun-calldata-copy',
        target: front.to,
        actor: front.from,
        victim: victim.from,
        selector: front.selector,
        txHashes: [front.hash, victim.hash],
        indices: [front.index, victim.index],
      });
    }
  }

  return findings;
}

// ---- Deterministic Broken-Twin Solidity Mutator (Non-Vacuity Discipline) ----

function replaceGuardPattern(source, patterns) {
  for (const { pattern, replace, description } of patterns) {
    if (!pattern.test(source)) continue;
    const globalPattern = new RegExp(pattern.source, pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`);
    const mutated = source.replace(globalPattern, (...args) => {
      // String.prototype.replace passes (match, p1, p2, ..., offset, wholeString)
      return typeof replace === 'function' ? replace(args) : replace;
    });
    if (mutated !== source) return { mutatedSource: mutated, description };
  }
  return null;
}

function extractContractSpan(source, contractName) {
  if (!contractName) return null;
  const escaped = contractName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const headerRe = new RegExp(`\\bcontract\\s+${escaped}\\b[^{]*\\{`, 'm');
  const match = headerRe.exec(source);
  if (!match) return null;
  const openBraceIdx = match.index + match[0].length - 1;
  let depth = 0;
  for (let i = openBraceIdx; i < source.length; i++) {
    const ch = source[i];
    if (ch === '{') depth += 1;
    else if (ch === '}') {
      depth -= 1;
      if (depth === 0) {
        return { start: match.index, end: i + 1, slice: source.slice(match.index, i + 1) };
      }
    }
  }
  return null;
}

/**
 * Deterministically generate a compilable broken twin of `soliditySource` for `category`
 * (scoped to `contractName` when present in multi-contract files) so the identical Anvil stress test
 * MUST refute the broken twin. If the stress test fails to refute the broken twin, the check is vacuous.
 */
function mutateSolidityForNonVacuity(soliditySource, category, { contractName = null } = {}) {
  if (typeof soliditySource !== 'string' || !soliditySource.trim()) return null;

  const catalogues = {
    'erc4626-inflation': [
      {
        pattern: /\b(uint256\s+(?:constant\s+|immutable\s+)?VIRTUAL_SHARES\s*=\s*)([^;]+)(;)/,
        replace: (m) => `${m[1]}0${m[3]} /* MUTANT(non-vacuity): stripped virtual share offset */`,
        description: 'Zeroed VIRTUAL_SHARES offset to expose ERC-4626 donation share-inflation rounding.',
      },
      {
        pattern: /\b(uint256\s+(?:constant\s+|immutable\s+)?VIRTUAL_OFFSET\s*=\s*)([^;]+)(;)/,
        replace: (m) => `${m[1]}0${m[3]} /* MUTANT(non-vacuity): stripped virtual offset */`,
        description: 'Zeroed VIRTUAL_OFFSET to expose ERC-4626 donation share-inflation rounding.',
      },
      {
        pattern: /(function\s+_decimalsOffset\s*\(\s*\)[^{]*\{\s*return\s+)([^;]+)(;\s*\})/,
        replace: (m) => `${m[1]}0${m[3]}`,
        description: 'Set _decimalsOffset() to 0 to expose ERC-4626 share-inflation vulnerability.',
      },
      {
        pattern: /(\+\s*10\s*\*\*\s*\d+|\+\s*1000\b|\+\s*1e\d+\b)/,
        replace: () => '+ 0 /* MUTANT(non-vacuity): removed virtual share offset */',
        description: 'Removed virtual share offset in share conversion denominator/numerator.',
      },
    ],
    'sandwich-slippage': [
      {
        pattern: /require\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*>=\s*(?:amountOutMin|minOut|minAmountOut|minReturn)[^;]*;/,
        replace: (m) => `/* MUTANT(non-vacuity): ${m[0]} */`,
        description: 'Commented out amountOutMin slippage require guard.',
      },
      {
        pattern: /if\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*<\s*(?:amountOutMin|minOut|minAmountOut|minReturn)\s*\)\s*revert[^;]*;/,
        replace: (m) => `/* MUTANT(non-vacuity): ${m[0]} */`,
        description: 'Removed custom-error slippage revert check.',
      },
    ],
    'oracle-manipulation': [
      {
        pattern: /require\s*\(\s*block\.timestamp\s*-\s*[A-Za-z0-9_.()]+\s*<=\s*[^;]+;/,
        replace: (m) => `/* MUTANT(non-vacuity): ${m[0]} */`,
        description: 'Removed oracle staleness heartbeat require guard.',
      },
      {
        pattern: /if\s*\(\s*block\.timestamp\s*-\s*[A-Za-z0-9_.()]+\s*>\s*[^)]+\)\s*revert[^;]*;/,
        replace: (m) => `/* MUTANT(non-vacuity): ${m[0]} */`,
        description: 'Removed oracle staleness custom-error revert guard.',
      },
      {
        pattern: /require\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*<=\s*(?:maxDeviationBps|MAX_DEVIATION_BPS)[^;]*;/,
        replace: (m) => `/* MUTANT(non-vacuity): ${m[0]} */`,
        description: 'Removed oracle price deviation circuit-breaker guard.',
      },
    ],
    'jit-sequencing': [
      {
        pattern: /require\s*\(\s*block\.number\s*>\s*[A-Za-z0-9_[\].]+\s*(?:,\s*"[^"]*")?\s*\)\s*;/,
        replace: (m) => `/* MUTANT(non-vacuity): ${m[0]} */`,
        description: 'Removed same-block JIT liquidity cooldown guard.',
      },
      {
        pattern: /if\s*\(\s*block\.number\s*<=\s*[A-Za-z0-9_[\].]+\s*\)\s*revert[^;]*;/,
        replace: (m) => `/* MUTANT(non-vacuity): ${m[0]} */`,
        description: 'Removed same-block JIT cooldown revert.',
      },
    ],
    'flashloan-invariant': [
      {
        pattern: /require\s*\(\s*[A-Za-z0-9_.()]+\s*>=\s*(?:accountedBacking|totalAccounted|backingBefore|minBacking)[^;]*;/,
        replace: (m) => `/* MUTANT(non-vacuity): ${m[0]} */`,
        description: 'Removed accounted-backing solvency guard against flash-loan balance inflation.',
      },
      {
        pattern: /\baccountedAssets\b/,
        replace: () => 'asset.balanceOf(address(this))',
        description: 'Replaced accountedAssets with spot balanceOf(address(this)) vulnerable to flash-loan inflation.',
      },
    ],
  };

  const selected = catalogues[category] || [];
  const span = extractContractSpan(soliditySource, contractName);
  if (span) {
    const inner = replaceGuardPattern(span.slice, selected);
    if (!inner) return null;
    return {
      mutatedSource: soliditySource.slice(0, span.start) + inner.mutatedSource + soliditySource.slice(span.end),
      description: `${contractName}: ${inner.description}`,
    };
  }
  return replaceGuardPattern(soliditySource, selected);
}

module.exports = {
  WAD,
  HALF_WAD,
  RAY,
  HALF_RAY,
  BPS,
  HALF_BPS,
  MAX_UINT256,
  CLOSE_FACTOR_HF_THRESHOLD,
  DEFAULT_LIQUIDATION_CLOSE_FACTOR_BPS,
  MAX_LIQUIDATION_CLOSE_FACTOR_BPS,
  NEAR_CLIFF_UPPER_HF_WAD,
  UPSTREAM_ALLOWED_METHODS,
  DEBUG_READ_METHODS,
  PRIVILEGED_SELECTORS,
  DEX_SWAP_SELECTORS,
  LIQUIDITY_SELECTORS,
  FLASHLOAN_SELECTORS,
  toBigInt,
  isqrt,
  mulDivFloor,
  mulDivCeil,
  percentMul,
  percentMulFloor,
  percentDiv,
  wadDiv,
  rayMul,
  extractSensitiveTokens,
  scrubRpcText,
  scrubRpcObject,
  assertRedactedWitness,
  LoopbackReadOnlyProxy,
  startReadOnlyRpcProxy,
  constantProductOut,
  simulateConstantProductSandwich,
  analyzeSandwichExposure,
  convertToSharesMath,
  convertToAssetsMath,
  analyzeVaultInflationMath,
  computePositionHealth,
  simulateLiquidationStep,
  analyzeLiquidationInstability,
  decodePrivilegedCall,
  classifyTransactionSurface,
  detectBlockMevPatterns,
  mutateSolidityForNonVacuity,
};
