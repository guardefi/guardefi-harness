'use strict';
/**
 * Secret scrubbing for UI display, logs, CLI output, and exported packets.
 * Masks RPC provider API keys (Alchemy, Infura, QuickNode, Ankr, Tenderly, etc.),
 * URL basic-auth credentials, bearer tokens, private keys, and API key assignments.
 */

const RPC_SECRET_HOST = /(alchemy\.com|infura\.io|quiknode\.pro|quicknode\.com|ankr\.com|blastapi\.io|tenderly\.co|chainstack\.com|helius-rpc\.com|drpc\.org|moralis\.io|nodereal\.io|getblock\.io|llamarpc\.com|pokt\.network)/i;

const QUERY_SECRET_KEYS = new Set([
  'api_key', 'apikey', 'api-key', 'key', 'token', 'access_token', 'auth', 'secret', 'project_id', 'dkey',
]);

function maskSegment(seg) {
  if (!seg || seg.length <= 6) return '***';
  return `${seg.slice(0, 3)}***${seg.slice(-2)}`;
}

/**
 * Scrub secrets from a single URL string while keeping protocol, host, and safe route hints.
 */
function scrubUrl(input) {
  if (typeof input !== 'string' || !input.trim()) return input;
  const trimmed = input.trim();
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return scrubSecrets(trimmed);
  }

  if (parsed.username || parsed.password) {
    parsed.username = parsed.username ? '***' : '';
    parsed.password = parsed.password ? '***' : '';
  }

  // Mask sensitive query parameters
  for (const [k, v] of [...parsed.searchParams.entries()]) {
    if (QUERY_SECRET_KEYS.has(k.toLowerCase()) || v.length >= 20) {
      parsed.searchParams.set(k, '***');
    }
  }

  // Mask RPC provider path keys (e.g. /v2/<alchemy-key>, /v3/<infura-key>, /<quicknode-token>/)
  const segments = parsed.pathname.split('/');
  const isKnownRpc = RPC_SECRET_HOST.test(parsed.hostname);
  const maskedSegments = segments.map((seg, idx) => {
    if (!seg) return seg;
    const prev = (segments[idx - 1] || '').toLowerCase();
    // Preserve short version or route markers like v1, v2, v3, rpc, eth, mainnet, polygon
    if (/^(v\d+|rpc|ws|wss|http|eth|mainnet|sepolia|arbitrum|optimism|base|polygon|bsc|gnosis|avalanche|blast|linea|scroll|zksync|api|jsonrpc)$/i.test(seg)) {
      return seg;
    }
    if (isKnownRpc && seg.length >= 12) return maskSegment(seg);
    if (['v1', 'v2', 'v3', 'apikey', 'key', 'token', 'rpc'].includes(prev) && seg.length >= 16) {
      return maskSegment(seg);
    }
    // High-entropy hex/base64-like path token (>= 24 chars, alphanumeric/dash/underscore)
    if (seg.length >= 24 && /^[A-Za-z0-9_-]+$/.test(seg) && /[a-zA-Z]/.test(seg) && /\d/.test(seg)) {
      return maskSegment(seg);
    }
    return seg;
  });
  parsed.pathname = maskedSegments.join('/');
  return parsed.toString();
}

/**
 * Scrub secrets from arbitrary free-form text (logs, error messages, markdown, foundry.toml snippets).
 */
function scrubSecrets(text) {
  if (typeof text !== 'string' || !text) return text;
  let out = text;

  // 1. Scrub all http(s)/ws(s) URLs inline
  out = out.replace(/\b(?:https?|wss?):\/\/[^\s"'<>)\]]+/gi, (url) => {
    const trailing = url.match(/[.,;:]+$/)?.[0] || '';
    const clean = trailing ? url.slice(0, -trailing.length) : url;
    return scrubUrl(clean) + trailing;
  });

  // 2. Bearer / Basic Authorization headers
  out = out.replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}/gi, '$1 [REDACTED]');

  // 3. Common API key prefixes (OpenAI, Anthropic, GitHub, Stripe, Cerebras, etc.)
  out = out.replace(/\b(sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|csk-[A-Za-z0-9]{16,}|rk_(?:live|test)_[A-Za-z0-9]{16,})\b/g, '[REDACTED_KEY]');

  // 4. Env-style secret assignments (ETHERSCAN_API_KEY=..., ALCHEMY_KEY=..., PRIVATE_KEY=..., MNEMONIC=...)
  out = out.replace(
    /\b([A-Z0-9_]*(?:API_KEY|APIKEY|SECRET|TOKEN|PRIVATE_KEY|SIGNER_KEY|MNEMONIC|PASSWORD)[A-Z0-9_]*)\s*([=:])\s*(["']?)([^\s"'\n\r;,]{6,})\3/gi,
    '$1$2$3[REDACTED]$3',
  );

  // 5. Explicit --private-key CLI flags
  out = out.replace(/(--private-key(?:=|\s+))(?:0x)?[0-9a-fA-F]{64}\b/g, '$1[REDACTED_PRIVATE_KEY]');

  return out;
}

/**
 * Recursively scrub all string values inside a JSON-serializable object without mutating the input.
 */
function scrubObject(value, seen = new WeakSet()) {
  if (typeof value === 'string') return scrubSecrets(value);
  if (!value || typeof value !== 'object') return value;
  if (seen.has(value)) return '[Circular]';
  seen.add(value);
  if (Array.isArray(value)) return value.map((item) => scrubObject(item, seen));
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    if (/(?:^|_)(?:privateKey|secret|apiKey|password|mnemonic|authToken)$/i.test(k) && typeof v === 'string' && v.length > 0) {
      out[k] = '[REDACTED]';
    } else {
      out[k] = scrubObject(v, seen);
    }
  }
  return out;
}

module.exports = { scrubSecrets, scrubUrl, scrubObject };
