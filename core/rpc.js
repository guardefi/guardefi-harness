const HASH = /^0x[0-9a-f]{64}$/i;
const RESPONSE_LIMIT = 8 * 1024 * 1024;

function quantity(value) {
  if (typeof value !== 'string' || !/^0x(?:0|[1-9a-f][0-9a-f]{0,63})$/i.test(value)) {
    throw new Error('RPC returned an invalid block or chain quantity.');
  }
  return BigInt(value);
}

const hex = (value) => '0x' + value.toString(16);

function rpcEndpoint(endpoint) {
  let url;
  try {
    url = new URL(endpoint);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || url.hash) throw new Error();
  } catch {
    throw new Error('Enter an HTTP or HTTPS RPC URL without embedded credentials.');
  }

  return url;
}

function rpcReader(endpoint) {
  const url = rpcEndpoint(endpoint);
  let id = 0;
  return async function read(method, params = []) {
    const requestId = ++id;
    let result;
    try {
      const response = await fetch(url, {
        method: 'POST',
        redirect: 'error',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: requestId, method, params }),
        signal: AbortSignal.timeout(12_000),
      });
      if (!response.ok || Number(response.headers.get('content-length')) > RESPONSE_LIMIT) {
        await response.body?.cancel();
        throw new Error();
      }
      const chunks = [];
      let size = 0;
      for await (const chunk of response.body) {
        size += chunk.byteLength;
        if (size > RESPONSE_LIMIT) throw new Error();
        chunks.push(chunk);
      }
      result = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    } catch {
      throw new Error('Could not read from the RPC endpoint. Check the URL and try again.');
    }
    if (result?.id !== requestId || result.jsonrpc !== '2.0') throw new Error('RPC returned an invalid response.');
    if (result.error) {
      const error = new Error(method === 'eth_getLogs'
        ? 'RPC could not return proxy logs for this range. Try a smaller range or a provider with historical logs.'
        : 'RPC could not read the requested block or chain.');
      error.rpcCode = result.error.code;
      throw error;
    }
    if (!Object.hasOwn(result, 'result')) throw new Error('RPC response is missing a result.');
    return result.result;
  };
}

function blockRef(block, expected) {
  if (!block || typeof block.hash !== 'string' || !HASH.test(block.hash)) throw new Error('RPC could not find the requested block.');
  const number = quantity(block.number);
  if (expected !== undefined && number !== expected) throw new Error('RPC returned a different block than requested.');
  return { number, hash: block.hash.toLowerCase() };
}

module.exports = { HASH, quantity, hex, rpcEndpoint, rpcReader, blockRef };
