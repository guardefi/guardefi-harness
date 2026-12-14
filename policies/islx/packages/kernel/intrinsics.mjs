// Standard Built-in Intrinsics for Executable ISLX (exact semantics across Kernel, Rust, TS, Python)

export const I64_MIN = -9223372036854775808n;
export const I64_MAX = 9223372036854775807n;
export const WASM_MEMORY_BYTES = 65536;

export function createWasmMemoryIntrinsics(mem) {
  const size = mem.length;
  return {
    wasm_load8_u(addr) {
      const a = asIndex(addr, 'wasm_load8_u');
      if (a < 0 || a + 1 > size) {
        const err = new RangeError(`WASM_OOB_MEMORY: wasm_load8_u address ${a} out of bounds [0, ${size})`);
        err.code = 'WASM_OOB_MEMORY';
        throw err;
      }
      return mem[a];
    },
    wasm_store8(addr, val) {
      const a = asIndex(addr, 'wasm_store8');
      if (a < 0 || a + 1 > size) {
        const err = new RangeError(`WASM_OOB_MEMORY: wasm_store8 address ${a} out of bounds [0, ${size})`);
        err.code = 'WASM_OOB_MEMORY';
        throw err;
      }
      mem[a] = asByteVal(val);
      return 0;
    },
    wasm_load64(addr) {
      const a = asIndex(addr, 'wasm_load64');
      if (a < 0 || a + 8 > size) {
        const err = new RangeError(`WASM_OOB_MEMORY: wasm_load64 address ${a} out of bounds [0, ${size - 7})`);
        err.code = 'WASM_OOB_MEMORY';
        throw err;
      }
      let acc = 0n;
      for (let i = 7; i >= 0; i -= 1) {
        acc = (acc << 8n) | BigInt(mem[a + i]);
      }
      return BigInt.asIntN(64, acc);
    },
    wasm_store64(addr, val) {
      const a = asIndex(addr, 'wasm_store64');
      if (a < 0 || a + 8 > size) {
        const err = new RangeError(`WASM_OOB_MEMORY: wasm_store64 address ${a} out of bounds [0, ${size - 7})`);
        err.code = 'WASM_OOB_MEMORY';
        throw err;
      }
      let u = BigInt.asUintN(64, toI64(val));
      for (let i = 0; i < 8; i += 1) {
        mem[a + i] = Number(u & 0xffn);
        u >>= 8n;
      }
      return 0;
    },
  };
}

// IEEE 802.3 CRC-32 lookup table (polynomial 0xEDB88320)
const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i += 1) {
  let c = i;
  for (let k = 0; k < 8; k += 1) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC32_TABLE[i] = c >>> 0;
}

// Strict RFC 4648 Base64 alphabet & decode table
const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_DECODE = new Int8Array(128).fill(-1);
for (let i = 0; i < B64_CHARS.length; i += 1) {
  B64_DECODE[B64_CHARS.charCodeAt(i)] = i;
}

/**
 * Growable byte buffer backing ISLX `bytes` values.
 * Amortized O(1) push, O(1) indexed get/set, zero external dependencies.
 */
export class IslxBytes {
  constructor(initialLength = 0, existingUint8 = null) {
    if (existingUint8) {
      this._buf = existingUint8;
      this._len = existingUint8.length;
    } else {
      const len = Math.max(0, initialLength);
      this._buf = new Uint8Array(len > 0 ? len : 16);
      this._len = len;
    }
  }

  get length() {
    return this._len;
  }

  ensureCapacity(needed) {
    if (needed <= this._buf.length) return;
    let nextCap = this._buf.length > 0 ? this._buf.length : 16;
    while (nextCap < needed) nextCap *= 2;
    const next = new Uint8Array(nextCap);
    next.set(this._buf.subarray(0, this._len), 0);
    this._buf = next;
  }

  push(val) {
    this.ensureCapacity(this._len + 1);
    this._buf[this._len] = val & 0xff;
    this._len += 1;
  }

  get(idx) {
    if (idx < 0 || idx >= this._len) {
      throw new RangeError(`BYTES_OOB: index ${idx} out of bounds [0, ${this._len})`);
    }
    return this._buf[idx];
  }

  set(idx, val) {
    if (idx < 0 || idx >= this._len) {
      throw new RangeError(`BYTES_OOB: index ${idx} out of bounds [0, ${this._len})`);
    }
    this._buf[idx] = val & 0xff;
  }

  toUint8Array() {
    return this._buf.subarray(0, this._len);
  }

  clone() {
    const copy = new Uint8Array(this._len);
    copy.set(this._buf.subarray(0, this._len), 0);
    return new IslxBytes(0, copy);
  }
}

export function isIslxBytes(v) {
  return v instanceof IslxBytes;
}

function asBytes(b, fnName) {
  if (b instanceof IslxBytes) return b;
  if (b instanceof Uint8Array) return new IslxBytes(0, b);
  throw new TypeError(`${fnName}: expected bytes buffer`);
}

function asIndex(v, fnName) {
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new RangeError(`${fnName}: non-finite index`);
    return Math.trunc(v);
  }
  if (typeof v === 'bigint') {
    const n = Number(v);
    if (!Number.isSafeInteger(n)) throw new RangeError(`${fnName}: index out of safe integer range`);
    return n;
  }
  throw new TypeError(`${fnName}: expected integer index`);
}

function asByteVal(v) {
  if (typeof v === 'bigint') return Number(v & 0xffn);
  return Math.trunc(Number(v)) & 0xff;
}

export function toI64(x) {
  if (typeof x === 'bigint') {
    return BigInt.asIntN(64, x);
  }
  if (typeof x === 'number') {
    if (!Number.isFinite(x)) throw new RangeError('i64: non-finite number');
    return BigInt.asIntN(64, BigInt(Math.trunc(x)));
  }
  if (typeof x === 'string') {
    const trimmed = x.trim();
    if (!/^[+-]?(?:0[xX][0-9a-fA-F]+|\d+)$/.test(trimmed)) {
      throw new RangeError(`i64: invalid integer string '${x}'`);
    }
    return BigInt.asIntN(64, BigInt(trimmed));
  }
  if (typeof x === 'boolean') {
    return x ? 1n : 0n;
  }
  throw new TypeError(`i64: cannot convert value of type ${typeof x}`);
}

function inI64Range(big) {
  return big >= I64_MIN && big <= I64_MAX;
}

function strictDecodeBase64(str) {
  if (typeof str !== 'string') {
    return { ok: false, data: new IslxBytes(0) };
  }
  const n = str.length;
  if (n === 0) {
    return { ok: true, data: new IslxBytes(0) };
  }
  if ((n & 3) !== 0) {
    return { ok: false, data: new IslxBytes(0) };
  }

  let pad = 0;
  if (str.charCodeAt(n - 1) === 61) { // '='
    pad += 1;
    if (str.charCodeAt(n - 2) === 61) {
      pad += 1;
    }
  }

  const outLen = (n >> 2) * 3 - pad;
  const out = new Uint8Array(outLen);
  let outPos = 0;
  const fullGroupsEnd = pad > 0 ? n - 4 : n;

  for (let i = 0; i < fullGroupsEnd; i += 4) {
    const c0 = str.charCodeAt(i);
    const c1 = str.charCodeAt(i + 1);
    const c2 = str.charCodeAt(i + 2);
    const c3 = str.charCodeAt(i + 3);
    if (c0 >= 128 || c1 >= 128 || c2 >= 128 || c3 >= 128) {
      return { ok: false, data: new IslxBytes(0) };
    }
    const v0 = B64_DECODE[c0];
    const v1 = B64_DECODE[c1];
    const v2 = B64_DECODE[c2];
    const v3 = B64_DECODE[c3];
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      return { ok: false, data: new IslxBytes(0) };
    }
    const triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    out[outPos] = (triple >>> 16) & 0xff;
    out[outPos + 1] = (triple >>> 8) & 0xff;
    out[outPos + 2] = triple & 0xff;
    outPos += 3;
  }

  if (pad > 0) {
    const i = fullGroupsEnd;
    const c0 = str.charCodeAt(i);
    const c1 = str.charCodeAt(i + 1);
    if (c0 >= 128 || c1 >= 128) {
      return { ok: false, data: new IslxBytes(0) };
    }
    const v0 = B64_DECODE[c0];
    const v1 = B64_DECODE[c1];
    if (v0 < 0 || v1 < 0) {
      return { ok: false, data: new IslxBytes(0) };
    }

    if (pad === 2) {
      // Low 4 bits of v1 must be zero in canonical RFC 4648 base64
      if ((v1 & 0x0f) !== 0) {
        return { ok: false, data: new IslxBytes(0) };
      }
      out[outPos] = ((v0 << 2) | (v1 >>> 4)) & 0xff;
    } else {
      // pad === 1
      const c2 = str.charCodeAt(i + 2);
      if (c2 >= 128) {
        return { ok: false, data: new IslxBytes(0) };
      }
      const v2 = B64_DECODE[c2];
      if (v2 < 0) {
        return { ok: false, data: new IslxBytes(0) };
      }
      // Low 2 bits of v2 must be zero in canonical RFC 4648 base64
      if ((v2 & 0x03) !== 0) {
        return { ok: false, data: new IslxBytes(0) };
      }
      out[outPos] = ((v0 << 2) | (v1 >>> 4)) & 0xff;
      out[outPos + 1] = (((v1 & 0x0f) << 4) | (v2 >>> 2)) & 0xff;
    }
  }

  return { ok: true, data: new IslxBytes(0, out) };
}

function encodeBase64(bytes) {
  const arr = bytes.toUint8Array();
  const n = arr.length;
  if (n === 0) return '';
  let out = '';
  let i = 0;
  for (; i + 2 < n; i += 3) {
    const triple = (arr[i] << 16) | (arr[i + 1] << 8) | arr[i + 2];
    out +=
      B64_CHARS[(triple >>> 18) & 0x3f] +
      B64_CHARS[(triple >>> 12) & 0x3f] +
      B64_CHARS[(triple >>> 6) & 0x3f] +
      B64_CHARS[triple & 0x3f];
  }
  const rem = n - i;
  if (rem === 1) {
    const b0 = arr[i];
    out += B64_CHARS[(b0 >>> 2) & 0x3f] + B64_CHARS[(b0 << 4) & 0x3f] + '==';
  } else if (rem === 2) {
    const b0 = arr[i];
    const b1 = arr[i + 1];
    out +=
      B64_CHARS[(b0 >>> 2) & 0x3f] +
      B64_CHARS[((b0 << 4) | (b1 >>> 4)) & 0x3f] +
      B64_CHARS[(b1 << 2) & 0x3f] +
      '=';
  }
  return out;
}

function deepCloneValue(v) {
  if (v === null || typeof v !== 'object') return v;
  if (v instanceof IslxBytes) return v.clone();
  if (Array.isArray(v)) return v.map(deepCloneValue);
  const out = {};
  for (const k of Object.keys(v)) {
    out[k] = deepCloneValue(v[k]);
  }
  return out;
}

export const INTRINSIC_ARITY = Object.freeze({
  // 64-bit signed two's-complement ops (26)
  i64: 1,
  i64_str: 1,
  i64_to_num: 1,
  i64_checked_add: 2,
  i64_checked_sub: 2,
  i64_checked_mul: 2,
  i64_checked_div: 2,
  i64_checked_mod: 2,
  i64_checked_neg: 1,
  i64_wrap_add: 2,
  i64_wrap_sub: 2,
  i64_wrap_mul: 2,
  i64_wrap_div: 2,
  i64_wrap_mod: 2,
  i64_wrap_neg: 1,
  i64_and: 2,
  i64_or: 2,
  i64_xor: 2,
  i64_shl: 2,
  i64_shr: 2,
  i64_ushr: 2,
  i64_eq: 2,
  i64_lt: 2,
  i64_lte: 2,
  i64_gt: 2,
  i64_gte: 2,

  // Byte buffer & endian ops (18)
  bytes_new: 1,
  bytes_empty: 0,
  bytes_from_b64: 1,
  bytes_to_b64: 1,
  bytes_len: 1,
  bytes_get: 2,
  bytes_set: 3,
  bytes_push: 2,
  bytes_slice: 3,
  bytes_concat: 2,
  bytes_ascii: 3,
  bytes_u16_be: 2,
  bytes_u32_be: 2,
  bytes_write_u32_be: 3,
  bytes_i64_be: 2,
  bytes_i64_le: 2,
  bytes_write_i64_le: 3,
  crc32_ieee: 1,

  // Value/Collection helpers (12)
  len: 1,
  push: 2,
  pop: 1,
  has_key: 2,
  keys: 1,
  delete_key: 2,
  clone: 1,
  is_int: 1,
  is_str: 1,
  is_obj: 1,
  to_int: 1,
  str_len: 1,

  // Wasm linear memory ops (4)
  wasm_load8_u: 1,
  wasm_store8: 2,
  wasm_load64: 1,
  wasm_store64: 2,
});

const DEFAULT_WASM_MEMORY_INTRINSICS = createWasmMemoryIntrinsics(new Uint8Array(WASM_MEMORY_BYTES));

export const INTRINSICS = Object.freeze({
  // --- 64-bit signed two's-complement ---
  i64(x) {
    return toI64(x);
  },
  i64_str(x) {
    return toI64(x).toString(10);
  },
  i64_to_num(x) {
    return Number(toI64(x));
  },
  i64_checked_add(a, b) {
    const r = toI64(a) + toI64(b);
    return inI64Range(r) ? { ok: true, value: r } : { ok: false, value: 0n };
  },
  i64_checked_sub(a, b) {
    const r = toI64(a) - toI64(b);
    return inI64Range(r) ? { ok: true, value: r } : { ok: false, value: 0n };
  },
  i64_checked_mul(a, b) {
    const r = toI64(a) * toI64(b);
    return inI64Range(r) ? { ok: true, value: r } : { ok: false, value: 0n };
  },
  i64_checked_div(a, b) {
    const A = toI64(a);
    const B = toI64(b);
    if (B === 0n || (A === I64_MIN && B === -1n)) {
      return { ok: false, value: 0n };
    }
    return { ok: true, value: A / B };
  },
  i64_checked_mod(a, b) {
    const A = toI64(a);
    const B = toI64(b);
    if (B === 0n || (A === I64_MIN && B === -1n)) {
      return { ok: false, value: 0n };
    }
    return { ok: true, value: A % B };
  },
  i64_checked_neg(a) {
    const A = toI64(a);
    if (A === I64_MIN) {
      return { ok: false, value: 0n };
    }
    return { ok: true, value: -A };
  },
  i64_wrap_add(a, b) {
    return BigInt.asIntN(64, toI64(a) + toI64(b));
  },
  i64_wrap_sub(a, b) {
    return BigInt.asIntN(64, toI64(a) - toI64(b));
  },
  i64_wrap_mul(a, b) {
    return BigInt.asIntN(64, toI64(a) * toI64(b));
  },
  i64_wrap_div(a, b) {
    const A = toI64(a);
    const B = toI64(b);
    if (B === 0n) {
      throw new RangeError('i64_wrap_div: division by zero');
    }
    if (A === I64_MIN && B === -1n) {
      return I64_MIN;
    }
    return A / B;
  },
  i64_wrap_mod(a, b) {
    const A = toI64(a);
    const B = toI64(b);
    if (B === 0n) {
      throw new RangeError('i64_wrap_mod: division by zero');
    }
    if (A === I64_MIN && B === -1n) {
      return 0n;
    }
    return A % B;
  },
  i64_wrap_neg(a) {
    return BigInt.asIntN(64, -toI64(a));
  },
  i64_and(a, b) {
    return BigInt.asIntN(64, toI64(a) & toI64(b));
  },
  i64_or(a, b) {
    return BigInt.asIntN(64, toI64(a) | toI64(b));
  },
  i64_xor(a, b) {
    return BigInt.asIntN(64, toI64(a) ^ toI64(b));
  },
  i64_shl(a, s) {
    const sh = toI64(s) & 63n;
    return BigInt.asIntN(64, toI64(a) << sh);
  },
  i64_shr(a, s) {
    const sh = toI64(s) & 63n;
    return BigInt.asIntN(64, toI64(a) >> sh);
  },
  i64_ushr(a, s) {
    const sh = toI64(s) & 63n;
    return BigInt.asIntN(64, BigInt.asUintN(64, toI64(a)) >> sh);
  },
  i64_eq(a, b) {
    return toI64(a) === toI64(b);
  },
  i64_lt(a, b) {
    return toI64(a) < toI64(b);
  },
  i64_lte(a, b) {
    return toI64(a) <= toI64(b);
  },
  i64_gt(a, b) {
    return toI64(a) > toI64(b);
  },
  i64_gte(a, b) {
    return toI64(a) >= toI64(b);
  },

  // --- Byte buffer & endian ops ---
  bytes_new(length) {
    const n = asIndex(length, 'bytes_new');
    if (n < 0 || n > 67_108_864) {
      throw new RangeError(`bytes_new: invalid length ${n}`);
    }
    return new IslxBytes(n);
  },
  bytes_empty() {
    return new IslxBytes(0);
  },
  bytes_from_b64(str) {
    return strictDecodeBase64(str);
  },
  bytes_to_b64(b) {
    return encodeBase64(asBytes(b, 'bytes_to_b64'));
  },
  bytes_len(b) {
    return asBytes(b, 'bytes_len').length;
  },
  bytes_get(b, idx) {
    return asBytes(b, 'bytes_get').get(asIndex(idx, 'bytes_get'));
  },
  bytes_set(b, idx, val) {
    asBytes(b, 'bytes_set').set(asIndex(idx, 'bytes_set'), asByteVal(val));
    return null;
  },
  bytes_push(b, val) {
    asBytes(b, 'bytes_push').push(asByteVal(val));
    return null;
  },
  bytes_slice(b, start, end) {
    const buf = asBytes(b, 'bytes_slice');
    const len = buf.length;
    const s = Math.max(0, Math.min(len, asIndex(start, 'bytes_slice')));
    const e = Math.max(s, Math.min(len, asIndex(end, 'bytes_slice')));
    const out = new Uint8Array(e - s);
    out.set(buf._buf.subarray(s, e), 0);
    return new IslxBytes(0, out);
  },
  bytes_concat(a, b) {
    const ba = asBytes(a, 'bytes_concat');
    const bb = asBytes(b, 'bytes_concat');
    const out = new Uint8Array(ba.length + bb.length);
    out.set(ba.toUint8Array(), 0);
    out.set(bb.toUint8Array(), ba.length);
    return new IslxBytes(0, out);
  },
  bytes_ascii(b, start, end) {
    const buf = asBytes(b, 'bytes_ascii');
    const len = buf.length;
    const s = Math.max(0, Math.min(len, asIndex(start, 'bytes_ascii')));
    const e = Math.max(s, Math.min(len, asIndex(end, 'bytes_ascii')));
    let str = '';
    for (let i = s; i < e; i += 1) {
      str += String.fromCharCode(buf._buf[i]);
    }
    return str;
  },
  bytes_u16_be(b, off) {
    const buf = asBytes(b, 'bytes_u16_be');
    const o = asIndex(off, 'bytes_u16_be');
    if (o < 0 || o + 2 > buf.length) {
      throw new RangeError(`bytes_u16_be: offset ${o} out of bounds (len=${buf.length})`);
    }
    return (buf._buf[o] << 8) | buf._buf[o + 1];
  },
  bytes_u32_be(b, off) {
    const buf = asBytes(b, 'bytes_u32_be');
    const o = asIndex(off, 'bytes_u32_be');
    if (o < 0 || o + 4 > buf.length) {
      throw new RangeError(`bytes_u32_be: offset ${o} out of bounds (len=${buf.length})`);
    }
    return (
      ((buf._buf[o] << 24) |
        (buf._buf[o + 1] << 16) |
        (buf._buf[o + 2] << 8) |
        buf._buf[o + 3]) >>>
      0
    );
  },
  bytes_write_u32_be(b, off, val) {
    const buf = asBytes(b, 'bytes_write_u32_be');
    const o = asIndex(off, 'bytes_write_u32_be');
    if (o < 0 || o + 4 > buf.length) {
      throw new RangeError(`bytes_write_u32_be: offset ${o} out of bounds (len=${buf.length})`);
    }
    const u = (typeof val === 'bigint' ? Number(BigInt.asUintN(32, val)) : (Math.trunc(Number(val)) >>> 0));
    buf._buf[o] = (u >>> 24) & 0xff;
    buf._buf[o + 1] = (u >>> 16) & 0xff;
    buf._buf[o + 2] = (u >>> 8) & 0xff;
    buf._buf[o + 3] = u & 0xff;
    return null;
  },
  bytes_i64_be(b, off) {
    const buf = asBytes(b, 'bytes_i64_be');
    const o = asIndex(off, 'bytes_i64_be');
    if (o < 0 || o + 8 > buf.length) {
      throw new RangeError(`bytes_i64_be: offset ${o} out of bounds (len=${buf.length})`);
    }
    let acc = 0n;
    for (let i = 0; i < 8; i += 1) {
      acc = (acc << 8n) | BigInt(buf._buf[o + i]);
    }
    return BigInt.asIntN(64, acc);
  },
  bytes_i64_le(b, off) {
    const buf = asBytes(b, 'bytes_i64_le');
    const o = asIndex(off, 'bytes_i64_le');
    if (o < 0 || o + 8 > buf.length) {
      throw new RangeError(`bytes_i64_le: offset ${o} out of bounds (len=${buf.length})`);
    }
    let acc = 0n;
    for (let i = 7; i >= 0; i -= 1) {
      acc = (acc << 8n) | BigInt(buf._buf[o + i]);
    }
    return BigInt.asIntN(64, acc);
  },
  bytes_write_i64_le(b, off, valI64) {
    const buf = asBytes(b, 'bytes_write_i64_le');
    const o = asIndex(off, 'bytes_write_i64_le');
    if (o < 0 || o + 8 > buf.length) {
      throw new RangeError(`bytes_write_i64_le: offset ${o} out of bounds (len=${buf.length})`);
    }
    let u = BigInt.asUintN(64, toI64(valI64));
    for (let i = 0; i < 8; i += 1) {
      buf._buf[o + i] = Number(u & 0xffn);
      u >>= 8n;
    }
    return null;
  },
  crc32_ieee(b) {
    const buf = asBytes(b, 'crc32_ieee');
    const arr = buf._buf;
    const len = buf._len;
    let crc = 0xffffffff;
    for (let i = 0; i < len; i += 1) {
      crc = CRC32_TABLE[(crc ^ arr[i]) & 0xff] ^ (crc >>> 8);
    }
    return (crc ^ 0xffffffff) >>> 0;
  },

  // --- Value/Collection helpers ---
  len(v) {
    if (Array.isArray(v)) return v.length;
    if (typeof v === 'string') return v.length;
    if (v instanceof IslxBytes) return v.length;
    if (v && typeof v === 'object') return Object.keys(v).length;
    throw new TypeError(`len: unsupported value of type ${typeof v}`);
  },
  push(arr, v) {
    if (!Array.isArray(arr)) throw new TypeError('push: expected array');
    arr.push(v);
    return arr.length;
  },
  pop(arr) {
    if (!Array.isArray(arr)) throw new TypeError('pop: expected array');
    return arr.length > 0 ? arr.pop() : null;
  },
  has_key(obj, k) {
    if (obj === null || typeof obj !== 'object' || Array.isArray(obj) || obj instanceof IslxBytes) {
      return false;
    }
    return Object.prototype.hasOwnProperty.call(obj, String(k));
  },
  keys(obj) {
    if (obj === null || typeof obj !== 'object' || Array.isArray(obj) || obj instanceof IslxBytes) {
      return [];
    }
    return Object.keys(obj).sort();
  },
  delete_key(obj, k) {
    if (obj !== null && typeof obj === 'object' && !Array.isArray(obj) && !(obj instanceof IslxBytes)) {
      delete obj[String(k)];
    }
    return null;
  },
  clone(v) {
    return deepCloneValue(v);
  },
  is_int(v) {
    return (typeof v === 'number' && Number.isInteger(v)) || typeof v === 'bigint';
  },
  is_str(v) {
    return typeof v === 'string';
  },
  is_obj(v) {
    return v !== null && typeof v === 'object' && !Array.isArray(v) && !(v instanceof IslxBytes);
  },
  to_int(v) {
    if (typeof v === 'number') {
      if (!Number.isFinite(v)) throw new RangeError('to_int: non-finite number');
      return Math.trunc(v);
    }
    if (typeof v === 'bigint') {
      return Number(v);
    }
    if (typeof v === 'boolean') {
      return v ? 1 : 0;
    }
    if (typeof v === 'string') {
      const parsed = Number.parseInt(v.trim(), 10);
      if (Number.isNaN(parsed)) throw new RangeError(`to_int: invalid integer string '${v}'`);
      return parsed;
    }
    throw new TypeError(`to_int: cannot convert value of type ${typeof v}`);
  },
  str_len(s) {
    if (typeof s !== 'string') throw new TypeError('str_len: expected string');
    return s.length;
  },

  // --- Wasm linear memory ops (instance-overridden in interpreter) ---
  ...DEFAULT_WASM_MEMORY_INTRINSICS,
});
