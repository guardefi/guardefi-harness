const fs = require('node:fs');
const path = require('node:path');
const { createPublicKey } = require('node:crypto');

function bytes(file, max) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > max) throw new Error('Invalid or oversized input file.');
    const buf = Buffer.alloc(stat.size + 1);
    let n = 0;
    while (n < buf.length) {
      const read = fs.readSync(fd, buf, n, buf.length - n);
      if (!read) break;
      n += read;
    }
    if (n !== stat.size) throw new Error('Input changed while reading.');
    return buf.subarray(0, n);
  } finally { fs.closeSync(fd); }
}
const read = file => JSON.parse(bytes(file, 8 * 1024 * 1024));
function saveNew(file, document) {
  const tmp = fs.mkdtempSync(path.join(path.dirname(path.resolve(file)), '.constitution-'));
  try {
    const staged = path.join(tmp, 'record');
    fs.writeFileSync(staged, JSON.stringify(document, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    fs.linkSync(staged, file);
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
}

function keyOf(value) {
  const text = fs.existsSync(value) ? bytes(value, 16384).toString().trim() : value;
  const key = text.startsWith('-----BEGIN PUBLIC KEY-----') ? createPublicKey(text) :
    createPublicKey({ key: Buffer.from(text, 'base64'), format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('Use an Ed25519 reviewer public key.');
  return key;
}

module.exports = { bytes, read, saveNew, keyOf };
