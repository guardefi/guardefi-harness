'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { Worker } = require('node:worker_threads');
const { setTimeout: delay } = require('node:timers/promises');
const { canonical } = require('../core/canonical-json');
const { compileISL } = require('../core/isl-compiler');
const { rpcEndpoint } = require('../core/rpc');

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const digest = obj => sha(canonical(obj));
const label = /^[A-Za-z][A-Za-z0-9_.-]{0,79}$/;
const hash = /^[a-f0-9]{64}$/;
const sorted = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const zero = '0'.repeat(64);
function check(condition, message) { if (!condition) throw new Error(message); }
function list(value, max, what) { check(Array.isArray(value) && value.length > 0 && value.length <= max, 'Invalid ' + what + ' list.'); return value; }
function integer(value, min, max, what) {
  check(/^\d+$/.test(String(value)) && Number.isSafeInteger(Number(value)) && Number(value) >= min && Number(value) <= max, 'Invalid ' + what + '.');
  return Number(value);
}
function unique(items, by, what) { check(new Set(items.map(by)).size === items.length, 'Duplicate ' + what + '.'); }
function shape(obj, allowed, what) {
  check(obj && typeof obj === 'object' && !Array.isArray(obj) && Object.keys(obj).every(key => allowed.includes(key)), 'Unexpected field or invalid ' + what + '.');
}
function readFile(file, max) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const stat = fs.fstatSync(fd);
    check(stat.isFile() && stat.size <= max, 'Input must be a bounded regular file.');
    const data = Buffer.alloc(stat.size + 1);
    let copied = 0;
    while (copied < data.length) {
      const n = fs.readSync(fd, data, copied, data.length - copied, null);
      if (!n) break;
      copied += n;
    }
    check(copied === stat.size, 'Input changed while reading.');
    return data.subarray(0, copied);
  } finally { fs.closeSync(fd); }
}

function readRelative(root, file, ext, max) {
  check(typeof file === 'string' && !path.isAbsolute(file) && path.extname(file) === ext, 'Expected a relative ' + ext + ' file.');
  const full = fs.realpathSync(path.resolve(root, file));
  check(full.startsWith(root + path.sep), 'Fleet input escapes manifest directory.');
  return readFile(full, max);
}

function loadManifest(file) {
  const resolved = fs.realpathSync(file);
  const root = path.dirname(resolved);
  const manifest = JSON.parse(readFile(resolved, 256 * 1024));
  shape(manifest, ['schema', 'protocolId', 'deployments'], 'fleet manifest');
  check(manifest.schema === 'guardefi.fleet.v1' && /^[a-z][a-z0-9.-]{0,95}$/.test(manifest.protocolId || ''), 'Expected guardefi.fleet.v1 and canonical protocolId.');
  const deployments = list(manifest.deployments, 32, 'deployment').map(input => {
    shape(input, ['chainId', 'genesisHash', 'rpcEnv', 'quorum', 'confirmations', 'contracts'], 'deployment');
    check(typeof input.chainId === 'string' && /^[1-9]\d{0,77}$/.test(input.chainId) && BigInt(input.chainId) < 2n ** 256n, 'Expected canonical decimal EVM chain ID.');
    check(/^GUARDEFI_RPC_[A-Z0-9_]+$/.test(input.rpcEnv || ''), 'Use a GUARDEFI_RPC_* environment variable per chain.');
    if (input.genesisHash !== undefined) check(/^0x[a-f0-9]{64}$/.test(input.genesisHash), 'Expected lowercase genesis block hash.');
    const contracts = list(input.contracts, 32, 'contract').map(c => {
      shape(c, ['name', 'address', 'constitution', 'certificate'], 'contract');
      check(typeof c.name === 'string' && label.test(c.name) && /^0x[0-9a-f]{40}$/i.test(c.address), 'Invalid contract name or address.');
      for (const k of ['constitution', 'certificate']) check(c[k] === undefined || (c[k] && typeof c[k] === 'object'), 'Invalid ' + k);
      return { ...c, address: c.address.toLowerCase() };
    }).sort((a,b) => sorted(a.name,b.name));
    unique(contracts, c => c.name, 'contract name'); unique(contracts, c => c.address, 'contract address');
    const confirmations = input.confirmations === undefined ? null : integer(input.confirmations, 0, 1000000, 'confirmation depth');
    const quorum = input.quorum === undefined ? null : integer(input.quorum, 1, 8, 'quorum');
    return { chainId: input.chainId, rpcEnv: input.rpcEnv, confirmations, quorum, genesisHash: input.genesisHash ?? null, contracts,
      configDigest: digest({ ...input, contracts }) };
  }).sort((a,b) => sorted(BigInt(a.chainId),BigInt(b.chainId)));
  unique(deployments, d => d.chainId, 'chain ID');
  return { root, protocolId: manifest.protocolId, manifestDigest: digest(manifest), deployments };
}

function loadInputs(root, contracts) {
  return contracts.map(c => {
    let constitution, certificate;
    if (c.constitution) {
      const spec = c.constitution;
      shape(spec, ['file', 'sha256', 'abi', 'abiSha256'], 'constitution binding');
      const bytes = readRelative(root, spec.file, '.isl', 24 * 1024);
      const abi = readRelative(root, spec.abi, '.json', 2 * 1024 * 1024);
      check(sha(bytes) === spec.sha256 && sha(abi) === spec.abiSha256, 'Pinned ISL or ABI changed for ' + c.name + '.');
      const data = JSON.parse(abi);
      const compiled = compileISL(bytes.toString('utf8'), data.abi ?? data);
      constitution = { compiler: compiled.compiler, properties: compiled.properties, abiSha256: spec.abiSha256, sourceSha256: spec.sha256 };
    }
    if (c.certificate) {
      const s = c.certificate;
      shape(s, ['file', 'digest', 'policyDigest'], 'certificate binding');
      check(hash.test(s.digest || '') && hash.test(s.policyDigest || ''), 'Certificate needs pinned receipt and policy digest.');
      certificate = { digest: s.digest, policyDigest: s.policyDigest, document: JSON.parse(readRelative(root, s.file, '.json', 8 * 1024 * 1024)) };
    }
    return { name: c.name, address: c.address, certificate, constitution };
  });
}

function rpcConfig(d, desktopProviders) {
  let providers;
  if (desktopProviders !== undefined) {
    providers = desktopProviders[d.chainId];
    check(providers, 'Configure RPC providers for chain ' + d.chainId + '.');
  } else {
    const setting = process.env[d.rpcEnv];
    check(typeof setting === 'string' && setting.trim(), 'RPC endpoints missing in ' + d.rpcEnv + '.');
    providers = setting.trimStart().startsWith('[') ? JSON.parse(setting) : [setting.trim()];
  }
  list(providers, 8, 'RPC');
  for (const item of providers) { check(typeof item === 'string', 'Expected RPC URL.'); rpcEndpoint(item); }
  const quorum = d.quorum ?? Math.floor(providers.length / 2) + 1;
  check(quorum <= providers.length && quorum > providers.length / 2, 'RPC quorum must be a majority.');
  unique(providers, u => rpcEndpoint(u).origin, 'RPC provider origin');
  return { providers, quorum, timeoutMs: 5000 };
}

function openHistory(dir) {
  const { DatabaseSync } = require('node:sqlite');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const db = new DatabaseSync(path.join(dir, 'fleet.sqlite'));
  db.exec(`PRAGMA busy_timeout=10000; PRAGMA journal_mode=WAL;
    CREATE TABLE IF NOT EXISTS observations (
      protocol TEXT NOT NULL, chain TEXT NOT NULL, seq INTEGER NOT NULL,
      previous TEXT NOT NULL, digest TEXT NOT NULL, observed INTEGER NOT NULL, record TEXT NOT NULL,
      PRIMARY KEY(protocol,chain,seq)
    )`);
  const latest = db.prepare('SELECT * FROM observations WHERE protocol=? AND chain=? ORDER BY seq DESC LIMIT 1');
  const observed = db.prepare('SELECT * FROM observations WHERE protocol=? AND chain=? AND observed=1 ORDER BY seq DESC LIMIT 1');
  const insert = db.prepare('INSERT INTO observations VALUES(?,?,?,?,?,?,?)');
  const read = row => {
    if (!row) return null;
    const doc = JSON.parse(row.record);
    check(digest([row.protocol, row.chain, row.seq, row.previous, doc]) === row.digest, 'Fleet history integrity check failed.');
    return doc;
  };
  return {
    chains(id) { return db.prepare('SELECT DISTINCT chain FROM observations WHERE protocol=?').all(id).map(r => r.chain); },
    load(id, chain) {
      const head = latest.get(id, chain);
      read(head);
      return { head: head?.digest || zero, previous: read(observed.get(id, chain)) };
    },
    append(id, chain, expected, record) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const head = latest.get(id, chain);
        check((head?.digest || zero) === expected, 'Another observer advanced this chain. Retry against its new checkpoint.');
        const seq = (head?.seq || 0) + 1;
        const sum = digest([id, chain, seq, expected, record]);
        insert.run(id, chain, seq, expected, sum, record.observation === 'OBSERVED' ? 1 : 0, JSON.stringify(record));
        db.exec('COMMIT');
        return { sequence: seq, digest: sum };
      } catch (error) { db.exec('ROLLBACK'); throw error; }
    },
    verify(id, chain) {
      let prev = zero, count = 0;
      for (const row of db.prepare('SELECT * FROM observations WHERE protocol=? AND chain=? ORDER BY seq').iterate(id, chain)) {
        check(row.seq === ++count && row.previous === prev, 'Fleet history sequence or prior digest changed.');
        read(row);
        prev = row.digest;
      }
      return { chainId: chain, entries: count, head: prev };
    },
    close() { db.close(); },
  };
}

async function boundedObservation(data, timeoutMs, signal) {
  signal?.throwIfAborted();
  const worker = new Worker(require.resolve('./fleet-observation'), { workerData: data, env: {}, resourceLimits: { maxOldGenerationSizeMb: 192 } });
  let timer, abort;
  try {
    return await new Promise((resolve, reject) => {
      abort = () => reject(new Error('Observation interrupted.'));
      signal?.addEventListener('abort', abort, { once: true });
      timer = setTimeout(() => reject(new Error('Chain observation exceeded its deadline.')), timeoutMs);
      worker.once('message', m => m.error ? reject(new Error(m.error)) : resolve(m.result));
      worker.once('error', reject);
      worker.once('exit', () => reject(new Error('Observation worker exited without evidence.')));
    });
  } finally { clearTimeout(timer); if (abort) signal?.removeEventListener('abort', abort); await worker.terminate(); }
}

async function observeFleet(manifest, { state, now, timeoutMs, trustedKeys, mode, signal, rpcUrlsByChain }) {
  const removedChains = (state?.chains(manifest.protocolId) || []).filter(chain => !manifest.deployments.some(d => d.chainId === chain))
    .sort((a,b) => sorted(BigInt(a), BigInt(b)));
  async function observeChain(d) {
    // Capture history before the observation; a concurrent observer cannot commit a comparison with an obsolete base.
    let entry, checkpoint, history = null;
    try {
      checkpoint = state?.load(manifest.protocolId, d.chainId) || { head: zero, previous: null };
      const contracts = loadInputs(manifest.root, d.contracts);
      entry = await boundedObservation({ protocolId: manifest.protocolId, deployment: { ...d, contracts }, rpc: rpcConfig(d, rpcUrlsByChain),
        previous: checkpoint.previous, trustedKeys, mode }, timeoutMs, signal);
    } catch (err) {
      // Do not include provider URLs or the source JSON of malformed endpoint settings in persisted output.
      const reason = err instanceof SyntaxError ? 'Invalid JSON in chain settings or evidence.' : err.message.replace(/https?:\/\/\S+/gi, '[RPC]');
      entry = { chainId: d.chainId, configDigest: d.configDigest, observation: 'UNAVAILABLE', observedAt: now, reason,
        lastObservedBlock: checkpoint?.previous?.block || null, alerts: [{ kind: 'unresolved', issue: 'OBSERVATION_UNAVAILABLE' }] };
    }
    if (state && checkpoint && !signal?.aborted) {
      try { history = state.append(manifest.protocolId, d.chainId, checkpoint.head, entry); }
      catch (e) { entry.alerts.push({ kind: 'unresolved', issue: 'HISTORY_WRITE_FAILED', reason: e.message }); }
    }
    return { ...entry, history };
  }
  const out = [];
  // Limit simultaneous chain observers while keeping manifest order reproducible.
  for (let i = 0; i < manifest.deployments.length; i += 4) {
    if (signal?.aborted) break;
    out.push(...await Promise.all(manifest.deployments.slice(i, i + 4).map(observeChain)));
  }
  const divergence = [];
  const components = new Map();
  for (const d of out) for (const c of d.components || []) {
    if (!components.has(c.name)) components.set(c.name, []);
    components.get(c.name).push({ chainId: d.chainId, contract: c });
  }
  for (const [component, instances] of components) {
    for (const field of ['codeHash', 'owner', 'ownerPrincipal', 'adminPrincipal', 'paused', 'roleAdmins', 'implementationCodeHash', 'proxyKind', 'proxyAdmin', 'constitutionHash']) {
      const fields = { implementationCodeHash: 'implementationCodeHash', proxyKind: 'kind', proxyAdmin: 'admin' };
      const values = instances.map(({ chainId, contract: c }) => ({ chainId, value: field === 'constitutionHash' ? c.constitution.sourceSha256 ?? null :
        Object.hasOwn(fields,field) ? c.proxy?.[fields[field]] ?? null : c[field] }));
      const observed = values.filter(v => v.value !== null && v.value !== undefined);
      if (new Set(observed.map(v => canonical(v.value))).size > 1) divergence.push({ component, field, values, kind: 'observed-difference' });
    }
    const readings = new Map();
    for (const { chainId, contract } of instances) {
      const spec = contract.constitution;
      for (const r of spec.results || []) {
        if (r.value === null) continue;
        const key = [spec.sourceSha256, spec.abiSha256, r.id].join('/');
        if (!readings.has(key)) readings.set(key, []);
        readings.get(key).push({ chainId, value: r.value });
      }
    }
    for (const [binding, values] of readings) {
      if (new Set(values.map(v => v.value)).size > 1) divergence.push({ component, field: 'isl-getter', binding, values, kind: 'observed-difference' });
    }
  }
  const report = { schema: 'guardefi.fleet-observation.v1', protocolId: manifest.protocolId, manifestDigest: manifest.manifestDigest,
    operation: mode, deployments: out, crossChainDifferences: divergence, previouslyObservedChainsOutsideManifest: removedChains,
    interrupted: Boolean(signal?.aborted), executionAuthorized: false };
  if (mode === 'plan') {
    const steps = out.flatMap(d => (d.components || []).map(c => ({ chainId: d.chainId, block: d.block, component: c.name,
      address: c.address, certificate: c.certificate.digest ?? null, deploymentState: c.certificate.state, constitutionState: c.constitution.state })));
    const complete = !signal?.aborted && !removedChains.length && out.every(d => d.observation === 'OBSERVED' && d.alerts.length === 0);
    report.plan = { evidenceDigest: digest({ manifestDigest: report.manifestDigest, steps }), deploymentBindingsComplete: complete, steps };
  }
  return { report, exitCode: out.some(d => d.components?.some(c => c.constitution.state === 'VIOLATED_AT_BLOCK')) ? 1 :
    report.interrupted || (mode === 'plan' && removedChains.length > 0) || out.some(d => d.alerts.length) ? 3 : 0 };
}

async function runFleet({ pos, opt, one }) {
  const [mode, file] = pos;
  check(pos.length === 2 && ['observe', 'monitor', 'plan', 'history'].includes(mode), 'Use fleet observe|monitor|plan|history manifest.json.');
  for (const [key, values] of Object.entries(opt)) check(['state', 'trust', 'timeout-ms', 'interval', 'once', 'json'].includes(key) && (key === 'trust' || values.length === 1), 'Invalid fleet option: --' + key);
  check(mode === 'monitor' || (!opt.interval && !opt.once), 'Use --once and --interval with fleet monitor.');
  if (['monitor','history'].includes(mode)) check(one('state'), 'This command needs --state DIR.');
  const timeoutMs = integer(one('timeout-ms') ?? 45000, 100, 300000, 'per-chain timeout in milliseconds');
  const interval = integer(one('interval') ?? 60, 1, 86400, 'interval in seconds') * 1000;
  const trustedKeys = (opt.trust || []).map(k => fs.existsSync(k) ? readFile(k, 16384).toString('utf8').trim() : k);
  const state = one('state') ? openHistory(path.resolve(one('state'))) : null;
  const abort = new AbortController();
  const stop = () => abort.abort();
  try {
    if (mode === 'history') {
      const m = loadManifest(file);
      const chains = [...new Set([...state.chains(m.protocolId), ...m.deployments.map(d => d.chainId)])].sort((a,b) => sorted(BigInt(a),BigInt(b)));
      return { report: { protocolId: m.protocolId, deployments: chains.map(chain => state.verify(m.protocolId, chain)) }, exitCode: 0 };
    }
    if (mode === 'monitor') { process.once('SIGINT', stop); process.once('SIGTERM', stop); }
    do {
      const result = await observeFleet(loadManifest(file), { mode, state, trustedKeys, now: new Date().toISOString(), timeoutMs, signal: abort.signal });
      if (mode !== 'monitor' || opt.once) return result;
      console.log(JSON.stringify(result.report));
      if (!abort.signal.aborted) await delay(interval, undefined, { signal: abort.signal }).catch(e => { if (!abort.signal.aborted) throw e; });
    } while (!abort.signal.aborted);
    return { report: null, exitCode: 0 };
  } finally {
    process.removeListener('SIGINT', stop); process.removeListener('SIGTERM', stop);
    state?.close();
  }
}
module.exports = { runFleet, loadManifest, observeFleet, openHistory };
