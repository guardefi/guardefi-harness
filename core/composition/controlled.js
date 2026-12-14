const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { compareExecutions, terminationStatus } = require('./outcomes');
const { PROFILE } = require('./controlled-worker');

function createCgroup(parent, memoryBytes) {
  if (!parent) return null;
  const root = fs.realpathSync(parent);
  if (process.platform !== 'linux' || !root.startsWith('/sys/fs/cgroup/')) throw new Error('Use a delegated Linux cgroup v2 parent.');
  const group = fs.mkdtempSync(path.join(root, 'guardefi-'));
  const file = (name) => path.join(group, name);
  const read = (name) => fs.readFileSync(file(name), 'utf8');
  try {
    fs.writeFileSync(file('memory.max'), String(memoryBytes));
    fs.writeFileSync(file('memory.oom.group'), '1');
    fs.writeFileSync(file('cpu.max'), '100000 100000');
    fs.writeFileSync(file('pids.max'), '64');
  } catch (error) {
    fs.rmdirSync(group);
    throw error;
  }
  return {
    attach: (pid) => fs.writeFileSync(file('cgroup.procs'), String(pid)),
    kill: () => fs.writeFileSync(file('cgroup.kill'), '1'),
    finish() {
      try {
        return {
          cpuUsec: Number(/^usage_usec (\d+)$/m.exec(read('cpu.stat'))?.[1]),
          peakMemoryBytes: Number(read('memory.peak').trim()),
          oomKill: Number(/^oom_kill (\d+)$/m.exec(read('memory.events'))?.[1]) > 0,
        };
      } finally {
        fs.rmdirSync(group);
      }
    },
  };
}

function runWorker(file, expected, limits) {
  const started = performance.now();
  return new Promise((resolve) => {
    let group, scratch;
    try {
      scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-controlled-worker-'));
      group = createCgroup(limits.cgroup, limits.memoryBytes);
    }
    catch (error) {
      if (scratch) fs.rmSync(scratch, { recursive: true, force: true });
      resolve({ status: 'INFRASTRUCTURE_FAILURE', reason: error.message, authorization: 'BLOCKED' });
      return;
    }
    const env = { ...process.env, TMPDIR: scratch, TMP: scratch, TEMP: scratch };
    for (const name of ['NODE_OPTIONS', 'NODE_PATH', 'LD_PRELOAD', 'DYLD_INSERT_LIBRARIES']) delete env[name];
    const child = spawn(process.execPath, [path.join(__dirname, 'controlled-worker.js')], {
      detached: true, stdio: ['ignore', 'ignore', 'ignore', 'ipc'], env,
    });
    let result, infrastructureFailure;
    let deadline = false;
    const kill = () => {
      try { group?.kill(); } catch (error) { infrastructureFailure ||= error.message; }
      if (child.pid) {
        try { process.kill(-child.pid, 'SIGKILL'); } catch (error) {
          if (error.code !== 'ESRCH') infrastructureFailure ||= error.message;
        }
      }
    };
    const timer = setTimeout(() => { deadline = true; kill(); }, limits.wallMs);
    child.on('spawn', () => {
      try {
        group?.attach(child.pid);
        child.send({ file, expected }, (error) => {
          if (error) { infrastructureFailure ||= error.message; kill(); }
        });
      } catch (error) {
        infrastructureFailure = error.message;
        kill();
      }
    });
    child.once('message', (message) => { result = message; });
    child.on('error', (error) => { infrastructureFailure ||= error.message; kill(); });
    child.once('close', (exitCode, signal) => {
      clearTimeout(timer);
      let resource = null;
      try { resource = group?.finish() || null; }
      catch (error) { infrastructureFailure ||= error.message; }
      try { fs.rmSync(scratch, { recursive: true, force: true }); }
      catch (error) { infrastructureFailure ||= error.message; }
      const status = terminationStatus({ deadline, exitCode, signal, hasResult: Boolean(result), oomKill: resource?.oomKill });
      const elapsedMs = Math.round(performance.now() - started);
      resolve({ ...(status || infrastructureFailure
        ? { status: status || 'INFRASTRUCTURE_FAILURE', reason: infrastructureFailure || null }
        : result),
      elapsedMs, resource, authorization: 'BLOCKED' });
    });
  });
}

async function repeatControlled(file, expected, { jobs = 1, repeat = 2, wallMs = 180000, cgroup = null, memoryBytes = 768 * 1024 * 1024 } = {}) {
  if (![1, 2].includes(jobs) || !Number.isInteger(repeat) || repeat < 2 || repeat > 8 ||
      !Number.isSafeInteger(wallMs) || wallMs < 1 || wallMs > 3600000 ||
      !Number.isSafeInteger(memoryBytes) || memoryBytes < 64 * 1024 * 1024 || memoryBytes > 8 * 1024 * 1024 * 1024) {
    throw new Error('Invalid controlled replay resource settings.');
  }
  const runs = Array(repeat);
  let index = 0;
  const began = performance.now();
  await Promise.all(Array.from({ length: jobs }, async () => {
    while (index < repeat) {
      const slot = index++;
      runs[slot] = await runWorker(path.resolve(file), expected, { wallMs, cgroup, memoryBytes });
    }
  }));
  return {
    schema: 'guardefi.controlled-replay-series.v1', profile: PROFILE, packageDigest: expected,
    limits: { jobs, repeat, wallMs, processTreeMemoryBytes: cgroup ? memoryBytes : null,
      cpuQuotaPerWorker: cgroup ? 1 : null, processLimitPerWorker: cgroup ? 64 : null },
    elapsedMs: Math.round(performance.now() - began), runs,
    comparisons: runs.slice(1).map((run) => compareExecutions(runs[0], run)), authorization: 'BLOCKED',
  };
}

module.exports = { repeatControlled };
