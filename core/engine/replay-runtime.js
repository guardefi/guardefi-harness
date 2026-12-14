const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { run, cast } = require('../tools');
const { canonical } = require('../canonical-json');

const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
const digest = (value) => hash(canonical(value));
const fileHash = (file) => hash(fs.readFileSync(file));
const compareNames = (a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0;

function executable(paths, name) {
  for (const candidate of paths) {
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      if (fs.statSync(candidate).isFile()) return candidate;
    } catch {
      // Try the next local installation.
    }
  }
  throw new Error(`Replay requires a local ${name} executable.`);
}

function installedTreeDigest(root) {
  const rows = [];
  const visit = (dir, prefix) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort(compareNames)) {
      if (entry.name === '__pycache__' || entry.name.endsWith('.pyc')) continue;
      const relative = prefix + entry.name;
      const file = path.join(dir, entry.name);
      if (entry.isDirectory()) visit(file, relative + '/');
      else if (fs.statSync(file).isFile()) rows.push([relative, fileHash(file)]);
      else throw new Error(`Unsupported file in the replay tool installation: ${relative}`);
    }
  };
  visit(root, '');
  return digest(rows);
}

function engineFingerprint() {
  const engine = fs.readdirSync(__dirname).filter((name) => /\.(js|json)$/.test(name));
  return digest([...engine, '../tools.js', '../generic.js', '../canonical-json.js'].sort()
    .map((name) => [name, fileHash(path.join(__dirname, name))]));
}

async function createReplayRuntime(root) {
  if (!['darwin', 'linux'].includes(process.platform)) throw new Error('Pinned checker replay requires macOS or Linux.');
  const home = os.homedir();
  const search = [path.join(home, '.foundry', 'bin'), path.join(home, '.local', 'bin'), ...(process.env.PATH || '').split(path.delimiter)]
    .filter((directory) => path.isAbsolute(directory));
  const find = (name) => executable(search.map((directory) => path.join(directory, name)), name);
  const svm = ['.svm', 'Library/Application Support/svm'].map((directory) => path.join(home, directory, '0.8.28', 'solc-0.8.28'));
  const paths = {
    forge: find('forge'),
    cast: find('cast'),
    halmos: find('halmos'),
    solc: executable([...svm, ...search.map((directory) => path.join(directory, 'solc'))], 'Solidity 0.8.28'),
    bitwuzla: executable([path.join(home, '.halmos', 'solvers', 'bitwuzla'), ...search.map((directory) => path.join(directory, 'bitwuzla'))], 'Bitwuzla 0.8.1'),
  };
  const emptyHome = path.join(root, 'home');
  fs.mkdirSync(emptyHome);
  const env = {
    HOME: emptyHome, PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C', TZ: 'UTC',
    PYTHONNOUSERSITE: '1', PYTHONDONTWRITEBYTECODE: '1', PYTHONPYCACHEPREFIX: path.join(emptyHome, 'pycache'),
    PYTHONHASHSEED: '0',
  };
  const firstLine = fs.readFileSync(paths.halmos, 'utf8').split('\n', 1)[0];
  const python = firstLine.startsWith('#!') ? firstLine.slice(2).trim() : '';
  if (!path.isAbsolute(python) || !/python[\d.]*$/.test(path.basename(python))) {
    throw new Error('Replay requires a Halmos launcher with an absolute Python interpreter.');
  }
  executable([python], 'Halmos Python interpreter');
  const query = await run(python, ['-B', '-c', 'import json,sysconfig; print(json.dumps(sysconfig.get_paths()))'], { cwd: root, env });
  if (query.code !== 0) throw new Error('Could not inventory the Halmos Python installation.');
  const pythonPaths = JSON.parse(query.stdout);
  const site = new Set([pythonPaths.purelib, pythonPaths.platlib]);
  const pythonPackages = [...site].map(installedTreeDigest).sort();
  const pythonStdlib = installedTreeDigest(pythonPaths.stdlib);
  const tools = Object.fromEntries(await Promise.all(Object.entries({ ...paths, python }).map(async ([name, file]) => {
    const version = await run(file, ['--version'], { cwd: root, env });
    if (version.code !== 0) throw new Error(`Could not identify replay tool ${name}.`);
    return [name, { sha256: fileHash(file), version: (version.stdout || version.stderr).trim() }];
  })));
  if (tools.halmos.version !== 'halmos 0.3.3' || !/Version: 0\.8\.28\+/.test(tools.solc.version) || tools.bitwuzla.version !== '0.8.1') {
    throw new Error('Replay requires Halmos 0.3.3, Solidity 0.8.28 and Bitwuzla 0.8.1.');
  }
  let tail = Promise.resolve();
  return {
    identity: {
      os: process.platform, arch: process.arch,
      node: { version: process.version, sha256: fileHash(process.execPath) },
      engine: engineFingerprint(), tools, pythonPackages, pythonStdlib,
    },
    schedule(work) {
      const current = tail.then(work);
      tail = current.catch(() => {});
      return current;
    },
    cast(args) {
      return cast(args, { execPath: paths.cast, cwd: root, env });
    },
    prepare(dir) {
      const bin = path.join(dir, '.guardefi-tools');
      fs.mkdirSync(bin);
      for (const name of ['forge', 'solc', 'bitwuzla']) fs.symlinkSync(fs.realpathSync(paths[name]), path.join(bin, name));
      return {
        env: { ...env, PATH: bin + path.delimiter + env.PATH },
        halmos: paths.halmos,
        foundry: 'solc = ".guardefi-tools/solc"\nevm_version = "prague"\noffline = true\nffi = false\n',
        solverArgs: ['--solver-command', './.guardefi-tools/bitwuzla --produce-models'],
        compiled() {
          const file = path.join(dir, 'out', 'Engine.t.sol', 'Engine.json');
          if (!fs.existsSync(file)) return null;
          const artifact = JSON.parse(fs.readFileSync(file, 'utf8'));
          const bytecodeHash = (input) => {
            if (typeof input !== 'string' || !/^0x(?:[a-f0-9]{2})+$/i.test(input)) throw new Error('Generated harness has invalid bytecode.');
            return hash(Buffer.from(input.slice(2), 'hex'));
          };
          return {
            creationSha256: bytecodeHash(artifact.bytecode?.object),
            runtimeSha256: bytecodeHash(artifact.deployedBytecode?.object),
          };
        },
      };
    },
  };
}

module.exports = { hash, digest, createReplayRuntime };
