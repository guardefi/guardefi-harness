#!/usr/bin/env node
const fs = require('node:fs');
const path = require('node:path');
const { compileISL } = require('../isl-compiler');

const usage = 'Usage: node core/isl/cli.js <constitution.isl> <abi.json or Foundry artifact.json> <new-output-directory> [--typescript] [--runtime-assertions]\n       node core/isl/cli.js <policy.isl> <foundry-project> --verify <Contract> --adapter <GuardefiAdapter.sol>';

function readText(file, limit) {
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > limit) throw new Error('Input must be a regular file within its size limit.');
    const buffer = Buffer.alloc(stat.size + 1);
    let length = 0;
    while (length < buffer.length) {
      const count = fs.readSync(fd, buffer, length, buffer.length - length);
      if (!count) break;
      length += count;
    }
    if (length !== stat.size) throw new Error('Input changed during compilation. Retry.');
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(buffer.subarray(0, length));
  } finally { fs.closeSync(fd); }
}

function compileFiles(sourceFile, abiFile, out, includeTypescript = false, includeRuntime = false) {
  const source = readText(sourceFile, 24 * 1024);
  const input = JSON.parse(readText(abiFile, 4 * 1024 * 1024));
  const result = compileISL(source, Array.isArray(input) ? input : input?.abi);
  if (includeTypescript) result.artifacts.push(require('./typescript').compileTypescript(result));
  if (includeRuntime) result.artifacts.push(require('./runtime-assertions').compileRuntimeAssertions(result));
  fs.mkdirSync(out, { mode: 0o700 });
  const created = [];
  try {
    for (const artifact of result.artifacts) {
      const file = path.join(out, artifact.file);
      const fd = fs.openSync(file, 'wx', 0o600);
      created.push(file);
      try { fs.writeFileSync(fd, artifact.source, 'utf8'); } finally { fs.closeSync(fd); }
    }
  } catch (error) {
    for (const file of created) fs.rmSync(file, { force: true });
    fs.rmdirSync(out);
    throw error;
  }
  return { compiler: result.compiler, sourceSha256: result.sourceSha256, properties: result.properties,
    artifacts: result.artifacts.map(({ target, file, sha256 }) => ({ target, file, sha256 })) };
}

if (require.main === module) {
  const args = process.argv.slice(2);
  const flags = args.slice(3);
  if (args.length === 1 && ['-h', '--help'].includes(args[0])) console.log(usage);
  else if (args.length === 6 && args[2] === '--verify' && args[4] === '--adapter') {
    const { verifyBehaviors, proven } = require('./behavior-verify');
    verifyBehaviors({ policyFile: args[0], project: args[1], contract: args[3], adapterFile: args[5] }).then((report) => {
      console.log(JSON.stringify(report, null, 2));
      if (!report.behaviors.length || !report.behaviors.every(({ status }) => proven(status))) process.exitCode = 1;
    }, (error) => { console.error('Verification failed. ' + error.message); process.exitCode = 1; });
  } else if (args.length < 3 || new Set(flags).size !== flags.length || flags.some(flag => !['--typescript', '--runtime-assertions'].includes(flag))) { console.error(usage); process.exitCode = 2; }
  else {
    try { console.log(JSON.stringify(compileFiles(args[0], args[1], args[2], flags.includes('--typescript'), flags.includes('--runtime-assertions')), null, 2)); }
    catch (error) { console.error('Compilation failed. ' + error.message); process.exitCode = 1; }
  }
}

module.exports = { compileFiles, readText };
