const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { canonical } = require('../canonical-json');
const { verifyUpgrade } = require('../engine');
const { inspectProofPackage } = require('../engine/proof-package');
const { createReplayRuntime, digest, hash } = require('../engine/replay-runtime');
const { summarizeExecution } = require('./outcomes');

const PROFILE = Object.freeze({
  schema: 'guardefi.controlled-checker.v1',
  engineMode: 'audit',
  branchTimeout: '0',
  checkerProcessesPerWorker: 1,
  assertionSeconds: [30, 120],
  solverThreads: 1,
  loopBound: 2,
});
const profileIdentity = digest({ profile: PROFILE, sources: [__filename, require.resolve('./outcomes'), require.resolve('./controlled')]
  .map((file) => hash(fs.readFileSync(file))) });

async function executePackage(file, expected) {
  if (!fs.statSync(file).isFile() || fs.statSync(file).size > 256 * 1024 * 1024) throw new Error('Invalid portable package file.');
  const body = inspectProofPackage(JSON.parse(fs.readFileSync(file, 'utf8')), expected);
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'guardefi-controlled-'));
  try {
    for (const { id, contents } of body.artifacts) {
      // inspectProofPackage already validates each exact relative path and digest.
      const file = path.join(root, 'out', id);
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, Buffer.from(contents, 'base64'), { flag: 'wx' });
    }
    const artifact = (side) => JSON.parse(fs.readFileSync(path.join(root, 'out', body.archive.manifest[side].id), 'utf8'));
    const runtime = await createReplayRuntime(root);
    if (canonical(body.archive.toolchain) !== canonical(runtime.identity)) throw new Error('Local checker toolchain differs from the frozen package.');
    const replayRuntime = {
      ...runtime,
      prepare(dir) {
        const batch = runtime.prepare(dir);
        return { ...batch, solverArgs: [...batch.solverArgs, '--solver-timeout-branching', PROFILE.branchTimeout] };
      },
    };
    const { init, policy } = body.archive.recipe;
    const report = await verifyUpgrade({
      dir: root, artifact: artifact('candidate'), baseArtifact: artifact('baseline'),
      init, policy, mode: PROFILE.engineMode, replayRuntime,
    });
    const outcome = summarizeExecution(report);
    return { subject: expected, profile: profileIdentity, status: outcome.status, outcome, report, authorization: 'BLOCKED' };
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

if (require.main === module) {
  process.once('message', ({ file, expected }) => {
    executePackage(file, expected).then(
      (result) => process.send(result, () => process.disconnect()),
      (error) => process.send({ status: 'INFRASTRUCTURE_FAILURE', reason: error.message, authorization: 'BLOCKED' }, () => process.disconnect()),
    );
  });
}

module.exports = { PROFILE, executePackage };
