const { createHash } = require('node:crypto');
const { canonical } = require('./canonical-json');
const { COMPILER, parseISL, generateISL } = require('./isl/getter-profile');
const { COMPILER: BEHAVIOR_COMPILER, generateBehaviors } = require('./isl/behavior-profile');

const digest = (source) => createHash('sha256').update(source, 'utf8').digest('hex');

function compileISL(source, abi) {
  const generated = generateISL(source, abi);
  return { ...generated, sourceSha256: digest(source),
    artifacts: generated.artifacts.map(artifact => ({ ...artifact, sha256: digest(artifact.source) })) };
}

function compileBehaviorISL(source, abi) {
  const properties = generateBehaviors(source, abi);
  return { compiler: BEHAVIOR_COMPILER, sourceSha256: digest(source), abiSha256: digest(canonical(abi)), properties };
}

module.exports = { COMPILER, parseISL, compileISL, compileBehaviorISL };
