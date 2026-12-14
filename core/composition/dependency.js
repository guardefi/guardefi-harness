const fs = require('node:fs');
const path = require('node:path');
const { createPublicKey, verify } = require('node:crypto');
const { parseISL } = require('../isl-compiler');
const { canonical } = require('../canonical-json');
const { digest, hash } = require('../engine/replay-runtime');

const PROFILE = 'guardefi.static-word-dependency.v1';
const OBSERVATION = 'guardefi.dependency-observation.v1';
const WORD = /^0x[0-9a-f]{64}$/;
const ADDRESS = /^0x[0-9a-f]{40}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const expectedISL = parseISL(fs.readFileSync(path.join(__dirname, '..', '..', 'policies', 'dependencies', 'StaticWord.isl'), 'utf8'));
const ruleSha256 = hash(fs.readFileSync(__filename));

function frameProof(runtime) {
  // PUSH32 <word> [SLOAD] PUSH0 MSTORE PUSH1 32 PUSH0 RETURN
  // Exact grammar covers all program counters reached from entry.
  const match = /^0x7f([a-f0-9]{64})(54)?5f5260205ff3$/.exec(runtime);
  if (!match) return null;
  const word = '0x' + match[1];
  return {
    entrypoint: 'entire-runtime',
    opcode: 'STATICCALL',
    success: match[2]
      ? { returnBytes: 32, relation: 'equals-callee-storage-at-frame-entry', slot: word }
      : { returnBytes: 32, relation: 'equals-constant', word },
    failure: { possible: true, reason: 'Resource or execution failure can still occur.', returnData: 'unconstrained' },
    effects: {
      persistentStorage: 'unchanged', transientStorage: 'unchanged', balances: 'unchanged',
      accountCode: 'unchanged', logs: 'unchanged', callbackSequence: [], reentrancy: 'none',
    },
    unsupported: ['successful execution under a particular gas budget', 'transaction-wide warm-access and gas effects'],
  };
}

function scopeOf(scope) {
  if (!scope || scope.protocol !== 'ethereum' || scope.fork !== 'prague' ||
      typeof scope.chainId !== 'string' || !/^[1-9][0-9]*$/.test(scope.chainId) ||
      !ADDRESS.test(scope.address) || BigInt(scope.address) <= 0xffn || !WORD.test(scope.blockHash) ||
      scope.accountKind !== 'direct-runtime') return null;
  const { protocol, fork, chainId, address, blockHash, accountKind } = scope;
  return { protocol, fork, chainId, address, blockHash, accountKind };
}

function observationValid(receipt, trustedPublicKey, scope, runtimeSha256) {
  if (!receipt || !trustedPublicKey) return false;
  const { signature, ...body } = receipt;
  const expected = { schema: OBSERVATION, scope, runtimeSha256 };
  if (typeof signature !== 'string' || canonical(body) !== canonical(expected)) return false;
  const bytes = Buffer.from(signature, 'base64');
  if (bytes.length !== 64 || bytes.toString('base64') !== signature) return false;
  const key = createPublicKey(trustedPublicKey);
  if (key.asymmetricKeyType !== 'ed25519' || !verify(null, Buffer.from(canonical(body)), key, bytes)) return null;
  return hash(key.export({ type: 'spki', format: 'der' }));
}

function verifyStaticDependency({ isl, runtime, scope, observation = null, trustedPublicKey = null }) {
  const blocked = (reason) => ({ schema: PROFILE, status: 'UNRESOLVED', reason, authorization: 'BLOCKED' });
  let specification;
  try { specification = parseISL(isl); } catch { return blocked('Unsupported dependency ISL profile.'); }
  if (canonical(specification) !== canonical(expectedISL)) return blocked('Unsupported dependency ISL guarantees.');
  if (typeof runtime !== 'string') return blocked('Missing dependency runtime.');
  const normalizedRuntime = runtime.toLowerCase();
  const guarantee = frameProof(normalizedRuntime);
  if (!guarantee) return blocked('Executable dependency behavior is outside the checked straight-line profile.');
  const runtimeSha256 = hash(Buffer.from(normalizedRuntime.slice(2), 'hex'));
  const anchored = scopeOf(scope);
  const reviewer = anchored && observationValid(observation, trustedPublicKey, anchored, runtimeSha256) || null;
  return {
    schema: PROFILE,
    status: reviewer ? 'VERIFIED_FRAME_GUARANTEE' : 'CONDITIONAL_BYTECODE_GUARANTEE',
    key: digest({ profile: PROFILE, ruleSha256, specification: hash(isl), runtimeSha256, scope: anchored, reviewer }),
    scope: anchored, runtimeSha256, specificationSha256: hash(isl), guarantee,
    invalidation: ['protocol or fork change', 'address or runtime change', 'block change or reorg',
      'direct-code binding change', 'ISL or proof rule change', 'reviewer authorization change'],
    open: reviewer ? guarantee.unsupported : ['independent runtime and account-kind binding', ...guarantee.unsupported],
    authorization: 'BLOCKED',
  };
}

function checkDependencyUse(inputs, call) {
  // Never accept a caller-supplied proof status as an authority.
  const proof = verifyStaticDependency(inputs);
  if (proof.status !== 'VERIFIED_FRAME_GUARANTEE' || call?.opcode !== 'STATICCALL' ||
      call.address !== proof.scope.address || call.blockHash !== proof.scope.blockHash ||
      call.chainId !== proof.scope.chainId || call.fork !== proof.scope.fork) {
    return { status: 'UNRESOLVED', proof, authorization: 'BLOCKED' };
  }
  return { status: 'ADMITTED_STATIC_FRAME', proof,
    useSiteObligations: ['Prove reachability and opcode/target binding at the actual caller instruction.', 'Prove the caller handles both outcomes.'],
    authorization: 'BLOCKED' };
}

function checkDependencyReuse(previous, inputs, call) {
  const current = checkDependencyUse(inputs, call);
  const matches = current.status === 'ADMITTED_STATIC_FRAME' && SHA256.test(previous?.key) &&
    current.proof.key === previous.key;
  // The cheap decoder and the current reviewer signature are validated on
  // every use. A caller-submitted historical summary is never proof.
  return {
    status: matches ? 'EXACT_GUARANTEE_REVALIDATED' : 'INVALIDATED_OR_UNVERIFIED',
    current,
    useSiteObligations: 'REQUIRED',
    authorization: 'BLOCKED',
  };
}

module.exports = { verifyStaticDependency, checkDependencyUse, checkDependencyReuse, OBSERVATION };
