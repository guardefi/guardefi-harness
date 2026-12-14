// Read existing Foundry artifacts. Comparison never runs a build or solver.
const fs = require('node:fs/promises');
const { constants } = require('node:fs');
const path = require('node:path');
const { cast, isName } = require('./tools');
const { compareLayouts } = require('./generic');
const { verifyEvidence } = require('./evidence');
const { analyzeBehavioralDiff } = require('./behavioral-diff');

const MAX_ARTIFACT_BYTES = 32 * 1024 * 1024;

function within(root, target) {
  const relative = path.relative(root, target);
  return relative !== '' && relative !== '..' && !relative.startsWith('..' + path.sep) && !path.isAbsolute(relative);
}

async function readArtifact(out, contract) {
  const folders = await fs.readdir(out, { withFileTypes: true });
  const matches = [];
  for (const folder of folders) {
    if (!folder.isDirectory() || folder.name === 'build-info') continue;
    const candidate = path.join(out, folder.name, contract + '.json');
    let info;
    try {
      info = await fs.lstat(candidate);
    } catch (error) {
      if (error.code === 'ENOENT') continue;
      throw error;
    }
    if (!info.isFile()) throw new Error(`Invalid artifact for ${contract}.`);
    if (info.size > MAX_ARTIFACT_BYTES) throw new Error(`Artifact for ${contract} exceeds the comparison size limit.`);
    const resolved = await fs.realpath(candidate);
    if (!within(out, resolved)) throw new Error('Artifact resolves outside the project output directory.');
    matches.push(resolved);
  }
  if (matches.length !== 1) throw new Error(`Expected one built artifact for ${contract}. Found ${matches.length}.`);
  let artifact;
  try {
    const file = await fs.open(matches[0], constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
      const info = await file.stat();
      if (!info.isFile() || info.size > MAX_ARTIFACT_BYTES) throw new Error('Invalid artifact size.');
      artifact = JSON.parse(await file.readFile('utf8'));
    } finally {
      await file.close();
    }
  } catch {
    throw new Error(`Invalid build artifact for ${contract}.`);
  }
  if (!Array.isArray(artifact?.abi)) throw new Error(`Artifact for ${contract} is missing its ABI.`);
  return { artifact, artifactPath: 'out/' + path.relative(out, matches[0]) };
}

function abiType(parameter) {
  if (!parameter || typeof parameter.type !== 'string') throw new Error('Invalid compiler ABI parameter.');
  if (!parameter.type.startsWith('tuple')) return parameter.type;
  if (!Array.isArray(parameter.components)) throw new Error('ABI tuple is missing its components.');
  return '(' + parameter.components.map(abiType).join(',') + ')' + parameter.type.slice('tuple'.length);
}

function functions(artifact) {
  const result = new Map();
  for (const item of artifact.abi) {
    if (item?.type === 'receive' || item?.type === 'fallback') {
      result.set(`${item.type}()`, { mutability: item.stateMutability === 'payable' ? 'payable' : 'nonpayable', outputs: [] });
      continue;
    }
    if (item?.type !== 'function') continue;
    if (!isName(item.name) || !Array.isArray(item.inputs) || !Array.isArray(item.outputs)) {
      throw new Error('Invalid compiler ABI function.');
    }
    const signature = `${item.name}(${item.inputs.map(abiType).join(',')})`;
    const mutability = ['pure', 'view', 'nonpayable', 'payable'].includes(item.stateMutability) ? item.stateMutability : 'unknown';
    result.set(signature, { mutability, outputs: item.outputs.map(abiType) });
  }
  return result;
}

function compareFunctions(before, after) {
  const oldFunctions = functions(before);
  const newFunctions = functions(after);
  const changes = [];
  for (const signature of [...new Set([...oldFunctions.keys(), ...newFunctions.keys()])].sort()) {
    const previous = oldFunctions.get(signature) || null;
    const next = newFunctions.get(signature) || null;
    if (JSON.stringify(previous) === JSON.stringify(next)) continue;
    changes.push({ signature, before: previous, after: next, kind: !previous ? 'added' : !next ? 'removed' : 'signature metadata changed' });
  }
  return changes;
}

function inspectStorage(before, after) {
  const oldLayout = before.storageLayout;
  const newLayout = after.storageLayout;
  if (!Array.isArray(oldLayout?.storage) || !Array.isArray(newLayout?.storage)) return null;
  if ([oldLayout, newLayout].some((layout) => layout.storage.some((entry) => !layout.types?.[entry?.type]))) return null;
  try {
    return { beforeEntries: oldLayout.storage.length, afterEntries: newLayout.storage.length, findings: compareLayouts(oldLayout, newLayout) };
  } catch {
    return null;
  }
}

function linkedLibraries(artifact) {
  const links = artifact.deployedBytecode?.linkReferences;
  if (!links || typeof links !== 'object' || Array.isArray(links)) return null;
  return Object.entries(links).flatMap(([source, libraries]) => Object.keys(libraries || {}).map((name) => `${source}:${name}`)).sort();
}

function sourcePath(artifact) {
  const source = artifact.ast?.absolutePath;
  return typeof source === 'string' && source.startsWith('src/') && !source.includes('..') ? source : null;
}

async function describeArtifact(name, { artifact, artifactPath }) {
  const code = artifact.deployedBytecode?.object;
  if (typeof code !== 'string' || code === '0x') throw new Error(`Artifact for ${name} has no built runtime bytecode.`);
  const unresolved = !/^0x(?:[0-9a-f]{2})+$/i.test(code);
  const bytecodeHash = unresolved ? null : await cast(['keccak'], { input: code.toLowerCase(), timeout: 10_000 });
  return { name, artifactPath, sourcePath: sourcePath(artifact), bytecodeHash, runtimeBytes: unresolved ? null : (code.length - 2) / 2 };
}

function inspectEvidence(packet, before, after) {
  if (!packet) return { status: 'none' };
  const digest = verifyEvidence(packet);
  const { run } = packet;
  const aligned = before.bytecodeHash && after.bytecodeHash && run.baseline?.name === before.name &&
    run.candidate.name === after.name && run.baseline.bytecodeHash.toLowerCase() === before.bytecodeHash.toLowerCase() &&
    run.candidate.bytecodeHash.toLowerCase() === after.bytecodeHash.toLowerCase();
  if (!aligned) return { status: 'mismatch', id: run.id };
  const checks = [...run.checks, ...(Array.isArray(run.engine?.checks) ? run.engine.checks : [])]
    .filter((check) => typeof check?.name === 'string' && typeof check?.status === 'string')
    .map(({ name, status }) => ({ name, status }));
  return {
    status: 'matched', id: run.id, digest, completedAt: run.completedAt, specHash: run.specHash,
    verdict: run.verdict, checks, blockers: run.blockingReasonCount,
    bounded: run.engine?.limits?.boundedCount ?? null, unsupported: run.engine?.limits?.unsupportedCount ?? null,
    proposal: run.proposal ? {
      chainId: run.proposal.chainId, block: run.proposal.block, proxy: run.proposal.proxy,
      baselineAddress: run.proposal.baseline?.address, candidateAddress: run.proposal.candidate?.address,
    } : null,
  };
}

async function projectOutput(dir) {
  const root = await fs.realpath(dir);
  const out = await fs.realpath(path.join(root, 'out')).catch(() => {
    throw new Error('No built artifacts found. Reopen the Foundry project to build its artifacts.');
  });
  if (!within(root, out)) throw new Error('Foundry output resolves outside the open project.');
  return out;
}

async function projectABI(dir, name) {
  if (!isName(name)) throw new Error('Choose a contract from the open project.');
  return (await readArtifact(await projectOutput(dir), name)).artifact.abi;
}

async function compareUpgrade({ dir, baseline, candidate, evidence = null }) {
  if (!isName(baseline) || !isName(candidate) || baseline === candidate) {
    throw new Error('Choose two different contract names from the open project.');
  }
  const out = await projectOutput(dir);
  const [previous, next] = await Promise.all([readArtifact(out, baseline), readArtifact(out, candidate)]);
  const [before, after] = await Promise.all([describeArtifact(baseline, previous), describeArtifact(candidate, next)]);
  const beforeLinks = linkedLibraries(previous.artifact);
  const afterLinks = linkedLibraries(next.artifact);
  const matchedEvidence = inspectEvidence(evidence, before, after);
  return {
    before, after,
    interface: compareFunctions(previous.artifact, next.artifact),
    storage: inspectStorage(previous.artifact, next.artifact),
    libraries: beforeLinks && afterLinks ? {
      added: afterLinks.filter((library) => !beforeLinks.includes(library)),
      removed: beforeLinks.filter((library) => !afterLinks.includes(library)),
    } : null,
    evidence: matchedEvidence,
    behavioral: analyzeBehavioralDiff({
      baselineName: baseline,
      candidateName: candidate,
      baseArtifact: previous.artifact,
      candidateArtifact: next.artifact,
      matchedEvidence,
    }),
  };
}

module.exports = { compareUpgrade, projectABI };
