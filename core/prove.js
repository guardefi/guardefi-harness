// Verify one candidate implementation of a protocol
// project. A project is a Foundry folder, or a Hardhat folder proven in a
// temporary Foundry workspace (see ./hardhat). With one spec/*.spec.json it also
// needs a Halmos harness contract named Spec_<Contract> for every candidate.
// With no spec, only the generic upgrade checks run, against a baseline.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { run, cast, isName, runHalmos } = require('./tools');
const { upgradeChecks } = require('./generic');
const { verifyUpgrade } = require('./engine');
const { assessIntegrity } = require('./engine/integrity');
const { hasLibraryDependencies: hasExternalLibraries } = require('./engine/bytecode');
const { verifyIntentFirewall } = require('./isl-firewall');
const { isHardhat, hardhatWorkspace } = require('./hardhat');

const HARNESS = 'Spec_';
/** What a proxy is bound to when the project has no spec file. */
const GENERIC_SPEC = 'GuardeFi.GenericUpgradeChecks.v1';

function specPath(dir) {
  const specDir = path.join(dir, 'spec');
  const files = fs.existsSync(specDir) ? fs.readdirSync(specDir).filter((f) => f.endsWith('.spec.json')) : [];
  if (files.length > 1) throw new Error(`expected at most one spec/*.spec.json, found ${files.length}`);
  return files.length ? path.join(specDir, files[0]) : null;
}

function loadSpec(dir) {
  const file = specPath(dir);
  if (!file) return { file: null, spec: null, bytes: null };
  const bytes = fs.readFileSync(file);
  const spec = JSON.parse(bytes.toString('utf8'));
  for (const key of ['allowedFunctions', 'properties']) {
    if (!Array.isArray(spec[key]) || spec[key].length === 0) throw new Error(`spec is missing ${key}`);
  }
  if (!spec.twins || Object.keys(spec.twins).length === 0) throw new Error('spec is missing twins');
  if (spec.status === 'draft' || spec.authorized === false) throw new Error(`${path.relative(dir, file)} is an unreviewed draft (status: draft / authorized: false); review it, then delete both fields`);
  return { file, spec, bytes };
}

function islPaths(dir) {
  const specDir = path.join(dir, 'spec');
  if (!fs.existsSync(specDir)) return [];
  return fs.readdirSync(specDir).filter((f) => f.endsWith('.isl')).sort().map((f) => path.join(specDir, f));
}

function loadISLSpecs(dir, explicitPaths = null) {
  const files = explicitPaths ? explicitPaths.map((p) => path.resolve(dir, p)) : islPaths(dir);
  // An optional project adapter next to a behavior policy (<name>.adapter.sol) enables deployed-state checks.
  return files.map((file) => {
    const adapterFile = file.replace(/\.isl$/, '.adapter.sol');
    return { file, name: path.basename(file), source: fs.readFileSync(file, 'utf8'),
      adapter: adapterFile !== file && fs.existsSync(adapterFile) ? fs.readFileSync(adapterFile, 'utf8') : null };
  });
}

function islCombinedDigest(islSpecs) {
  const digests = islSpecs.map(({ source }) => crypto.createHash('sha256').update(source, 'utf8').digest('hex'));
  return crypto.createHash('sha256').update(digests.join(':'), 'utf8').digest('hex');
}

/** The value fixed in the proxy: keccak256 of the spec file's raw bytes, ISL digest, or the generic marker. */
async function specHash(dir) {
  const file = specPath(dir);
  if (file) return hashSpecBytes(fs.readFileSync(file));
  const islSpecs = loadISLSpecs(dir);
  if (islSpecs.length) return cast(['keccak', '0x' + Buffer.from(islCombinedDigest(islSpecs), 'utf8').toString('hex')]);
  return hashSpecBytes(null);
}

function hashSpecBytes(bytes) {
  return cast(['keccak', bytes ? '0x' + bytes.toString('hex') : GENERIC_SPEC]);
}

/** Path of the one build artifact for a contract name. */
function artifactPath(dir, contract) {
  const out = path.join(dir, 'out');
  const hits = fs
    .readdirSync(out)
    .filter((d) => d !== 'build-info')
    .map((d) => path.join(out, d, `${contract}.json`))
    .filter((p) => fs.existsSync(p));
  if (hits.length !== 1) throw new Error(`expected one build artifact for ${contract}, found ${hits.length}`);
  return hits[0];
}

async function build(dir) {
  // The storage layout is needed by the generic upgrade checks.
  const r = await run('forge', ['build', '--root', dir, '--extra-output', 'storageLayout']);
  if (r.code !== 0) throw new Error('forge build failed:\n' + (r.stderr || r.stdout).trim().split('\n').slice(-12).join('\n'));
}

/**
 * Run `fn(root, project)` on a Foundry root for `dir`: the folder itself, or a
 * temporary workspace for a Hardhat project. `names` are the contracts to prove.
 */
async function withProject(dir, names, fn) {
  if (fs.existsSync(path.join(dir, 'foundry.toml'))) return fn(dir, { kind: 'foundry' });
  if (!isHardhat(dir)) throw new Error('not a Foundry or Hardhat project (no foundry.toml or hardhat.config.*)');
  const workspace = hardhatWorkspace(dir, names);
  try {
    return await fn(workspace.root, workspace.project, workspace);
  } finally {
    workspace.cleanup();
  }
}

/** Open a project: build it and list the contracts that can be proven. */
async function openProject(dir) {
  return withProject(dir, [], (root) => openIn(dir, root));
}

async function openIn(dir, root) {
  const { file, spec, bytes } = loadSpec(dir);
  const islSpecs = file ? [] : loadISLSpecs(dir);
  await build(root);
  const sources = sourceContracts(root);
  const computedSpecHash = file
    ? await hashSpecBytes(bytes)
    : islSpecs.length
      ? await cast(['keccak', '0x' + Buffer.from(islCombinedDigest(islSpecs), 'utf8').toString('hex')])
      : await hashSpecBytes(null);
  return {
    dir,
    name: spec?.name || path.basename(dir),
    specFile: file ? path.relative(dir, file) : islSpecs.length ? path.relative(dir, islSpecs[0].file) : null,
    islFiles: islSpecs.map((s) => path.relative(dir, s.file)),
    specHash: computedSpecHash,
    properties: spec ? spec.properties : [],
    allowedFunctions: spec ? spec.allowedFunctions : [],
    // With a spec.json: contracts from src/ that have a Spec_<Contract> harness; with ISL or generic: all src/ contracts.
    candidates: spec ? sources.filter((name) => hasArtifact(root, HARNESS + name)) : sources,
    // What a candidate can be compared with by the generic upgrade checks.
    baselines: sources,
  };
}

/** Names of the deployable contracts that come from src/. */
function sourceContracts(dir) {
  const out = path.join(dir, 'out');
  const names = [];
  for (const d of fs.readdirSync(out)) {
    if (d === 'build-info') continue;
    for (const f of fs.readdirSync(path.join(out, d))) {
      const name = f.replace(/\.json$/, '');
      if (isSourceContract(dir, name)) names.push(name);
    }
  }
  return names.sort();
}

function hasArtifact(dir, contract) {
  try {
    artifactPath(dir, contract);
    return true;
  } catch {
    return false;
  }
}

/** The src/ contract whose built runtime code has this hash, or null. */
async function contractByCodehash(project, codehash) {
  return withProject(project, [], (dir) => codehashIn(dir, codehash));
}

async function codehashIn(dir, codehash) {
  await build(dir);
  for (const name of sourceContracts(dir)) {
    const art = JSON.parse(fs.readFileSync(artifactPath(dir, name), 'utf8'));
    if (!/^(0x)?[0-9a-f]*$/i.test(art.deployedBytecode.object)) continue;
    if ((await cast(['keccak', art.deployedBytecode.object])).toLowerCase() === codehash.toLowerCase()) return name;
  }
  return null;
}

/** The project's source folder from foundry.toml (default src). */
function sourceFolder(dir) {
  const toml = fs.readFileSync(path.join(dir, 'foundry.toml'), 'utf8');
  const profile = toml.split(/^\[/m).find((s) => s.startsWith('profile.default]')) || '';
  return profile.match(/^\s*src\s*=\s*["']([^"'/]+)\/?["']/m)?.[1] || 'src';
}

/** True when the contract comes from the source folder (not the test folder) and has code. */
function isSourceContract(dir, contract) {
  try {
    const art = JSON.parse(fs.readFileSync(artifactPath(dir, contract), 'utf8'));
    return String(art.ast?.absolutePath || '').startsWith(sourceFolder(dir) + '/') && art.deployedBytecode?.object?.length > 2;
  } catch {
    return false;
  }
}

/**
 * Each broken twin must fail its named check, or that check proves nothing.
 * Result is cached per (test folder, spec) content so it runs once per change.
 */
async function checkTeeth(dir, spec, bytes, strict) {
  const h = crypto.createHash('sha256').update(bytes);
  const testDir = path.join(dir, 'test');
  for (const f of fs.readdirSync(testDir).sort()) h.update(fs.readFileSync(path.join(testDir, f)));
  const marker = path.join(dir, 'cache', `teeth.${strict ? 'strict-v1.' : ''}${h.digest('hex')}`);
  if (fs.existsSync(marker)) return [];
  const problems = [];
  for (const [twin, check] of Object.entries(spec.twins)) {
    const res = await runHalmos(dir, twin);
    // The twin must have run this check and failed it.
    const result = res[check];
    if (!result || result.proven || (strict && (result.exitcode !== 1 || !result.validModel))) problems.push(`spec check ${check} did not refute its broken twin ${twin}`);
  }
  if (problems.length === 0) {
    fs.mkdirSync(path.dirname(marker), { recursive: true });
    fs.writeFileSync(marker, '');
  }
  return problems;
}

/**
 * `baseline` is the implementation this one replaces. With it the generic
 * upgrade checks run. A project without a spec has nothing else, so there the
 * baseline is required. `deployment` is the deployed transparent proxy at a
 * pinned block (see ./engine/deployment); it goes to the upgrade engine.
 */
// `deploymentRead` optionally replaces the deployment checks' single-RPC reader (e.g. a provider quorum).
async function prove(project, contract, baseline, { strict = false, islFiles = null, deployment = null, deploymentRead = null } = {}) {
  if (!isName(contract)) throw new Error('bad contract name');
  if (baseline && !isName(baseline)) throw new Error('bad baseline name');
  const { spec, bytes } = loadSpec(project);
  const islSpecs = spec && !islFiles ? [] : loadISLSpecs(project, islFiles);
  if (strict && ((!spec && !islSpecs.length) || !baseline)) throw new Error('Protocol Firewall requires a project spec and a live baseline.');
  if (!spec && !islSpecs.length && !baseline) throw new Error('this project has no spec, so it needs the implementation being replaced to compare with');
  if (baseline === contract) throw new Error('the baseline must be a different contract');
  if (deployment && (spec || !baseline)) throw new Error('deployment evidence is checked by the upgrade engine, which runs only without a spec.json and with a baseline');
  return withProject(project, [contract, baseline], (dir, projectInfo, workspace) =>
    proveIn(dir, { contract, baseline, strict, spec, bytes, islSpecs, deployment, deploymentRead, projectInfo, workspace }));
}

async function proveIn(dir, { contract, baseline, strict, spec, bytes, islSpecs, deployment, deploymentRead, projectInfo, workspace }) {
  await build(dir);
  const artifact = JSON.parse(fs.readFileSync(artifactPath(dir, contract), 'utf8'));
  // A Hardhat project: the code proven must be the code Hardhat built.
  if (workspace) {
    const names = { [contract]: artifact };
    if (baseline) names[baseline] = JSON.parse(fs.readFileSync(artifactPath(dir, baseline), 'utf8'));
    projectInfo = { ...projectInfo, artifacts: workspace.crossCheck(names) };
  }
  // Artifact proofs can model libraries. Certificates do not bind their live
  // runtime identities yet, so this path must refuse linked implementations.
  if (hasExternalLibraries(artifact)) throw new Error('refusing certificate proof: external library runtime identities are not bound by this certificate');
  const reasons = [];
  const properties = [];
  let engineReport = null;
  let intentReport = null;
  let baselineBytecode = null;
  let policyViolation = false;

  if (spec) {
    // 1. The checks have teeth.
    const harnessProblems = await checkTeeth(dir, spec, bytes, strict);
    reasons.push(...harnessProblems);
    if (strict) properties.push({ name: 'Spec harness self-check', proven: !harnessProblems.length,
      status: harnessProblems.length ? 'unknown' : 'proven' });

    // 2. No function outside the spec, no fallback or receive.
    const beforeInterface = reasons.length;
    for (const fn of Object.keys(artifact.methodIdentifiers || {})) {
      if (!spec.allowedFunctions.includes(fn)) reasons.push(`function not in spec: ${fn}`);
    }
    for (const item of artifact.abi || []) {
      if (item.type === 'fallback' || item.type === 'receive') reasons.push(`function not in spec: ${item.type}`);
    }
    policyViolation = reasons.length > beforeInterface;

    if (strict) properties.push({ name: 'Approved contract interface', proven: reasons.length === beforeInterface,
      status: reasons.length === beforeInterface ? 'proven' : 'failed' });

    // 3. Every spec property proven for this implementation.
    const results = await runHalmos(dir, HARNESS + contract);
    for (const name of spec.properties) {
      const r = results[name];
      const proven = Boolean(r?.proven && (!strict || r.boundedLoops === 0));
      if (!proven) reasons.push(`not proven: ${name}`);
      const status = proven ? 'proven' : r?.exitcode === 1 && r.validModel ? 'failed' : 'unknown';
      // Engine 2.2: a valid counterexample to an approved spec property is a confirmed violation.
      if (status === 'failed') policyViolation = true;
      properties.push({ name, proven, status, counterexample: r && !r.proven ? r.counterexample : null });
    }
  }

  // Generic upgrade checks against the implementation being replaced.
  if (baseline) {
    const baseArtifact = JSON.parse(fs.readFileSync(artifactPath(dir, baseline), 'utf8'));
    if (hasExternalLibraries(baseArtifact)) throw new Error('refusing certificate proof: baseline external library runtime identities are not bound by this certificate');
    baselineBytecode = baseArtifact.deployedBytecode.object;
    for (const c of await upgradeChecks({ dir, contract, baseline, artifact, baseArtifact, strict })) {
      const name = `upgrade_${c.name}`;
      if (!c.proven) reasons.push(`not proven: ${name}`);
      if (['layout', 'opcodes'].includes(c.name) && !c.proven) policyViolation = true;
      properties.push({ ...c, name });
    }
    if (!spec && reasons.length === 0) {
      engineReport = await verifyUpgrade({ dir, artifact, baseArtifact, ...(deployment ? { deployment, ...(deploymentRead ? { deploymentRead } : {}) } : {}) });
      policyViolation ||= engineReport.verdict === 'NO_SHIP';
    }
  }

  if (islSpecs.length) {
    const baseArtifact = baseline ? JSON.parse(fs.readFileSync(artifactPath(dir, baseline), 'utf8')) : null;
    intentReport = await verifyIntentFirewall({
      dir,
      candidate: contract,
      baseline: baseline || null,
      candidateArtifact: artifact,
      baseArtifact,
      islSpecs,
    });
    if (intentReport.decision === 'NO_SHIP') policyViolation = true;
    for (const claim of intentReport.claims) {
      const proven = claim.outcome === 'satisfied' && claim.epistemicClass === 'PROVEN';
      const status = claim.outcome === 'violated'
        ? 'failed'
        : claim.epistemicClass === 'BOUNDED' && claim.outcome === 'satisfied'
          ? 'bounded'
          : proven ? 'proven' : 'unknown';
      if (!proven) reasons.push(`not proven: ${claim.id}`);
      properties.push({ name: claim.id, proven, status, counterexample: claim.counterexample || null });
    }
  }

  // The hash the chain will see for this exact build.
  const [codehash, baselineCodehash, verifiedSpecHash] = await Promise.all([
    cast(['keccak', artifact.deployedBytecode.object]),
    baselineBytecode === null ? null : cast(['keccak', baselineBytecode]),
    bytes
      ? hashSpecBytes(bytes)
      : islSpecs.length
        ? cast(['keccak', '0x' + Buffer.from(islCombinedDigest(islSpecs), 'utf8').toString('hex')])
        : hashSpecBytes(null),
  ]);

  const integrity = engineReport?.integrity || assessIntegrity(spec
    ? [{ name: 'spec-harness', status: reasons.length ? 'unresolved' : 'proven' }]
    : []);
  const certificate = !reasons.length && engineReport?.verdict === 'SHIP' ? engineReport.certificate : null;
  // Engine 2.2: a spec-based release ships when the harness has teeth, the interface is approved and every
  // spec property is proven by Halmos (bounded symbolic execution) with no outstanding reason. No PCU
  // deployment certificate is issued for this path; signing binds the release evidence instead.
  const specShip = Boolean(spec) && !reasons.length && !policyViolation &&
    properties.some((p) => spec.properties.includes(p.name)) &&
    spec.properties.every((name) => properties.some((p) => p.name === name && p.proven));
  if (!certificate && !specShip) {
    const finding = engineReport?.findings[0]?.detail || intentReport?.claims.find((c) => c.outcome === 'violated')?.detail;
    const unknown = engineReport?.notes.unsupported[0];
    reasons.push(finding || unknown || 'Proof integrity incomplete. No deployment proof certificate was issued.');
  }
  return {
    contract,
    baseline: baseline || null,
    verdict: policyViolation ? 'NO_SHIP' : certificate || specShip ? 'SHIP' : 'UNVERIFIED',
    assurance: certificate ? 'proof-certificate' : specShip ? 'spec-bounded' : null,
    codehash,
    baselineCodehash,
    specHash: verifiedSpecHash,
    reasons,
    properties,
    engineReport,
    intentReport,
    integrity,
    certificate,
    project: projectInfo,
    compiler: artifact.metadata?.compiler?.version ? { version: artifact.metadata.compiler.version, settings: artifact.metadata.settings ?? null } : null,
    // Deployment evidence as the engine checked it; unresolved when the engine did not run.
    deployment: deployment ? engineReport?.deployment ?? { status: 'unresolved', basis: 'Not evaluated: the upgrade engine did not run.', evidence: {}, problems: ['the upgrade engine did not run'] } : null,
  };
}

module.exports = { openProject, prove, specHash, contractByCodehash };
