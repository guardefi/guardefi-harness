#!/usr/bin/env node
// Command-line entry to the core, used by the upgrade-gate scripts.
//   node core/cli.js prove <projectDir> <Contract> [Baseline]   -> one JSON line, exit 0 on SHIP
//   node core/cli.js spec-hash <projectDir>
const path = require('node:path');
const fs = require('node:fs/promises');
const { parseArgs } = require('node:util');
const { verifyEvidence } = require('./evidence');
const { verifyInvestigation, replayInvestigation } = require('./investigation');
const { prove, specHash } = require('./prove');
const { inspectProofCertificate } = require('./engine/proof-certificate');
const { archiveUpgradeProof, inspectUpgradeProof, replayUpgradeProof } = require('./engine/proof-replay');
const { packUpgradeProof, inspectProofPackage, replayProofPackage, verifyReviewerReceipt, attachReviewerReceipt } = require('./engine/proof-package');
const { reviewProofDeployment } = require('./deployment-review');
const { receiptFromEvidence, signReleaseReceipt, verifyReleaseReceipt } = require('./release-receipt');
const { runBehavioralUpgradeDiff } = require('./behavioral-diff');
const { verifyIntentFirewall } = require('./isl-firewall');
const { createSafeTransactionBundle } = require('./safe-multisig');
const { assessAuditContinuity } = require('./audit-continuity');
const { checkProtocolDependencies } = require('./dependency-intelligence');
const { evaluateOrgPolicy } = require('./org-policy');
const { verifyRevocationList } = require('./revocation');
const { monitorReceiptAssumptions } = require('./assumption-monitor');
const { reconcileDeployedRelease } = require('./reconciliation');
const { inspectSafePreflight } = require('./safe-preflight');

const { deploymentTarget } = require('./engine/deployment');

const MAX_ARCHIVE_BYTES = 256 * 1024 * 1024;
const DEPLOYMENT_OPTIONS = Object.fromEntries(['rpc', 'chain', 'block', 'proxy', 'proxy-admin', 'baseline-impl', 'candidate-impl']
  .map((name) => [name, { type: 'string' }]));

async function readArchive(file) {
  const input = await fs.open(file, 'r');
  try {
    const stat = await input.stat();
    if (!stat.isFile() || stat.size > MAX_ARCHIVE_BYTES) throw new Error('Expected a regular archive file of at most 256 MiB.');
    return JSON.parse(await input.readFile('utf8'));
  } finally {
    await input.close();
  }
}

function printArchive(record) {
  const json = JSON.stringify(record);
  if (Buffer.byteLength(json) > MAX_ARCHIVE_BYTES) throw new Error('Archive exceeds 256 MiB.');
  console.log(json);
}

async function main() {
  const [cmd, dirArg, contract, baseline] = process.argv.slice(2);
  if (cmd === 'verify-receipt') {
    const { values, positionals } = parseArgs({
      args: process.argv.slice(3), allowPositionals: true,
      options: {
        expected: { type: 'string' },
        'public-key': { type: 'string' },
        'require-decision': { type: 'string' },
        'allow-unsigned': { type: 'boolean' },
      },
    });
    if (positionals.length !== 1) {
      throw new Error('Usage: verify-receipt <receipt.json> (--expected <sha256> | --public-key <pem> | --allow-unsigned) [--require-decision SHIP|REVIEW|NO_SHIP]');
    }
    // Without a trust anchor a receipt is only self-consistent JSON that anyone can produce.
    if (!values.expected && !values['public-key'] && !values['allow-unsigned']) {
      throw new Error('verify-receipt needs a trust anchor: --public-key <pem> or --expected <sha256>. Pass --allow-unsigned to check integrity only.');
    }
    const receipt = await readArchive(positionals[0]);
    const trustedPublicKey = values['public-key'] ? await fs.readFile(values['public-key']) : undefined;
    const result = verifyReleaseReceipt(receipt, {
      expectedDigest: values.expected,
      trustedPublicKey,
      requireDecision: values['require-decision'],
    });
    printArchive(result);
    return;
  }
  if (cmd === 'issue-receipt') {
    const { values, positionals } = parseArgs({
      args: process.argv.slice(3), allowPositionals: true,
      options: {
        signer: { type: 'string' },
        role: { type: 'string' },
        'private-key': { type: 'string' },
      },
    });
    if (positionals.length !== 1) {
      throw new Error('Usage: issue-receipt <evidence.json> [--signer <id> --private-key <pem> [--role <role>]]');
    }
    const evidence = await readArchive(positionals[0]);
    let receipt = receiptFromEvidence(evidence);
    if (values['private-key']) {
      if (!values.signer) throw new Error('Passing --private-key requires --signer.');
      const privateKey = await fs.readFile(values['private-key']);
      receipt = signReleaseReceipt(receipt, { signer: values.signer, role: values.role || 'verifier', privateKey });
    }
    printArchive(receipt);
    process.exitCode = receipt.decision === 'NO_SHIP' ? 1 : 0;
    return;
  }
  if (cmd === 'behavioral-diff') {
    const { values, positionals } = parseArgs({
      args: process.argv.slice(3), allowPositionals: true,
      options: { 'artifacts-only': { type: 'boolean' } },
    });
    if (positionals.length !== 3) {
      throw new Error('Usage: behavioral-diff <projectDir> <Baseline> <Candidate> [--artifacts-only]');
    }
    const [proj, baseName, candName] = positionals;
    const result = await runBehavioralUpgradeDiff({
      dir: path.resolve(proj),
      baseline: baseName,
      candidate: candName,
      artifactsOnly: Boolean(values['artifacts-only']),
    });
    printArchive(result);
    process.exitCode = result.diff.recommendedDecision === 'NO_SHIP' ? 1 : 0;
    return;
  }
  if (cmd === 'verify-intent') {
    const { values, positionals } = parseArgs({
      args: process.argv.slice(3), allowPositionals: true,
      options: {
        isl: { type: 'string', multiple: true },
        link: { type: 'string', multiple: true },
      },
    });
    if (positionals.length < 2 || positionals.length > 3 || !values.isl?.length) {
      throw new Error('Usage: verify-intent <projectDir> <Candidate> [Baseline] --isl <policy.isl> [--link <field>=<Contract>]');
    }
    const [proj, candName, baseName] = positionals;
    const { openProject } = require('./prove');
    const fsSync = require('node:fs');
    const resolvedDir = path.resolve(proj);
    await openProject(resolvedDir);
    const findArt = (name) => {
      const outDir = path.join(resolvedDir, 'out');
      for (const folder of fsSync.readdirSync(outDir)) {
        if (folder === 'build-info') continue;
        const p = path.join(outDir, folder, `${name}.json`);
        if (fsSync.existsSync(p)) return JSON.parse(fsSync.readFileSync(p, 'utf8'));
      }
      throw new Error(`Built artifact not found for ${name}`);
    };
    const links = (values.link || []).map((spec) => {
      const eq = spec.indexOf('=');
      if (eq <= 0 || eq === spec.length - 1) {
        throw new Error(`Invalid --link "${spec}"; expected <field>=<Contract>.`);
      }
      const field = spec.slice(0, eq).trim();
      const targetName = spec.slice(eq + 1).trim();
      return { field, contract: targetName, artifact: findArt(targetName) };
    });
    const islSpecs = await Promise.all(values.isl.map(async (f) => ({ name: path.basename(f), source: await fs.readFile(f, 'utf8') })));
    const report = await verifyIntentFirewall({
      dir: resolvedDir,
      candidate: candName,
      baseline: baseName || null,
      candidateArtifact: findArt(candName),
      baseArtifact: baseName ? findArt(baseName) : null,
      islSpecs,
      links,
    });
    printArchive(report);
    process.exitCode = report.decision === 'NO_SHIP' ? 1 : 0;
    return;
  }
  if (cmd === 'safe-bundle') {
    const { values, positionals } = parseArgs({
      args: process.argv.slice(3), allowPositionals: true,
      options: {
        safe: { type: 'string' },
        proxy: { type: 'string' },
        'proxy-admin': { type: 'string' },
        candidate: { type: 'string' },
        'chain-id': { type: 'string' },
        init: { type: 'string' },
        kind: { type: 'string' },
        'allow-review': { type: 'boolean' },
      },
    });
    if (positionals.length !== 1 || !values.safe || !values.proxy || !values.candidate) {
      throw new Error('Usage: safe-bundle <receipt.json> --safe <0x...> --proxy <0x...> --candidate <0x...> [--chain-id <id>] [--init <0x...>] [--allow-review]');
    }
    const receipt = await readArchive(positionals[0]);
    const bundle = createSafeTransactionBundle({
      safeAddress: values.safe,
      chainId: values['chain-id'],
      proxy: values.proxy,
      proxyAdmin: values['proxy-admin'] || null,
      candidateAddress: values.candidate,
      initCalldata: values.init || '0x',
      upgradeKind: values.kind || 'erc1967-uups',
      receipt,
      allowReview: Boolean(values['allow-review']),
    });
    printArchive(bundle);
    return;
  }
  if (cmd === 'audit-continuity') {
    const { values, positionals } = parseArgs({
      args: process.argv.slice(3), allowPositionals: true,
      options: { receipt: { type: 'string' }, diff: { type: 'string' } },
    });
    if (positionals.length !== 1 || !values.receipt) {
      throw new Error('Usage: audit-continuity <audit.json> --receipt <receipt.json> [--diff <diff.json>]');
    }
    const [auditBaseline, receipt, diff] = await Promise.all([
      readArchive(positionals[0]),
      readArchive(values.receipt),
      values.diff ? readArchive(values.diff) : null,
    ]);
    const report = assessAuditContinuity({
      auditBaseline,
      candidateBytecodeHash: receipt.subject?.candidate?.bytecodeHash,
      behavioralDiff: diff?.diff || diff,
      receipt,
    });
    printArchive(report);
    process.exitCode = report.overallStatus === 'INVALIDATED' ? 1 : 0;
    return;
  }
  if (cmd === 'check-dependencies') {
    const { values, positionals } = parseArgs({
      args: process.argv.slice(3), allowPositionals: true,
      options: { 'rpc-url': { type: 'string' }, block: { type: 'string' } },
    });
    const rpcUrl = values['rpc-url'] || process.env.GUARDEFI_RPC_URL;
    if (positionals.length !== 1 || !rpcUrl) {
      throw new Error('Usage: check-dependencies <manifest.json> --rpc-url <url> [--block <number>]');
    }
    const manifest = await readArchive(positionals[0]);
    const report = await checkProtocolDependencies({ manifest, rpcUrl, atBlock: values.block ?? null });
    printArchive(report);
    process.exitCode = report.overallStatus === 'ASSUMPTIONS_HOLD' ? 0 : 1;
    return;
  }
  if (cmd === 'evaluate-org-policy') {
    const { values, positionals } = parseArgs({
      args: process.argv.slice(3), allowPositionals: true,
      options: {
        policy: { type: 'string' },
        revocations: { type: 'string' },
        assumptions: { type: 'string' },
        audit: { type: 'string' },
        'admin-key': { type: 'string' },
        now: { type: 'string' },
      },
    });
    if (positionals.length !== 1 || !values.policy) {
      throw new Error('Usage: evaluate-org-policy <receipt.json> --policy <policy.json> [--revocations <rev.json>] [--assumptions <rep.json>] [--audit <aud.json>] [--admin-key <pem>] [--now <iso>]');
    }
    const [receipt, policy, revocationList, assumptionReport, auditContinuity, trustedAdminPublicKey] = await Promise.all([
      readArchive(positionals[0]),
      readArchive(values.policy),
      values.revocations ? readArchive(values.revocations) : null,
      values.assumptions ? readArchive(values.assumptions) : null,
      values.audit ? readArchive(values.audit) : null,
      values['admin-key'] ? fs.readFile(values['admin-key']) : null,
    ]);
    const result = evaluateOrgPolicy({
      policy, trustedAdminPublicKey, receipt, revocationList, assumptionReport, auditContinuity,
      now: values.now || new Date().toISOString(),
    });
    printArchive(result);
    process.exitCode = result.executionAuthorized ? 0 : 1;
    return;
  }
  if (cmd === 'monitor-assumptions') {
    const { values, positionals } = parseArgs({
      args: process.argv.slice(3), allowPositionals: true,
      options: { 'rpc-url': { type: 'string' }, block: { type: 'string' } },
    });
    const rpcUrl = values['rpc-url'] || process.env.GUARDEFI_RPC_URL;
    if (positionals.length !== 1 || !rpcUrl) {
      throw new Error('Usage: monitor-assumptions <receipt.json> --rpc-url <url> [--block <number>]');
    }
    const receipt = await readArchive(positionals[0]);
    const report = await monitorReceiptAssumptions({ receipt, rpcUrl, atBlock: values.block ?? null });
    printArchive(report);
    process.exitCode = report.assumptionStatus === 'ASSUMPTIONS_HOLD' ? 0 : 1;
    return;
  }
  if (cmd === 'reconcile-release') {
    const { values, positionals } = parseArgs({
      args: process.argv.slice(3), allowPositionals: true,
      options: { 'rpc-url': { type: 'string' }, tx: { type: 'string' }, isl: { type: 'string', multiple: true }, block: { type: 'string' } },
    });
    const rpcUrl = values['rpc-url'] || process.env.GUARDEFI_RPC_URL;
    if (positionals.length !== 1 || !rpcUrl) {
      throw new Error('Usage: reconcile-release <receipt.json> --rpc-url <url> [--tx <0x...>] [--isl <file.isl>] [--block <number>]');
    }
    const receipt = await readArchive(positionals[0]);
    const islSources = values.isl ? await Promise.all(values.isl.map((f) => fs.readFile(f, 'utf8'))) : [];
    const report = await reconcileDeployedRelease({
      receipt, txHash: values.tx || null, rpcUrl, islSources, atBlock: values.block ?? null,
    });
    printArchive(report);
    process.exitCode = report.matchesAuthorizedRelease ? 0 : 1;
    return;
  }
  if (cmd === 'verify-revocation') {
    const { values, positionals } = parseArgs({
      args: process.argv.slice(3), allowPositionals: true,
      options: { 'public-key': { type: 'string' } },
    });
    if (positionals.length !== 1) throw new Error('Usage: verify-revocation <revocations.json> [--public-key <pem>]');
    const packet = await readArchive(positionals[0]);
    const trustedRevokerKeys = values['public-key'] ? [await fs.readFile(values['public-key'])] : null;
    printArchive(verifyRevocationList(packet, { trustedRevokerKeys }));
    return;
  }
  if (cmd === 'safe-preflight') {
    const { values, positionals } = parseArgs({
      args: process.argv.slice(3), allowPositionals: true,
      options: {
        'rpc-url': { type: 'string' },
        guard: { type: 'string' },
        'min-threshold': { type: 'string' },
        attester: { type: 'string', multiple: true },
        block: { type: 'string' },
      },
    });
    const rpcUrl = values['rpc-url'] || process.env.GUARDEFI_RPC_URL;
    if (positionals.length !== 1 || !rpcUrl) {
      throw new Error('Usage: safe-preflight <safeAddress> --rpc-url <url> [--guard <0x...>] [--min-threshold <n>] [--attester <0x...>]');
    }
    const report = await inspectSafePreflight({
      safeAddress: positionals[0],
      rpcUrl,
      atBlock: values.block ?? null,
      policy: {
        minSafeThreshold: values['min-threshold'] ? Number(values['min-threshold']) : 2,
        expectedGuard: values.guard || null,
        guardAttesters: values.attester || [],
      },
    });
    printArchive(report);
    process.exitCode = report.status === 'SAFE_PREFLIGHT_PASSED' ? 0 : 1;
    return;
  }
  if (cmd === 'review-proof-deployment') {
    const { values, positionals } = parseArgs({
      args: process.argv.slice(3), allowPositionals: true,
      options: { expected: { type: 'string' }, target: { type: 'string' } },
    });
    if (positionals.length !== 1 || !values.expected || !values.target) {
      throw new Error('Usage: review-proof-deployment <package.json> --expected <sha256> --target <target.json>');
    }
    const rpcUrl = process.env.GUARDEFI_REPLAY_RPC;
    if (!rpcUrl) throw new Error('Set GUARDEFI_REPLAY_RPC to the review chain endpoint.');
    const [packet, target] = await Promise.all([readArchive(positionals[0]), readArchive(values.target)]);
    printArchive(await reviewProofDeployment({ packet, expected: values.expected.toLowerCase(), target, rpcUrl }));
    process.exitCode = 1;
    return;
  }
  if (['pack-proof-package', 'inspect-proof-package', 'replay-proof-package', 'verify-proof-reviewer', 'attach-proof-reviewer'].includes(cmd)) {
    const { values, positionals } = parseArgs({
      args: process.argv.slice(3), allowPositionals: true,
      options: { expected: { type: 'string' }, project: { type: 'string' }, isl: { type: 'string' },
        receipt: { type: 'string' }, 'public-key': { type: 'string' } },
    });
    if (positionals.length !== 1 || !values.expected) throw new Error('Pass one archive or package and an independently obtained --expected digest.');
    const packet = await readArchive(positionals[0]);
    const expected = values.expected.toLowerCase();
    if (cmd === 'pack-proof-package') {
      if (!values.project || !values.isl) throw new Error('Packing requires --project and --isl.');
      printArchive(packUpgradeProof(path.resolve(values.project), packet, expected, await fs.readFile(values.isl, 'utf8')));
    } else if (cmd === 'replay-proof-package') {
      const receipt = await replayProofPackage(packet, expected);
      console.log(JSON.stringify(receipt));
      process.exitCode = receipt.replay.status === 'MATCHED' ? 0 : 1;
    } else {
      const body = inspectProofPackage(packet, expected);
      if (['verify-proof-reviewer', 'attach-proof-reviewer'].includes(cmd)) {
        if (!values.receipt || !values['public-key']) throw new Error('Reviewer verification requires --receipt and --public-key.');
        const receipt = await readArchive(values.receipt);
        const publicKey = await fs.readFile(values['public-key']);
        if (cmd === 'attach-proof-reviewer') {
          printArchive(attachReviewerReceipt(packet, expected, receipt, publicKey));
        } else {
          const verified = verifyReviewerReceipt(receipt, { publicKey, packageDigest: expected, archive: body.archive });
          console.log(JSON.stringify({ verified, authorization: body.authorization.status }));
          process.exitCode = verified ? 0 : 1;
        }
      } else {
        console.log(JSON.stringify({ digest: expected, compilation: body.compilation, isl: body.isl,
          authorization: body.authorization, attachedReceipts: body.receipts.length }));
      }
    }
    return;
  }
  if (cmd === 'archive-upgrade-proof') {
    const { values, positionals } = parseArgs({
      args: process.argv.slice(3), allowPositionals: true,
      options: { init: { type: 'string' }, policy: { type: 'string' }, ...DEPLOYMENT_OPTIONS },
    });
    if (positionals.length !== 3) throw new Error('Usage: archive-upgrade-proof <project> <candidate> <baseline> [--init <hex>] [--policy <json>] [--rpc URL --chain ID --block N --proxy ADDR --proxy-admin ADDR --baseline-impl ADDR --candidate-impl ADDR]');
    const [project, candidate, baseline] = positionals;
    const policy = values.policy ? JSON.parse(await fs.readFile(values.policy, 'utf8')) : null;
    const archive = await archiveUpgradeProof(path.resolve(project), { candidate, baseline, init: values.init, policy, deployment: await deploymentTarget(values) });
    printArchive(archive);
    return;
  }
  if (['inspect-upgrade-proof', 'replay-upgrade-proof'].includes(cmd)) {
    const { values, positionals } = parseArgs({
      args: process.argv.slice(3), allowPositionals: true,
      options: { expected: { type: 'string' }, project: { type: 'string' }, rpc: { type: 'string' } },
    });
    const replay = cmd === 'replay-upgrade-proof';
    if (positionals.length !== 1 || !values.expected || replay !== Boolean(values.project)) {
      throw new Error(`Usage: ${cmd} <archive.json> --expected <sha256>${replay ? ' --project <project>' : ''}`);
    }
    const packet = await readArchive(positionals[0]);
    const expected = values.expected.toLowerCase();
    if (!replay) {
      const { manifest, toolchain, report } = inspectUpgradeProof(packet, expected);
      console.log(JSON.stringify({ digest: expected, manifest, toolchain, verdict: report.verdict, checkerReplay: 'required' }));
    } else {
      const result = await replayUpgradeProof(path.resolve(values.project), packet, expected, { rpcUrl: values.rpc ?? null });
      console.log(JSON.stringify(result));
      process.exitCode = result.status === 'MATCHED' ? 0 : 1;
    }
    return;
  }
  if (['inspect-proof-certificate', 'verify-evidence', 'verify-investigation', 'replay-investigation'].includes(cmd)) {
    if (!dirArg || (contract !== undefined && (contract !== '--expected' || !/^[0-9a-f]{64}$/i.test(baseline || ''))) || process.argv.length > 6) {
      console.error(`usage: cli.js ${cmd} <packet.json> [--expected <sha256>]`);
      process.exitCode = 2;
      return;
    }
    try {
      const packet = JSON.parse(await fs.readFile(dirArg, 'utf8'));
      if (cmd === 'inspect-proof-certificate') {
        console.log(JSON.stringify(inspectProofCertificate(packet, baseline?.toLowerCase())));
      } else if (cmd === 'verify-evidence') {
        const digest = verifyEvidence(packet, baseline?.toLowerCase());
        console.log(JSON.stringify({ valid: true, digest, runId: packet.run.id }));
      } else {
        const digest = verifyInvestigation(packet, baseline?.toLowerCase());
        let replay;
        if (cmd === 'replay-investigation') {
          if (!process.env.GUARDEFI_REPLAY_RPC) throw new Error('Set GUARDEFI_REPLAY_RPC to a historical RPC endpoint for this chain.');
          replay = await replayInvestigation(packet, process.env.GUARDEFI_REPLAY_RPC);
        }
        console.log(JSON.stringify({ valid: true, digest, replay }));
      }
    } catch (error) {
      console.error(JSON.stringify({ valid: false, error: error.message }));
      process.exitCode = 1;
    }
    return;
  }
  const dir = path.resolve(dirArg || '.');
  if (cmd === 'spec-hash') {
    console.log(await specHash(dir));
  } else if (cmd === 'prove') {
    const { values, positionals } = parseArgs({ args: process.argv.slice(3), allowPositionals: true, options: DEPLOYMENT_OPTIONS });
    const r = await prove(path.resolve(positionals[0] || '.'), positionals[1], positionals[2], { deployment: await deploymentTarget(values) });
    console.log(JSON.stringify({ contract: r.contract, verdict: r.verdict, codehash: r.codehash, reasons: r.reasons, engine: r.engineReport, integrity: r.integrity, certificate: r.certificate, project: r.project, deployment: r.deployment }));
    process.exitCode = r.verdict === 'SHIP' ? 0 : 1;
  } else {
    console.error('usage: cli.js prove|spec-hash|archive-upgrade-proof|inspect-upgrade-proof|replay-upgrade-proof|pack-proof-package|inspect-proof-package|replay-proof-package|review-proof-deployment|verify-proof-reviewer|attach-proof-reviewer|inspect-proof-certificate|verify-evidence|verify-investigation|replay-investigation');
    process.exitCode = 2;
  }
}

main().catch((e) => {
  const result = process.argv[2] === 'review-proof-deployment'
    ? { verdict: 'INCONCLUSIVE', authorization: 'BLOCKED' } : { verdict: 'UNVERIFIED' };
  console.log(JSON.stringify({ ...result, reasons: [e.message] }));
  process.exitCode = 1;
});
