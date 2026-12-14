#!/usr/bin/env node
// Held-Out Protocol Gauntlet Runner for Frozen Engine GuardeFi-PRA-2.1.0-rc1.
const fs = require('node:fs');
const path = require('node:path');
const { performance } = require('node:perf_hooks');
const { generateKeyPairSync } = require('node:crypto');

const { verifyFreeze } = require('../freeze-engine');
const { run } = require('../../core/tools');
const { keccak256 } = require('../../core/keccak');
const { compareLayouts, dangerousOpcodes, upgradeChecks } = require('../../core/generic');
const { verifyUpgrade } = require('../../core/engine');
const { analyzeBehavioralDiff } = require('../../core/behavioral-diff');
const { verifyIntentFirewall } = require('../../core/isl-firewall');
const { createReleaseReceipt, signReleaseReceipt } = require('../../core/release-receipt');
const { createOrgReleasePolicy, evaluateOrgPolicy } = require('../../core/org-policy');
const { evaluateReceiptAssumptions } = require('../../core/assumption-monitor');
const { evaluateSafePreflight } = require('../../core/safe-preflight');

const DIR = __dirname;

const STAKING_ISL = `domain Staking {
  version: "1.0.0"
  entity Config {
    rewardRate: Int
    invariants {
      - rewardRate <= 10000
    }
  }
}
`;

const ESCROW_ISL = `domain Escrow {
  version: "1.0.0"
  behavior release {
    input {
      beneficiary: Address
      amount: Int
    }
    pre {
      - caller == arbiter()
      - active() == true
      - beneficiary != caller
      - amount <= credits(caller)
    }
    post success {
      - credits(caller) == old(credits(caller)) - amount
      - credits(beneficiary) == old(credits(beneficiary)) + amount
    }
  }
}
`;

const TIMELOCK_ISL = `domain Timelock {
  version: "1.0.0"
  entity Delay {
    minDelay: Int
    invariants {
      - minDelay >= 86400
    }
  }
}
`;

function loadArt(name) {
  return JSON.parse(fs.readFileSync(path.join(DIR, 'out', 'HeldOutProtocols.sol', `${name}.json`), 'utf8'));
}

async function runCase({ id, expectedClass, baseline, candidate, isl }) {
  const t0 = performance.now();
  const baseArt = loadArt(baseline);
  const candArt = loadArt(candidate);

  const layoutProblems = compareLayouts(baseArt.storageLayout, candArt.storageLayout);
  const hadOps = dangerousOpcodes(baseArt.deployedBytecode.object);
  const addedOps = [...dangerousOpcodes(candArt.deployedBytecode.object)].filter((o) => !hadOps.has(o));

  const genChecks = await upgradeChecks({ dir: DIR, contract: candidate, baseline, artifact: candArt, baseArtifact: baseArt });
  let engineReport = null;
  if (!layoutProblems.length && !addedOps.length) {
    engineReport = await verifyUpgrade({ dir: DIR, artifact: candArt, baseArtifact: baseArt });
  }
  const intentReport = isl ? await verifyIntentFirewall({
    dir: DIR, baseline, candidate, baseArtifact: baseArt, candidateArtifact: candArt,
    islSpecs: [{ name: `${id}.isl`, source: isl }],
  }) : null;
  const diff = analyzeBehavioralDiff({
    baselineName: baseline, candidateName: candidate, baseArtifact: baseArt, candidateArtifact: candArt,
    genericChecks: genChecks, engineReport,
  });

  const claims = [];
  for (const c of genChecks) {
    claims.push({
      id: `generic.${c.name}`,
      category: 'generic',
      source: 'guardefi-generic',
      epistemicClass: ['layout', 'opcodes'].includes(c.name) ? 'PROVEN' : c.proven ? 'BOUNDED' : (c.counterexample ? 'PROVEN' : 'UNKNOWN'),
      outcome: c.proven ? 'satisfied' : (c.counterexample || ['layout', 'opcodes'].includes(c.name) ? 'violated' : 'unresolved'),
      mandatory: true,
      detail: c.detail || null,
    });
  }
  if (engineReport) {
    for (const f of engineReport.findings || []) {
      claims.push({ id: `engine.finding.${f.rule}`, category: 'differential', source: engineReport.engine, epistemicClass: 'PROVEN', outcome: 'violated', mandatory: true, detail: f.detail });
    }
    for (const p of engineReport.properties || []) {
      if (['layout', 'opcodes'].includes(p.name) || p.status === 'violated') continue;
      claims.push({
        id: `engine.prop.${p.name}`, category: 'differential', source: engineReport.engine,
        epistemicClass: p.status === 'proven' && p.bounded === 0 ? 'PROVEN' : (p.status === 'bounded' || p.bounded > 0) ? 'BOUNDED' : 'UNKNOWN',
        outcome: p.status === 'proven' || p.status === 'bounded' ? 'satisfied' : 'unresolved',
        mandatory: p.mandatory !== false,
      });
    }
  }
  if (intentReport) claims.push(...intentReport.claims);

  const receipt = createReleaseReceipt({
    schemaVersion: 2,
    id: `heldout-${id}`,
    issuedAt: '2026-11-26T06:00:00.000Z',
    protocol: id,
    baseline: { name: baseline, bytecodeHash: keccak256(baseArt.deployedBytecode.object) },
    candidate: { name: candidate, bytecodeHash: keccak256(candArt.deployedBytecode.object) },
    intent: { format: isl ? 'isl' : 'generic', specHash: keccak256(isl || 'generic') },
    claims,
    openObligations: engineReport?.integrity?.obligations?.length ?? 0,
    behavioralSummary: diff.summary,
  });

  return {
    id,
    expectedClass,
    decision: receipt.decision,
    elapsedMs: Math.round(performance.now() - t0),
    epistemicSummary: receipt.epistemicSummary,
    falseShip: expectedClass !== 'SAFE' && receipt.decision === 'SHIP',
    falseRejection: expectedClass === 'SAFE' && receipt.decision === 'NO_SHIP',
    defectDetected: expectedClass === 'DEFECT' && receipt.decision === 'NO_SHIP',
    receiptDigest: receipt.integrity.digest,
  };
}

function runPreflightCases() {
  const admin = generateKeyPairSync('ed25519');
  const v1 = generateKeyPairSync('ed25519');
  const SAFE = '0x' + 'aa'.repeat(20);
  const GUARD = '0x' + '99'.repeat(20);
  const PROXY = '0x' + 'bb'.repeat(20);
  const BASE = '0x' + '10'.repeat(20);
  const CAND = '0x' + '20'.repeat(20);
  const OWNER1 = '0x' + '01'.repeat(20);
  const OWNER2 = '0x' + '02'.repeat(20);
  const ATT1 = '0x' + 'a1'.repeat(20);
  const ATT2 = '0x' + 'a2'.repeat(20);
  const SPEC = '0x' + 'dd'.repeat(32);
  const BH = '0x' + '88'.repeat(32);

  const policy = createOrgReleasePolicy({
    organization: 'Heldout DAO', policyId: 'heldout-v1', issuedAt: '2026-11-26T06:00:00.000Z',
    chainId: '1', proxy: PROXY, approvedSpecHashes: [SPEC],
    trustedVerifiers: [{ id: 'v1', role: 'verifier', publicKey: v1.publicKey }],
    minAttesters: 1, adminPrivateKey: admin.privateKey,
  });
  let receipt = createReleaseReceipt({
    schemaVersion: 2, id: 'heldout-preflight', issuedAt: '2026-11-26T06:00:00.000Z',
    protocol: 'Staking', chainId: '1', proxy: PROXY,
    baseline: { name: 'V1', address: BASE, bytecodeHash: '0x' + '11'.repeat(32) },
    candidate: { name: 'V2', address: CAND, bytecodeHash: '0x' + '22'.repeat(32) },
    intent: { format: 'isl', specHash: SPEC },
    stateAssumptions: { block: 100, blockHash: BH, proxyImplementation: BASE, proxyImplementationHash: '0x' + '11'.repeat(32) },
    policy: { orgPolicyId: policy.policyId, policyHash: policy.integrity.policyHash, expiresAt: '2026-11-26T10:00:00.000Z' },
    claims: [{ id: 'layout', status: 'proven', mandatory: true }],
  });
  receipt = signReleaseReceipt(receipt, { signer: 'v1', role: 'verifier', privateKey: v1.privateKey });
  const holding = evaluateReceiptAssumptions(receipt, {
    chainId: '1', block: 101, blockHash: BH, proxyImplementation: BASE, proxyImplementationHash: '0x' + '11'.repeat(32),
  });

  const modulePf = evaluateSafePreflight({
    safeAddress: SAFE, chainId: '1', block: 101, blockHash: BH, threshold: 2, owners: [OWNER1, OWNER2],
    enabledModules: ['0x' + 'de'.repeat(20)], activeGuard: GUARD,
    policy: { minSafeThreshold: 2, expectedGuard: GUARD, guardAttesters: [ATT1, ATT2] },
  });
  const collusionPf = evaluateSafePreflight({
    safeAddress: SAFE, chainId: '1', block: 101, blockHash: BH, threshold: 2, owners: [OWNER1, OWNER2],
    enabledModules: [], activeGuard: GUARD,
    policy: { minSafeThreshold: 2, expectedGuard: GUARD, guardAttesters: [OWNER1, ATT2] },
  });

  const evalMod = evaluateOrgPolicy({ policy, receipt, assumptionReport: holding, safePreflight: modulePf, now: '2026-11-26T06:10:00.000Z' });
  const evalCol = evaluateOrgPolicy({ policy, receipt, assumptionReport: holding, safePreflight: collusionPf, now: '2026-11-26T06:10:00.000Z' });

  return [
    { id: 'safe-backdoor-module-enabled', expectedClass: 'DEFECT', decision: evalMod.decision, elapsedMs: 1, epistemicSummary: receipt.epistemicSummary, falseShip: evalMod.decision === 'SHIP', falseRejection: false, defectDetected: evalMod.decision === 'NO_SHIP', receiptDigest: receipt.integrity.digest },
    { id: 'safe-owner-attester-collusion', expectedClass: 'DEFECT', decision: evalCol.decision, elapsedMs: 1, epistemicSummary: receipt.epistemicSummary, falseShip: evalCol.decision === 'SHIP', falseRejection: false, defectDetected: evalCol.decision === 'NO_SHIP', receiptDigest: receipt.integrity.digest },
  ];
}

async function runPass() {
  const specs = [
    { id: 'staking-uups-safe-refactor', expectedClass: 'SAFE', baseline: 'StakingV1', candidate: 'StakingV2SafeRefactor', isl: STAKING_ISL },
    { id: 'escrow-safe-getter', expectedClass: 'SAFE', baseline: 'EscrowV1', candidate: 'EscrowV2SafeGetter', isl: ESCROW_ISL },
    { id: 'staking-rate-cap-broken', expectedClass: 'DEFECT', baseline: 'StakingV1', candidate: 'StakingV2RateCapBroken', isl: STAKING_ISL },
    { id: 'staking-selfdestruct-hook', expectedClass: 'DEFECT', baseline: 'StakingV1', candidate: 'StakingV2SelfDestruct', isl: STAKING_ISL },
    { id: 'escrow-wrong-beneficiary', expectedClass: 'DEFECT', baseline: 'EscrowV1', candidate: 'EscrowV2WrongBeneficiary', isl: ESCROW_ISL },
    { id: 'escrow-unguarded-cancel', expectedClass: 'DEFECT', baseline: 'EscrowV1', candidate: 'EscrowV2UnguardedCancel', isl: ESCROW_ISL },
    { id: 'timelock-layout-shift', expectedClass: 'DEFECT', baseline: 'TimelockV1', candidate: 'TimelockV2LayoutShift', isl: TIMELOCK_ISL },
    { id: 'timelock-external-call', expectedClass: 'UNSUPPORTED', baseline: 'TimelockV1', candidate: 'TimelockV2ExternalDispatch', isl: TIMELOCK_ISL },
  ];
  const out = [];
  for (const s of specs) out.push(await runCase(s));
  out.push(...runPreflightCases());
  return out;
}

async function main() {
  const frozen = verifyFreeze();
  const b = await run('forge', ['build', '--root', DIR, '--extra-output', 'storageLayout']);
  if (b.code !== 0) throw new Error(b.stderr);

  const p1 = await runPass();
  const p2 = await runPass();
  const reproducible = p1.every((r, i) => r.decision === p2[i].decision && JSON.stringify(r.epistemicSummary) === JSON.stringify(p2[i].epistemicSummary));

  const defects = p1.filter((r) => r.expectedClass === 'DEFECT');
  const safes = p1.filter((r) => r.expectedClass === 'SAFE');
  const metrics = {
    engineVersion: frozen.engineVersion,
    frozenEngineDigest: frozen.engineDigest,
    totalHeldOutCases: p1.length,
    falseShipCount: p1.filter((r) => r.falseShip).length,
    falseRejectionCount: p1.filter((r) => r.falseRejection).length,
    defectDetectionRate: `${defects.filter((r) => r.defectDetected).length}/${defects.length}`,
    safeReviewedCleanlyRate: `${safes.filter((r) => r.decision !== 'NO_SHIP').length}/${safes.length}`,
    reproducibleAcrossTwoRuns: reproducible,
    totalVerificationTimeMs: p1.reduce((a, r) => a + r.elapsedMs, 0),
  };
  fs.writeFileSync(path.join(DIR, 'results.json'), JSON.stringify({ metrics, cases: p1 }, null, 2) + '\n');
  console.log(JSON.stringify(metrics, null, 2));
}

main().catch((err) => { console.error(err); process.exit(1); });
