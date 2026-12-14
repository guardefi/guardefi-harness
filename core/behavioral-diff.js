// Behavioral Upgrade Diff (P0).
// Answers: "What can the protocol do after an upgrade that it could not do before?"
// Synthesizes ABI entrypoints, storage role slots, abstract EVM reachability,
// external-frame effects, and symbolic differential solver findings with explicit
// epistemic classes (PROVEN, BOUNDED, OBSERVED, UNKNOWN).
const fs = require('node:fs');
const { compareLayouts, dangerousOpcodes } = require('./generic');
const { analyze } = require('./engine/provenance');
const { summarizeExternalEffects } = require('./engine/external-effects');
const { createReleaseReceipt } = require('./release-receipt');

const ROLE_TYPE = /^(address( payable)?$|contract )/;
const CALL_OPCODES = ['CALL', 'CALLCODE', 'DELEGATECALL', 'STATICCALL', 'CREATE', 'CREATE2', 'SELFDESTRUCT'];

function abiParamType(param) {
  if (!param || typeof param.type !== 'string') return 'unknown';
  if (!param.type.startsWith('tuple')) return param.type;
  const parts = Array.isArray(param.components) ? param.components.map(abiParamType) : [];
  return `(${parts.join(',')})${param.type.slice('tuple'.length)}`;
}

function extractEntrypoints(abi = []) {
  const map = new Map();
  if (!Array.isArray(abi)) return map;
  for (const item of abi) {
    if (item?.type === 'receive' || item?.type === 'fallback') {
      map.set(`${item.type}()`, {
        kind: item.type,
        mutability: item.stateMutability === 'payable' ? 'payable' : 'nonpayable',
        payable: item.stateMutability === 'payable',
        mutating: true,
        outputs: [],
      });
      continue;
    }
    if (item?.type !== 'function' || typeof item.name !== 'string') continue;
    const inputs = Array.isArray(item.inputs) ? item.inputs.map(abiParamType) : [];
    const outputs = Array.isArray(item.outputs) ? item.outputs.map(abiParamType) : [];
    const sig = `${item.name}(${inputs.join(',')})`;
    const mutability = ['pure', 'view', 'nonpayable', 'payable'].includes(item.stateMutability)
      ? item.stateMutability
      : 'nonpayable';
    map.set(sig, {
      kind: 'function',
      mutability,
      payable: mutability === 'payable',
      mutating: mutability === 'nonpayable' || mutability === 'payable',
      outputs,
    });
  }
  return map;
}

function extractRoleSlots(layout) {
  if (!Array.isArray(layout?.storage) || !layout?.types) return null;
  const roles = new Map();
  for (const entry of layout.storage) {
    const typeInfo = layout.types[entry?.type];
    if (!typeInfo || typeof typeInfo.label !== 'string') continue;
    if (ROLE_TYPE.test(typeInfo.label)) {
      roles.set(`${entry.slot}:${entry.offset || 0}`, {
        label: entry.label,
        slot: String(entry.slot),
        offset: Number(entry.offset || 0),
        typeLabel: typeInfo.label,
      });
    }
  }
  return roles;
}

function inspectRuntime(artifact) {
  const hex = artifact?.deployedBytecode?.object;
  if (typeof hex !== 'string' || !/^0x(?:[0-9a-f]{2})+$/i.test(hex)) {
    return { valid: false, complete: false, opcodes: new Set(), features: new Set(), calls: [], delegatecalls: [], blockReads: [] };
  }
  let opcodes = new Set();
  try {
    opcodes = dangerousOpcodes(hex);
  } catch {
    opcodes = new Set();
  }
  const reach = analyze(hex, [], { features: true });
  return {
    valid: true,
    complete: Boolean(reach.complete),
    reason: reach.reason || null,
    opcodes,
    features: new Set(reach.features || []),
    calls: reach.calls || [],
    delegatecalls: reach.delegatecalls || [],
    blockReads: reach.blockReads || [],
    rawAnalysis: reach,
  };
}

/**
 * Compute a structured Behavioral Upgrade Diff from compiled Baseline and Candidate
 * Foundry artifacts, enriched by optional symbolic engine / generic check outputs
 * or a matched Release Evidence packet.
 */
function analyzeBehavioralDiff({
  baselineName = 'Baseline',
  candidateName = 'Candidate',
  baseArtifact,
  candidateArtifact,
  genericChecks = null,
  engineReport = null,
  matchedEvidence = null,
} = {}) {
  if (!baseArtifact || !candidateArtifact) {
    throw new Error('Behavioral diff requires baseline and candidate build artifacts.');
  }

  const deltas = [];
  const addDelta = (entry) => deltas.push({
    category: entry.category,
    severity: entry.severity || 'medium',
    change: entry.change,
    epistemicClass: entry.epistemicClass,
    impact: entry.impact,
    locus: entry.locus || null,
    witness: entry.witness || null,
  });

  // 1. ABI Entrypoint & Mutability Escalation Analysis (PROVEN compiler facts + UNKNOWN semantic behavior if unverified)
  const oldFns = extractEntrypoints(baseArtifact.abi);
  const newFns = extractEntrypoints(candidateArtifact.abi);
  const allSigs = [...new Set([...oldFns.keys(), ...newFns.keys()])].sort();

  for (const sig of allSigs) {
    const before = oldFns.get(sig);
    const after = newFns.get(sig);
    if (!before && after) {
      if (after.payable) {
        addDelta({
          category: 'fund-movement',
          severity: 'high',
          change: `New payable entrypoint ${sig} allows receiving ETH value that ${baselineName} did not expose.`,
          epistemicClass: 'PROVEN',
          impact: 'review-required',
          locus: sig,
        });
      } else if (after.mutating) {
        addDelta({
          category: 'privilege',
          severity: 'medium',
          change: `New state-mutating entrypoint ${sig} expands callable surface over ${baselineName}.`,
          epistemicClass: 'PROVEN',
          impact: 'review-required',
          locus: sig,
        });
      } else {
        addDelta({
          category: 'state-transition',
          severity: 'info',
          change: `Added read-only entrypoint ${sig} (${after.mutability}).`,
          epistemicClass: 'PROVEN',
          impact: 'compatible',
          locus: sig,
        });
      }
    } else if (before && !after) {
      addDelta({
        category: 'privilege',
        severity: before.mutating ? 'medium' : 'info',
        change: `Removed entrypoint ${sig} previously exposed by ${baselineName}.`,
        epistemicClass: 'PROVEN',
        impact: before.mutating ? 'review-required' : 'compatible',
        locus: sig,
      });
    } else if (before && after && before.mutability !== after.mutability) {
      const becamePayable = !before.payable && after.payable;
      const becameMutating = !before.mutating && after.mutating;
      addDelta({
        category: becamePayable ? 'fund-movement' : 'state-transition',
        severity: becamePayable || becameMutating ? 'high' : 'info',
        change: `${sig} mutability changed from ${before.mutability} to ${after.mutability}.`,
        epistemicClass: 'PROVEN',
        impact: becamePayable || becameMutating ? 'review-required' : 'compatible',
        locus: sig,
      });
    }
  }

  // 2. Storage Layout & Role Slot Analysis
  let storageCompatible = null;
  if (Array.isArray(baseArtifact.storageLayout?.storage) && Array.isArray(candidateArtifact.storageLayout?.storage)) {
    try {
      const problems = compareLayouts(baseArtifact.storageLayout, candidateArtifact.storageLayout);
      storageCompatible = problems.length === 0;
      for (const problem of problems) {
        addDelta({
          category: 'state-transition',
          severity: 'critical',
          change: `Incompatible storage layout: ${problem}.`,
          epistemicClass: 'PROVEN',
          impact: 'violation',
          locus: 'storageLayout',
        });
      }
    } catch {
      storageCompatible = null;
    }

    const oldRoles = extractRoleSlots(baseArtifact.storageLayout);
    const newRoles = extractRoleSlots(candidateArtifact.storageLayout);
    if (oldRoles && newRoles) {
      for (const [key, role] of newRoles) {
        if (!oldRoles.has(key)) {
          addDelta({
            category: 'privilege',
            severity: 'high',
            change: `New authority/address storage variable ${role.label} (${role.typeLabel}) introduced at slot ${role.slot}.`,
            epistemicClass: 'PROVEN',
            impact: 'review-required',
            locus: `slot:${role.slot}`,
          });
        }
      }
    }
  } else {
    addDelta({
      category: 'state-transition',
      severity: 'medium',
      change: 'Compiler storageLayout metadata is absent in one or both artifacts; layout preservation is unverified.',
      epistemicClass: 'UNKNOWN',
      impact: 'review-required',
      locus: 'storageLayout',
    });
  }

  // 3. Runtime Opcode, Fund-Movement & External Call Surface Analysis
  const oldRuntime = inspectRuntime(baseArtifact);
  const newRuntime = inspectRuntime(candidateArtifact);

  for (const dangerous of newRuntime.opcodes) {
    if (!oldRuntime.opcodes.has(dangerous)) {
      addDelta({
        category: 'fund-movement',
        severity: 'critical',
        change: `${candidateName} introduces ${dangerous} in runtime bytecode where ${baselineName} had none.`,
        epistemicClass: 'PROVEN',
        impact: 'violation',
        locus: `opcode:${dangerous}`,
      });
    }
  }

  if (oldRuntime.complete && newRuntime.complete) {
    for (const op of CALL_OPCODES) {
      if (newRuntime.features.has(op) && !oldRuntime.features.has(op) && !newRuntime.opcodes.has(op)) {
        addDelta({
          category: 'fund-movement',
          severity: op === 'STATICCALL' ? 'medium' : 'high',
          change: `${candidateName} introduces reachable ${op} external interaction paths absent in ${baselineName}.`,
          epistemicClass: 'PROVEN',
          impact: 'review-required',
          locus: `opcode:${op}`,
        });
      }
    }
    const oldDynamicCalls = oldRuntime.calls.filter((c) => !c.fixed).length;
    const newDynamicCalls = newRuntime.calls.filter((c) => !c.fixed).length;
    if (newDynamicCalls > oldDynamicCalls) {
      addDelta({
        category: 'fund-movement',
        severity: 'high',
        change: `Dynamic-target CALL sites increased from ${oldDynamicCalls} to ${newDynamicCalls} (new runtime fund/call routing paths).`,
        epistemicClass: 'PROVEN',
        impact: 'review-required',
        locus: 'bytecode:CALL',
      });
    }
    const oldUnlinkedDelegate = oldRuntime.delegatecalls.filter((d) => !d.library).length;
    const newUnlinkedDelegate = newRuntime.delegatecalls.filter((d) => !d.library).length;
    if (newUnlinkedDelegate > oldUnlinkedDelegate) {
      addDelta({
        category: 'privilege',
        severity: 'critical',
        change: `Non-library DELEGATECALL sites increased from ${oldUnlinkedDelegate} to ${newUnlinkedDelegate}.`,
        epistemicClass: 'PROVEN',
        impact: 'violation',
        locus: 'bytecode:DELEGATECALL',
      });
    }
  } else if (oldRuntime.valid || newRuntime.valid) {
    addDelta({
      category: 'fund-movement',
      severity: 'medium',
      change: 'Abstract EVM control-flow reachability did not complete; dynamic call/callback surface remains unresolved.',
      epistemicClass: 'UNKNOWN',
      impact: 'review-required',
      locus: 'bytecode:reachability',
    });
  }

  // 4. Symbolic Differential Checks (Generic + Upgrade Engine v3 + Matched Evidence)
  let hasSymbolicCoverage = false;

  if (Array.isArray(genericChecks)) {
    hasSymbolicCoverage = true;
    for (const check of genericChecks) {
      if (check.name === 'layout' || check.name === 'opcodes') continue;
      const isBounded = check.status === 'bounded' || check.boundedLoops > 0;
      const epistemicClass = check.proven
        ? (isBounded ? 'BOUNDED' : 'BOUNDED') // generic Halmos checks bound 24 plain slots & 4 calldata words
        : (check.status === 'failed' || check.counterexample ? 'BOUNDED' : 'UNKNOWN');

      if (!check.proven) {
        const category = check.name === 'roles' ? 'privilege' : 'restriction';
        const isViolation = Boolean(check.counterexample || check.status === 'failed');
        addDelta({
          category,
          severity: isViolation ? 'critical' : 'high',
          change: check.name === 'roles'
            ? (isViolation
              ? `Unauthorized role escalation detected: unprivileged caller can alter role state (${check.counterexample || 'counterexample'}).`
              : 'Symbolic role-preservation check was inconclusive within bounds.')
            : (isViolation
              ? `Weakened access restriction: ${candidateName} accepts a call rejected by ${baselineName} (${check.counterexample || 'counterexample'}).`
              : 'Symbolic guard-preservation check was inconclusive within bounds.'),
          epistemicClass: isViolation ? 'PROVEN' : 'UNKNOWN',
          impact: isViolation ? 'violation' : 'review-required',
          locus: `upgrade_${check.name}`,
          witness: check.counterexample || null,
        });
      }
    }
  }

  if (engineReport) {
    hasSymbolicCoverage = true;
    const categoryForRule = (rule) => {
      if (['capability', 'upgrade', 'upgrade-gained', 'upgrade-lost', 'policy'].includes(rule)) return 'privilege';
      if (['guard', 'implementation-open', 'init-fails'].includes(rule)) return 'restriction';
      if (['value'].includes(rule)) return 'fund-movement';
      return 'state-transition';
    };

    for (const finding of engineReport.findings || []) {
      if (finding.rule === 'layout' || finding.rule === 'opcode') continue;
      addDelta({
        category: categoryForRule(finding.rule),
        severity: 'critical',
        change: finding.detail || `Differential violation in ${finding.rule}.`,
        epistemicClass: 'PROVEN',
        impact: 'violation',
        locus: `engine:${finding.rule}`,
        witness: finding.witness || null,
      });
    }

    for (const prop of engineReport.properties || []) {
      if (['layout', 'opcodes'].includes(prop.name)) continue;
      if (prop.status === 'bounded' || (prop.status === 'proven' && prop.bounded > 0)) {
        addDelta({
          category: prop.name === 'values' ? 'fund-movement' : prop.name === 'guards' ? 'restriction' : 'state-transition',
          severity: 'info',
          change: `Differential property '${prop.name}' held across ${prop.checks} bounded symbolic check(s).`,
          epistemicClass: 'BOUNDED',
          impact: 'review-required',
          locus: `engine:${prop.name}`,
        });
      } else if (['timeout', 'unsupported', 'unresolved', 'error'].includes(prop.status)) {
        addDelta({
          category: prop.name === 'reentrancy' ? 'fund-movement' : 'state-transition',
          severity: 'medium',
          change: `Differential property '${prop.name}' remains ${prop.status} (${prop.unverified || 1} unverified obligation(s)).`,
          epistemicClass: 'UNKNOWN',
          impact: 'review-required',
          locus: `engine:${prop.name}`,
        });
      }
    }
  } else if (matchedEvidence?.status === 'matched') {
    hasSymbolicCoverage = true;
    for (const check of matchedEvidence.checks || []) {
      if (check.status === 'failed' || check.status === 'violated') {
        addDelta({
          category: check.name.includes('role') || check.name.includes('capabilit') ? 'privilege' : 'restriction',
          severity: 'critical',
          change: `Recorded verification check '${check.name}' failed (${check.status}).`,
          epistemicClass: 'PROVEN',
          impact: 'violation',
          locus: check.name,
        });
      } else if (check.status === 'bounded') {
        addDelta({
          category: 'restriction',
          severity: 'info',
          change: `Recorded verification check '${check.name}' passed within solver bounds.`,
          epistemicClass: 'BOUNDED',
          impact: 'review-required',
          locus: check.name,
        });
      } else if (!['proven', 'satisfied'].includes(check.status)) {
        addDelta({
          category: 'state-transition',
          severity: 'medium',
          change: `Recorded verification check '${check.name}' has unresolved status '${check.status}'.`,
          epistemicClass: 'UNKNOWN',
          impact: 'review-required',
          locus: check.name,
        });
      }
    }
  }

  if (!hasSymbolicCoverage) {
    addDelta({
      category: 'restriction',
      severity: 'medium',
      change: 'No symbolic differential execution attached: guard equivalence, role transitions, and balance preservation remain unverified.',
      epistemicClass: 'UNKNOWN',
      impact: 'review-required',
      locus: 'solver:unrun',
    });
  }

  const externalEffects = oldRuntime.valid && newRuntime.valid
    ? summarizeExternalEffects([[oldRuntime.rawAnalysis], [newRuntime.rawAnalysis]])
    : null;

  const epistemicBreakdown = { proven: 0, bounded: 0, observed: 0, unknown: 0 };
  for (const d of deltas) {
    if (d.epistemicClass === 'PROVEN') epistemicBreakdown.proven++;
    else if (d.epistemicClass === 'BOUNDED') epistemicBreakdown.bounded++;
    else if (d.epistemicClass === 'OBSERVED') epistemicBreakdown.observed++;
    else epistemicBreakdown.unknown++;
  }

  const violations = deltas.filter((d) => d.impact === 'violation').length;
  const reviewRequired = deltas.filter((d) => d.impact === 'review-required').length;
  const recommendedDecision = violations > 0
    ? 'NO_SHIP'
    : (reviewRequired > 0 || epistemicBreakdown.unknown > 0 || epistemicBreakdown.bounded > 0)
      ? 'REVIEW'
      : 'SHIP';

  const summary = {
    privilegeChanges: deltas.filter((d) => d.category === 'privilege' && d.impact !== 'compatible').length,
    guardWeakeningCount: deltas.filter((d) => d.category === 'restriction' && d.impact === 'violation').length,
    fundSurfaceChanges: deltas.filter((d) => d.category === 'fund-movement' && d.impact !== 'compatible').length,
    externalCallChanges: externalEffects ? externalEffects.invocations.length : 0,
    storageCompatible,
    violations,
    reviewRequired,
    epistemicBreakdown,
    recommendedDecision,
  };

  return {
    schema: 'guardefi.behavioral-diff.v1',
    baseline: baselineName,
    candidate: candidateName,
    recommendedDecision,
    summary,
    deltas,
    externalEffects,
  };
}

/**
 * Full CLI/automated Behavioral Upgrade Diff: compiles the Foundry project,
 * optionally runs Halmos differential verification, and emits both the behavioral
 * diff and a verifiable Release Receipt.
 */
async function runBehavioralUpgradeDiff({ dir, baseline, candidate, artifactsOnly = false }) {
  const { openProject, specHash } = require('./prove');
  const { upgradeChecks } = require('./generic');
  const { verifyUpgrade } = require('./engine');
  const { cast } = require('./tools');
  const path = require('node:path');

  await openProject(dir);
  const findArtifact = (name) => {
    const out = path.join(dir, 'out');
    for (const folder of fs.readdirSync(out)) {
      if (folder === 'build-info') continue;
      const file = path.join(out, folder, `${name}.json`);
      if (fs.existsSync(file)) return JSON.parse(fs.readFileSync(file, 'utf8'));
    }
    throw new Error(`Artifact not found for ${name}.`);
  };

  const baseArtifact = findArtifact(baseline);
  const candidateArtifact = findArtifact(candidate);

  let genericChecks = null;
  let engineReport = null;
  if (!artifactsOnly) {
    genericChecks = await upgradeChecks({
      dir,
      contract: candidate,
      baseline,
      artifact: candidateArtifact,
      baseArtifact,
      strict: false,
    });
    if (genericChecks.every((c) => c.proven)) {
      engineReport = await verifyUpgrade({ dir, artifact: candidateArtifact, baseArtifact });
    }
  }

  const diff = analyzeBehavioralDiff({
    baselineName: baseline,
    candidateName: candidate,
    baseArtifact,
    candidateArtifact,
    genericChecks,
    engineReport,
  });

  // Unlinked library placeholders (__$<34 hex>$__) are not hex; hash them as the zero address.
  const codeHash = (art) => cast(['keccak', art.deployedBytecode.object.replace(/__\$[0-9a-fA-F]{34}\$__/g, '0'.repeat(40))]);
  const [baseHash, candHash, projectSpecHash] = await Promise.all([
    codeHash(baseArtifact),
    codeHash(candidateArtifact),
    specHash(dir),
  ]);

  const claims = diff.deltas.length
    ? diff.deltas.map((d, index) => ({
        id: `diff.${index + 1}.${d.category}`,
        category: d.category,
        source: 'guardefi-behavioral-diff',
        epistemicClass: d.epistemicClass,
        outcome: d.impact === 'violation' ? 'violated' : d.epistemicClass === 'UNKNOWN' ? 'unresolved' : 'satisfied',
        mandatory: d.impact !== 'compatible',
        detail: d.change,
      }))
    : [{
        id: 'diff.equivalence',
        category: 'differential',
        source: 'guardefi-behavioral-diff',
        epistemicClass: artifactsOnly ? 'UNKNOWN' : 'PROVEN',
        outcome: artifactsOnly ? 'unresolved' : 'satisfied',
        mandatory: true,
        detail: 'No behavioral deltas detected across checked surface.',
      }];

  const receipt = createReleaseReceipt({
    id: `diff-${baseline}-${candidate}-${Date.now()}`,
    protocol: path.basename(dir),
    baseline: { name: baseline, bytecodeHash: baseHash },
    candidate: { name: candidate, bytecodeHash: candHash },
    intent: { format: 'generic', specHash: projectSpecHash },
    claims,
    openObligations: engineReport?.integrity?.obligations?.length ?? (artifactsOnly ? 1 : 0),
    behavioralSummary: diff.summary,
    behavioralDiff: diff,
  });

  return { diff, receipt };
}

module.exports = { analyzeBehavioralDiff, runBehavioralUpgradeDiff };
