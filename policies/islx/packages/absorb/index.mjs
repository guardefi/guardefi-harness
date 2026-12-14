// GuardeFi ISLX Legacy Code Ingestion & Silent-Decision Extractor (`guardefi islx absorb`).
// Zero external dependencies; extracts state, entrypoints, external effects, and silent business
// assumptions into an explicit ISLX specification + ERC-7201 Solidity ^0.8.24 contract.

import { readFileSync, writeFileSync } from 'node:fs';
import { basename, resolve } from 'node:path';
import { compileIslxSpec, runChallenger } from '../core/index.mjs';
import { emitSolidityContract } from '../codegen-evm/index.mjs';
import {
  DEFECT_CATALOG,
  SILENT_ASSUMPTION_CATEGORIES,
  SUPPORTED_LANGUAGES,
  analyzeLegacySource,
  classifyArchetype,
  detectLanguage,
  detectStaticDefects,
  extractEntrypoints,
  extractExternalEffects,
  extractSilentAssumptions,
  extractStateStructures,
} from './analyzers.mjs';
import {
  RECOMMENDED_DECISIONS_BY_ARCHETYPE,
  buildWasmGuardIslxSource,
  deriveDomainName,
  synthesizeIslxMigration,
} from './synthesizer.mjs';

export {
  SUPPORTED_LANGUAGES,
  SILENT_ASSUMPTION_CATEGORIES,
  DEFECT_CATALOG,
  RECOMMENDED_DECISIONS_BY_ARCHETYPE,
  detectLanguage,
  extractStateStructures,
  extractEntrypoints,
  extractExternalEffects,
  detectStaticDefects,
  extractSilentAssumptions,
  classifyArchetype,
  analyzeLegacySource,
  deriveDomainName,
  buildWasmGuardIslxSource,
  synthesizeIslxMigration,
};

export async function absorbLegacySource({
  source,
  filename = 'legacy.ts',
  language = null,
  decisions = null,
  lockRecommended = false,
  outFile = null,
} = {}) {
  const analysis = analyzeLegacySource(source, { filename, language });
  const migration = synthesizeIslxMigration(analysis);

  const hasExplicitDecisions =
    decisions !== null &&
    decisions !== undefined &&
    typeof decisions === 'object' &&
    Object.keys(decisions).length > 0;

  let decisionMode = 'unresolved-review';
  let effectiveDecisions = {};
  if (hasExplicitDecisions) {
    decisionMode = 'explicit';
    effectiveDecisions = { ...decisions };
  } else if (lockRecommended === true) {
    decisionMode = 'lock-recommended';
    effectiveDecisions = { ...migration.recommendedDecisions };
  }

  const compiled = compileIslxSpec(migration.islxSource, {
    decisions: effectiveDecisions,
    filename: `${migration.domainName}.islx`,
  });

  if (!compiled.ok || !compiled.canonicalGraph) {
    return {
      ok: false,
      status: 'COMPILE_FAILED',
      decisionMode,
      analysis,
      domainName: migration.domainName,
      archetype: migration.archetype,
      islxSource: migration.islxSource,
      recommendedDecisions: migration.recommendedDecisions,
      fixedDefects: migration.fixedDefects,
      hazardMappings: migration.hazardMappings,
      hazards: compiled.hazards || [],
      unresolvedHazards: compiled.unresolvedHazards || [],
      allDecisionsResolved: false,
      graphHash: compiled.graphHash || null,
      challenger: null,
      solidity: null,
      errors: compiled.errors || [],
    };
  }

  if (outFile) {
    writeFileSync(resolve(outFile), migration.islxSource, 'utf8');
  }

  if (!compiled.allDecisionsResolved) {
    return {
      ok: true,
      status: 'DECISIONS_REQUIRED',
      decisionMode,
      analysis,
      domainName: migration.domainName,
      archetype: migration.archetype,
      islxSource: migration.islxSource,
      recommendedDecisions: migration.recommendedDecisions,
      fixedDefects: migration.fixedDefects,
      hazardMappings: migration.hazardMappings,
      hazards: compiled.hazards,
      unresolvedHazards: compiled.unresolvedHazards,
      allDecisionsResolved: false,
      graphHash: compiled.graphHash,
      challenger: null,
      solidity: null,
      errors: [],
    };
  }

  const challenger = runChallenger(compiled.canonicalGraph);
  const solidity = emitSolidityContract(compiled.canonicalGraph);
  const allOk = compiled.ok && compiled.allDecisionsResolved && challenger.passed && challenger.loopholesFound.length === 0;

  return {
    ok: allOk,
    status: allOk ? 'VERIFIED_MIGRATION' : 'VERIFICATION_FAILED',
    decisionMode,
    analysis,
    domainName: migration.domainName,
    archetype: migration.archetype,
    islxSource: migration.islxSource,
    appliedDecisions: effectiveDecisions,
    recommendedDecisions: migration.recommendedDecisions,
    fixedDefects: migration.fixedDefects,
    hazardMappings: migration.hazardMappings,
    hazards: compiled.hazards,
    unresolvedHazards: compiled.unresolvedHazards,
    allDecisionsResolved: compiled.allDecisionsResolved,
    graphHash: compiled.graphHash,
    executableIrHash: compiled.executableIrHash,
    challenger: {
      passed: challenger.passed,
      domainArchetype: challenger.domainArchetype,
      loopholeCount: challenger.loopholesFound.length,
      mutationKillRate: challenger.mutationKillRate,
      fuzzEscapedCount: challenger.fuzzAudit?.escapedCount ?? 0,
      satisfiabilityPassed: Boolean(challenger.satisfiability?.passed),
    },
    solidity: {
      contractName: solidity.contractName,
      erc7201BaseSlot: solidity.erc7201BaseSlot,
      contractSha256: solidity.contractSha256,
      storageSlotCount: solidity.storageLayout.length,
    },
    errors: [],
  };
}

export async function absorbLegacyFile(filePath, options = {}) {
  const absPath = resolve(String(filePath));
  const source = readFileSync(absPath, 'utf8');
  const filename = options.filename || basename(absPath);
  const res = await absorbLegacySource({ ...options, source, filename });
  return { ...res, sourcePath: absPath };
}
