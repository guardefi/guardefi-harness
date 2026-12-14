'use strict';
/**
 * SARIF 2.1.0 exporter for GitHub Security tab & inline PR diff annotations.
 * Maps strict three-state verification results (PROVEN / FALSIFIED / INCONCLUSIVE)
 * and file:line source locations into standard OASIS SARIF 2.1.0 JSON.
 */
const { createHash } = require('node:crypto');
const { normalizeThreeState } = require('./enterprise-format');
const { scrubSecrets } = require('./secret-scrub');

const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
const FILE_LINE_RE = /([A-Za-z0-9_./-]+\.sol):(\d+)(?::(\d+))?/;

function parseLocation(item, fallbackContract) {
  const candidates = [item.location, item.file && item.line ? `${item.file}:${item.line}` : null, item.detail, item.reason];
  for (const text of candidates) {
    if (typeof text !== 'string') continue;
    const match = FILE_LINE_RE.exec(text);
    if (match) {
      return {
        physicalLocation: {
          artifactLocation: { uri: match[1].replace(/^\.\//, '') },
          region: {
            startLine: Math.max(1, Number(match[2]) || 1),
            ...(match[3] ? { startColumn: Math.max(1, Number(match[3]) || 1) } : {}),
          },
        },
      };
    }
  }
  if (fallbackContract) {
    return {
      physicalLocation: {
        artifactLocation: { uri: `src/${fallbackContract}.sol` },
        region: { startLine: 1 },
      },
    };
  }
  return null;
}

function fingerprintFor(ruleId, contract, locationUri, line) {
  return createHash('sha256')
    .update(`${ruleId}|${contract || ''}|${locationUri || ''}|${line || 0}`)
    .digest('hex')
    .slice(0, 32);
}

/**
 * Convert a GuardeFi verification run, evidence packet, or findings list into SARIF 2.1.0.
 */
function toSarif210(input, { toolVersion = '0.2.1' } = {}) {
  const run = input?.evidence?.run || input?.run || input || {};
  const contract = run.candidate?.name || run.contract || '';
  const checks = [
    ...(Array.isArray(run.properties) ? run.properties : []),
    ...(Array.isArray(run.checks) ? run.checks : []),
    ...(Array.isArray(run.engine?.checks) ? run.engine.checks : []),
    ...(Array.isArray(run.findings) ? run.findings : []),
  ];

  const rulesMap = new Map();
  const results = [];

  for (const item of checks) {
    const state = normalizeThreeState(item.state ?? item.status ?? (item.proven === true ? 'proven' : item.proven === false ? 'falsified' : 'inconclusive'));
    if (state === 'PROVEN') continue;

    const ruleId = String(item.ruleId || item.rule || item.name || item.id || 'guardefi.invariant')
      .replace(/\s+/g, '.');
    const level = state === 'FALSIFIED' ? 'error' : 'warning';
    const loc = parseLocation(item, contract);

    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: ruleId,
        shortDescription: { text: scrubSecrets(item.title || `GuardeFi invariant ${ruleId}`) },
        defaultConfiguration: { level },
        properties: {
          tags: ['security', 'smart-contracts', 'formal-verification', 'guardefi'],
        },
      });
    }

    const detailParts = [
      `[${state}] ${item.name || ruleId}`,
      item.detail ? scrubSecrets(String(item.detail)) : null,
      item.counterexample && typeof item.counterexample === 'object' && Object.keys(item.counterexample).length
        ? `Counterexample: ${scrubSecrets(Object.entries(item.counterexample).map(([k, v]) => `${k}=${v}`).join(', '))}`
        : null,
    ].filter(Boolean);

    const uri = loc?.physicalLocation?.artifactLocation?.uri || '';
    const line = loc?.physicalLocation?.region?.startLine || 1;

    results.push({
      ruleId,
      level,
      message: { text: detailParts.join(' — ') },
      ...(loc ? { locations: [loc] } : {}),
      partialFingerprints: {
        primaryLocationLineHash: fingerprintFor(ruleId, contract, uri, line),
      },
      properties: {
        verdictState: state,
        contract: contract || undefined,
      },
    });
  }

  return {
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'GuardeFi',
            version: toolVersion,
            informationUri: 'https://guardefi.net',
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };
}

module.exports = { SARIF_SCHEMA, toSarif210 };
