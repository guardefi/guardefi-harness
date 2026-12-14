const http = require('node:http');
const { isDeepStrictEqual } = require('node:util');
const { eligibleGetters } = require('../core/isl-observation');
const { compileISL } = require('../core/isl-compiler');
const { infer } = require('./constitution-assist');

const comparisons = Object.freeze({
  strictly_below: '<',
  at_most: '<=',
  strictly_above: '>',
  at_least: '>=',
  equal: '==',
  different: '!=',
  unknown: 'unknown',
});

// An explicit strict or inclusive phrase takes precedence over the model's reading.
function matchesBoundary(phrase, op) {
  const negated = /\b(?:never|not|no)\b/.test(phrase);
  const checks = negated
    ? [
        [
          /\b(?:never|not) (?:be |rise |climb |go )?(?:above|over|beyond|exceed)\b|\b(?:no greater than|no more than)\b/,
          '<=',
        ],
        [/\b(?:never|not) (?:be |fall |drop |go )?(?:below|under)\b|\b(?:no less than|no fewer than)\b/, '>='],
        [/\b(?:not|never) (?:be )?equal\b/, '!='],
      ]
    : [
        [/\b(?:at most)\b/, '<='],
        [/\b(?:at least)\b/, '>='],
        [/\b(?:below|under|less than)\b/, '<'],
        [/\b(?:above|over|greater than)\b/, '>'],
        [/\b(?:exactly|equal|equals)\b/, '=='],
      ];
  const matches = checks.filter(([pattern]) => pattern.test(phrase));
  return (!negated || matches.length > 0) && matches.every(([, expected]) => expected === op);
}
const vocabulary = new Set(
  (
    'the a an at all times must shall always never only be been is to of remain remains stay stays fall falls rise rises ' +
    'drop drops climb climbs beyond above below under over equal equals exactly strictly less greater than ' +
    'more fewer exceed exceeds reach reaches hit hits maximum minimum lower upper bound limit value any time ' +
    'least most no not higher smaller larger inclusive inclusively permitted allowed'
  ).split(' ')
);

function modelNotes(token, startLine) {
  if (!token.startsWith('///') && !token.startsWith('/**')) return [];
  return token.split(/\r?\n/).flatMap((line, i) => {
    const excerpt = line
      .trim()
      .replace(/^(?:\/\/\/|\/\*\*|\*)\s?/, '')
      .replace(/\s*\*\/$/, '')
      .trim();
    return /^@(?:notice|dev) [A-Za-z][A-Za-z0-9_ (),.]{1,220}$/.test(excerpt) ? [{ line: startLine + i, excerpt }] : [];
  });
}

function words(name) {
  return name
    .replace(/([a-z\d])([A-Z])/g, '$1 $2')
    .replace(/_/g, ' ')
    .toLowerCase()
    .split(/\s+/);
}

// Identifiers, literal values, full comments and paths stay in the CLI. Only relation vocabulary reaches the model.
function signals(contract, abi) {
  const getters = eligibleGetters(abi).filter((g) => /^(?:bool|uint[0-9]+)$/.test(g.type));
  const result = [];
  for (const note of contract.modelNotes || []) {
    const phrase = note.excerpt
      .replace(/^@(?:notice|dev) /, '')
      .replace(/[().]/g, ' ')
      .trim();
    if (phrase.includes(',') || !/\b(?:must|shall|always|never)\b/i.test(phrase)) continue;
    const raw = phrase.match(/\b(?:true|false|[0-9]+)\b/gi) || [];
    if (raw.length !== 1 || !/^(?:true|false|0|[1-9][0-9]{0,14})$/.test(raw[0])) continue;
    const literal = raw[0],
      bool = /^(true|false)$/.test(literal);
    const tokens = words(phrase).filter(Boolean);
    const fields = getters.flatMap((getter) => {
      const field = words(getter.name);
      const starts = tokens.flatMap((_, i) => (field.every((w, j) => tokens[i + j] === w) ? [i] : []));
      return starts.length === 1 ? [{ getter, field, start: starts[0] }] : [];
    });
    if (fields.length !== 1 || (fields[0].getter.type === 'bool') !== bool) continue;
    const { getter, field, start } = fields[0];
    const masked = [...tokens];
    masked.splice(start, field.length, 'VALUE');
    const index = masked.indexOf(literal);
    if (index < 0) continue;
    masked[index] = 'LIMIT';
    if (
      !masked.some((word) =>
        [
          'above',
          'below',
          'over',
          'under',
          'beyond',
          'equal',
          'equals',
          'exactly',
          'less',
          'greater',
          'more',
          'fewer',
          'exceed',
          'exceeds',
          'minimum',
          'maximum',
          'least',
          'most',
          'higher',
          'lower',
          'smaller',
          'larger',
          'reach',
          'reaches',
        ].includes(word)
      )
    )
      continue;
    if (masked.length > 28 || masked.some((t) => !['VALUE', 'LIMIT'].includes(t) && !vocabulary.has(t))) continue;
    if (!bool && BigInt(literal) >= 1n << BigInt(getter.type.slice(4))) continue;
    result.push({
      ...note,
      getter: getter.name,
      literal,
      phrase: masked.join(' '),
      basis: 'model-natspec',
      file: contract.file,
      hash: contract.sha256,
    });
  }
  return result;
}

const modelName = /^[a-z0-9][a-z0-9._-]{0,62}:[a-z0-9][a-z0-9._-]{0,62}$/;
function settings(name, port = '11434') {
  if (
    typeof name !== 'string' ||
    !modelName.test(name) ||
    name.includes('cloud') ||
    !/^[1-9][0-9]{0,4}$/.test(port) ||
    Number(port) > 65535
  ) {
    throw new Error('Select a preinstalled local model with an explicit name:tag and numeric loopback port.');
  }
  return { name, port: Number(port) };
}

function request(port, endpoint, payload, signal, maxBytes) {
  const data = payload ? Buffer.from(JSON.stringify(payload)) : null;
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port,
        path: endpoint,
        method: data ? 'POST' : 'GET',
        agent: false,
        signal,
        headers: data ? { 'content-type': 'application/json', 'content-length': data.length } : {},
      },
      (res) => {
        if (res.statusCode !== 200) {
          res.destroy();
          reject(new Error('Local model API did not return success.'));
          return;
        }
        let size = 0;
        const parts = [];
        res.on('data', (chunk) => {
          size += chunk.length;
          if (size > maxBytes) {
            res.destroy(new Error('Local model response exceeds byte limit.'));
            return;
          }
          parts.push(chunk);
        });
        res.once('error', reject);
        res.once('end', () => {
          try {
            resolve(JSON.parse(Buffer.concat(parts).toString('utf8')));
          } catch {
            reject(new Error('Malformed local model response.'));
          }
        });
      }
    );
    req.once('error', reject);
    req.end(data);
  });
}

async function inferRelations({ name, port }, rows) {
  const signal = AbortSignal.timeout(60000);
  const get = (path) => request(port, path, null, signal, 128 * 1024);
  const installed = async () => {
    const matches = (await get('/api/tags')).models?.filter((m) => m.name === name);
    if (
      matches?.length !== 1 ||
      matches[0].details?.format !== 'gguf' ||
      matches[0].remote_model ||
      matches[0].remote_host ||
      !/^[0-9a-f]{64}$/.test(matches[0].digest)
    )
      throw new Error('Requested local model unavailable.');
    return matches[0].digest;
  };
  const digest = await installed();
  const details = await request(port, '/api/show', { model: name }, signal, 1024 * 1024);
  if (
    details.remote_model ||
    details.remote_host ||
    details.details?.format !== 'gguf' ||
    !details.model_info?.['general.architecture']
  ) {
    throw new Error('Local model metadata incomplete.');
  }
  const items = rows.map((r, i) => ({ id: i + 1, text: r.phrase }));
  const format = {
    type: 'object',
    additionalProperties: false,
    required: ['suggestions'],
    properties: {
      suggestions: {
        type: 'array',
        minItems: items.length,
        maxItems: items.length,
        items: {
          type: 'object',
          additionalProperties: false,
          required: ['id', 'op'],
          properties: {
            id: { type: 'integer', minimum: 1, maximum: items.length },
            op: { type: 'string', enum: Object.keys(comparisons) },
          },
        },
      },
    },
  };
  const answer = await request(
    port,
    '/api/generate',
    {
      model: name,
      stream: false,
      format,
      keep_alive: 0,
      options: { temperature: 0, seed: 1, num_predict: 384, num_ctx: 2048 },
      system:
        'Classify each sentence about VALUE and LIMIT. Choose strictly_below for a strict upper bound, at_most for an inclusive upper bound, strictly_above for a strict lower bound, at_least for an inclusive lower bound, equal for equality, different for inequality, or unknown. Return one JSON item per input id.',
      prompt: JSON.stringify(items),
    },
    signal,
    16384
  );
  if (
    answer.model !== name ||
    answer.done !== true ||
    answer.done_reason !== 'stop' ||
    typeof answer.response !== 'string' ||
    answer.response.length > 4096 ||
    (await installed()) !== digest
  )
    throw new Error('Local model response incomplete or model changed.');
  const parsed = JSON.parse(answer.response);
  if (
    !parsed ||
    Object.keys(parsed).join() !== 'suggestions' ||
    !Array.isArray(parsed.suggestions) ||
    parsed.suggestions.length !== items.length
  )
    throw new Error('Unexpected model output.');
  const seen = new Set();
  for (const item of parsed.suggestions) {
    if (
      !item ||
      Object.keys(item).sort().join() !== 'id,op' ||
      !Number.isSafeInteger(item.id) ||
      !items[item.id - 1] ||
      seen.has(item.id) ||
      !Object.hasOwn(comparisons, item.op)
    )
      throw new Error('Invalid model suggestion.');
    seen.add(item.id);
  }
  return { digest, suggestions: parsed.suggestions.map((item) => ({ id: item.id, op: comparisons[item.op] })) };
}

async function propose({ contract, abi, artifact, existing, model, port }) {
  const selected = settings(model, port);
  const rows = signals(contract, abi).filter(
    (s) => !contract.notes.some((n) => n.line === s.line && n.excerpt === s.excerpt)
  );
  const report = {
    schema: 'guardefi.local-model-assist.v1',
    model,
    modelDigest: null,
    status: 'no-eligible-spans',
    eligibleSpans: rows.length,
    accepted: 0,
    rejected: 0,
    omissions: [],
  };
  if (!rows.length) return { rules: [], report };
  if (rows.length > 12)
    throw new Error('Model assistance accepts at most 12 eligible NatSpec spans per chosen contract.');
  let response;
  try {
    response = await inferRelations(selected, rows);
  } catch {
    return { rules: [], report: { ...report, status: 'unavailable-or-invalid' } };
  }
  report.modelDigest = response.digest;
  const fields = new Set();
  for (const rule of existing) {
    try {
      for (const p of compileISL(rule.source, abi).properties) fields.add(p.field);
    } catch {
      /* Behavior profiles have separate checks. */
    }
  }
  const candidates = [];
  for (const item of response.suggestions) {
    const row = rows[item.id - 1];
    const omit = (reason) =>
      report.omissions.push({
        path: row.file,
        line: row.line,
        getter: row.getter,
        suggestedComparison: item.op,
        reason,
      });
    if (item.op === 'unknown') {
      omit('Model abstained.');
      continue;
    }
    if (!matchesBoundary(row.phrase, item.op)) {
      omit('Comparison contradicts an explicit source boundary.');
      continue;
    }
    if (fields.has(row.getter) || rows.filter((r) => r.getter === row.getter).length !== 1) {
      omit('Getter already has a rule or multiple eligible source spans.');
      continue;
    }
    if (candidates.length + existing.length >= 64) {
      omit('Draft rule limit reached.');
      continue;
    }
    const issues = [];
    const [rule] = infer({ ...contract, notes: [] }, abi, artifact, [{ ...row, op: item.op }], [], issues);
    if (!rule || issues.length || existing.some((r) => r.id.toLowerCase() === rule.id.toLowerCase())) {
      omit('Compilation or unique rule binding failed.');
      continue;
    }
    rule.confidence = 'model-inferred';
    rule.model = { name: model, digest: response.digest, profile: 'masked-getter-comparison.v1', comparison: item.op };
    rule.rationale =
      'The local model interpreted the cited NatSpec sentence as a constraint on ' +
      row.getter +
      '. A reviewer must confirm the comparison and its scope.';
    rule.limitations = [
      'The cited text and ABI binding were checked. Model interpretation remains a proposal until an independent reviewer approves it.',
    ];
    candidates.push(rule);
  }
  report.status = 'evaluated';
  report.accepted = candidates.length;
  report.rejected = rows.length - candidates.length;
  return { rules: candidates, report };
}

function checkCitation(rule, root, abi, contractsIn, readFile, hash) {
  const refs = rule.sources.filter((s) => s.basis === 'model-natspec');
  if (!refs.length && rule.confidence !== 'model-inferred' && !rule.model) return;
  if (
    refs.length !== 1 ||
    rule.confidence !== 'model-inferred' ||
    !modelName.test(rule.model?.name || '') ||
    !/^[0-9a-f]{64}$/.test(rule.model?.digest || '') ||
    rule.model.profile !== 'masked-getter-comparison.v1' ||
    rule.binding.profile !== 'getter'
  )
    throw new Error('Incomplete model rule provenance.');
  const [ref] = refs,
    [source, artifact, citation] = rule.sources;
  if (
    rule.sources.length !== 3 ||
    citation !== ref ||
    source.path !== ref.path ||
    source.sha256 !== ref.sha256 ||
    !artifact.path.endsWith('.json') ||
    rule.model.comparison !== rule.binding.property.op
  )
    throw new Error('Model citation inventory or comparison changed.');
  const artifactText = readFile(root, artifact.path, 8 * 1024 * 1024);
  if (hash(artifactText) !== artifact.sha256 || !isDeepStrictEqual(JSON.parse(artifactText).abi, abi))
    throw new Error('Model-cited ABI differs from review input.');
  const text = readFile(root, ref.path, 512 * 1024);
  if (hash(text) !== ref.sha256) throw new Error('Model citation source changed.');
  const contracts = contractsIn(text, ref.path, true).filter((c) => c.name === rule.contract);
  const prop = rule.binding.property;
  if (
    contracts.length !== 1 ||
    !signals(contracts[0], abi).some(
      (s) =>
        s.line === ref.line &&
        s.excerpt === ref.excerpt &&
        s.getter === prop.field &&
        s.literal === prop.literal &&
        matchesBoundary(s.phrase, prop.op)
    )
  ) {
    throw new Error('Model proposal citation does not match its exact selected contract span, getter and literal.');
  }
}
module.exports = { modelNotes, propose, checkCitation };
