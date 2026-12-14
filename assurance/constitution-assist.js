// Small, deterministic evidence profiles. All proposals still require human review.
const { compileISL } = require('../core/isl-compiler');
const { eligibleGetters } = require('../core/isl-observation');
const { sha256 } = require('./source-binding');

const id = '[A-Za-z_][A-Za-z0-9_]{0,63}';
const atom = '(true|false|0|[1-9][0-9]{0,15})';
const getter = '(' + id + ')\\(\\)';
const annotation = new RegExp(
  '^@custom:guardefi-invariant\\s+' + getter + '\\s*(==|!=|>=|<=|>|<)\\s*' + atom + '\\.?$'
);
const prose = new RegExp(
  '^@(?:notice|dev)\\s+(?:The )?' + getter + '\\s+must (not exceed|be at least|equal) ' + atom + '\\.$'
);
const phrases = { 'not exceed': '<=', 'be at least': '>=', equal: '==' };

function natSpec(token, startLine) {
  if (!(token.startsWith('///') || token.startsWith('/**'))) return [];
  const rows = [];
  for (const [index, line] of token.split(/\r?\n/).entries()) {
    const text = line
      .trim()
      .replace(/^(?:\/\/\/|\/\*\*|\*)\s?/, '')
      .replace(/\s*\*\/$/, '')
      .trim();
    const hit = annotation.exec(text) || prose.exec(text);
    if (hit)
      rows.push({
        getter: hit[1],
        op: phrases[hit[2]] || hit[2],
        literal: hit[3],
        line: startLine + index,
        excerpt: text,
        basis: 'natspec',
      });
  }
  return rows;
}

// A typed state variable and an unconditional assertion must be in the same suite.
// Nested conditions, modifiers, local variables, string literals and setup code cannot generate a rule.
function testAssertions(text, contractName, tokens) {
  const results = [];
  let depth = 0,
    isContract = false,
    declarations = [],
    checks = [],
    statement = [],
    line = 1,
    end = 0,
    body,
    method;
  for (const match of text.matchAll(tokens)) {
    line += (text.slice(end, match.index).match(/\n/g) || []).length;
    const value = match[0],
      start = line;
    line += (value.match(/\n/g) || []).length;
    end = match.index + value.length;
    if (value.startsWith('//') || value.startsWith('/*')) continue;
    if (value === '{') {
      if (!depth) {
        isContract = statement.some((row) => row.value === 'contract');
        declarations = [];
        checks = [];
      }
      if (depth === 1 && isContract) {
        const header = statement.map((s) => s.value).join(' ');
        method = /^function (invariant[A-Za-z0-9_]*) \( \) (?:public|external)(?: view)?$/.exec(header)?.[1];
        body = [];
      } else if (depth > 1) method = null;
      depth++;
      statement = [];
      continue;
    }
    if (value === '}') {
      if (depth === 2 && method && body?.length) checks.push({ method, body });
      if (depth === 1 && isContract) {
        for (const { method, body } of checks) {
          const expr = body.map((s) => s.value).join('');
          const target = '(' + id + ')\\.(' + id + ')\\(\\)';
          const checked = new RegExp('^assert\\(' + target + '(==|!=|<=|>=|<|>)' + atom + '\\);$').exec(expr);
          const helper = new RegExp('^assert(Eq|Ge|Gt|Le|Lt)\\(' + target + ',' + atom + '\\);$').exec(expr);
          if (!checked && !helper) continue;
          const [instance, field, op, literal] = checked
            ? checked.slice(1)
            : [helper[2], helper[3], { Eq: '==', Ge: '>=', Gt: '>', Le: '<=', Lt: '<' }[helper[1]], helper[4]];
          if (declarations.filter((v) => v === instance).length !== 1) continue;
          results.push({
            getter: field,
            op,
            literal,
            line: body[0].line,
            excerpt: expr,
            basis: 'foundry-invariant',
            test: method,
          });
        }
      }
      depth--;
      if (depth < 0) throw new Error('Unbalanced Solidity test input.');
      statement = [];
      method = null;
      continue;
    }
    if (depth === 2 && method) {
      if (body.length >= 48) method = null;
      else body.push({ value, line: start });
    }
    if (depth <= 1) {
      if (value === ';') {
        if (isContract && depth === 1) {
          const declaration = new RegExp('^' + contractName + ' (?:(?:internal|private|public) )?(' + id + ')$').exec(
            statement.map((s) => s.value).join(' ')
          );
          if (declaration) declarations.push(declaration[1]);
        }
        statement = [];
      } else if (statement.length < 64) statement.push({ value, line: start });
    }
  }
  if (depth !== 0) throw new Error('Unbalanced Solidity test input.');
  return results;
}

function infer(contract, abi, artifact, tests, specs, issues) {
  const fields = new Map(eligibleGetters(abi).map((f) => [f.name, f.type]));
  const signals = [...contract.notes.map((n) => ({ ...n, file: contract.file, hash: contract.sha256 })), ...tests];
  const byId = new Map(),
    conflicts = new Set();
  const ref = { path: contract.file, sha256: contract.sha256 };
  for (const row of signals) {
    const type = fields.get(row.getter);
    try {
      if (!type) throw new Error('No supported read-only ABI getter.');
      const source = [
        'domain ' + contract.name + ' {',
        '  version: "1.0.0"',
        '  entity State {',
        '    ' + row.getter + ': ' + (type === 'bool' ? 'Boolean' : 'Int'),
        '    invariants {',
        '      - ' + row.getter + ' ' + row.op + ' ' + row.literal,
        '    }',
        '  }',
        '}',
        '',
      ].join('\n');
      const compiled = compileISL(source, abi),
        property = compiled.properties[0].id;
      const evidence = {
        path: row.file,
        sha256: row.hash,
        line: row.line,
        excerpt: row.excerpt,
        basis: row.basis,
        ...(row.test ? { test: row.test } : {}),
      };
      const prev = byId.get(property);
      if (prev) {
        if (prev.source !== source) {
          conflicts.add(property);
          throw new Error('Conflicting literals for ' + property + '. Independent adjudication required.');
        }
        prev.sources.push(evidence);
      } else
        byId.set(property, {
          contract: contract.name,
          status: 'inferred',
          id: property,
          source,
          sourceSha256: sha256(source),
          sources: [ref, artifact, evidence],
          template: null,
          rationale:
            'A project document or invariant test explicitly constrains ' +
            row.getter +
            '(). Review the cited assertion and its scope.',
          confidence: 'declared-project-expectation',
          verificationStrategy: {
            compiler: compiled.compiler,
            binding: 'supplied-artifact-abi',
            targets: compiled.artifacts.map(({ target, sha256 }) => ({ target, sha256 })),
          },
          limitations: [
            'A documented or tested expectation can be incomplete. Test setup and applicability to every deployment require reviewer confirmation.',
          ],
        });
    } catch (error) {
      issues.push({ path: row.file, line: row.line, reason: error.message, requiresDecision: true });
    }
  }
  for (const spec of specs) {
    try {
      const compiled = compileISL(spec.source, abi);
      if (compiled.properties.length !== 1 || !compiled.properties[0].id.startsWith(contract.name + '.')) continue;
      const property = compiled.properties[0].id;
      const provenance = { path: spec.file, sha256: sha256(spec.source), basis: 'existing-project-isl' };
      if (byId.has(property)) {
        const old = compileISL(byId.get(property).source, abi).properties[0];
        if (old.literal !== compiled.properties[0].literal) {
          conflicts.add(property);
          issues.push({
            path: spec.file,
            requiresDecision: true,
            reason: 'Conflicting existing ISL literal for ' + property,
          });
        } else byId.get(property).sources.push(provenance);
      } else
        byId.set(property, {
          contract: contract.name,
          id: property,
          status: 'inferred',
          source: spec.source,
          sourceSha256: provenance.sha256,
          sources: [ref, artifact, provenance],
          template: null,
          confidence: 'existing-project-specification',
          rationale: 'The project already declares this single property for the selected contract.',
          verificationStrategy: { compiler: compiled.compiler, binding: 'supplied-artifact-abi' },
          limitations: ['Project specifications require independent approval and deployment verification.'],
        });
    } catch {
      issues.push({
        path: spec.file,
        reason: 'Existing ISL is outside the single-getter import profile or has incompatible ABI.',
      });
    }
  }
  return [...byId.values()].filter((r) => !conflicts.has(r.id));
}

module.exports = { natSpec, testAssertions, infer };
