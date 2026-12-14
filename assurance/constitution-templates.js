const fs = require('node:fs');
const path = require('node:path');
const { canonical } = require('../core/canonical-json');
const { sha256 } = require('./source-binding');
const { renderPackage } = require('../core/isl/packages');
const { compileISL } = require('../core/isl-compiler');
const { eligibleGetters } = require('../core/isl-observation');

const { proxyPolicy } = require('./constitution-proxy');
const catalogs = [
  { path: 'policies/constitutions/catalog-1.0.0.json', sha256: '9a40f2b6e12790fe0594a87628d210cf29181eea711db89a4b425b36bc731853' },
  { path: 'policies/constitutions/catalog-1.1.0.json', sha256: 'a9410bd3abd2ec450f4afafad4567484766ebaff888ee0899a841710b9290706' },
];

function renderRule(rule, params, version, origin) {
  const parameters = Object.fromEntries(Object.entries(rule.params).map(([key,v]) => [key, params[v]]));
  if (rule.package) {
    if (rule.getter) parameters.getter = rule.getter;
    return renderPackage({ name: rule.package, version, parameters });
  }
  const bound = parameters.bound;
  if ((typeof bound !== 'string' && typeof bound !== 'number') || !/^(0|[1-9][0-9]{0,15})$/.test(String(bound)) ||
      !Number.isSafeInteger(Number(bound))) throw new Error('Provide an exact nonnegative ISL bound up to 9007199254740991.');
  const source = [
    'domain ' + rule.domain + ' {', '  version: "' + version + '"', '  entity State {', '    ' + rule.getter + ': Int',
    '    invariants {', '      - ' + rule.getter + ' ' + rule.op + ' ' + bound, '    }', '  }', '}', '',
  ].join('\n');
  return { source, sourceSha256: sha256(source), package: { catalog: origin, version, parameters } };
}

function parametersOf(template) {
  const names = template.rules.flatMap(rule => Object.values(rule.params));
  return template.proxyProfile ? [...names, 'proxyIdentity'] : names;
}

function installedTemplates() {
  return catalogs.flatMap(origin => {
    const contents = fs.readFileSync(path.resolve(__dirname, '..', origin.path));
    if (sha256(contents) !== origin.sha256) throw new Error('Constitution template catalog changed.');
    return JSON.parse(contents).templates.map(template => ({ ...template, origin }));
  });
}

const reviewInterfaces = new Map([
  ['mint(address,uint256)', 'Identify approved issuers and check total supply and recipient credit on every successful mint.'],
  ['transferOwnership(address)', 'Review who can change the owner, which new owner was approved, and when the change takes effect.'],
  ['grantRole(bytes32,address)', 'Bind the granting authority, exact role and recipient to governance approval.'],
  ['pause()', 'Identify the emergency role and specify which asset operations must stop after pause.'],
  ['unpause()', 'Specify who can resume each paused operation and which conditions must hold first.'],
  ['upgradeToAndCall(address,bytes)', 'Bind the approved implementation and initializer, including any effects through delegation.'],
  ['withdraw(uint256,address,address)', 'Check the approved receiver, asset amount and share debit across the withdrawal path.'],
  ['setFee(uint256)', 'Constrain the fee setter and verify the declared fee ceiling after a successful update.'],
]);

function compatibility(abi, templates = installedTemplates()) {
  const eligible = eligibleGetters(abi);
  function missing(template) {
    const markers = template.markers.filter(marker => abi.filter(f => f?.type === 'function' && Array.isArray(f.inputs) &&
      f.name + '(' + f.inputs.map(i => i.type).join(',') + ')' === marker).length !== 1);
    for (const rule of template.rules) {
      const getter = rule.getter || (rule.package === '@isl/erc20-decimals' ? 'decimals' : 'totalSupply');
      const binding = eligible.find(f => f.name === getter);
      if (!binding || !binding.type.startsWith('uint') ||
          (rule.package === '@isl/erc20-decimals' && binding.type !== 'uint8')) markers.push(getter + '()');
    }
    return markers;
  }
  const matches = templates.map(t => ({ id: t.id + '@' + t.version, missing: missing(t), parameters: parametersOf(t),
    requiresProxyObservation: !!t.proxyProfile, suggestedExtensions: t.extensionReview || [],
    limitations: t.limits }));
  const writable = new Set(abi.filter(fn => fn?.type === 'function' && ['payable','nonpayable'].includes(fn.stateMutability) &&
    Array.isArray(fn.inputs)).map(fn => fn.name + '(' + fn.inputs.map(i => i.type).join(',') + ')'));
  const interfaceExtensions = [...reviewInterfaces].filter(([signature]) => writable.has(signature)).map(([signature,proposal]) =>
    ({ signature, proposal, status: 'requires-specification' }));
  return { matches, interfaceExtensions };
}

function templateCommand({ pos, opt, one }, { bytes, saveNew }) {
  const templates = installedTemplates();
  const catalogHash = sha256(canonical(catalogs));
  const action = pos[1];
  const allowed = { list: [], match: ['artifact'], render: ['artifact','params','out'] }[action];
  if (!Array.isArray(allowed) || pos.length !== (action === 'render' ? 3 : 2) ||
      Object.entries(opt).some(([k,v]) => (k !== 'json' && !allowed.includes(k)) || v.length !== 1)) {
    throw new Error('Use constitution templates list, match --artifact FILE, or render ID@1.0.0 --artifact FILE --params FILE.');
  }
  if (action === 'list') return { report: { catalogSha256: catalogHash, catalogs, templates }, exitCode: 0 };
  if (!one('artifact')) throw new Error('--artifact is required.');
  const artifactData = bytes(one('artifact'), 32 * 1024 * 1024);
  const artifact = JSON.parse(artifactData);
  const abi = artifact.abi;
  if (!Array.isArray(abi) || abi.length > 4096) throw new Error('Expected built contract artifact ABI.');
  const name = artifact.contractName || path.basename(one('artifact'), '.json');
  if (!/^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(name)) throw new Error('Expected contract artifact filename or contractName.');
  const { matches, interfaceExtensions } = compatibility(abi, templates);
  if (action === 'match') return { report: { catalogSha256: catalogHash, matches, interfaceExtensions, executionAuthorized: false }, exitCode: 0 };
  const template = templates.find(t => t.id + '@' + t.version === pos[2]);
  if (!template) throw new Error('Choose an exact supported template ID and version.');
  const needed = matches.find(match => match.id === pos[2]).missing;
  if (needed.length) throw new Error('Artifact does not meet the template ABI profile: ' + needed.join(', '));
  if (!one('params')) throw new Error('Provide reviewed parameter values in --params FILE.');
  const rawParams = bytes(one('params'), 32 * 1024);
  const params = JSON.parse(rawParams);
  const expected = parametersOf(template).sort();
  if (!params || Array.isArray(params) || canonical(Object.keys(params).sort()) !== canonical(expected)) throw new Error('Expected template parameters: ' + expected.join(', '));
  const proxyIdentity = template.proxyProfile ? proxyPolicy(template.proxyProfile, params.proxyIdentity) : null;
  const sources = [template.origin, { path: path.basename(one('artifact')), sha256: sha256(artifactData) },
    { path: path.basename(one('params')), sha256: sha256(rawParams) }];
  const rules = template.rules.map(r => {
    const result = renderRule(r, params, template.version, template.origin);
    const compiled = compileISL(result.source, abi);
    return { contract: name, status: 'inferred', id: compiled.properties[0].id, source: result.source, sourceSha256: result.sourceSha256,
      sources, ...(proxyIdentity ? { proxyIdentity } : {}), template: result.package, rationale: template.name + '. Parameters supplied for independent review.',
      confidence: 'interface-compatible', verificationStrategy: { compiler: compiled.compiler, binding: 'supplied-artifact-abi',
        obligations: template.obligations, assumptions: template.assumptions }, limitations: template.limits };
  });
  const body = { schema: 'guardefi.constitution-draft.v1', status: 'draft', authorized: false, template: pos[2], suppliedArtifact: sources[1],
    contracts: [{ name }], rules, limitations: template.limits };
  const report = { ...body, digest: sha256(canonical(body)) };
  if (one('out')) saveNew(one('out'), report);
  return { report, exitCode: 0 };
}

module.exports = { templateCommand, compatibility };
