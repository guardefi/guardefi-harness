// Read-only source discovery and reviewable ISL proposals. Project input never executes.
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { canonical } = require('../core/canonical-json');
const { compileISL, compileBehaviorISL } = require('../core/isl-compiler');
const assist = require('./constitution-assist');
const { catalog, renderPackage } = require('../core/isl/packages');

const hash = data => createHash('sha256').update(data).digest('hex');
const ignored = new Set(['node_modules', 'lib', 'vendor', 'out', 'artifacts', 'cache', 'build', 'dist', 'coverage', 'broadcast', 'target']);
const configName = 'guardefi.project.json';
const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;
const testPath = p => /(^|\/)(tests?|scripts?|mocks?|fixtures)(\/|$)|\.t\.sol$/i.test(p);

function projectFile(root, relative) {
  if (typeof relative !== 'string' || path.isAbsolute(relative) || /[\\\0]/.test(relative) ||
    relative.split('/').some(part => !part || part.startsWith('.'))) throw new Error('Use a project-relative file without hidden or parent components.');
  const target = path.join(root, relative);
  if (fs.realpathSync(target) !== target) throw new Error('Project inputs must not be symlinks.');
  return target;
}

function readFile(root, relative, limit) {
  const fd = fs.openSync(projectFile(root, relative), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > limit) throw new Error('Input is not a regular file within the size limit: ' + relative);
    const bytes = Buffer.alloc(stat.size + 1);
    let count = 0;
    while (count < bytes.length) {
      const n = fs.readSync(fd, bytes, count, bytes.length - count);
      if (!n) break;
      count += n;
    }
    if (count !== stat.size) throw new Error('Input changed during discovery: ' + relative);
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes.subarray(0, count));
  } finally { fs.closeSync(fd); }
}

function inventory(root) {
  const frameworks = new Map();
  const files = [];
  let entries = 0;
  function walk(relative, depth) {
    if (depth > 40) throw new Error('Discovery exceeded 40 directories deep. Select a smaller project root.');
    const directory = fs.opendirSync(path.join(root, relative));
    try {
      for (let e; (e = directory.readSync()) !== null;) {
        if (++entries > 30000) throw new Error('Discovery exceeded 30000 entries. Select a smaller project root.');
        if (e.name.startsWith('.') || ignored.has(e.name) || e.isSymbolicLink()) continue;
        const file = path.join(relative, e.name);
        if (e.isDirectory()) { walk(file, depth + 1); continue; }
        if (!e.isFile()) continue;
        const framework = e.name === 'foundry.toml' ? 'foundry' : /^hardhat\.config\.[cm]?[jt]s$/.test(e.name) ? 'hardhat' : null;
        if (framework) {
          const directory = relative || '.';
          if (!frameworks.has(directory)) frameworks.set(directory, []);
          frameworks.get(directory).push(framework);
        }
        if (/\.(?:sol|isl)$|\.spec\.json$/.test(e.name)) files.push(file);
      }
    } finally { directory.closeSync(); }
  }
  walk('', 0);
  files.sort(compare);
  const roots = [...frameworks.keys()].sort((a, b) => b.length - a.length || compare(a, b));
  const projects = new Map(roots.map(r => [r, { path: r, frameworks: [...new Set(frameworks.get(r))].sort(), sources: [], tests: [], specifications: [] }]));
  for (const file of files) {
    const directory = roots.find(r => r !== '.' && file.startsWith(r + '/')) || '.';
    if (!projects.has(directory)) projects.set(directory, { path: directory, frameworks: ['solidity'], sources: [], tests: [], specifications: [] });
    const p = projects.get(directory);
    if (!file.endsWith('.sol')) p.specifications.push(file);
    else if (testPath(directory === '.' ? file : path.relative(directory, file))) p.tests.push(file);
    else p.sources.push(file);
  }
  return { schema: 'guardefi.project-discovery.v1', projects: [...projects.values()].sort((a, b) => compare(a.path, b.path)) };
}

function publish(root, name, value) {
  if (!/^[a-zA-Z0-9_-][a-zA-Z0-9._-]*\.json$/.test(name)) throw new Error('Use a new .json filename in the project root.');
  const tmp = fs.mkdtempSync(path.join(root, '.guardefi-write-'));
  try {
    const staged = path.join(tmp, 'record.json');
    fs.writeFileSync(staged, JSON.stringify(value, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    fs.linkSync(staged, path.join(root, name));
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
}

const lexicalTokens = /\/\*[\s\S]*?(?:\*\/|$)|\/\/[^\r\n]*|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|[A-Za-z_$][\w$]*|[0-9][\w.]*|[^\s]/g;
const id = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
function contractsIn(text, file, includeModel = false) {
  // Deliberately small lexical profile. Only complete top-level literal declarations
  // in a contract count as signals. Comments, strings and nested bodies cannot supply them.
  const digest = hash(text);
  let depth = 0, header = false, name = null, active = null, statement = [], line = 1, last = 0;
  const contracts = [];
  let leadingNotes = [], leadingModel = [];
  for (const match of text.matchAll(lexicalTokens)) {
    line += (text.slice(last, match.index).match(/\n/g) || []).length;
    const tokenLine = line, token = match[0];
    last = match.index + token.length;
    line += (token.match(/\n/g) || []).length;
    if (token.startsWith('//') || token.startsWith('/*')) {
      const notes = assist.natSpec(token, tokenLine);
      if (active && depth === 1) active.notes.push(...notes);
      if (!depth) leadingNotes.push(...notes);
      if (includeModel) {
        const spans = require('./model-assist').modelNotes(token, tokenLine);
        if (active && depth===1) active.modelNotes.push(...spans);
        if (!depth) leadingModel.push(...spans);
      }
      continue;
    }
    if (depth === 0 && !header && token !== 'contract' && token !== 'abstract') { leadingNotes = []; leadingModel = []; }
    if (depth === 0 && token === 'contract') { header = true; name = null; continue; }
    if (header && name === null) { name = id.test(token) ? token : ''; continue; }
    if (token === '{') {
      if (depth === 0 && header && name) {
        active = { name, file, sha256: digest, constants: [], notes: leadingNotes, modelNotes: leadingModel };
        contracts.push(active); leadingNotes = []; leadingModel = [];
      }
      header = false;
      depth++;
      statement = [];
    } else if (token === '}') {
      depth--;
      if (depth < 0) throw new Error('Unbalanced Solidity braces in ' + file);
      if (!depth) active = null;
      statement = [];
    } else if (active && depth === 1) {
      if (token === ';') {
        if (statement.length === 6) {
          const [type, first, second, getter, equals, literal] = statement.map(t => t.token);
          const modifiers = [first, second].sort().join(' ');
          const bits = /^uint(?:([0-9]{1,3}))?$/.exec(type);
          const width = bits && Number(bits[1] || 256);
          const validNumber = width >= 8 && width <= 256 && width % 8 === 0 &&
            /^(0|[1-9][0-9]{0,15})$/.test(literal) && Number.isSafeInteger(Number(literal)) && BigInt(literal) < (1n << BigInt(width));
          if (modifiers === 'constant public' && id.test(getter) && equals === '=' &&
              (validNumber || (type === 'bool' && ['true', 'false'].includes(literal)))) {
            active.constants.push({ getter, type: type === 'uint' ? 'uint256' : type, literal, line: statement[0].line });
          }
        }
        statement = [];
      } else if (statement.length < 7) statement.push({ token, line: tokenLine });
    }
  }
  if (depth !== 0) throw new Error('Unbalanced Solidity braces in ' + file);
  return contracts;
}

function constantSource(contract, c) {
  if (c.getter === 'decimals' && c.type === 'uint8') {
    return renderPackage({ name: '@isl/erc20-decimals', version: '1.0.0', parameters: { expectedDecimals: c.literal } });
  }
  const type = c.type === 'bool' ? 'Boolean' : 'Int';
  const source = `domain ${contract.name} {\n  version: "1.0.0"\n  entity State {\n    ${c.getter}: ${type}\n    invariants {\n      - ${c.getter} == ${c.literal}\n    }\n  }\n}\n`;
  return { source, sourceSha256: hash(source) };
}

async function generate(root, project, one) {
  const candidates = [];
  let remaining = 8 * 1024 * 1024;
  for (const file of project.sources) {
    const text = readFile(root, file, Math.min(remaining, 512 * 1024));
    remaining -= Buffer.byteLength(text);
    candidates.push(...contractsIn(text, file, Boolean(one('local-model'))));
  }
  const selected = one('contract') ? candidates.filter(c => c.name === one('contract')) : candidates;
  let artifactFile = one('artifact');
  if (!artifactFile && selected.length === 1) {
    const target = selected[0];
    const source = path.relative(project.path, target.file);
    const options = [
      path.join(project.path, 'out', path.basename(source), target.name + '.json'),
      path.join(project.path, 'artifacts', source, target.name + '.json'),
    ].filter(file => fs.existsSync(path.join(root, file)));
    if (options.length > 1) throw new Error('Multiple built artifacts found. Select one with --artifact.');
    [artifactFile] = options;
  }
  let artifact, abi, artifactRef;
  if (artifactFile) {
    if (!artifactFile.endsWith('.json')) throw new Error('Choose a JSON contract artifact.');
    const raw = readFile(root, artifactFile, 8 * 1024 * 1024);
    artifact = JSON.parse(raw);
    abi = artifact.abi;
    if (!Array.isArray(abi) || abi.length > 4096) throw new Error('Choose a contract artifact with an ABI of at most 4096 items.');
    artifactRef = { path: artifactFile, sha256: hash(raw) };
  }
  const artifactName = artifactFile && (artifact.contractName || path.basename(artifactFile, '.json'));
  if (artifactName && one('contract') && artifactName !== one('contract')) throw new Error('Artifact name differs from requested contract.');
  const name = one('contract') || artifactName;
  const contracts = name ? candidates.filter(c => c.name === name) : candidates;
  if (name && !contracts.length) throw new Error('Contract declaration absent from discovered sources: ' + name);
  if (name && contracts.length !== 1) throw new Error('Ambiguous contract name. Choose a smaller project root.');
  if (contracts.some(c => c.notes.length > 256)) throw new Error('Exceeded 256 NatSpec assertions for one contract.');
  const rules = [];
  for (const contract of contracts) {
    const sourceRef = { path: contract.file, sha256: contract.sha256 };
    for (const c of contract.constants) {
      const generated = constantSource(contract, c);
      const sourceSignature = [{ type: 'function', name: c.getter, stateMutability: 'view', inputs: [], outputs: [{ type: c.type }] }];
      const compiled = compileISL(generated.source, abi || sourceSignature);
      if (compiled.properties[0].abiType !== c.type) throw new Error('Artifact output type differs from source declaration for ' + c.getter);
      rules.push({
        contract: contract.name, status: 'inferred', id: compiled.properties[0].id, source: generated.source, sourceSha256: generated.sourceSha256,
        sources: [{ ...sourceRef, line: c.line }, ...(artifactRef ? [artifactRef] : [])], template: generated.package || null,
        rationale: `Source declares ${c.getter} as a public literal constant. Review whether later releases must preserve its value.`,
        confidence: 'literal-declaration', verificationStrategy: { compiler: compiled.compiler, binding: abi ? 'supplied-artifact-abi' : 'source-declaration-only',
          targets: compiled.artifacts.map(({ target, sha256 }) => ({ target, sha256 })) },
        limitations: ['Getter equality covers one value. Compiler output and deployed behavior require independent verification.'],
      });
    }
    if (abi && abi.some(item => item?.type === 'function' && item.name === 'transfer') &&
      ['totalSupply', 'balanceOf'].every(name => abi.some(item => item?.name === name))) {
      const source = fs.readFileSync(path.join(__dirname, '../policies/erc20-transfer.isl'), 'utf8');
      const evidence = { path: 'policies/erc20-transfer.isl', sha256: hash(source), origin: 'guardefi' };
      let compiled;
      try { compiled = compileBehaviorISL(source, abi); } catch { /* Interface does not fit the transfer profile. */ }
      if (compiled) rules.push({
        contract: contract.name, status: 'inferred', id: compiled.properties[0].id, source, sourceSha256: evidence.sha256,
        sources: [artifactRef, sourceRef, evidence], template: null, confidence: 'interface-compatible',
        rationale: 'The supplied ABI accepts the transfer and balance operations used by this conservation policy.',
        verificationStrategy: { compiler: compiled.compiler, binding: 'supplied-artifact-abi', abiSha256: compiled.abiSha256, target: 'behavior-verifier' },
        limitations: ['Review fee-on-transfer and rebasing semantics. ABI compatibility does not establish intended or actual accounting behavior.'],
      });
    }
  }
  const unresolved = [];
  if (abi && artifactRef && contracts.length === 1) {
    const contract = contracts[0], tests = [], specs = [];
    let remainingEvidence = 8 * 1024 * 1024;
    for (const file of [...project.tests, ...project.specifications.filter(f => f.endsWith('.isl'))]) {
      const text = readFile(root,file,Math.min(remainingEvidence,512*1024));
      remainingEvidence -= Buffer.byteLength(text);
      if (file.endsWith('.isl')) specs.push({file,source:text});
      else {
        const fileHash = hash(text);
        tests.push(...assist.testAssertions(text,contract.name,lexicalTokens).map(row=>({...row,file,hash:fileHash})));
      }
      if (tests.length > 256 || specs.length > 256) throw new Error('Exceeded 256 assisted verification inputs. Narrow the project.');
    }
    const additions = assist.infer(contract,abi,artifactRef,tests,specs,unresolved);
    for (const row of additions) {
      const same=rules.find(r=>r.id===row.id);
      if (!same) rules.push(row);
      else if (compileISL(same.source,abi).properties[0].literal===compileISL(row.source,abi).properties[0].literal) same.sources.push(...row.sources);
      else unresolved.push({id:row.id,requiresDecision:true,reason:'Documented expectation conflicts with direct source declaration.'});
    }
  }
  const findingOptions=['finding','finding-digest','auditor-key'];
  if (findingOptions.some(k=>one(k))) {
    if (!findingOptions.every(k=>one(k)) || !abi || contracts.length!==1) throw new Error('A finding needs its digest, pinned auditor key and one built contract.');
    const { findingRule }=require('./constitution-assist-finding');
    const row=findingRule(one('finding'),one('finding-digest'),one('auditor-key'),contracts[0],abi,artifactRef);
    const duplicate=rules.findIndex(r=>r.id===row.id);
    if(duplicate<0) rules.push(row);
    else if (rules[duplicate].sourceSha256===row.sourceSha256) {
      row.sources.push(...rules[duplicate].sources);rules[duplicate]=row;
    } else throw new Error('Audit finding collides with a different project rule. Choose a distinct ISL domain for the mapping.');
  }
  let modelAssistance;
  if (one('model-port') && !one('local-model')) throw new Error('--model-port requires --local-model.');
  if (one('local-model')) {
    if (!abi || contracts.length !== 1) throw new Error('Local model assistance needs one selected contract and its built ABI artifact.');
    const additions = await require('./model-assist').propose({contract:contracts[0],abi,artifact:artifactRef,existing:rules,model:one('local-model'),port:one('model-port')});
    rules.push(...additions.rules);
    modelAssistance = additions.report;
  }
  if (rules.length > 64) throw new Error('Draft exceeds 64 rules. Narrow the selected contract or findings.');
  const eligibleTemplates = abi ? catalog().filter(p => {
    const getters = abi.filter(f => f?.type === 'function' && ['view', 'pure'].includes(f.stateMutability) &&
      Array.isArray(f.inputs) && !f.inputs.length && f.outputs?.length === 1 && /^uint(?:[0-9]+)$/.test(f.outputs[0]?.type));
    if (p.name === '@isl/erc20-decimals') return getters.some(f => f.name === 'decimals');
    if (p.name === '@isl/erc20-supply-ceiling') return getters.some(f => f.name === 'totalSupply');
    return getters.some(f => /threshold/i.test(f.name));
  }) : [];
  const suggestions = abi ? require('./constitution-templates').compatibility(abi) : null;
  const body = { schema: 'guardefi.constitution-draft.v1', status: 'draft', authorized: false, project: project.path,
    contracts: contracts.map(c => ({ name: c.name, path: c.file, sha256: c.sha256 })),
    suppliedArtifact: artifactRef || null, rules, eligibleTemplates, ...(modelAssistance ? {modelAssistance} : {}),
    compatibleConstitutions: suggestions?.matches.filter(profile => !profile.missing.length) || [],
    protocolExtensions: suggestions?.interfaceExtensions || [],
    reviewInputs: { specifications: project.specifications, tests: project.tests, unresolved },
    limitations: ['Inference covers direct constants, bounded NatSpec sentences, unconditional Foundry invariant assertions and selected ABI-compatible specifications. Inheritance and open-ended governance intent require review.',
      'Artifact provenance, bytecode, state, and release authorization require separate checks. Templates and draft rules carry no approval.'] };
  return { ...body, digest: hash(canonical(body)) };
}

async function runProjectCommand(cmd, { pos, opt = {}, one }) {
  if (!['init','discover','constitution'].includes(cmd)) throw new Error('Unknown developer project command.');
  const isDraft = cmd === 'constitution';
  const args = isDraft ? pos.slice(1) : pos;
  const uiFlags = ['json', 'pretty', 'no-color', 'quiet'];
  const allowed = isDraft ? ['contract','artifact','out','finding','finding-digest','auditor-key','local-model','model-port', ...uiFlags] : uiFlags;
  if (args.length > 1 || (isDraft && pos[0] !== 'generate') ||
      Object.entries(opt).some(([k,v]) => !allowed.includes(k) || v.length !== 1)) throw new Error('Invalid project command arguments.');
  const root = fs.realpathSync(path.resolve(args[0] || '.'));
  if (!fs.statSync(root).isDirectory()) throw new Error('Choose a project directory.');
  const found = inventory(root);
  if (cmd === 'discover') return found;
  if (!found.projects.length) throw new Error('No Solidity project, Foundry or Hardhat configuration found.');
  if (cmd === 'init') {
    const value = { schema: 'guardefi.project.v1', projects: found.projects.map(({ path, frameworks }) => ({ path, frameworks })) };
    try { publish(root, configName, value); }
    catch (error) {
      if (error.code !== 'EEXIST') throw error;
      const existingCfg = JSON.parse(readFile(root, configName, 128 * 1024));
      if (existingCfg?.schema !== value.schema || canonical(existingCfg?.projects) !== canonical(value.projects))
        throw new Error(configName + ' already exists and differs from current discovery.');
    }
    return { file: configName, ...value };
  }
  if (found.projects.length !== 1) throw new Error('Choose a single project directory from guardefi discover.');
  const result = await generate(root, found.projects[0], one);
  if (one('out')) publish(root, one('out'), result);
  return result;
}

function checkCitations(rule, root, abi) {
  require('./model-assist').checkCitation(rule,root,abi,contractsIn,readFile,hash);
  const expected = rule.binding.property;
  for (const ref of rule.sources) {
    if (!['existing-project-isl','foundry-invariant','natspec'].includes(ref.basis)) continue;
    const text = readFile(root,ref.path,512*1024);
    if (hash(text)!==ref.sha256) throw new Error('Project evidence changed since generation: '+ref.path);
    if (ref.basis==='existing-project-isl') {
      const prop = compileISL(text,abi).properties;
      if (prop.length!==1 || prop[0].field!==expected.field || prop[0].op!==expected.op || prop[0].literal!==expected.literal ||
          prop[0].abiType!==expected.abiType) throw new Error('Referenced ISL differs from the proposed bound.');
      continue;
    }
    const signals = ref.basis==='natspec' ? contractsIn(text,ref.path).filter(c=>c.name===rule.contract).flatMap(c=>c.notes) :
      assist.testAssertions(text,rule.contract,lexicalTokens);
    if (!signals.some(s=>s.line===ref.line && s.excerpt===ref.excerpt && s.getter===expected.field && s.op===expected.op &&
        s.literal===expected.literal && s.test===ref.test)) throw new Error('Cited assertion differs from the proposed property.');
  }
}

module.exports = { runProjectCommand, checkCitations };
