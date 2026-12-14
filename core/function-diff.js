// Function-level diff of two untrusted Solidity source sets. Text only: nothing is compiled or run,
// every scan is linear, and input that cannot be read is UNRESOLVED, never "no changes".
const { basename } = require('node:path');

const MAX_BYTES = 8 * 1024 * 1024;
const MAX_FILES = 2000;
const OPERATORS = ['>>>=', '>>=', '<<=', '>>>', '**', '=>', '==', '!=', '<=', '>=', '&&', '||', '++', '--', '+=', '-=', '*=', '/=', '%=', '|=', '&=', '^=', '<<', '>>', '->', ':='];
// The line endings solc accepts. Missing one would hide code behind a comment.
const LINE_END = '\n\v\f\r\u0085  ';
// Null prototypes: source tokens such as `constructor` index these.
const CLOSE = { __proto__: null, '(': ')', '[': ']', '{': '}' };
const CLOSERS = new Set([')', ']', '}']);
const CONTRACTS = new Set(['contract', 'library', 'interface', 'abstract']);
const LOCATIONS = new Set(['memory', 'storage', 'calldata', 'payable']);
const ALIASES = { __proto__: null, uint: 'uint256', int: 'int256', byte: 'bytes1' };

const isWord = (c) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36;
const isName = (token) => isWord(token.charCodeAt(0)) && !(token.charCodeAt(0) <= 57 && token.charCodeAt(0) >= 48);

function scan(text) {
  const tok = [], pos = [];
  const push = (from, to) => { tok.push(text.slice(from, to)); pos.push(from); return to; };
  for (let i = 0; i < text.length;) {
    const ch = text[i];
    const code = text.charCodeAt(i);
    if (code <= 32 || LINE_END.includes(ch) || ch === ' ' || ch === '﻿') { i++; continue; }
    if (ch === '/' && text[i + 1] === '/') {
      while (i < text.length && !LINE_END.includes(text[i])) i++;
    } else if (ch === '/' && text[i + 1] === '*') {
      const end = text.indexOf('*/', i + 2);
      if (end < 0) throw new Error('unclosed comment');
      i = end + 2;
    } else if (ch === '"' || ch === "'") {
      let end = i + 1;
      while (end < text.length && text[end] !== ch && !LINE_END.includes(text[end])) end += text[end] === '\\' ? 2 : 1;
      if (text[end] !== ch) throw new Error('unclosed string');
      i = push(i, end + 1);
    } else if (isWord(code)) {
      let end = i + 1;
      while (end < text.length && isWord(text.charCodeAt(end))) end++;
      i = push(i, end);
    } else {
      const operator = OPERATORS.find((op) => text.startsWith(op, i));
      i = push(i, i + (operator ? operator.length : 1));
    }
  }
  return { tok, pos };
}

const tokens = (text) => scan(text).tok;

// close[i] is the index of the bracket that closes the one at i.
function brackets(tok) {
  const close = new Int32Array(tok.length);
  const open = [];
  for (let i = 0; i < tok.length; i++) {
    if (CLOSE[tok[i]]) open.push(i);
    else if (CLOSERS.has(tok[i])) {
      const from = open.pop();
      if (from === undefined || CLOSE[tok[from]] !== tok[i]) throw new Error('unbalanced brackets');
      close[from] = i;
    }
  }
  if (open.length) throw new Error('unclosed brackets');
  return close;
}

function parseFile(path, text) {
  const { tok, pos } = scan(text);
  const close = brackets(tok);
  const raw = (from, to) => (to >= from ? text.slice(pos[from], pos[to] + tok[to].length) : '');
  const norm = (from, to) => tok.slice(from, to + 1).join(' ');

  const types = (open) => {
    const out = [];
    let part = [];
    const flush = () => {
      if (part.length > 1 && isName(part.at(-1)) && part.at(-2) !== '.') part.pop();
      if (part.length) out.push(part.map((t) => ALIASES[t] || t).join(''));
      part = [];
    };
    for (let i = open + 1; i < close[open]; i++) {
      if (tok[i] === ',') flush();
      else if (CLOSE[tok[i]]) { part.push(...tok.slice(i, close[i] + 1)); i = close[i]; }
      else if (!LOCATIONS.has(tok[i])) part.push(tok[i]);
    }
    flush();
    return out.join(',');
  };

  // Splits the members between two token indexes. Returns contracts found at file level.
  const members = (scope, from, to) => {
    const contracts = [];
    const rest = { raw: [], norm: [] };
    for (let i = from; i < to; i++) {
      if (tok[i] === ';') continue;
      const first = tok[i];
      const callable = first === 'function' || first === 'modifier' || (['constructor', 'fallback', 'receive'].includes(first) && tok[i + 1] === '(');
      const contract = !scope.name && CONTRACTS.has(first);
      const bodied = callable || contract || first === 'struct' || first === 'enum';
      let end = i, body = -1;
      for (; end < to && tok[end] !== ';'; end++) {
        if (tok[end] === '{' && bodied) { body = end; end = close[end]; break; }
        if (CLOSE[tok[end]]) end = close[end];
      }
      if (end >= to) throw new Error('unfinished declaration');
      if (contract) {
        if (body < 0) throw new Error('contract without a body');
        const name = tok[first === 'abstract' ? i + 2 : i + 1];
        if (!isName(name)) throw new Error('contract without a name');
        const inner = { name, path, header: raw(i, body - 1), text: norm(i, end), items: new Map() };
        const declared = members(inner, body + 1, end).rest;
        add(inner, { name: '<declarations>', kind: 'declarations', header: inner.header,
          raw: [inner.header, ...declared.raw].join('\n'), norm: [norm(i, body - 1), ...declared.norm].join('\n') }, '<declarations>');
        contracts.push(inner);
      } else if (callable && body >= 0) {
        const unnamed = first !== 'function' && first !== 'modifier';
        const given = unnamed ? first : tok[i + 1] === '(' ? 'fallback' : tok[i + 1];
        const kind = given === scope.name || first === 'constructor' ? 'constructor'
          : first === 'modifier' ? 'modifier' : unnamed ? first : tok[i + 1] === '(' ? 'fallback' : 'function';
        const name = kind === 'constructor' ? 'constructor' : given;
        const head = unnamed || tok[i + 1] === '(' ? i + 1 : i + 2;
        const args = tok[head] === '(' ? types(head) : '';
        add(scope, { name, kind, header: raw(head, body - 1), raw: raw(i, end), norm: norm(i, end) }, `${name}(${args})`);
      } else if (scope.name || (first !== 'pragma' && first !== 'import')) {
        rest.raw.push(raw(i, end));
        rest.norm.push(norm(i, end));
      }
      i = end;
    }
    return { contracts, rest };
  };

  const add = (scope, item, signature) => {
    const key = scope.name ? `${scope.name}.${signature}` : signature;
    if (scope.items.has(key)) throw new Error(`${key} is defined twice`);
    scope.items.set(key, { ...item, key, contract: scope.name, path });
  };

  const file = { name: '', path, header: '', items: new Map() };
  const { contracts, rest } = members(file, 0, tok.length);
  if (rest.raw.length) add(file, { name: '<declarations>', kind: 'declarations', header: '', raw: rest.raw.join('\n'), norm: rest.norm.join('\n') }, '<declarations>');
  if (file.items.size) {
    file.text = [...file.items.values()].map((item) => item.norm).join('\n');
    contracts.push(file);
  }
  return contracts;
}

function parseSet(sources) {
  const contracts = [], unresolved = [];
  const files = Object.entries(sources || {});
  const bytes = files.reduce((sum, [, text]) => sum + (typeof text === 'string' ? Buffer.byteLength(text) : 0), 0);
  if (files.length > MAX_FILES) return { contracts, unresolved: [{ path: '', reason: 'too many files' }] };
  if (bytes > MAX_BYTES) return { contracts, unresolved: [{ path: '', reason: 'source is too large' }] };
  for (const [path, text] of files) {
    try {
      if (typeof text !== 'string') throw new Error('not text');
      for (const contract of parseFile(path, text)) contracts.push(contract);
    } catch (error) { unresolved.push({ path, reason: error.message }); }
  }
  if (!contracts.length && !unresolved.length) unresolved.push({ path: '', reason: 'no Solidity source' });
  return { contracts, unresolved };
}

// Pairs contracts of one name: identical copies first, then the same path, file name, or the only one left.
const PAIRING = [
  [(c) => `${c.path}\n${c.text}`, true], [(c) => c.text, true], [(c) => c.path], [(c) => basename(c.path)], [() => ''],
];
function pair(before, after) {
  const pairs = [];
  for (const [by, identical] of PAIRING) {
    const old = Map.groupBy(before, by);
    for (const [key, next] of Map.groupBy(after, by)) {
      const prev = old.get(key) || [];
      const count = identical ? Math.min(prev.length, next.length) : Number(prev.length === 1 && next.length === 1);
      for (let i = 0; i < count; i++) pairs.push([prev[i], next[i]]);
    }
    const done = new Set(pairs.flat());
    before = before.filter((c) => !done.has(c));
    after = after.filter((c) => !done.has(c));
  }
  return { pairs, before, after };
}

function diffFunctions(oldSources, newSources) {
  const prev = parseSet(oldSources), next = parseSet(newSources);
  const unresolved = [...prev.unresolved, ...next.unresolved];
  const changed = [], added = [], removed = [];
  const item = ({ key, contract, name, kind, path, header }, before, after) => ({ key, contract, name, kind, path, before, after, header });
  const oldByName = Map.groupBy(prev.contracts, (c) => c.name), newByName = Map.groupBy(next.contracts, (c) => c.name);

  const compare = (old, now) => {
    for (const [key, b] of now) {
      const a = old.get(key);
      if (!a) added.push(item(b, null, b.raw));
      else if (a.norm !== b.norm) changed.push(item(b, a.raw, b.raw));
    }
    for (const [key, a] of old) if (!now.has(key)) removed.push(item(a, a.raw, null));
  };
  for (const name of new Set([...oldByName.keys(), ...newByName.keys()])) {
    const { pairs, before, after } = pair(oldByName.get(name) || [], newByName.get(name) || []);
    for (const [a, b] of pairs) if (a.text !== b.text) compare(a.items, b.items);
    if (before.length && after.length) {
      for (const c of after) unresolved.push({ path: c.path, reason: `${name || 'file-level code'} appears in several files` });
      continue;
    }
    // If the other side has unreadable files, a missing contract may be in one of them.
    for (const c of after) {
      if (prev.unresolved.length) unresolved.push({ path: c.path, reason: `${name || 'file-level code'} may be in a file that could not be read` });
      else compare(new Map(), c.items);
    }
    for (const c of before) {
      if (next.unresolved.length) unresolved.push({ path: c.path, reason: `${name || 'file-level code'} may be in a file that could not be read` });
      else compare(c.items, new Map());
    }
  }
  const functions = next.contracts.flatMap((c) => [...c.items.values()].map((b) => item(b, null, b.raw)));
  return {
    status: unresolved.length ? 'UNRESOLVED' : 'OK',
    identical: !unresolved.length && !changed.length && !added.length && !removed.length,
    changed, added, removed, unresolved, functions,
  };
}

module.exports = { diffFunctions, tokens };
