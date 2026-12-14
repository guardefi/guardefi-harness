// Resolve compiler-declared library references without changing build artifacts.
const fs = require('node:fs');
const path = require('node:path');
const { artifactFiles } = require('../tools');

function metadataOf(artifact) {
  const metadata = artifact.metadata ?? artifact.rawMetadata;
  return typeof metadata === 'string' ? JSON.parse(metadata) : metadata;
}

function hasConfiguredLibraries(artifact) {
  return Object.values(metadataOf(artifact)?.settings?.libraries || {}).some((names) => Object.keys(names).length > 0);
}

function hasLibraryDependencies(artifact) {
  return hasConfiguredLibraries(artifact) || Object.values(artifact.deployedBytecode?.linkReferences || {})
    .some((names) => Object.values(names).some((locations) => locations.length > 0));
}

function sourceOf(artifact) {
  if (artifact.ast?.absolutePath) return artifact.ast.absolutePath;
  const metadata = metadataOf(artifact);
  return Object.keys(metadata?.settings?.compilationTarget || {})[0];
}

function resolveBytecode(dir, artifacts) {
  const libraries = [];
  const resolved = new Map();
  const visiting = new Set();
  const errors = new Set();
  const graphs = [];

  const load = (source, name) => {
    if (!/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name)) throw new Error('Invalid linked library name.');
    const out = path.join(dir, 'out');
    // Foundry normally uses the source basename. Check the embedded source too:
    // two sources can contain libraries with the same name.
    const matches = [];
    for (const file of artifactFiles(out, name)) {
      const artifact = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (sourceOf(artifact) === source) matches.push(artifact);
    }
    if (matches.length !== 1) throw new Error(`library ${source}:${name} needs exactly one matching build artifact`);
    const artifact = matches[0];
    if (hasConfiguredLibraries(artifact)) throw new Error(`prelinked library ${source}:${name} needs live runtime bindings`);
    if (artifact.abi?.some((item) => item.type === 'constructor' && item.inputs?.length))
      throw new Error(`library ${source}:${name} needs constructor arguments`);
    if (!artifact.bytecode?.object || artifact.bytecode.object === '0x')
      throw new Error(`library ${source}:${name} has no creation bytecode`);
    return artifact;
  };

  const library = (source, name, graph) => {
    const key = `${source}:${name}`;
    if (visiting.has(key)) throw new Error(`cyclic library reference: ${key}`);
    if (!resolved.has(key)) {
      visiting.add(key);
      try {
        const artifact = load(source, name);
        const creation = code(artifact.bytecode, graph);
        const runtime = code(artifact.deployedBytecode, graph);
        const index = libraries.length;
        libraries.push({ name: key, creation, runtime });
        resolved.set(key, index);
      } finally { visiting.delete(key); }
    }
    const index = resolved.get(key);
    graph.add(index);
    // A cached library's transitive dependencies belong to this world too.
    for (const ref of [...libraries[index].creation.links, ...libraries[index].runtime.links]) addDependency(ref.library, graph);
    return index;
  };
  const addDependency = (index, graph) => {
    if (graph.has(index)) return;
    graph.add(index);
    for (const ref of [...libraries[index].creation.links, ...libraries[index].runtime.links]) addDependency(ref.library, graph);
  };
  const code = (object, graph) => {
    let hex = (object?.object || '').replace(/^0x/, '');
    const links = [];
    const occupied = new Set();
    for (const [source, names] of Object.entries(object?.linkReferences || {})) {
      for (const [name, locations] of Object.entries(names)) {
        const index = library(source, name, graph);
        for (const { start, length } of locations) {
          if (!Number.isInteger(start) || start < 0 || length !== 20 || (start + length) * 2 > hex.length)
            throw new Error(`invalid link location for ${source}:${name}`);
          for (let byte = start; byte < start + length; byte++) {
            if (occupied.has(byte)) throw new Error(`overlapping link locations for ${source}:${name}`);
            occupied.add(byte);
          }
          hex = hex.slice(0, start * 2) + '0'.repeat(40) + hex.slice((start + 20) * 2);
          links.push({ start, library: index });
        }
      }
    }
    if (hex.length % 2 || !/^[0-9a-f]*$/i.test(hex)) throw new Error('bytecode has unresolved links or invalid hex');
    return { hex, links };
  };

  const implementations = artifacts.map((artifact) => {
    const graph = new Set();
    graphs.push(graph);
    try {
      // Solc can erase reference offsets when libraries were linked during
      // compilation. Those addresses cannot be replaced safely from metadata.
      if (hasConfiguredLibraries(artifact)) throw new Error('prelinked library artifacts need live runtime bindings');
      return { creation: code(artifact.bytecode, graph), runtime: code(artifact.deployedBytecode, graph) };
    } catch (error) {
      errors.add(error.message);
      return null;
    }
  });
  return { implementations, libraries, graphs, errors: [...errors] };
}

module.exports = { resolveBytecode, hasLibraryDependencies };
