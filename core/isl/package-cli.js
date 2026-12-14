#!/usr/bin/env node
const fs = require('node:fs');
const { catalog, renderPackage, recognizePackage } = require('./packages');
const { readText } = require('./cli');

const usage = [
  'Usage: node core/isl/package-cli.js list',
  '       node core/isl/package-cli.js install <name>@<version> <new-file.isl> key=value [...]',
  '       node core/isl/package-cli.js verify <installed-file.isl>',
].join('\n');

function packageCommand(args) {
  const [command, specifier, destination, ...pairs] = args;
  if (command === 'list' && args.length === 1) return catalog();
  if (command === 'verify' && args.length === 2) {
    const item = recognizePackage(readText(specifier, 24 * 1024));
    if (!item) throw new Error('Source has no local package provenance.');
    return item;
  }
  if (command !== 'install' || args.length < 4 || !destination.endsWith('.isl')) throw new Error(usage);
  const split = specifier.lastIndexOf('@');
  const parameters = Object.create(null);
  for (const pair of pairs) {
    const entry = /^([A-Za-z][A-Za-z0-9]*)=(.+)$/.exec(pair);
    if (!entry || Object.hasOwn(parameters, entry[1])) throw new Error('Use distinct key=value parameters.');
    parameters[entry[1]] = entry[2];
  }
  const output = renderPackage({ name:specifier.slice(0, split), version:specifier.slice(split + 1), parameters });
  const fd = fs.openSync(destination, 'wx', 0o600);
  try { fs.writeFileSync(fd, output.source, 'utf8'); }
  catch (error) { fs.unlinkSync(destination); throw error; }
  finally { fs.closeSync(fd); }
  return { package:output.package, sourceSha256:output.sourceSha256 };
}

if (require.main === module) {
  const args = process.argv.slice(2);
  if (args.length === 1 && ['-h', '--help'].includes(args[0])) console.log(usage);
  else {
    try { console.log(JSON.stringify(packageCommand(args), null, 2)); }
    catch (error) { console.error(error.message); process.exitCode = 1; }
  }
}

module.exports = { packageCommand };
