#!/usr/bin/env node
// Fetch the pinned third-party code and lay out the benchmark projects.
//   node bench/setup.js
// Needs network access once. Everything fetched is pinned: npm packages by
// version and integrity hash (package-lock.json), USDC by git commit.
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const here = __dirname;
const USDC = { repo: 'https://github.com/circlefin/stablecoin-evm', tag: 'v2.2.0', commit: '405efc100c016ed1a437063b6274b4e24ea7b8b1' };
const sh = (cmd, args, cwd = here) => execFileSync(cmd, args, { cwd, stdio: ['ignore', 'pipe', 'inherit'] }).toString().trim();

sh('npm', ['ci', '--ignore-scripts', '--no-audit', '--no-fund']);

const usdc = path.join(here, 'deps', 'usdc');
if (!fs.existsSync(usdc)) sh('git', ['clone', '-q', '--depth', '1', '--branch', USDC.tag, USDC.repo, usdc]);
const head = sh('git', ['rev-parse', 'HEAD'], usdc);
if (head !== USDC.commit) throw new Error(`USDC checkout is ${head}, expected ${USDC.commit}`);
fs.rmSync(path.join(here, 'usdc', 'src'), { recursive: true, force: true });
for (const d of ['v1', 'v1.1', 'v2', 'util', 'interface', 'upgradeability']) {
  fs.cpSync(path.join(usdc, 'contracts', d), path.join(here, 'usdc', 'src', d), { recursive: true });
}
fs.rmSync(path.join(here, 'usdc', 'src', 'v2', 'upgrader'), { recursive: true, force: true });

// The shared sources build against both OpenZeppelin versions.
for (const v of ['oz4', 'oz5']) {
  for (const f of fs.readdirSync(path.join(here, 'shared'))) fs.copyFileSync(path.join(here, 'shared', f), path.join(here, v, 'src', f));
}
console.log('benchmark projects ready');
