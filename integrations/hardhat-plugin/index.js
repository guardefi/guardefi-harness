'use strict';

/**
 * @guardefi/hardhat — Zero-dependency Hardhat plugin registering GuardeFi verification tasks:
 *   - npx hardhat guardefi:check
 *   - npx hardhat guardefi:storage
 *   - npx hardhat guardefi:triage
 *   - npx hardhat guardefi:doctor
 *
 * Usage in hardhat.config.js / hardhat.config.ts:
 *   require("@guardefi/hardhat");
 */

const { spawnSync } = require('node:child_process');

function runGuardefiCli(args, cwd, { spawnImpl = spawnSync, env = process.env } = {}) {
  const bin = env.GUARDEFI_BIN || 'guardefi';
  const res = spawnImpl(bin, args, { cwd, stdio: 'inherit', env });
  if (res.error && res.error.code === 'ENOENT') {
    const npxBin = process.platform === 'win32' ? 'npx.cmd' : 'npx';
    const fallback = spawnImpl(npxBin, ['--yes', '@guardefi/cli', ...args], { cwd, stdio: 'inherit', env });
    return fallback.status ?? 1;
  }
  return res.status ?? 1;
}

function registerGuardefiHardhatTasks(task, { spawnImpl = spawnSync, env = process.env } = {}) {
  task('guardefi:check', 'Prove upgrade compatibility and ISL invariants with GuardeFi')
    .addOptionalParam('candidate', 'Candidate contract name')
    .addOptionalParam('baseline', 'Baseline contract name')
    .addOptionalParam('isl', 'Path to ISL policy file')
    .addFlag('fast', 'Fast static + storage diff only (skips Halmos symbolic proof)')
    .addFlag('noCompile', 'Skip running hardhat compile before verification')
    .addFlag('json', 'Emit machine-readable JSON output')
    .setAction(async (args, hre) => {
      if (!args.noCompile) await hre.run('compile');
      const root = hre.config?.paths?.root || process.cwd();
      const cliArgs = ['check', root];
      if (args.candidate) cliArgs.push(args.candidate);
      if (args.baseline) cliArgs.push(args.baseline);
      if (args.isl) cliArgs.push('--isl', args.isl);
      if (args.fast) cliArgs.push('--fast');
      if (args.json) cliArgs.push('--json');
      const code = runGuardefiCli(cliArgs, root, { spawnImpl, env });
      if (code !== 0) process.exitCode = code;
      return code;
    });

  task('guardefi:storage', 'Inspect or compare 32-byte storage layouts with GuardeFi')
    .addParam('contract', 'Contract (or baseline contract) name')
    .addOptionalParam('other', 'Candidate contract name to compare against')
    .addFlag('noCompile', 'Skip running hardhat compile before inspection')
    .addFlag('json', 'Emit machine-readable JSON output')
    .setAction(async (args, hre) => {
      if (!args.noCompile) await hre.run('compile');
      const root = hre.config?.paths?.root || process.cwd();
      const cliArgs = ['storage', root, args.contract];
      if (args.other) cliArgs.push(args.other);
      if (args.json) cliArgs.push('--json');
      const code = runGuardefiCli(cliArgs, root, { spawnImpl, env });
      if (code !== 0) process.exitCode = code;
      return code;
    });

  task('guardefi:triage', 'Rank changed Solidity functions by security risk with Hunter2')
    .addParam('baseline', 'Baseline contract name')
    .addParam('candidate', 'Candidate contract name')
    .addFlag('json', 'Emit machine-readable JSON output')
    .setAction(async (args, hre) => {
      const root = hre.config?.paths?.root || process.cwd();
      const cliArgs = ['triage', '--project', root, '--baseline', args.baseline, '--candidate', args.candidate];
      if (args.json) cliArgs.push('--json');
      const code = runGuardefiCli(cliArgs, root, { spawnImpl, env });
      if (code !== 0) process.exitCode = code;
      return code;
    });

  task('guardefi:doctor', 'Check GuardeFi & Hardhat environment readiness')
    .addFlag('json', 'Emit machine-readable JSON output')
    .setAction(async (args, hre) => {
      const root = hre.config?.paths?.root || process.cwd();
      const cliArgs = ['doctor', root];
      if (args.json) cliArgs.push('--json');
      const code = runGuardefiCli(cliArgs, root, { spawnImpl, env });
      if (code !== 0) process.exitCode = code;
      return code;
    });
}

try {
  const { task } = require('hardhat/config');
  if (typeof task === 'function') registerGuardefiHardhatTasks(task);
} catch {
  // Imported outside Hardhat runtime (e.g. unit tests).
}

module.exports = { registerGuardefiHardhatTasks, runGuardefiCli };
