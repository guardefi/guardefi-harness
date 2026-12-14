const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { analyzeBehavioralDiff } = require('../core/behavioral-diff');

const uint256Type = { encoding: 'inplace', label: 'uint256', numberOfBytes: '32' };
const addrType = { encoding: 'inplace', label: 'address', numberOfBytes: '20' };

test('Behavioral Upgrade Diff identifies privilege escalation, weakened guards, payable surface, and epistemic classes', () => {
  const baseArtifact = {
    abi: [
      { type: 'function', name: 'withdraw', stateMutability: 'nonpayable', inputs: [{ type: 'uint256' }], outputs: [] },
      { type: 'function', name: 'totalAssets', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint256' }] },
    ],
    deployedBytecode: { object: '0x600080fd' }, // PUSH1 0 DUP1 REVERT (complete reachability, no dangerous opcodes)
    storageLayout: {
      storage: [
        { label: 'owner', slot: '0', offset: 0, type: 't_address' },
        { label: 'assets', slot: '1', offset: 0, type: 't_uint256' },
      ],
      types: { t_address: addrType, t_uint256: uint256Type },
    },
  };

  const candidateArtifact = {
    abi: [
      { type: 'function', name: 'withdraw', stateMutability: 'nonpayable', inputs: [{ type: 'uint256' }], outputs: [] },
      { type: 'function', name: 'sweep', stateMutability: 'payable', inputs: [{ type: 'address' }], outputs: [] },
      { type: 'function', name: 'totalAssets', stateMutability: 'view', inputs: [], outputs: [{ type: 'uint256' }] },
    ],
    // Introduces DELEGATECALL (0xf4)
    deployedBytecode: { object: '0x600060006000600060006000f400' },
    storageLayout: {
      storage: [
        { label: 'owner', slot: '0', offset: 0, type: 't_address' },
        { label: 'assets', slot: '1', offset: 0, type: 't_uint256' },
        { label: 'emergencyAdmin', slot: '2', offset: 0, type: 't_address' },
      ],
      types: { t_address: addrType, t_uint256: uint256Type },
    },
  };

  // 1. Static-only comparison marks unrun solver as UNKNOWN -> REVIEW/NO_SHIP
  const staticDiff = analyzeBehavioralDiff({
    baselineName: 'VaultV1',
    candidateName: 'VaultV2',
    baseArtifact,
    candidateArtifact,
  });
  assert.equal(staticDiff.recommendedDecision, 'NO_SHIP'); // DELEGATECALL introduced -> violation
  assert.equal(staticDiff.summary.storageCompatible, true);
  assert.ok(staticDiff.deltas.some((d) => d.category === 'fund-movement' && d.change.includes('sweep(address)')));
  assert.ok(staticDiff.deltas.some((d) => d.category === 'privilege' && d.change.includes('emergencyAdmin')));
  assert.ok(staticDiff.deltas.some((d) => d.locus === 'opcode:DELEGATECALL' && d.impact === 'violation'));
  assert.ok(staticDiff.deltas.some((d) => d.locus === 'solver:unrun' && d.epistemicClass === 'UNKNOWN'));

  // 2. With symbolic generic checks reporting weakened guard on clean bytecode -> NO_SHIP with witness
  const cleanCandidate = { ...candidateArtifact, deployedBytecode: { object: '0x600080fd' } };
  const symbolicDiff = analyzeBehavioralDiff({
    baselineName: 'VaultV1',
    candidateName: 'VaultV2WeakGuard',
    baseArtifact,
    candidateArtifact: cleanCandidate,
    genericChecks: [
      { name: 'layout', proven: true, status: 'proven' },
      { name: 'opcodes', proven: true, status: 'proven' },
      { name: 'roles', proven: true, status: 'bounded', boundedLoops: 1 },
      { name: 'guards', proven: false, status: 'failed', counterexample: 'call = withdraw(uint256), caller = 0xbeef' },
    ],
  });
  assert.equal(symbolicDiff.recommendedDecision, 'NO_SHIP');
  assert.equal(symbolicDiff.summary.guardWeakeningCount, 1);
  const guardFinding = symbolicDiff.deltas.find((d) => d.locus === 'upgrade_guards');
  assert.equal(guardFinding.impact, 'violation');
  assert.match(guardFinding.witness, /withdraw\(uint256\)/);
});

test('recursive bytecode is bounded by the EVM stack limit and the memory budget', () => {
  // Each runtime is analyzed in its own process with a small heap: without the bounds V8 aborts, which cannot be caught.
  const analyze = (hex) => {
    const script = `const { analyze } = require(${JSON.stringify(require.resolve('../core/engine/provenance'))});
      process.stdout.write(JSON.stringify(analyze(require('node:fs').readFileSync(0, 'utf8').trim(), [], { features: true })));`;
    const run = spawnSync(process.execPath, ['--max-old-space-size=1000', '-e', script], { input: hex, encoding: 'utf8' });
    assert.equal(run.status, 0, `analyze() crashed (${run.signal || run.status}): ${run.stderr.slice(0, 500)}`);
    return JSON.parse(run.stdout);
  };

  // JUMPDEST ADDRESS, then loop to 0 while calldata says so: one more stack item per
  // iteration, until item 1025 halts the call. Every execution is covered.
  assert.deepEqual(analyze('0x5b305f3560005700'), { complete: true, delegatecalls: [], calls: [], blockReads: [], features: ['ADDRESS'], lateState: [] });

  // The last instruction that fits, and the first that does not: 1023 or 1024 PUSH0s, then TIMESTAMP, then POP ORIGIN.
  assert.deepEqual(analyze('0x' + '5f'.repeat(1023) + '425032' + '00').features, ['ORIGIN', 'TIMESTAMP']);
  assert.deepEqual(analyze('0x' + '5f'.repeat(1024) + '425032' + '00').features, ['TIMESTAMP'], 'ORIGIN follows a stack overflow');

  // Ethereum mainnet runtime whose internal functions recurse along many paths: over budget, so incomplete, never complete.
  const recursive = fs.readFileSync(path.join(__dirname, 'fixtures/runtime/mainnet-0xb480bd00dae702b3122c182729ea57839b4bbe78.hex'), 'utf8').trim();
  const result = analyze(recursive);
  assert.equal(result.complete, false);
  assert.equal(result.reason, 'state budget exceeded');
});
