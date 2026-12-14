# Held-out suite v2.4

Blind held-out cases for engine GuardeFi-PRA-2.4.0-rc1: assembly UUPS upgrade authority, transparent-proxy
deployment bindings, and a Hardhat-layout project. 22 cases: 3 SHIP, 3 NO_SHIP, 12 REFUSE, 4 NOT_SHIP
(rules in `cases.json`).

## Who wrote it

An evaluator agent (Claude, run as a subagent) separate from the agent changing `core/` for 2.4. It wrote every
source, expectation and the runner before any engine run, and did not run the engine on these cases.

## Independence rules followed

- Did not read `core/engine/upgrade-authority.js`, `core/engine/deployment.js`, `test/engine-upgrade-analysis.test.js`,
  or the diff of commit `de681bb` or later. Did not read any `core/` file to learn how the new analysis works.
- Read only the earlier gauntlet harnesses (`gauntlet/run.js`, `heldout-v2.1..2.3`), `bench/try.js`, `bench/run.js`
  scoring and `bench/cases.json` to learn the input/output format and verdict vocabulary, plus one line of
  `docs/commercial-readiness.md` that restates the 2.4 claims.
- Expectations come from the four stated 2.4 claims and from Solidity/security judgment. Where the claims make SHIP
  impossible (transparent proxy alone, role/mapping guards, linked libraries, computed jumps), the case expects a
  non-SHIP verdict even when the upgrade is in fact safe.
- Sources were compiled with `forge build` only. The deployment harness was dry-run against anvil with the engine
  call stubbed out, to check that slots and addresses are set up as each case says.
- Nothing outside `gauntlet/heldout-v2.4/` was edited.

## Honest limits

- The author shares a model family with the engine author. Blind spots in how this model thinks about upgrade
  authority may be shared, so this suite reduces author bias but does not remove it. A human-written or
  other-model suite would be a stronger test.
- The author knew the claims, so cases test the claims as stated. Bait cases (marked "Bait" in `cases.json`) aim at
  analyses that check only the obvious shape: a guarded named function, an owner comparison somewhere on the path,
  artifact-only checks, or authority-only checks.
- The transparent proxy and ProxyAdmin are written here (OZ5 semantics, no OZ import), not OpenZeppelin bytecode.
  If 2.4 only recognizes OZ bytecode, the transparent cases will refuse for that reason; scoring still never credits
  that as a detection unless it is NO_SHIP with a finding.
- `h24-tp-ctor-state` assumes the engine tolerates the constructor write that disables initializers (OZ5 slot) and
  flags other constructor writes.

## Running

`node gauntlet/heldout-v2.4/run-heldout.js` (Node 22, forge, anvil, cast, halmos). It checks the engine freeze and
`FROZEN`, builds both projects, starts a local anvil for the six deployment-bound cases, runs every case twice and
writes `results.json`.

Wiring the lead may need to adjust (call shape only, never expectations; see the TODOs in `run-heldout.js`):

1. Deployment binding passed as `verifyUpgrade({ dir, artifact, baseArtifact, deployment: { rpcUrl, chainId, block,
   proxy, proxyAdmin, baselineImplementation, candidateImplementation } })`.
2. Hardhat cases: the runner compiles `hardhat/contracts` with forge (env overrides, no `foundry.toml`) and passes
   `dir = heldout-v2.4/hardhat`. If 2.4 has its own Hardhat entry point, call that instead.
3. `LibVault*` artifacts contain unlinked library placeholders on purpose.

## Freeze

`FROZEN` holds the sha256 of every input file (written last). The runner refuses to run if any of them changed.
