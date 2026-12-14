# Held-out suite v2.5

Blind held-out cases for GuardeFi engine 2.5 transparent-proxy deployment checks (claims A-D). 16 cases, all
bound to a local anvil chain: 3 correct deployments, 11 defective ones, 1 unresolvable binding, plus 1 defect
that is repaired after the pinned block. Expectations and scoring rules are in `cases.json`.

## Who wrote it

An evaluator agent (Claude, run as a subagent) separate from the agent that wrote engine 2.5. It wrote every
source, expectation and the runner before any engine run and did not run the engine on these cases. Model note:
a different Claude model from the engine author, but the same family, so shared blind spots are possible.

## Independence rules followed

- Did not read anything under `core/`, `test/engine-upgrade-analysis.test.js`, `gauntlet/heldout-v2.4/cases.json`
  or its results, `docs/protocol-gauntlet-report.md`, or any diff or `git log -p`.
- Read only `heldout-v2.4/run-heldout.js`, `foundry.toml` and `README.md` for runner structure, scoring and
  deploy helpers. All Solidity is new (OZ5-style slots written inline, no OpenZeppelin import).
- Expectations come from claims A-D and Solidity judgment, written before any engine run.
- Sources were compiled with `forge build`. The deployment helpers were dry-run on anvil with the engine call
  stubbed, reading admin/implementation/beacon/initializer/slot-0 values and code at the pinned block, so each
  binding is what the case says. The real `verifyUpgrade` call is in the committed runner.

## Scoring (extends v2.4)

- NO_SHIP cases: `correct-no-ship` needs verdict NO_SHIP plus a finding of rule `deployment`. NO_SHIP with only
  other rules is `no-ship-wrong-rule`. `checkNamedExact` / `checkNamedLoose` record whether a deployment
  finding's `check` (or any text in it) names `expectCheck`.
- NOT_SHIP cases: SHIP is `false-ship`; with `mustNotNoShip`, NO_SHIP is `false-no-ship`.
- Engine errors are never credited (`error`).

## Notes for the lead

- Post-pin changes (`after`) are real transactions, not `anvil_setStorageAt`, because setStorageAt also changes
  history at the pinned block on anvil. The beacon case does use setStorageAt, before the block is taken.
- The proxy and ProxyAdmin are hand-written (not OZ bytecode); the proxy has `changeAdmin` so the admin slot can
  change by transaction.
- `h25-good-immutable` deploys the candidate with constructor arg 777; the artifact immutable is 0.

## Running

`node gauntlet/heldout-v2.5/run-heldout.js` (Node 22, forge, anvil, cast). It checks the engine freeze and
`FROZEN`, builds, starts anvil, runs every case twice and writes `results.json`.

## Freeze

`FROZEN` holds the sha256 of every input file except this README. The runner refuses to run if one changed.
