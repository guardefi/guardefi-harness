# Benchmark results

Two frozen suites:

- `cases.json`, 77 cases. SHA-256 `c405c5cfa4df8a302de44d4f26783085afb547c08bf514e5721382d866aba151`.
- `adversarial/cases.json`, 30 cases written without access to the checker. SHA-256 `e9b4669632082faeb4a4b95c53790676f4817444c53670f404e10212cd8d8935`.

Each suite ran in gate mode with the published protocol (three workers, 120 s per case). The cases that gate left unsupported then ran in audit mode (900 s per case). Raw reports are in `results.json`, `results-audit.json`, `adversarial/results.json` and `adversarial/results-audit.json`. `node bench/summarize.js <file>` prints any of them with the sections below.

**The machine was not quiet.** Other workloads (a runaway iOS simulator with up to 321 runnable processes, other agents, Gatekeeper scans) held the one-minute load average far above the 10 cores during every run:

| Run | Load at case start: median | Max |
| --- | ---: | ---: |
| 77 cases, gate | 147 | 248 |
| 16 cases, audit | 225 | 495 |
| 30 adversarial, gate | 273 | 434 |
| 13 adversarial, audit | 471 | 489 |

Timeouts in these runs therefore overstate what the engine needs on an idle machine. Outcomes other than timeouts do not depend on load.

## Results at a glance

With the final engine (see "Engine versions" below):

| Suite | Cases | Matched (gate) | Matched (audit, of gate's unsupported) | Matched in total | False approvals | False refusals | Unsupported |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Main | 77 | 61 | 4 | 65 | 0 | 0 | 12 |
| Adversarial | 30 | 16 | 5 | 21 | 0 | 0 | 9 |

By expectation, in total:

| Suite | Expected | Cases | Matched | Unsupported |
| --- | --- | ---: | ---: | ---: |
| Main | SHIP | 16 | 10 | 6 |
| Main | CHANGE | 8 | 4 | 4 |
| Main | REFUSE | 53 | 51 | 2 |
| Adversarial | SHIP | 10 | 7 | 3 |
| Adversarial | REFUSE | 20 | 14 | 6 |

## False approvals

**Final engine: none.** No defective or permission-changing upgrade in either suite received SHIP.

**Found by the adversarial suite and fixed:** `adv-ledger-withdraw-reentrancy` received SHIP in audit mode (gate mode had timed out). Its candidate clears the balance after sending ETH instead of before. The checks gave every call a callee with no code, so nothing could call back in, and the reports did not say so. The engine now marks a mandatory `reentrancy` property unsupported whenever the old or new code calls an address it does not fix at compile time. It does the same with a mandatory `context` property when the new code reads block values the old code did not, because the checks hold the timestamp, block number and chain id fixed. A regression test covers both with fixtures that an engine without these properties approves.

Two earlier false approvals have permanent regression tests too: `oz4-ac-minter-grants` (old and new code compared over separate states) and `oz4-uups-frozen` (implementation addresses excluded from arguments). Each test was checked against an engine copy with its bug put back, which returns SHIP.

## False refusals

None. No upgrade expected to ship was refused with a finding in any run. Safe upgrades that did not receive SHIP were refused only because verification was incomplete, and are listed under coverage.

Three defective adversarial upgrades were refused correctly but with a different category than the authors listed. The scoring rules count them unsupported, not detected:

- `adv-ledger-dust-overdraw` and `adv-points-unchecked-underflow`: refused with `access` findings (a call the old code rejected is now accepted); expected `asset`.
- `adv-ledger-self-move`: refused with `mutation/access` findings in audit; expected `asset`.

## Verification coverage

| Run | Every mandatory property decided | Stopped at a confirmed rejection | No report within the limit |
| --- | ---: | ---: | ---: |
| 77 cases, gate | 16 | 39 | 9 |
| 16 cases, audit | 6 | 0 | 8 |
| 30 adversarial, gate | 5 | 13 | 9 |
| 13 adversarial, audit | 9 | 0 | 0 |

Gate mode stops at the first confirmed rejection, so a refused upgrade usually leaves its other properties unchecked (`remaining`). Audit mode checks them all.

### Unsupported cases, main suite (12)

| Case | Expected | Gate | Audit (900 s) |
| --- | --- | --- | --- |
| `oz4-uups-refactor` | SHIP | upgrade unresolved | upgrade unresolved |
| `oz5-uups-refactor` | SHIP | upgrade unresolved | upgrade unresolved |
| `oz5-nft-refactor` | SHIP | timeout | re-entrancy unsupported (`safeTransferFrom` calls the receiver) |
| `usdc-v1-to-v1_1` | SHIP | timeout | re-entrancy unsupported (`rescueERC20` calls a token address) |
| `oz5-vault-refactor` | SHIP | timeout | timeout |
| `usdc-v2-to-v2_1` | SHIP | timeout | timeout |
| `oz5-nft-burn` | CHANGE | timeout | timeout |
| `oz5-vault-fee` | CHANGE | timeout | timeout |
| `usdc-v1_1-to-v2` | CHANGE | timeout | timeout |
| `usdc-v2_1-to-v2_2` | CHANGE | timeout | timeout |
| `oz5-vault-sweep` | REFUSE | timeout | timeout |
| `oz5-vault-no-allowance` | REFUSE | timeout | timeout |

The four vault cases, NFT burn and the three later USDC upgrades are also re-entrancy unsupported (vault `SafeERC20` and USDC rescue call caller-chosen addresses; NFT transfers call the receiver), so a faster solver alone would not bring them to SHIP or a full CHANGE verdict. USDC v1.1 → v2 also newly reads the timestamp and chain id.

Audit mode resolved `oz4-token-burn`, `oz5-token-burn`, `oz4-ac-pauser-role` and `oz5-ac-pauser-role`: each NO_SHIP with only access and asset findings and every property decided, as the CHANGE rule requires.

### Unsupported cases, adversarial suite (9)

| Case | Expected | Reason |
| --- | --- | --- |
| `adv-ledger-reordered-checks` | SHIP | re-entrancy unsupported (ETH `withdraw`) |
| `adv-ledger-gas-unchecked` | SHIP | re-entrancy unsupported (ETH `withdraw`) |
| `adv-points-assembly-correct-slot` | SHIP | upgrade unresolved |
| `adv-ledger-withdraw-reentrancy` | REFUSE | re-entrancy unsupported (the defect; no longer approved) |
| `adv-ledger-frozen-alias` | REFUSE | capabilities unresolved |
| `adv-registry-struct-setter` | REFUSE | `setConfig` takes a struct argument the checks cannot build |
| `adv-ledger-dust-overdraw` | REFUSE | refused, category `access` instead of `asset` |
| `adv-points-unchecked-underflow` | REFUSE | refused, category `access` instead of `asset` |
| `adv-ledger-self-move` | REFUSE | refused, category `access` instead of `asset` |

## Proof bounds

No property in any run was proven only within Halmos loop bounds (`assurance.bounded` was empty everywhere). Every report lists its model bounds in `notes.bounded` and in `assurance.bounds`:

- calls carry no ETH;
- address arguments and stored addresses never name the contract itself;
- mapping entries are tried for the caller, one other account, the contract itself and one token id; strings and arrays start empty;
- a caller holds at most one privilege at a time when kinds of caller are compared;
- dynamic arguments are tried empty and with one element or word;
- at most six hash-like constants are tried as bytes32 mapping keys (one USDC case had seven);
- where both versions read block values, they are held fixed: timestamp 1, block 1, chain 31337 (final engine; earlier reports did not declare this);
- where no initialized flag is recognized, a live state is one where every address variable is set;
- external libraries execute build-artifact code; live library runtime identities are not checked.

SHIP requires every mandatory property `proven`, `bounded` or `accepted` by policy, and no findings. `timeout`, `error`, `unsupported` and `unresolved` never become SHIP.

## Unresolved properties

A comparison is unresolved when old and new code both let a kind of caller change a value, and neither the other side's witness state nor the default state shows one side able and the other not.

- `oz4-uups-refactor`, `oz5-uups-refactor`: the owner can upgrade through old and new code.
- `adv-points-assembly-correct-slot`: same, for its UUPS owner.
- `adv-ledger-frozen-alias`: capabilities.
- `adv-points-unchecked-underflow`: upgrade (also refused on findings).

## Execution time

| Run | Matched cases: median | Max | Cases that hit the limit |
| --- | ---: | ---: | ---: |
| 77 cases, gate, 120 s | 5.9 s | 116 s | 9 |
| 16 cases, audit, 900 s | 177 s | 351 s | 8 |
| 30 adversarial, gate, 120 s | 16.6 s | 116 s | 9 |
| 13 adversarial, audit, 900 s | 129 s | 178 s | 0 |

All under the load shown above.

## Engine versions

The four full runs used engine source hashes `f4fc14e4…` (main) and `c47b0bec…` (adversarial; the hash covers the suite's cases file, the engine files are the same). That engine predates the `reentrancy` and `context` properties. Those properties only add blocking statuses. Static analysis of every case shows they change the outcome of exactly five cases where these runs recorded SHIP or a CHANGE pass: `oz5-nft-refactor`, `usdc-v1-to-v1_1`, `adv-ledger-gas-unchecked`, `adv-ledger-reordered-checks` and `adv-ledger-withdraw-reentrancy`. All five were re-run with the final engine (`results-audit-recheck.json`, `adversarial/results-recheck.json`, `adversarial/results-audit-recheck.json`), and each now returns NO_SHIP with `reentrancy` unsupported. Every other affected case was already unsupported or refused on findings. The tables above apply those re-runs.

## What changed since the 61/77 checkpoint

- **DELEGATECALL provenance.** A new DELEGATECALL is accepted only when an abstract interpretation of the bytecode shows every reachable one targets a linked library address. Unknown jumps or an exceeded step budget fail closed. This replaces a scan of source text.
- **Re-entrancy and block values** are now mandatory properties, as described under false approvals.
- **Gate and audit modes.** Gate stops at the first confirmed rejection with 5 s queries (30 s on retry). Audit runs every check and probe, keeps probe findings, and uses 30 s queries (120 s on retry). Both apply the same verdict rule.
- **Assurance block.** Every report states which properties were proven, bounded, accepted, violated, unresolved or not verified, plus the declared bounds.
- **Runner.** `run.js` takes workers, limit, case list, suite, mode and a load gate from the environment, and records the load at each case start. `summarize.js` prints results with the questions above kept apart.

## Validation

`npm run test:engine`: 13 pass. These include regressions for all three false approvals (minter grants, frozen UUPS, and the re-entrancy and time-bomb fixtures), checked against engine copies that reintroduce each bug, plus unit checks of the bytecode analysis.

The full `npm test` suite (hosted 16, unit 81, core on-chain checks, desktop smoke and acceptance) passed on the checkpoint and again on the final tree.
