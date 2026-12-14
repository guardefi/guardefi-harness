# ISL getter comparison

Version 1 below is the original four-case recording. [Version 2](#version-2-24-fixtures-four-properties) widens the corpus to 24 fixtures and four properties.

Three workflows agreed on four held-out implementations of one requirement: immediately after construction, `decimals()` must return 6. Two implementations preserved the value, and two returned a different benign configuration value. All three executable arms classified every case correctly. Certora/CVL could not be scored.

| Workflow | Clean confirmations | Changes detected | False positives | Missed changes | Inconclusive | Median wall time |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Solidity + Foundry | 2 | 2 | 0 | 0 | 0 | 206.5 ms |
| Solidity + Foundry + Halmos | 2 | 2 | 0 | 0 | 0 | 814 ms |
| Certora/CVL | — | — | — | — | 4 | — |
| ISL → Foundry + Halmos | 2 | 2 | 0 | 0 | 0 | 803.5 ms |

Forge 1.7.1, Halmos 0.3.3, Solidity 0.8.28. Each arm ran serially in a fresh project with 60 seconds per implementation and a 5-second symbolic assertion budget. The ISL time includes ABI extraction, specification compilation, generated harness compilation and both engine runs. The Certora executable was unavailable and no remote prover was invoked. The primary run measured wall time once per case. A separate repeat reproduced all classifications and ISL artifact digests.

The compared property covers one startup getter on one EVM boundary. These results do not establish relative reliability, performance or engineering cost on production protocols. Authoring time, maintenance effort and cross-stack coverage remain unmeasured.

## Reproduce the comparison

Use Node, Forge 1.7.1, an installed Solidity 0.8.28 compiler and Halmos 0.3.3 with its solver. From the repository root:

```sh
node bench/isl-comparison/grade.js bench/isl-comparison/recorded/observations.json
node --test bench/isl-comparison/grade.test.js
node bench/isl-comparison/run.js /tmp/guardefi-isl-replay-01
node bench/isl-comparison/grade.js /tmp/guardefi-isl-replay-01/observations.json
```

The runner requires a fresh output directory and uses offline Foundry projects. It evaluates all registered rows, including unavailable engines. The grader verifies raw engine files by SHA-256, checks each required named result and scores it against the frozen expected values. The recorded raw files and tool exit codes are included alongside the observations.

## Registration and limitations

Protocol, native checks, ISL source, four candidate implementations and expected-value oracle were frozen before measurement in `preregistered.sha256`. This is local preregistration without a third-party timestamp. The compiler binds to each candidate's ABI and does not receive its source or expected grade. The fixed native property also remains unchanged between candidates. Ground truth comes from independently inspecting constructor values and constant expressions in the fixtures. The same project team supplied the corpus and grader. External review and blinded participant studies remain outstanding.

The corpus measures portability across storage-backed and computed getters with identical interfaces. Both failing fixtures are harmless configuration changes. To extend the comparison, register a new corpus and labels before evaluating it and retain this recording.

## Version 2: 24 fixtures, four properties

The v2 corpus checks four getter properties on each fresh deployment: `decimals() == 6`, `feeBps() <= 500`, `paused() == false` and `maxSupply() <= 1000000`. Each of the 24 fixtures implements all four. Each (case, property) pair is graded separately, giving 96 judgments per arm. Of these, 82 hold and 14 are violated. Eleven fixtures satisfy every property and thirteen change at least one.

The fixtures cover:

- storage, constants, immutables, packed slots and constant-keyed mappings
- inheritance overrides, a library function and an external call to a helper contract
- an overloaded getter
- boundary values (`500`, `1000000`)
- one-over-the-bound changes
- truncating conversions, one of which lands on the expected value
- a constructor that overwrites an initializer
- an assembly getter that returns a malformed `uint8` word

The notes in [oracle.json](v2/oracle.json) describe each fixture.

| Workflow | Clean confirmations | Changes detected | False positives | Missed changes | Inconclusive | Median wall time |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Solidity + Foundry | 82 | 13 | 0 | 0 | 1 | 96 ms |
| Solidity + Foundry + Halmos | 82 | 13 | 0 | 0 | 1 | 460 ms |
| Certora/CVL | — | — | — | — | 96 | — |
| ISL → Foundry + Halmos | 82 | 14 | 0 | 0 | 0 | 529 ms |

The run used Forge 1.7.1, Halmos 0.3.3 and Solidity 0.8.28, with the same per-case budgets as v1. Each arm ran all four checks in one engine invocation per case, so wall time is per fixture. It was recorded on 30 November 2026 at 00:10 UTC. A second run reproduced every verdict and every generated ISL artifact digest.

The only difference between arms is fixture `c16`. Its `decimals()` declares `uint8` but returns the word `0x106`, whose low byte is 6. The native checks call through the typed interface. Solidity's ABI decoder reverts on the malformed word, so both native arms record a revert. A revert is inconclusive under the protocol. The generated ISL harness reads the raw return word and asserts it fits `uint8`, so it reports a violation. A native check that read the raw word would agree. The same team that wrote the ISL compiler designed this fixture, so it shows a difference in default checking style, not a detection advantage.

### Registration and limitations

Labels, fixtures, native checks, the ISL source and the protocol were frozen in [v2/preregistered.sha256](v2/preregistered.sha256) at 00:08:53 UTC, before any engine evaluated a fixture. Fixtures were compile-checked but not evaluated before the freeze. The runner and grader were exercised only on a separate two-fixture smoke corpus, which was then deleted. The runner's SHA-256 is stored in the observations. As with v1, this is local preregistration without a third-party timestamp. The same project team wrote the corpus, the labels, the runner and the grader. Certora/CVL remains unscored because no `certoraRun` executable or `CERTORAKEY` was available. Scoring it needs the CVL specification registered before the run, then a Certora account.

These results cover deterministic post-construction getter reads on one EVM boundary. They do not show that any arm is more reliable than Certora or than hand-written tests on production protocols.

```sh
node bench/isl-comparison/v2/grade.js bench/isl-comparison/v2/recorded/observations.json
node --test bench/isl-comparison/v2/grade.test.js
node bench/isl-comparison/v2/run.js /tmp/guardefi-isl-v2-replay-01
node bench/isl-comparison/v2/grade.js /tmp/guardefi-isl-v2-replay-01/observations.json
```
