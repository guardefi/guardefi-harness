# Upgrade-check benchmark

Pairs of contracts, old and new, each with an outcome decided from what the
change means, not from what the checker says.

`cases.json` holds the cases and the rules for scoring them. It was committed
before the checks it scores were written; `FROZEN` holds its SHA-256. Any
later edit to a case has to be listed under "Changes after the freeze" below.

## Reproduce

```bash
node bench/setup.js
```

```bash
GUARDEFI_BENCH_OUT=/path/to/new-results.json node bench/run.js
```

`run.js` verifies `FROZEN`, runs all 77 cases, and writes each raw engine report,
elapsed time, and independent score to the named output. Each case has a 120-second
limit. Timeout cases score as unsupported. The measured results and every
unsupported case are listed in `REPORT.md`.

The runner snapshots engine source before starting cases and records its hash
and per-file hashes in `results.json`. Each child uses that snapshot throughout
the run. The project build artifacts stay in their original folders.

Each case runs up to three Halmos processes at once (`GUARDEFI_HALMOS_JOBS`).
Checks use Halmos 0.3.3 with its Bitwuzla solver. The case limit is
wall-clock, so a loaded machine turns slow cases into timeouts. The published
protocol is the default; environment variables change it for other runs, and
`results.json` records every setting and the load at each case start:

| Variable | Default | Meaning |
| --- | --- | --- |
| `GUARDEFI_BENCH_WORKERS` | 3 | cases at once |
| `GUARDEFI_BENCH_LIMIT` | 120 | seconds per case |
| `GUARDEFI_BENCH_MAX_LOAD` | off | start a case only when the 1-minute load average is at most this |
| `GUARDEFI_BENCH_MAX_WAIT` | 900 | seconds to wait for that before starting anyway |
| `GUARDEFI_BENCH_CASES` | all | comma-separated case ids |
| `GUARDEFI_BENCH_SUITE` | main | a folder under `bench/` with its own `cases.json` and `FROZEN` |
| `GUARDEFI_BENCH_OUT` | required | new output path |
| `GUARDEFI_BENCH_CGROUP` | off | delegated Linux cgroup v2 parent for per-case CPU and peak memory |
| `GUARDEFI_MODE` | `gate` | `gate` stops at the first confirmed rejection with short solver budgets; `audit` runs every check and probe with long ones |

Both modes require proof integrity and a bound proof certificate for SHIP.
Open assumptions and insufficient evidence produce UNVERIFIED. The
[verification baseline](baseline-5b1bd06.json) preserves the v2 verdict rule
and historical result files alongside the historical report.

A serial development run with a load threshold:

```bash
GUARDEFI_BENCH_OUT=/path/to/new-results.json GUARDEFI_BENCH_WORKERS=1 GUARDEFI_BENCH_MAX_LOAD=20 node bench/run.js
```

`node bench/summarize.js [results.json]` prints a results file with coverage,
proof bounds, unresolved properties, false approvals, false refusals and
execution time reported separately.

Use a dedicated Linux host for final measurements. Assign a CPU set and a
writable, delegated CPU and memory cgroup v2 parent before launching the
runner. Set `GUARDEFI_BENCH_CGROUP` to that parent, both worker limits to 1,
and a positive host-load threshold. The runner rejects a missed load gate in
this mode and reports CPU usage and peak cgroup memory for each case process
tree. These measurements cover verification cases. Build time is outside
the measured interval. [Independent benchmark brief](blind-brief.md) ·
[Linux cgroup v2 documentation](https://www.kernel.org/doc/html/v6.12/admin-guide/cgroup-v2.html)

`adversarial/` is a second frozen suite written without access to the
checker; see its README. Run it with `GUARDEFI_BENCH_SUITE=adversarial`.

Result files: `results.json` (gate run of all 77), `results-audit.json` (audit
run of gate's unsupported cases), `results-audit-recheck.json`, and the same
names under `adversarial/`. `REPORT.md` says which engine produced each.

To repeat one case:

```bash
GUARDEFI_BENCH_PREBUILT=1 node bench/try.js oz4-uups-refactor
```

`serial-rechecks.json`, `focused-results.json` and `defect-results.json` hold
reports from earlier engine versions and do not contribute to current counts.
Engine regression tests (including real library deployment and calldata
replay) run with:

```bash
npm run test:engine
```

The artifact engine resolves external libraries from compiler link references
and matching source artifacts, then deploys their creation code. Missing or
invalid links block verification. Certificate proofs still reject linked
implementations: the current certificate does not bind live library runtime
identities. A successful artifact proof does not enable signing them.

`setup.js` needs the network once. It installs OpenZeppelin 3.1.0, 4.9.6 and
5.1.0 by exact version and integrity hash (`package-lock.json`) and checks
out USDC (`circlefin/stablecoin-evm`) at tag v2.2.0, commit
`405efc100c016ed1a437063b6274b4e24ea7b8b1`. Nothing third-party is copied
into this repository.

## Projects

| Folder | What |
| --- | --- |
| `shared/` | ERC20 with owner, ERC20 with roles, UUPS box, transparent-proxy box. Built against OpenZeppelin 4.9.6 (`oz4/`) and 5.1.0 (`oz5/`). |
| `oz5/src/` | ERC721 and ERC4626 vault, OpenZeppelin 5.1.0 only. |
| `plain/` | Small models of the Parity 2017, Nomad 2022 and Audius 2022 upgrade mistakes. |
| `usdc/` | The real USDC implementations v1, v1.1, v2, v2.1, v2.2 and the upgrades between them. |

## Changes after the freeze

None.
