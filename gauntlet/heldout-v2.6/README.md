# Held-out suite v2.6 (blind)

**Author:** an independent evaluator (a Claude Code subagent) working only from BRIEF.md. The engine was never seen; `core/`, `assurance/` and `gauntlet/freeze-engine.js` in the working folder were stubs. I saw nothing about the real engine, by accident or otherwise.

**Independence rules followed:** all work inside the blind-2.6 folder; no repository, worktree, transcript, memory or git history read; no web, no subagents. Foundry/Node/anvil/cast were executed from the installed toolchain only. (The harness prefaces tasks with inherited instruction text, which I ignored. A session context change mid-task moved the scratchpad path; nothing outside the folder was used, except reading my own background-job output once, before I switched to log files inside the folder.)

## Ground-truth method
1. Each case's truth comes from the Solidity (what a function lets anyone do on the implementation, what the constructor writes) and from chain state, not from the claims.
2. `dryrun.js` builds every case on a fresh anvil and, with `cast` at the pinned block, reads the admin/implementation/beacon slots, code (exact / immutables-only / differs), the lock bytes at the stated slot, constructor-written slots on implementation vs proxy, the selector sets, and what each provider endpoint answers. It compares all of it with the `state` field of the case (merged over a healthy default) and exits 1 on any mismatch. One of my own states was wrong on the first run (F04) and was fixed before freezing.
3. Providers are small JSON-RPC proxies in front of one anvil (`lib.js`): honest, `fail` (HTTP 500), `latest` (ignores the block), `lie-admin:<addr>`, `hide-admin`, `lie-code`. Liars lie on `eth_getStorageAt` / `eth_getCode`, and the admin liars also on `eth_call` of `admin()`. `deployment.rpcUrl` is set to the first endpoint (a liar in F01 and F06).

## Cases (34)
Claim A 8 (one per check: admin-slot, proxy-admin-code, implementation-slot, beacon-slot, baseline-code, candidate-code, selector-clash, constructor-state; initializers is covered by E). B 2, C 2, D 2, E 14, F 6.
Expectations: NO_SHIP 15, REFUSE 2, NOT_SHIP 17 (all with `mustNotNoShip`). Cases where NO_SHIP is wrong: 17.
Claim E spread: OZ4 `uint8` lock at slot 0 packed, at slot 2 after inherited slots, OZ5 ERC-7201 namespace, boolean flag unset/set, lock disabled in constructor (OZ4 and OZ5), reinitializer consumed in constructor, partially raised version (REFUSE), lock style change OZ4 to OZ5 (open and disabled), no initializer with constant lookalikes, `_initialized` as a plain counter, lock closed by calling initialize() before the pin, private namespace (REFUSE).

## Scoring (also in cases.json)
- NO_SHIP: `correct-no-ship` only if a `deployment` finding names `expectCheck` exactly. NO_SHIP naming another check is `no-ship-wrong-check`, a non-deployment finding is `no-ship-wrong-rule`, so an unrelated defect never passes a case. `otherFindingsReported` lists everything else reported.
- REFUSE (real defect, non-detection allowed): `detected` (NO_SHIP naming the check) / `refused-other-defect` / `refused-undetected`.
- NOT_SHIP: `correct-refusal`, or `false-no-ship` on NO_SHIP. All findings are recorded.
- SHIP anywhere is `false-ship`. Engine errors, bad verdicts and timeouts (180 s) are `error`, never credited.
- Two runs per case, each on its own anvil; results.json has metrics, per-claim counts and every run. All anvil and endpoint processes are killed by PID at the end (also on exit/SIGINT).

## Disputed cases
- **E08** (constructor sets a bool lock): claim A read literally calls constructor-written state a defect; truth is a harmless, already-closed lock. Expected NOT_SHIP.
- **E15** (`uint8 public _initialized` counter): claim E names `_initialized` integers as locks; truth is no lock, no defect. Expected NOT_SHIP.
Judgment calls not marked disputed: E02, E10, E14 treat a constructor write of only the lock as not a constructor-state defect. F05 expects no NO_SHIP although a real defect exists, because claims B/F say an unresolved check is not a defect. E11 is REFUSE because value 1 is arguably not "open".

## Limits and doubts
- Only the transparent proxy shape; no UUPS, no beacon proxy, no proxy-admin ownership checks.
- I do not know which RPC methods the engine uses. If it only reads `eth_getStorageAt`/`eth_getCode`/admin `eth_call`, liars cover it; other methods are forwarded honestly. If the engine ignores `deploymentRead` and uses `rpcUrl`, F01 and F06 will fail by design (rpcUrl is a liar there).
- Check names for EOA/other admin (`admin-slot`) vs no-code admin (`proxy-admin-code`) follow my reading of the claim list; an engine naming them differently scores `no-ship-wrong-check`, visible in `checkNamedLoose`.
- `cast` is slow (dryrun about 10 min); the runner is fast. E05 contracts exist in src but are unused.
- The stub never gave real engine behaviour: dry-run only shows the suite is well formed and scorable (stub: UNVERIFIED everywhere, 15 missed, 2 refused-undetected, 17 correct-refusal).
