# Contributing to the GuardeFi Open-Source Harness

External researchers, auditors, and protocol teams are encouraged to:

1. **Replicate benchmarks independently** and submit hardware/timing/result notes or discrepancy issues.
2. **Submit new adversarial test cases** (minimal Foundry or Hardhat contract pairs with expected `SHIP` / `REVIEW` / `NO_SHIP` ground truth) without mutating frozen suites (`bench/FROZEN`, `bench/adversarial/FROZEN`, `gauntlet/FROZEN_ENGINE_MANIFEST.json`).
3. **Audit `SafeReleaseGuard.sol`** using the checklist in `docs/safe-release-guard-audit-scope.md`.

Run `npm run harness:smoke` before opening a pull request.
