# Security Policy & False-SHIP Challenge

## Scope

We welcome security reports and soundness challenges against:

1. **Verification soundness (False-`SHIP` bugs):** Any contract upgrade, ISL policy, storage collision, Hardhat artifact mismatch, or receipt/Safe-bundle substitution that causes GuardeFi to emit `SHIP` or `VALID` when it should emit `NO_SHIP`, `REVIEW`, or `INVALID`.
2. **On-chain guard bypasses (`upgrade-gate/src/SafeReleaseGuard.sol`):** Any bypass of upgrade gating, authority transfer protection, `MultiSendCallOnly` batch inspection, or replay protection (outside documented limitations in `docs/safe-release-guard-audit-scope.md`). Note: `SafeReleaseGuard.sol` has **not** yet completed an independent external audit and remains `NO_SHIP` for mainnet deployment.
3. **Air-gapped offline verifier (`site/signer-verifier-offline.html`):** CSP escape, DOM XSS, prototype pollution, or trusting embedded untrusted public keys.

## How to Report

Email [support@guardefi.net](mailto:support@guardefi.net) privately and please include:
- Exact reproduction files or minimal Solidity/JSON fixture
- Exact command and toolchain versions (`node -v`, `forge --version`, `halmos --version`)
- Observed verdict vs. expected verdict

Do **not** publicly disclose live vulnerabilities affecting third-party protocols or queued mainnet/L2 governance operations before mitigation.
