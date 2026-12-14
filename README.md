# GuardeFi Open-Source Verification & Benchmark Harness

**Version:** `0.2.5` · **License:** Apache-2.0 · **Zero npm runtime dependencies** · **607 sealed files**

This repository contains GuardeFi's open-source verification engine, frozen upgrade-check benchmarks, Protocol Release Assurance Gauntlet, Hardhat/Foundry adapters, on-chain `SafeReleaseGuard` contracts + Foundry test suites, ERC Proof-Bound Clear Signing vectors, and zero-dependency standalone verifiers.

Every verification verdict in GuardeFi enforces strict epistemic separation (`PROVEN`, `BOUNDED`, `OBSERVED`, `UNKNOWN` → `SHIP`, `REVIEW`, `NO_SHIP`). Read [docs/known-limitations.md](docs/known-limitations.md), [docs/threat-model-and-boundaries.md](docs/threat-model-and-boundaries.md), and [docs/phase4-benchmark-report.md](docs/phase4-benchmark-report.md) for unvarnished boundaries and real-protocol measurements.

---

## Quick Verification (< 5 seconds, Node 22.12+ only)

```bash
# 1. Verify SHA-256 manifest of every file in this harness
npm run verify:manifest

# 2. Verify ERC Proof-Bound Clear Signing zero-dependency test vectors
npm run verify:vectors

# 3. Verify standalone Release Receipt, Safe Bundle & ERC-7730 tests
npm run verify:standalone

# 4. Run all three together
npm run harness:smoke
```

## Full Symbolic, Foundry & Hardhat Verification

Requires [Foundry](https://getfoundry.sh) (`forge`, `cast`, `anvil`) and [Halmos `0.3.3`](https://github.com/a16z/halmos):

```bash
# Verify SafeReleaseGuard & RecoverableSafeReleaseGuard Foundry suite
npm run test:guard

# Verify Hardhat 2/3 isolated workspace & byte-for-byte artifact cross-checking
npm run test:hardhat

# Reproduce the 77-case frozen Upgrade-Check Benchmark (installs pinned OZ & USDC once)
npm run bench:setup
GUARDEFI_BENCH_OUT=/tmp/guardefi-bench.json node bench/run.js
node bench/summarize.js /tmp/guardefi-bench.json

# Reproduce the Adversarial Benchmark Suite
GUARDEFI_BENCH_SUITE=adversarial GUARDEFI_BENCH_OUT=/tmp/guardefi-adv.json node bench/run.js

# Reproduce the Protocol Release Assurance Gauntlet & Held-Out Suites
npm run gauntlet:run
npm run gauntlet:heldout
npm run gauntlet:exploit-lab
```

## Repository Layout

| Path | Contents |
| --- | --- |
| `core/` | Verification engine, ISL compiler & Intent Firewall, behavioral upgrade diff, Safe preflight, receipt & zero-dependency `verify-standalone.js`. |
| `upgrade-gate/` | `SafeReleaseGuard.sol`, `ProofCarryingGate.sol`, `GatedProxy.sol`, Foundry adversarial suites & ERC-7730 clear-signing descriptor (**not yet externally audited — `NO_SHIP` for mainnet**). |
| `gauntlet/` | Frozen engine manifest, 18-case baseline Gauntlet, 6 held-out corpora (`v2.1`–`v2.6`), Exploit Lab, and sealed adversarial v3 suite. |
| `bench/` | 77-case frozen Upgrade-Check Benchmark (`FROZEN`), Adversarial Suite, ISL Comparative Benchmark, and Attacker's Fork dev cases. |
| `standards/` | Vendor-neutral ERC Proof-Bound Clear Signing draft, JSON schema, and zero-dependency vector verifier. |
| `integrations/hardhat-plugin/` | `@guardefi/hardhat` plugin registering `guardefi:check`, `guardefi:storage`, `guardefi:triage`, and `guardefi:doctor` tasks. |
| `site/signer-verifier-offline.html` | Single-file air-gapped offline signer verifier (`default-src 'none'; connect-src 'none'`). |
| `docs/` | Threat model, known limitations, audit scope for `SafeReleaseGuard`, release receipt v2 spec, and real-protocol benchmark report. |

## False-`SHIP` Challenge (Break Our Verdict)

GuardeFi's primary safety guarantee is **fail-closed honesty**: an upgrade that violates a stated guarantee or falls outside modeled solver bounds must never receive `SHIP`.

If you find a concrete Solidity pair, ISL policy, Safe bundle, or Hardhat/Foundry project where GuardeFi emits a **false `SHIP`** (or where `SafeReleaseGuard.sol` can be bypassed outside documented L-2 pre-existing modules), see [SECURITY.md](SECURITY.md) or email [support@guardefi.net](mailto:support@guardefi.net).

## CLI & MCP Server

Install the full GuardeFi CLI (Foundry + Hardhat 2/3 verification, live Anvil fork proofs, Safe preflight, Hunter2 diff triage, branded offline reports, and a zero-dependency MCP server):

```bash
npm install -g @guardefi/cli
guardefi new my-vault --framework hardhat
guardefi mcp config --pretty
```

- Website: https://guardefi.net
- Support & Security Disclosures: [support@guardefi.net](mailto:support@guardefi.net)
