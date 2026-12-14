<p align="center">
  <a href="https://guardefi.net">
    <img src="./assets/guardefi-banner.svg" alt="GuardeFi Open-Source Verification & Benchmark Harness" width="100%" />
  </a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@guardefi/cli"><img src="https://img.shields.io/npm/v/%40guardefi%2Fcli?style=for-the-badge&color=10b981&labelColor=07100f&logo=npm&logoColor=a6f0cc&label=%40guardefi%2Fcli" alt="npm version" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-10b981?style=for-the-badge&labelColor=07100f" alt="Apache-2.0" /></a>
  <a href="HARNESS-MANIFEST.sha256"><img src="https://img.shields.io/badge/Manifest-SHA--256_Sealed-0f766e?style=for-the-badge&labelColor=07100f" alt="SHA-256 Sealed" /></a>
  <a href="https://github.com/gentianmevlani/guardefi-cli/blob/main/MCP.md"><img src="https://img.shields.io/badge/MCP-12_Read--Only_Tools-1f2937?style=for-the-badge&labelColor=07100f" alt="MCP Server" /></a>
  <a href="https://www.producthunt.com/products/guardefi/reviews/new?utm_source=badge-product_review&utm_medium=badge&utm_source=badge-guardefi"><img src="https://img.shields.io/badge/Product_Hunt-Review-da552f?style=for-the-badge&labelColor=07100f&logo=producthunt&logoColor=ffffff" alt="Product Hunt" /></a>
</p>

<p align="center">
  <a href="#quick-verification--5-seconds-node-2212-only"><b>5s Smoke Verify</b></a> &nbsp;·&nbsp;
  <a href="#full-symbolic-foundry--hardhat-verification"><b>Foundry &amp; Hardhat Suites</b></a> &nbsp;·&nbsp;
  <a href="#repository-layout"><b>Layout</b></a> &nbsp;·&nbsp;
  <a href="#false-ship-challenge-break-our-verdict"><b>False-SHIP Challenge</b></a> &nbsp;·&nbsp;
  <a href="https://github.com/gentianmevlani/guardefi-cli"><b>CLI &amp; MCP Docs</b></a> &nbsp;·&nbsp;
  <a href="https://guardefi.net/known-limitations.html"><b>Known Limitations</b></a>
</p>

---

# GuardeFi Open-Source Verification &amp; Benchmark Harness

**Zero npm runtime dependencies** · **SHA-256 sealed manifest** · **Apache-2.0**

This repository contains GuardeFi's open-source verification engine, frozen 77-case upgrade-check benchmarks, Protocol Release Assurance Gauntlet, Hardhat 2/3 &amp; Foundry adapters, on-chain `SafeReleaseGuard` contracts + Foundry test suites, ERC Proof-Bound Clear Signing vectors, and zero-dependency standalone verifiers.

Every verdict enforces strict epistemic separation (`PROVEN`, `BOUNDED`, `OBSERVED`, `UNKNOWN` → `SHIP`, `REVIEW`, `NO_SHIP`). Read [docs/known-limitations.md](docs/known-limitations.md), [docs/threat-model-and-boundaries.md](docs/threat-model-and-boundaries.md), and [docs/phase4-benchmark-report.md](docs/phase4-benchmark-report.md) for unvarnished boundaries and real-protocol measurements.

<table>
  <tr>
    <td width="52%" valign="top">
      <img src="./assets/cli-terminal.png" alt="GuardeFi CLI catching VaultV2Backdoor in 1.31s" width="100%" />
      <p align="center"><sub><b>Hardhat &amp; Foundry check:</b> returns <code>NO_SHIP</code> in <code>1.31s</code> with exact breaking call &amp; liveness counterexample.</sub></p>
    </td>
    <td width="48%" valign="top">
      <img src="./assets/vault-report.png" alt="GuardeFi zero-asset watermarked executive HTML report" width="100%" />
      <p align="center"><sub><b>Branded HTML/PDF report:</b> zero external assets, zero scripts, SHA-256 sealed.</sub></p>
    </td>
  </tr>
</table>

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

## Full Symbolic, Foundry &amp; Hardhat Verification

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

---

## Verification Pipeline

```mermaid
flowchart LR
  A["Foundry / Hardhat 2 & 3<br/>V1 → V2 Candidate"] --> B["Deterministic Storage Diff<br/>32-byte slots · ERC-1967 · ERC-7201"]
  A --> C["Halmos Symbolic Engine<br/>ISL invariants · Liveness diffs"]
  A --> D["Hunter2 6-Engine Triage<br/>Auth · State · Authority · MEV"]
  B & C & D --> E["Safe Pre-Sign Gate<br/>safe-preflight · Anvil fork-proof · authority"]
  E --> F{"Verdict"}
  F -->|"Exit 0"| G["SHIP (scoped checks)"]
  F -->|"Exit 1"| H["NO_SHIP + Counterexample"]
  F -->|"Exit 3"| I["REVIEW (fail-closed)"]
```

---

## Repository Layout

| Path | Contents |
| --- | --- |
| `core/` | Verification engine, ISL compiler &amp; Intent Firewall, behavioral upgrade diff, Safe preflight, receipt &amp; zero-dependency `verify-standalone.js`. |
| `upgrade-gate/` | `SafeReleaseGuard.sol`, `ProofCarryingGate.sol`, `GatedProxy.sol`, Foundry adversarial suites &amp; ERC-7730 clear-signing descriptor (**not yet externally audited — `NO_SHIP` for mainnet**). |
| `gauntlet/` | Frozen engine manifest, 18-case baseline Gauntlet, 6 held-out corpora (`v2.1`–`v2.6`), Exploit Lab, and sealed adversarial v3 suite. |
| `bench/` | 77-case frozen Upgrade-Check Benchmark (`FROZEN`), Adversarial Suite, ISL Comparative Benchmark, and Attacker's Fork dev cases. |
| `standards/` | Vendor-neutral ERC Proof-Bound Clear Signing draft, JSON schema, and zero-dependency vector verifier. |
| `integrations/hardhat-plugin/` | `@guardefi/hardhat` plugin registering `guardefi:check`, `guardefi:storage`, `guardefi:triage`, and `guardefi:doctor` tasks. |
| `site/signer-verifier-offline.html` | Single-file air-gapped offline signer verifier (`default-src 'none'; connect-src 'none'`). |
| `docs/` | Threat model, known limitations, audit scope for `SafeReleaseGuard`, release receipt v2 spec, and real-protocol benchmark report. |

---

## False-`SHIP` Challenge (Break Our Verdict)

GuardeFi's primary safety guarantee is **fail-closed honesty**: an upgrade that violates a stated guarantee or falls outside modeled solver bounds must never receive `SHIP`.

If you find a concrete Solidity pair, ISL policy, Safe bundle, or Hardhat/Foundry project where GuardeFi emits a **false `SHIP`** (or where `SafeReleaseGuard.sol` can be bypassed outside documented L-2 pre-existing modules), see [SECURITY.md](SECURITY.md) or email [**support@guardefi.net**](mailto:support@guardefi.net).

## CLI &amp; Read-Only MCP Server

Install the full GuardeFi CLI and zero-dependency MCP server (12 read-only tools for Claude Code, Cursor, Windsurf, and Antigravity):

```bash
npm install -g @guardefi/cli
guardefi new my-vault --framework hardhat
guardefi mcp config --pretty
```

```json
{
  "mcpServers": {
    "guardefi": {
      "command": "npx",
      "args": ["-y", "@guardefi/cli", "mcp"]
    }
  }
}
```

- **Website:** https://guardefi.net
- **CLI &amp; MCP Docs:** https://github.com/gentianmevlani/guardefi-cli
- **Support &amp; Security Disclosures:** [support@guardefi.net](mailto:support@guardefi.net)
