---
eip: XXXX
title: Proof-Bound Clear Signing
description: Vendor-neutral cryptographic binding of ERC-7730 clear-signing descriptors and EIP-712 upgrade approvals to portable, independently re-verifiable formal proof commitments
author: GuardeFi Open Standards Contributors (@guardefi)
discussions-to: https://ethereum-magicians.org/
status: Draft
type: Standards Track
category: ERC
created: 2026-12-13
requires: 712, 7730
---

> **Community Review & Reference Implementation Notice:** This document is a **vendor-neutral open standard draft** prepared for Ethereum Magicians and ERC Editor review. Section A (**Normative Core Standard**) defines a solver-agnostic, prover-agnostic, wallet-agnostic Proof-Bound Clear Signing envelope, execution safety invariants, a mandatory 5-dimension offline verifier contract, and an offline revocation feed interface. Section B (**Optional Reference Profile: GuardeFi `SafeReleaseGuard` v3**) defines one concrete binding profile implemented in this repository. That reference implementation currently carries `releaseStatus: "NO_SHIP"`. Neither this ERC nor the reference profile claims universal Solidity verification or the elimination of historical or novel exploit classes.

---

## Abstract

This ERC extends **ERC-7730** (Structured Data Clear Signing Format) and **EIP-712** (Typed Structured Data Hashing and Signing) with a **vendor-neutral Proof-Bound Clear Signing envelope** that cryptographically links what a hardware-wallet or multisig signer reviews to independently re-verifiable formal proof artifacts over the exact smart contract bytecode being activated.

Standard ERC-7730 descriptors improve readability by mapping ABI calldata and EIP-712 fields to human-readable labels, but they establish **no cryptographic link** between those labels and any formal verification, invariant check, or residual scope disclosure. Proof-Bound Clear Signing binds four objects into an immutable commitment:

1. A **solver-agnostic Portable Proof Commitment** (`specHash`, `policyHash`, `receiptCommitment`) over content-addressed proof lockfiles, anti-vacuity gates, proof-chain history, and explicit `unmodeledDimensions`;
2. An **Execution Envelope** restricting upgrade transactions strictly to single-call `CALL` execution (`operation == 0`; `DELEGATECALL` prohibited) with canonical ABI calldata and zero untrusted gas/nonce overrides;
3. An **EIP-712 Typed Approval** and **ERC-7730 Clear Signing Descriptor** surfacing those exact commitments alongside a human-readable Signer Consequence Card; and
4. A mandatory **5-Dimension Offline Verifier Contract** (`proofValidity`, `artifactIdentity`, `transactionIdentity`, `liveStateValidity`, `authorization`) that strictly separates offline cryptographic integrity from live chain state and forbids offline-only production signing authorization.

---

## Motivation

High-value multisig compromises — including compromised web frontends injecting `DELEGATECALL` payloads and proxy implementation substitutions — exploit the **presentation-to-execution chasm**:

- Hardware wallets display opaque transaction hashes or off-chain ERC-7730 descriptors sourced from unverified metadata servers;
- Formal verification results (SMT-LIB 2.6 obligations, symbolic execution proofs, Certora/Halmos/Foundry harnesses, Lean/Coq certificates) live in disconnected CI logs with no cryptographic binding to the Safe transaction or proxy `EXTCODEHASH`;
- Verification caveats and unmodeled constructs can be silently omitted between audit sign-off and multisig signing; and
- Verification UIs routinely collapse cryptographic integrity and live on-chain state into a single misleading green "Safe to Sign" badge.

Proof-Bound Clear Signing addresses all four gaps without introducing trust in any centralized prover, UI host, or vendor:

- **Zero-trust offline verification:** Any signer, wallet companion, or watchtower can verify calldata, baseline/candidate `EXTCODEHASH` bindings, EIP-712 digests, out-of-band reviewer signatures, and embedded proof obligations with zero network calls.
- **Tamper-evident caveats:** `unmodeledDimensions` are hashed directly into `policyHash`, making it cryptographically impossible to strip scope limitations after reviewer sign-off.
- **Solver & vendor neutrality:** The core commitment model works with any content-addressed proof backend (SMT-LIB 2.6 via `Z3`/`cvc5`, Halmos, Certora, Lean, Coq, KEVM) and any multisig or on-chain guard architecture.
- **Epistemic honesty:** Offline verification is normatively prohibited from reporting live chain state as verified or from authorizing production signing on its own.

---

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

---

# Part A — Vendor-Neutral Open Standard (Normative Core)

This section is completely independent of any vendor, prover, or smart contract guard implementation.

### A.1 Canonical Serialization and Cryptographic Primitives

All JSON commitments MUST serialize objects using deterministic sorted-key canonical JSON (`sorted-json-v1`):

- Arrays MUST be serialized in element order with no insignificant whitespace: `[e0,e1,...]`.
- Objects MUST be serialized with keys sorted lexicographically by UTF-16 code units (`Object.keys(obj).sort()`) and no insignificant whitespace: `{"a":...,"b":...}`.
- Primitives MUST use RFC 8259 JSON encoding.

Core hash and signature primitives:

- `SHA256(bytes)` — NIST FIPS 180-4 SHA-256, encoded as lowercase 64-character hex (without `0x` prefix in `integrity.digest` fields).
- `KECCAK256(bytes)` — Ethereum Keccak-256 (`0x01` domain padding), encoded as `0x`-prefixed lowercase 64-character hex (`bytes32`).
- Asymmetric reviewer/bundle signatures MUST use explicit domain separation (`<domain>\0 || <digest>`) and MUST be verified exclusively against public keys distributed through an independent out-of-band channel. Ed25519 (RFC 8032, SPKI PEM) is RECOMMENDED for offline portability; EIP-712 secp256k1 signatures MAY be used for on-chain guard verification.

### A.2 Generic Proof-Bound Clear Signing Envelope

A Proof-Bound Clear Signing envelope is a self-contained JSON document `{ payload, integrity, signature? }` binding:

1. **Execution Transaction (`payload.safeTransaction` or wallet transaction envelope):**
   - Exact chain ID, executing multisig/account address, single target transaction (`to`, `value`, `data`, `operation`).
2. **Typed Approval (`payload.guardReleaseApproval` or EIP-712 approval object):**
   - EIP-712 `domain`, `types`, `primaryType`, `message`, plus precomputed `domainSeparator`, `structHash`, and `digest` (which verifiers MUST recompute independently).
3. **Clear-Signing Descriptor (`payload.erc7730`):**
   - A valid ERC-7730 v1 descriptor (`$schema: "https://eips.ethereum.org/assets/eip-7730/erc7730-v1.schema.json"`) extending `metadata` with `proofBoundSchema` and `proofSummary` (`specHash`, `policyHash`, `receiptCommitment`, proof lock count, obligation count, and proof-chain head).
4. **Portable Proof Set (`payload.proofs`):**
   - `locks`: non-empty array of content-addressed portable proof lockfiles.
   - `ratchetSummary` (or monotonic proof-chain summary): captures whether historical regression-prevention proofs were enforced, their verdict, and chain head.
   - `commitments`: `{ specHash, policyHash, receiptCommitment }`.
5. **Signer Consequence Card (`payload.signerConsequenceCard`):**
   - Human-readable summary of execution targets, verified properties, proof-chain state, and `residualUnmodeledBoundaries`.
6. **Envelope Integrity (`integrity`):**
   - `{ algorithm: "SHA-256", canonicalization: "sorted-json-v1", digest: SHA256(canonical(payload)) }`.

### A.3 Portable, Solver-Agnostic Proof Commitments

Proof-Bound Clear Signing does **not** require a specific formal verification engine. Each portable proof lockfile MUST carry:

- A content-addressed canonical SHA-256 `integrity.digest`,
- A cryptographic commitment to the verified source artifact (`approvedSourceSha256`, and RECOMMENDED full transitive dependency tree digest),
- An anti-vacuity audit record (e.g., `mutantKillAudit.killRate == 1.0`, proving rejected mutants violate the specification),
- Content-addressed `portableObligations` (each carrying an `id`, proof artifact payload such as raw SMT-LIB 2.6, Lean/Coq proof term, or symbolic harness, and its SHA-256 digest),
- An explicit `unmodeledDimensions` array disclosing every construct, assumption, or execution dimension outside the prover's formal scope, and
- An independent reviewer signature verified against an out-of-band trust root.

Verifiers MUST derive three domain-separated `bytes32` commitments from the embedded proofs and execution envelope:

1. **`specHash`**: Commits to the ordered list of lock bindings (each lock's canonical digest, contract/function scope, source hash, reviewer identifier, anti-vacuity kill rate, and obligation SHA-256 digests).
2. **`policyHash`**: Commits to the monotonic proof-chain / ratchet summary AND `SHA256(canonical(sortedUnique(unmodeledDimensions)))`. Because `unmodeledDimensions` is hashed into `policyHash`, removing or softening a limitation after review invalidates `policyHash`, `receiptCommitment`, and the EIP-712 digest.
3. **`receiptCommitment`**: Commits to `specHash`, `policyHash`, `chainId`, executing multisig address, target proxy address, `baselineCodehash`, `candidateCodehash`, and `calldataHash`.

Verifiers MUST recompute all three commitments independently and MUST reject the bundle if any recomputed commitment disagrees with `payload.proofs.commitments` or the EIP-712 typed-data message.

### A.4 Execution Safety Invariants (`operation == 0` / `DELEGATECALL` Prohibition)

For smart contract upgrade bundles, the embedded multisig execution envelope MUST satisfy every rule below:

1. **Single Transaction Only:** `transactions` MUST contain exactly `1` transaction. Multi-call batching inside a proof-bound upgrade envelope MUST be rejected unless explicitly governed by a separate verified batch profile.
2. **Strict `CALL` Only (`operation == 0`):** `transactions[0].operation` MUST equal `0` (`CALL`). `operation == 1` (`DELEGATECALL`) is **STRICTLY PROHIBITED** and MUST fail verification with `FORBIDDEN_SAFE_OPERATION` / `DELEGATECALL_FORBIDDEN`.
3. **Forbidden Override Fields:** Neither the envelope root nor `transactions[0]` MAY include untrusted Safe execution overrides: `safeTxGas`, `baseGas`, `gasPrice`, `gasToken`, `refundReceiver`, or `nonce`.
4. **Canonical Upgrade Calldata Binding:** `transactions[0].data` MUST match byte-for-byte the canonical Solidity ABI encoding for `upgradeKind`:
   - `erc1967-upgradeTo`: `upgradeTo(address)` — selector `0x3659cfe6` (`initCalldata` MUST be `"0x"`).
   - `erc1967-uups`: `upgradeToAndCall(address,bytes)` — selector `0x4f1ef286`.
   - `transparent-proxy-admin`: `upgradeAndCall(address,address,bytes)` — selector `0x9623609d` (target `to` MUST equal `proxyAdmin`).
5. **Exact Calldata Hash Match:** `KECCAK256(transactions[0].data)` MUST equal `calldataHash` in the EIP-712 typed approval.

### A.5 Mandatory 5-Dimension Offline Verifier Contract

Any compliant offline verifier MUST execute with **zero network requests** (`networkRequestsPerformed === 0`) and MUST present verification results across **five strictly separated dimensions**. Implementations MUST NOT collapse these five dimensions into a single green "Safe to Sign" indicator.

| # | Dimension | JSON Key | Normative Offline Behavior | Non-Negotiable Epistemic Rules |
| --- | --- | --- | --- | --- |
| 1 | **Proof Validity** | `dimensions.proofValidity` | Verifies outer SHA-256 digest, outer signature (if present) against independent trust roots, per-lock SHA-256 digests, `approvedSourceSha256`, per-lock reviewer signatures against independent trust roots, anti-vacuity gate (`killRate >= 1`), obligation SHA-256 digests, optional local solver re-checking, and offline revocation matching. | Embedded public keys inside the bundle MUST NEVER be trusted. If local solvers are not loaded, verifiers MUST report `SMT_DIGEST_VERIFIED_LOCAL_SOLVER_NOT_LOADED` and MUST NEVER fake `UNSAT`/`PASS`. Solver `SAT`, `UNKNOWN`, or `TIMEOUT` MUST fail closed. |
| 2 | **Artifact Identity** | `dimensions.artifactIdentity` | Validates structural format and bundle-internal binding of `proxy`, `baseline`, `baselineCodehash`, `candidate`, `candidateCodehash`, and source commitments. | Status MUST be `BOUND_TO_BUNDLE` (explicitly distinguishing bundle binding from live-chain confirmation) or `INVALID`. |
| 3 | **Transaction Identity** | `dimensions.transactionIdentity` | Enforces single tx, `operation == 0`, absence of forbidden Safe override fields, canonical upgrade calldata recomputation, `calldataHash` equality, independent recomputation of `specHash`/`policyHash`/`receiptCommitment` and EIP-712 `digest`, optional match against an out-of-band hardware-wallet digest (`expectedEip712Digest`), and local expiration check (`expiresAt > nowEpochSeconds`). | Any mismatch MUST set `passed: false` and force `authorization.status = "BLOCK_DO_NOT_SIGN"`. |
| 4 | **Live-State Validity** | `dimensions.liveStateValidity` | **Cannot be verified offline.** MUST always report `status: "NOT_VERIFIED_OFFLINE"` and `verifiedOffline: false`, and MUST enumerate required live RPC checks (`proxy` live implementation & `baselineCodehash`, `candidate` live `EXTCODEHASH`, live `safeNonce` & `guardNonce`, zero unauthorized enabled Safe modules, and live revocation head). | MUST NEVER report `VERIFIED`, `VALID`, or `PASSED` in offline mode. |
| 5 | **Authorization** | `dimensions.authorization` | Enforces separation between cryptographic artifact verification and production signing authority. In offline mode, `canAuthorizeProductionSigning` MUST ALWAYS be `false`. Status MUST be `"OFFLINE_EVIDENCE_ONLY_LIVE_STATE_REQUIRED"` when Dimensions 1–3 pass, or `"BLOCK_DO_NOT_SIGN"` otherwise. | Offline cryptographic evidence alone MUST NEVER authorize production signing. |

### A.6 Revocation Feed Interface

Offline verifiers MUST support an optional locally supplied revocation feed (`guardefi.offline-revocation-feed.v1`, or a JSON array of revocation records) containing content-addressed entries referencing `lockDigest`, `approvedSourceSha256`, `candidateCodehash`, and/or `propertyId`:

```json
{
  "schema": "guardefi.offline-revocation-feed.v1",
  "releaseStatus": "NO_SHIP",
  "registryId": "example-proof-lifecycle-registry",
  "headHash": "<64-hex-sha256-chain-head>",
  "eventCount": 1,
  "entries": [
    {
      "entryId": "<64-hex-content-addressed-id>",
      "propertyId": "fee-bounded-by-principal",
      "status": "REVOKED",
      "commitments": {
        "sourceSha256": "<64-hex-approved-source-sha256>",
        "deployedBytecodeHash": "<0x-64-hex-candidate-codehash>"
      },
      "verificationEvidence": {
        "lockDigest": "<64-hex-lock-digest>"
      },
      "revocationHistory": [
        {
          "kind": "RATIFICATION",
          "reason": "Runtime invariant violation ratified by Security Council quorum.",
          "timestamp": "2026-12-13T00:00:00.000Z"
        }
      ]
    }
  ],
  "integrity": {
    "algorithm": "SHA-256",
    "digest": "<64-hex-sha256-of-canonical-payload>"
  }
}
```

Any entry with `status` in `{"REVOKED", "REVOCATION_PROPOSED", "EXPIRED"}` matching an embedded lock's `integrity.digest`, `approvedSourceSha256`, `portableObligations[].id`, or the bundle's `candidateCodehash` MUST set `dimensions.proofValidity.status = "REVOKED"` and `dimensions.authorization.status = "BLOCK_DO_NOT_SIGN"`.

### A.7 Untrusted Input Hardening

Because proof bundles may originate from compromised frontends, compliant offline verifiers MUST enforce:

- Hard byte caps (RECOMMENDED: `4 MiB` for proof bundles, `2 MiB` for revocation feeds),
- Maximum JSON nesting depth (`32`) and maximum JSON node count (`25,000`),
- Explicit rejection of prototype-pollution keys (`__proto__`, `constructor`, `prototype`) as `UNSAFE_JSON_KEY`,
- Strict solver execution timeouts (`<= 5000 ms` per obligation) with fail-closed `TIMEOUT` handling, and
- Zero-network Content Security Policy (`default-src 'none'; connect-src 'none'`) and safe DOM text-node rendering (no `innerHTML` with untrusted content) in browser verifiers.

---

# Part B — Optional Reference Profile: GuardeFi `SafeReleaseGuard` v3

Implementations targeting GuardeFi's `SafeReleaseGuard` v3 on-chain guard and `guardefi.proof-bound-clear-signing.v1` schema MUST match every constant, domain separator, and EIP-712 type definition in this section verbatim. Other vendors or guard contracts MAY define their own domain separators and EIP-712 structs while conforming fully to Part A.

### B.1 Exact Domain Separators and Identifiers

Where `\0` denotes a single NUL byte (`0x00`):

| Purpose | Exact UTF-8 Constant | Derivation |
| --- | --- | --- |
| Bundle Schema | `guardefi.proof-bound-clear-signing.v1` | `payload.schema` |
| Portable Proof Lock Schema | `guardefi.solidity-crux-lock.v1` | `payload.proofs.locks[].payload.schema` |
| Offline Verifier Report Schema | `guardefi.offline-signer-verification-report.v1` | Report `payload.schema` |
| EIP-712 Domain Name | `GuardeFi SafeReleaseGuard` | `EIP712Domain.name` |
| EIP-712 Domain Version | `3` | `EIP712Domain.version` |
| Outer Bundle Ed25519 Domain | `GuardeFi.ProofBoundClearSigning.v1\0` | `Ed25519(domain \|\| SHA256(canonical(payload)))` |
| Embedded Lock Ed25519 Domain | `GuardeFi.SolidityCruxLock.v1\0` | `Ed25519(domain \|\| SHA256(canonical(lock.payload)))` |
| `specHash` Domain | `GuardeFi.ProofBoundSpec.v1\0` | `KECCAK256(domain \|\| canonical({ locks: lockBindings }))` |
| `policyHash` Domain | `GuardeFi.ProofBoundPolicy.v1\0` | `KECCAK256(domain \|\| canonical({ ratchet, unmodeledDimensionsSha256 }))` |
| `receiptCommitment` Domain | `GuardeFi.ProofBoundCommitment.v1\0` | `KECCAK256(domain \|\| canonical(commitmentTuple))` |

### B.2 `SafeReleaseGuard` v3 EIP-712 Types and Typehashes

Domain type string:

```text
EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)
```

`GUARD_DOMAIN_TYPEHASH`:

```text
0x8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f
```

Primary upgrade approval type string (`GUARD_RELEASE_APPROVAL_TYPE_STRING`):

```text
ReleaseApproval(address safe,bytes32 specHash,address callTarget,address proxy,address baseline,bytes32 baselineCodehash,address candidate,bytes32 candidateCodehash,uint256 value,bytes32 calldataHash,bytes32 receiptCommitment,bytes32 policyHash,uint256 safeNonce,uint256 guardNonce,uint256 expiresAt)
```

`GUARD_RELEASE_APPROVAL_TYPEHASH`:

```text
0x924735c33aced70e6a5f52982cf5fa6282c36c7ff3aedecf8409e1b722fe7ad1
```

Companion governance approval type string (used for guard governance changes outside upgrade bundles):

```text
GovernanceApproval(address safe,address target,bytes32 calldataHash,uint256 safeNonce,uint256 govNonce,uint256 expiresAt)
```

Final EIP-712 digest:

```text
digest = KECCAK256(0x1901 || domainSeparator || structHash)
```

### B.3 Exact Commitment Tuple Definitions

1. Each entry of `lockBindings` for `specHash`:
   ```json
   {
     "approvedBy": "<lock.payload.approvedBy>",
     "approvedSourceSha256": "<lock.payload.approvedSourceSha256>",
     "contractName": "<lock.payload.contractName>",
     "digest": "<lock.integrity.digest>",
     "functionName": "<lock.payload.functionName>",
     "mutantKillRate": 1,
     "obligationDigests": ["<obligation.smt2Sha256>"]
   }
   ```
2. `unmodeledDimensions` is the deduplicated, lexicographically sorted union of `lock.payload.unmodeledDimensions` across all embedded locks:
   ```text
   unmodeledDimensionsSha256 = SHA256(canonical(unmodeledDimensions))
   policyHash = KECCAK256("GuardeFi.ProofBoundPolicy.v1\0" || canonical({
     "ratchet": ratchetSummary,
     "unmodeledDimensionsSha256": unmodeledDimensionsSha256
   }))
   ```
3. `receiptCommitment`:
   ```text
   receiptCommitment = KECCAK256("GuardeFi.ProofBoundCommitment.v1\0" || canonical({
     "baselineCodehash": lower(baselineCodehash),
     "calldataHash": lower(calldataHash),
     "candidateCodehash": lower(candidateCodehash),
     "chainId": String(chainId),
     "policyHash": policyHash,
     "proxy": lower(proxy),
     "safeAddress": lower(safeAddress),
     "specHash": specHash
   }))
   ```

### B.4 JSON Schema

The complete JSON Schema (Draft 2020-12) for the reference profile is published alongside this draft in [`schema/proof-bound-clear-signing.v1.schema.json`](./schema/proof-bound-clear-signing.v1.schema.json).

---

## Rationale

- **Extending ERC-7730 instead of replacing it:** Hardware wallets and multisig signers already adopt ERC-7730 for typed-data field display. Exposing `specHash`, `policyHash`, and `receiptCommitment` as mandatory `bytes32` EIP-712 fields allows ERC-7730 signers to render proof commitments immediately while offline verifiers audit the backing proof lockfiles.
- **Separating the core standard from `SafeReleaseGuard` v3:** Protocol teams use diverse multisig guards, timelocks, and formal provers. Keeping Part A vendor- and solver-neutral enables independent wallets, Safe apps, Certora/Halmos/Foundry toolchains, and ERC-7730 registries to converge on one proof-binding and 5-dimension verification contract without adopting a single vendor's on-chain guard.
- **Binding `unmodeledDimensions` into `policyHash`:** Formal verification covers bounded subsets of Solidity and EVM semantics. Committing caveats into the signed EIP-712 `policyHash` prevents silent disclaimer stripping.
- **Banning `operation == 1` (`DELEGATECALL`):** Proxy upgrades (`upgradeTo`, `upgradeToAndCall`, `upgradeAndCall`) execute via `CALL`. Allowing `DELEGATECALL` from a Safe multisig lets an attacker overwrite the Safe's singleton or guard slot directly.

---

## Backwards Compatibility

- **EIP-712:** Fully compatible. All `ReleaseApproval` fields use standard EIP-712 primitive types (`address`, `bytes32`, `uint256`).
- **ERC-7730 v1:** Fully compatible. Proof extensions reside in `metadata.proofBoundSchema` and `metadata.proofSummary`, while `display.formats` uses standard ERC-7730 v1 field formatters (`addressName`, `raw`, `amount`, `date`) and lists all 15 fields in `required`.
- **Safe 1.3–1.4 (`@safe-global/safe-contracts`):** Fully compatible with Safe Transaction Builder v1.0 JSON envelopes and `IGuard.checkTransaction` hooks, subject to the Safe module-bypass security consideration below.

---

## Reference Implementation & Test Cases

Executable, bit-for-bit test vectors and a zero-dependency standalone verifier are provided alongside this specification:

- Test vectors: [`vectors/test-vectors.json`](./vectors/test-vectors.json)
- Zero-dependency verifier: [`vectors/verify-vectors.js`](./vectors/verify-vectors.js)

Run independently with Node.js (zero npm dependencies required):

```bash
node standards/erc-proof-bound-clear-signing/vectors/verify-vectors.js
```

Summary of normative vectors included in `vectors/test-vectors.json`:

| Vector ID | Scenario | Expected Verdict | Key Verified Digest (`eip712Digest`) |
| --- | --- | --- | --- |
| `valid-uups-upgrade` | Valid `erc1967-uups` (`upgradeToAndCall`, selector `0x4f1ef286`) on chain `1` | `OFFLINE_EVIDENCE_ONLY_LIVE_STATE_REQUIRED` (`canAuthorizeProductionSigning: false`) | `0x7bd83d6dfbc4e56b6253e45fa9082302977be8c06d3bed7427e1a086c6c88c1e` |
| `valid-transparent-proxy-admin-upgrade` | Valid `transparent-proxy-admin` (`upgradeAndCall`, selector `0x9623609d`, non-empty `initCalldata: 0x8129fc1c`) on chain `10` | `OFFLINE_EVIDENCE_ONLY_LIVE_STATE_REQUIRED` (`canAuthorizeProductionSigning: false`) | `0x37c77ad188b9c8b7cc4788052217820f1319df603e3d95f0a157caebf7b0f8e2` |
| `negative-delegatecall-attack` | Adversarial `operation: 1` (`DELEGATECALL`) payload injection | `BLOCK_DO_NOT_SIGN` (`FORBIDDEN_SAFE_OPERATION`) | Rejected |
| `negative-tampered-commitment` | Stripped `unmodeledDimensions` + 1-byte calldata mutation | `BLOCK_DO_NOT_SIGN` (`SAFE_CALLDATA_MISMATCH`, `CALLDATA_HASH_MISMATCH`, `PROOF_COMMITMENT_MISMATCH`) | Rejected |

Additional repository reference modules (frozen under `immunity/FROZEN-IMMUNITY-ALL5.sha256`):

- `core/safe-multisig.js` — EIP-712 `ReleaseApproval` & canonical upgrade calldata encoding
- `assurance/proof-bound-safe.js` — Bundle generator & native verifier with live Dual-SMT (`Z3` + `cvc5`) re-solving
- `site/signer-verifier.js` & `site/signer-verifier-offline.html` — Zero-network air-gapped 5-dimension offline verifier

---

## Security Considerations

1. **Gnosis Safe 1.3–1.4 Module Bypass (`execTransactionFromModule`):** Safe's `IGuard.checkTransaction` executes only during owner `execTransaction` calls. Any pre-existing Safe module enabled prior to guard installation can invoke `execTransactionFromModule` and bypass `SafeReleaseGuard` completely. Signers MUST verify `safeModuleCount == 0` on-chain before guard installation and before every upgrade.
2. **Offline-Only Non-Authorization Rule:** Offline verification confirms only mathematical and cryptographic consistency of static artifacts. It CANNOT verify live proxy implementation, live `EXTCODEHASH`, live `safeNonce`/`guardNonce`, module absence, or live revocation state. `dimensions.liveStateValidity.status` MUST remain `NOT_VERIFIED_OFFLINE` and `dimensions.authorization.canAuthorizeProductionSigning` MUST remain `false`.
3. **Browser SMT Solver Packaging Boundary:** Air-gapped single-file HTML verifiers operating under zero-network CSP may omit multi-tens-of-megabytes Wasm builds of `Z3`/`cvc5`. When absent, verifiers MUST report `SMT_DIGEST_VERIFIED_LOCAL_SOLVER_NOT_LOADED` and MUST NEVER simulate solver passes; signers MUST run native Dual-SMT re-solving independently prior to authorization.
4. **Independent Trust-Root Discipline:** Embedded `publicKeyPem` fields inside bundles are untrusted metadata. Verifiers MUST validate reviewer and bundle signatures strictly against public keys obtained out-of-band.
5. **Untrusted Input Hardening:** Verifiers MUST enforce byte caps, JSON depth/node caps, prototype-pollution key rejection, solver timeouts, and XSS-safe DOM rendering.
6. **Unaudited Guard Contracts & Bounded Prover Scope:** Reference guard contracts (`SafeReleaseGuard.sol`) have not completed an independent third-party audit, and bounded SMT models do not verify gas limits, MEV ordering, external callbacks, or arbitrary dynamic storage/mappings.

---

## Open Questions for Community Review (Ethereum Magicians / ERC Editors)

1. **Vendor-Neutral Domain Prefix:** Should the standardized core specify an ERC-numbered domain namespace (e.g., `ERC-XXXX.ProofBoundSpec.v1\0`) while preserving `GuardeFi.*` strictly inside the Reference Profile appendix, or define an extensible `profileId` field hashed into `specHash`?
2. **Hardware Wallet Display UX for `bytes32` Commitments:** Hardware wallets have constrained screens; should ERC-7730 define a standard `proofCommitment` formatter (e.g., showing truncated prefix/suffix + BIP-39 / emoji checksum alongside full hex scroll) so signers can reliably compare `specHash`, `policyHash`, and `receiptCommitment` against their offline verifier?
3. **Multi-Prover Obligation Taxonomy:** Beyond `smt-lib-2.6` obligations, what minimal metadata fields (`proverFamily`, `logic`, `artifactMediaType`, `recheckCommand`) should be standardized in `portableObligations[]` to cleanly support Certora CVL, Halmos symbolic harnesses, Lean 4 / Coq certificates, and Foundry invariant suites?
4. **Safe 1.5 `IModuleGuard` Integration:** With Safe 1.5 introducing `IModuleGuard` (`checkModuleTransaction`), should `dimensions.liveStateValidity` explicitly distinguish between Safe 1.3–1.4 (`safeModuleCount == 0` mandatory) and Safe 1.5 with an audited `IModuleGuard` installed?
5. **Revocation Feed Distribution & Threshold Signatures:** Should the ERC standardize an on-chain Merkle/hash-chain anchor or EIP-712 quorum attestation over `guardefi.offline-revocation-feed.v1` snapshots so air-gapped signers can verify revocation freshness without trusting a single feed publisher?

---

## Copyright

Copyright and related rights waived via [CC0](https://creativecommons.org/publicdomain/zero/1.0/).
