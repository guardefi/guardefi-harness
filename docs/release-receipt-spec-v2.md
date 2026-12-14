# GuardeFi Open Protocol Release Receipt Specification (v2)

**Schema identifiers:** `guardefi.release-receipt.v2` (full execution-bound profile) and `guardefi.release-receipt.v1` (legacy verification-only profile)  
**Zero-Dependency Standalone Verifier:** [core/verify-standalone.js](../core/verify-standalone.js)

## 1. Overview & Integrity vs. Assurance Distinction

A `guardefi.release-receipt.v2` packet is an open, self-contained cryptographic statement that binds a protocol release's **security intent**, **verification claims**, **exact transaction execution envelope**, **live state assumptions**, **organization release policy**, and **expiration** into one canonical SHA-256 digest and `bytes32` on-chain commitment.

> **Critical Epistemic Rule:** A valid receipt digest and valid Ed25519 signature prove **packet integrity and signer authenticity**. They do **not** prove whole-protocol correctness outside the listed claims, explicit bounds (`claims[].bounds`), and state assumptions.

## 2. Full Binding Schema (`guardefi.release-receipt.v2`)

| Top-Level Field | Required Bindings | Security Purpose |
| --- | --- | --- |
| `subject` | `protocol`, `chainId`, `proxy`, `block`, `blockHash`, `baseline.{name,address,bytecodeHash}`, `candidate.{name,address,bytecodeHash}`, `initCalldataHash` | Prevents cross-chain, cross-proxy, and stale-baseline reuse. |
| `intent` | `format` (`isl \| spec-json \| generic`), `specHash`, `islSha256`, `declaredInvariants[]` | Binds verified properties directly to exact approved ISL bytes. |
| `execution` | `target`, `calldataHash` (`keccak256(data)`), `value`, `operation` (must be `0` = Call; `1` = DelegateCall forbidden), `safeNonce`, `guardNonce` | Defeats transaction substitution, ETH value injection, DelegateCall attacks, and nonce replay. |
| `stateAssumptions` | `block`, `blockHash`, `proxyImplementation`, `proxyImplementationHash`, `dependencies[]` (`id`, `address`, `codehash`, `implementation`, `getters`), `assumptionRoot` | Enables continuous assumption monitoring so external oracle/beacon drift invalidates stale receipts. |
| `policy` | `orgPolicyId`, `policyHash` (`keccak256(canonical(orgPolicyBody))`), `expiresAt` (ISO-8601 TTL) | Enforces organization release policy identity and bounded evidence lifetime. |
| `claims[]` & `epistemicSummary` | Every claim classified into `PROVEN`, `BOUNDED`, `OBSERVED`, or `UNKNOWN` with outcome `satisfied \| violated \| unresolved`. | Makes bounded and unknown evidence explicit and machine-auditable. |
| `decision` | `SHIP`, `REVIEW`, or `NO_SHIP` (recomputed by verifier from `epistemicSummary`; invalid claims rejected). | Single authoritative verdict policy across CLI, Safe, CI, and third parties. |
| `integrity` | `algorithm: "SHA-256"`, `canonicalization: "sorted-json-v1"`, `digest`, `onChainCommitment` (`0x` + `SHA-256("GuardeFi.ReleaseReceiptCommitment.v1\0" + digest)`) | Deterministic off-chain & on-chain cryptographic commitment. |
| `attestations[]` | Detached Ed25519 signatures over `"GuardeFi.ReleaseReceipt.v1\0" + digest` (`signer`, `role`, `publicKey`, `signedAt`, `signature`). | Multiple independent parties (CI, auditors, release reviewers) sign without mutating `digest`. |

## 3. Standalone Offline Verification (Zero npm Dependencies)

Third parties (auditors, Safe signers, exchanges, insurers) copy [core/verify-standalone.js](../core/verify-standalone.js) anywhere with Node.js ≥ 20 and run:

```sh
node core/verify-standalone.js receipt.json \
  --expected "$TRUSTED_RECEIPT_SHA256" \
  --public-key auditor-ed25519.pem \
  --revocations revocations.json \
  --safe-bundle safe-upgrade-bundle.json \
  --require-decision SHIP
```
