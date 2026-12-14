# SafeReleaseGuard audit scope

This is the package to send to an external smart-contract auditor. GuardeFi has not had an independent review of `SafeReleaseGuard`. Everything below is the team's own testing and analysis. It is meant to shorten an audit, not replace one.

## In scope

| Item | Value |
| --- | --- |
| Source | [upgrade-gate/src/SafeReleaseGuard.sol](../upgrade-gate/src/SafeReleaseGuard.sol), 729 lines |
| SHA-256 | `1bfd071a6adeeb9e5de6f10371cfdb7456e92c6eb398ea77461fa67f5e2815d6` |
| Revision | v3: fixes L-1, L-3 and L-5 of the previous revision (`ccdafc01…`, commit `122b212`) |
| Contracts | `SafeReleaseGuard`, `RecoverableSafeReleaseGuard` |
| Compiler | solc 0.8.28, optimizer off, `bytecode_hash = "none"`, no CBOR metadata ([foundry.toml](../upgrade-gate/foundry.toml)) |
| Runtime size | 23,113 B and 24,484 B (Recoverable) of the 24,576 B EIP-170 limit, see L-9 |
| Clear-signing descriptor | [upgrade-gate/erc7730/safe-release-guard.eip712.json](../upgrade-gate/erc7730/safe-release-guard.eip712.json) (ERC-7730) |
| Target wallet | Safe and SafeL2 1.4.1 behind `SafeProxy` |
| External dependencies | None. No imports, libraries or inheritance outside the file. |

Out of scope: `ProofCarryingGate.sol`, the off-chain receipt tooling and the GuardeFi desktop app. The guard trusts the attester signatures. How attesters decide to sign is covered by the [threat model](threat-model-and-boundaries.md).

## What the guard is meant to enforce

The guard is installed on one Safe with three immutable attester addresses. A protected target is a proxy, or the admin contract that upgrades it, registered by the Safe. While the guard is active:

1. Every `DelegateCall` from the Safe reverts, except a `multiSend(bytes)` batch through the canonical Safe 1.4.1 `MultiSendCallOnly` (address and runtime codehash pinned). The guard walks the batch as MultiSendCallOnly does and reverts if any inner call is a DelegateCall, is malformed, or reaches the Safe (including `to == address(0)`, which MultiSend maps to the Safe), the guard, or any registered call target or proxy. Only the canonical ABI layout is accepted (offset `0x20`, no trailing bytes).
2. `setGuard`, `enableModule` and `setFallbackHandler` on the Safe itself need a staged 2-of-3 attester approval. That approval binds the target contract, the exact calldata hash, the Safe nonce, the guard's governance nonce and an expiry of at most 7 days. `RecoverableSafeReleaseGuard` adds a second path. A separate recovery authority opens a time-limited window, and inside it the Safe owners may execute exactly `setGuard(address(0))`.
3. A call to a protected target that uses a standard upgrade selector, or matches a staged approval's calldata, needs a staged 2-of-3 attester approval. The approval binds:
   - the call target, proxy, value and calldata hash
   - the baseline implementation and its codehash
   - the candidate implementation and its codehash
   - the receipt commitment and policy hash
   - the Safe nonce, the per-proxy guard nonce and the expiry

   After execution, the proxy's implementation must be the candidate with the candidate's codehash.
4. A call to a protected target with an authority-transfer selector (`transferOwnership`, `changeProxyAdmin`, `changeAdmin`, `grantRole`, `beginDefaultAdminTransfer`, `_setPendingAdmin`) needs a governance approval bound to that target, and zero value.
5. Any other call to a protected target must leave its implementation address and codehash unchanged. It must also leave unchanged the return data of `owner()` on the call target and the proxy, and of `getProxyAdmin(proxy)` on the implementation reader when one is registered.
6. Governed and protected calls must use zero `safeTxGas`, `baseGas` and `gasPrice`, and a zero gas token and refund receiver.
7. A receipt commitment executes at most once and can be revoked by the Safe or any attester.
8. Attesters sign EIP-712 typed data. Domain: name `GuardeFi SafeReleaseGuard`, version `3`, chain ID and the guard address. Primary types `ReleaseApproval` (the approval plus `safe` and `specHash`) and `GovernanceApproval`. The ERC-7730 descriptor lets wallets display every signed field.
9. The guard reverts if its own slot changes outside an approved removal. It also reverts if its hooks are re-entered or called out of order.

## Test evidence

| Suite | Safe under test | Result |
| --- | --- | --- |
| [SafeReleaseGuard.t.sol](../upgrade-gate/test/SafeReleaseGuard.t.sol) | Local `MockSafe` | 7 / 7 |
| [SafeReleaseGuardHardening.t.sol](../upgrade-gate/test/SafeReleaseGuardHardening.t.sol) | Local `MockSafe`, local copy of MultiSendCallOnly 1.4.1 parsing | 10 / 10 |
| [SafeReleaseGuardFork.t.sol](../upgrade-gate/test/SafeReleaseGuardFork.t.sol) | Canonical Safe and SafeL2 1.4.1 on an Ethereum mainnet fork, created through the canonical `SafeProxyFactory`, with 2-of-3 owner signatures | 30 / 30 (15 per variant) |
| [safe-release-guard-erc7730.test.js](../test/safe-release-guard-erc7730.test.js) | ERC-7730 descriptor against the contract's type strings | 2 / 2 |
| [guard-recovery.test.js](../test/guard-recovery.test.js) | Upstream Safe and SafeL2 1.4.1 npm bytecode on a fresh Anvil chain | Updated for the v3 `GovernanceApproval` tuple. **Not rerun for v3**: needs the pinned npm package ([how to run](guard-recovery.md#run-upstream-acceptance)) |

The fork suite ran on 1 December 2026 at Ethereum block 26537800 with Forge 1.7.1. Before any test, setUp checks that the runtime codehash of each canonical contract equals keccak256 of the `deployedBytecode` in `@safe-global/safe-contracts@1.4.1`. That covers the Safe singleton, the SafeL2 singleton, the factory and MultiSendCallOnly. Each blocked transaction must revert with the expected guard error and leave the Safe nonce unchanged. A bad signature, `GS013` or out-of-gas therefore cannot pass as a block.

```sh
GUARDEFI_FORK_RPC_URL=https://ethereum-rpc.publicnode.com \
GUARDEFI_FORK_BLOCK=26537800 \
npm run test:guard-fork
```

Without `GUARDEFI_FORK_BLOCK` the suite forks 32 blocks behind the head. Public RPCs that prune old state may not serve the pinned block later. The previous pin, 26524312, already needs an archive token on publicnode.

The batch test sends ETH to addresses derived from `keccak256` labels, not to `vm.addr` of small keys. On mainnet the address of private key `0xC1` carries an EIP-7702 delegation (`0xef0100…`) that forwards any ETH it receives.

### Mutation check

To show the suites can fail, each change below was made to the guard in turn and the suites were rerun. The source was restored after each run. Rows above the line are from the previous revision and were run against the fork Safe variant.

| Mutation | Tests that failed |
| --- | --- |
| No `DelegateCall` block | DelegateCall guard wipe, MultiSend batch |
| No post-upgrade identity check | Alternate selector, candidate mismatch |
| No non-upgrade implementation snapshot | Alternate selector |
| No Safe nonce binding | Value/calldata/nonce substitution |
| No value binding | Value/calldata/nonce substitution |
| Governance gate returns instead of reverting | Governance mutations without quorum |
| Receipt not marked used | Approved upgrade and replay |
| *v3, local suites* | |
| Governance approval not bound to target | Authority transfers need target-bound governance |
| No authority-selector gate | Authority transfers; proxy admin change |
| No authority snapshot | Authority transfers (`sneakySetOwner`) |
| No inner-target check in batches | Batches reaching governed targets; proxy behind protected admin |
| Proxies not marked governed | Proxy behind protected admin |
| No inner length bound | Batches reaching governed targets (overrunning entry) |
| No `address(0)` alias check | Batches reaching governed targets (reverts later, with `GuardTamperingDetected`) |
| Staged approval not cleared after use | None locally: the replay is still refused, by `usedReceipts`. The fork replay test expects `MissingReleaseApproval` and fails |
| No canonical-offset check | None: the trailing-bytes bound rejects the same encoding. Both checks are kept |

## Static analysis

Slither 0.11.5 with all 101 detectors reported 18 results on the file. None are high severity. The two `incorrect-equality` results carry Slither's medium impact rating; both are false positives.

| Detector | Count | Triage |
| --- | ---: | --- |
| `timestamp` | 8 | Intended. Expiry and recovery windows use `block.timestamp`. A proposer can shift a timestamp by seconds; windows are hours to days. |
| `incorrect-equality` | 2 | False positive. `recoveryAvailableAt == 0` is a sentinel for "no schedule", not a balance comparison. |
| `assembly` | 4 | Intended. Selector and address-word reads from calldata, the 65-byte signature split, the MultiSend batch walk and the authority getter calls. Each read is bounded by a `data.length`, `sig.length` or batch-length check. |
| `low-level-calls` | 2 | Intended. `staticcall`s to the Safe nonce and the implementation readers, each with explicit `ok` and 32-byte length checks. |
| `dead-code` | 2 | False positive. `_consumeMatureRemoval` and `_afterGuardRemoval` are virtual hooks overridden by `RecoverableSafeReleaseGuard`. |

## Known limitations and open findings

### Fixed in v3

| ID | Finding | Fix | Evidence | What is still not covered |
| --- | --- | --- | --- | --- |
| L-1 | Upgrade authority could be transferred through the Safe without attester approval. | Authority-transfer selectors need a governance approval bound to the target. Every other non-upgrade call must leave `owner()` and `getProxyAdmin(proxy)` unchanged. | `testForkBlocksAuthorityTransferWithoutQuorum`, `testForkAllowsAttesterApprovedAuthorityTransfer`, `testAuthorityTransfersNeedTargetBoundGovernance`, `testProxyAdminChangeIsGated` | Role changes through selectors not on the list (custom role setters, batch `grantRoles`), and authority held anywhere other than `owner()` or `getProxyAdmin`. AccessControl membership has no getter to snapshot. The snapshot does not run on approved upgrades; attesters review the initializer calldata. |
| L-3 | MultiSend batches were blocked. | DelegateCall to the pinned MultiSendCallOnly 1.4.1 is allowed when no inner call reaches the Safe, the guard or a governed target. | `testForkAllowsMultiSendBatchOfUnprotectedCalls`, `testForkBlocksMultiSendBatchTouchingGovernedTargets`, `testBlocksNonCanonicalBatchEncodingThatHidesCalls` | Upgrades, governance and authority changes stay single Safe transactions. Only the 1.4.1 MultiSendCallOnly is accepted, not 1.3.0 or `MultiSend`. A batch that calls an unprotected contract which then calls a protected one is treated like the same single call today: the protected target sees that contract, not the Safe, as `msg.sender`. |
| L-5 | Attester digests were not EIP-712. | EIP-712 domain and typed structs, plus an ERC-7730 descriptor. | `testApprovalDigestIsEip712`, `testGovernanceDigestIsEip712`, `testDigestsDifferAcrossGuardsOnTheSameSafe`, `safe-release-guard-erc7730.test.js` | The descriptor lists no `deployments`: `verifyingContract` is a per-Safe guard, so each deployment must be added to a clear-signing registry before wallets show it. |

Breaking changes for integrators: signatures made for v2 digests do not verify on v3. Tooling that fetches the digest with `approvalDigest` or `governanceDigest` over `eth_call` keeps working; the `ReleaseApproval` tuple is unchanged. `GovernanceApproval` gained `address target` as its first field.

### Open

| ID | Finding | Evidence | Current mitigation |
| --- | --- | --- | --- |
| L-2 | **A module enabled before the guard was installed bypasses it.** Safe 1.4.1 does not call the transaction guard for `execTransactionFromModule`. | `testForkKnownLimitationPreexistingModuleBypassesGuard` | `safe-preflight` reports enabled modules. Installing the guard blocks new modules without quorum. |
| L-4 | **Anyone can restage any valid approval.** `stageReleaseApproval` is permissionless and overwrites the staged approval for the proxy. If attesters signed two live approvals for one proxy, a third party can swap which one is staged. The Safe transaction for the other then reverts. This can delay a release but cannot change what executes. The same holds for `stageGovernanceChange`. | Code review | Attesters sign one live approval per proxy and guard nonce. |
| L-6 | **Protected targets need an `implementation()` getter or an OZ v4 `ProxyAdmin` reader.** A plain ERC-1967 proxy cannot be registered. | `registerProtectedTarget` reverts `InvalidConfiguration` | Documented in [guard-recovery.md](guard-recovery.md). |
| L-7 | **Targets cannot be deregistered.** Rebinding needs a governance approval. Removing protection means removing the guard. | Code review | None needed for safety; noted for operations. |
| L-8 | **Losing two attester keys locks governance changes.** Removal then needs `RecoverableSafeReleaseGuard`. | [guard-recovery.md](guard-recovery.md) | Deploy the recoverable profile, with HSM or MPC custody for attesters. |
| L-9 | **Little bytecode headroom.** Every build path in the repository compiles the guard with the optimizer off. `RecoverableSafeReleaseGuard` is 24,484 B (24,510 B with `evm_version = "shanghai"`), 66–92 B under EIP-170. With the optimizer at 200 runs it is about 15 KB. | `testBothProfilesFitEip170WithoutOptimizer` | Any further change must keep that test green, or move all build paths to the optimizer together. |

## Questions for the auditor

1. Is the L-1 fix (selector list plus `owner()` and `getProxyAdmin` snapshot) enough for UUPS, Transparent and AccessControl-governed targets, or should registration take a target-specific authority probe?
2. Does `_checkBatch` accept exactly the batches MultiSendCallOnly 1.4.1 executes, with no encoding that the guard reads one way and MultiSend another?
3. Can any Safe 1.4.1 entry point other than `execTransaction` and the module path change the guard slot, modules or fallback handler while the guard is installed?
4. Can a protected-target call reach `checkAfterExecution` with `pending` or the authority snapshot set from an earlier transaction?
5. Is the `hookOpen` and `expectedGuardAfter` state machine sound when an inner call reverts with non-zero `safeTxGas` on an unprotected target?
6. Are the EIP-712 encodings correct, and do the ERC-7730 field formats show attesters what they need to refuse a bad approval?
