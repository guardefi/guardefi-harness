# GuardeFi Known Limitations & Epistemic Boundaries

GuardeFi enforces strict epistemic honesty: every verification claim is labeled with its exact evidence class (`PROVEN`, `BOUNDED`, `STATIC`, `SIMULATION`, `OBSERVED`, or `UNSUPPORTED`), and unknown or out-of-model obligations never silently pass.

---

## 1. Verification & Solver Boundaries

1. **Bounded EVM Symbolic Execution (`Halmos`):**
   - `core/engine/` and `core/isl-firewall.js` invoke Halmos `0.3.3` with bounded loop unrolling (`--loop 2`), canonical ABI calldata synthesis (including >4-word tuples and bounded dynamic arrays), up to `56` plain + ERC-7201 namespaced storage slots, struct-valued (`<= 6` words) and 2D (`address => address => word`) address mappings (`2`-key / `2`-pair models), external Solidity library linking, and multi-contract partner linking (`--link <field>=<Contract>`).
   - Results from bounded or linked symbolic runs carry explicit `BOUNDED` epistemic classification (naming every active model bound in the receipt) rather than unbounded `PROVEN`.
   - Contracts exceeding solver timeouts (`120s` gate mode / `900s` audit mode) or storage/shape bounds remain `UNSUPPORTED` / `UNKNOWN` and hold mandatory release policies in `REVIEW` (`authorized: false`) or `NO_SHIP`.

2. **Inline Assembly, Multi-Contract Calls & Reentrancy Callbacks:**
   - Unstructured inline Yul/assembly storage writes (`sstore` outside recognized ERC-1967 / ERC-7201 patterns), dynamic `DELEGATECALL` targets, and unmodeled external contract callbacks (such as ERC-777 `tokensReceived` hooks in `gauntlet/exploit-lab` case `out-of-model-erc777-reentrancy-callback`) are classified as `UNSUPPORTED` rather than `SHIP`.
   - External calls no longer force `reentrancy` or ISL transitions to `UNSUPPORTED` by themselves:
     - **Instruction-level callback-free ordering (`core/engine/provenance.js` `lateState`):** When reachability is complete, `CALLCODE` and unlinked `DELEGATECALL` are absent, and no path touches contract state (`SLOAD`, `SSTORE`, `TLOAD`, `TSTORE`, `BALANCE`, `SELFBALANCE`, `DELEGATECALL`, `SELFDESTRUCT`) after its first external interaction, any callback sees committed state and acts like a subsequent transaction, discharging `callbacks`. A `DELEGATECALL` into a linked library whose own reachable code has no foreign invocations (`quietLibraryIndices`) is not counted as running foreign code.
     - **Deployment-pinned multi-callee verification (`core/engine/callee-binding.js`):** With deployment evidence (`--rpc`, `--block`, proxy flags), `bindCallees` reads constant storage slots of the proxy at the pinned block, refines sequential calls across verified silent targets, and discharges `callbacks` (`reentrancy` -> `proven`) even when state writes follow external calls (e.g., ERC-4626 `deposit` minting after `transferFrom` + fee recording), provided every reachable `CALL` targets a pinned slot whose on-chain code at that block cannot invoke foreign code or EIP-7702 delegate.
     - **Compositional multi-contract Intent Firewall (`core/isl-firewall.js` `--link <field>=<Contract>`):** Multi-part protocols (e.g., `Vault` + `ERC20` + `Oracle` + external `Library`) can link storage or `immutable` partner contracts into paired `OLD`/`NEW` symbolic worlds. `verifyIntentFirewall` proves bytecode call-graph closure (`CALL` and `STATICCALL`) and requires every linked partner contract to be provably silent, failing closed to `REVIEW` if any partner can invoke foreign callbacks or if any call target is unpinned.
     - **Path-sensitive EVM reachability (`core/engine/provenance.js`):** Unknown stack values carry alias identities across `DUP`s and `ISZERO` negations, pruning impossible correlated `JUMPI` branches (such as compiled `try`/`catch` paths), folding `EXP` (`0x100 ** offset`), preserving `JUMPDEST` internal function pointers across loop widening, and resolving partial byte-slice pins on packed storage slots. On the 154 benchmark runtimes this completes all 26 previously incomplete runtimes while leaving the other 128 unchanged.
   - Cross-contract systems with callback-reentrant partners (e.g., flash-loan callbacks or ERC-777 hooks) or >56 plain slots still require either a custom Foundry twin harness (`spec/*.spec.json`) or manual audit review + dual-control waiver.

3. **Specification Completeness (`v22-frozen-withdraw-out-of-spec`):**
   - Formal verification proves conformance to the **stated** constitution. In frozen benchmark `heldout-v2.2`, case `v22-frozen-withdraw-out-of-spec` reverted when withdrawing `7777` while the supplied spec only constrained post-withdrawal balances *given* success, without a liveness (`reverts_iff`) requirement. Protocols requiring unconditional withdrawal liveness must include explicit revert-condition or behavioral liveness clauses.

4. **ISLX Two-Plane (`@ship-gate/islx@2.1.0`) Dual-SMT Scope:**
   - `@islx/prover-smt` (`Z3 4.16.0` + `cvc5 1.3.4`) models arithmetic over unbounded mathematical `Int` (`QF_LIA`/`QF_NIA`) and encodes collection quantifiers (`all`, `none`, `any`, `sum`, `count`) via a 2-concrete-element + symbolic-remainder abstraction rather than 256-bit modular `BitVec` (and SMT Euclidean division differs from Solidity signed truncation toward zero on negative dividends). Any custom-domain clause outside the SMT-LIB translator subset emits `UNKNOWN_SMT` (`REVIEW`, `authorized: false`) rather than claiming partial `PROVEN_DUAL_SMT`. Hand-modified Solidity contracts must still be verified via `guardefi verify`.

5. **Defensive MEV & Economic Stress Scope:**
   - `core/mev-defense.js` and `assurance/economic-stress.js` evaluate parameterized mathematical models (ERC-4626 share-inflation/donation rounding, constant-product `x*y=k` sandwich extraction, oracle price shocks, and liquidation cliffs). They produce `BOUNDED` witness capsules and do **not** prove the absence of novel multi-transaction, cross-protocol, or off-chain liquidity manipulation vectors.

---

## 2. Smart Contract & Operational Prerequisites

6. **On-Chain Guard External Audit Status:**
   - `upgrade-gate/src/SafeReleaseGuard.sol`, `RecoverableSafeReleaseGuard.sol`, and `ProofCarryingGate.sol` pass deterministic Foundry unit and Anvil integration suites (`SafeReleaseGuardTest` + 15-step Flagship ERC-4626 scenario), including timelocked guard recovery and module/delegatecall blocking. However, they have **not yet undergone an independent third-party smart contract audit** and should be externally audited before guarding high-TVL mainnet safes.
   - `SafeReleaseGuard` requires protected proxies to expose a readable `implementation()` view or standard EIP-1967 slot verified during registration; pre-existing Safe modules enabled *before* guard installation bypass Safe's `Guard.checkTransaction` hook and are therefore flagged as `NO_SHIP` by `core/safe-preflight.js`.

7. **Desktop Code Signing & OS Notarization:**
   - Packaging scripts (`scripts/package-evaluation.js`, `scripts/package-windows.js`) deterministically bundle the Electron workstation and verify runtime integrity, while `scripts/reproducible-pack.js` produces byte-for-byte reproducible CLI `.tgz` archives. Production Apple Developer ID notarization and Windows Authenticode EV signing require organization hardware signing certificates in the release CI environment.

8. **Live Production SaaS Infrastructure:**
   - `control-plane/` (`control-plane/billing.js`, `control-plane/usage.js`, `control-plane/queue.js`), `hosted/` (`hosted/store.js`, `hosted/server.js`), and `web/` (`web/server.js`, `web/license.js`) implement SQLite WAL persistence, Ed25519 licensing, OIDC/OAuth sign-in and RBAC locally and in automated integration tests. guardefi.net receives no Stripe webhooks: `web/license.js` reads subscription state from Stripe when a license is issued or refreshed. Production operation requires operator-provisioned TLS termination, a restricted Stripe live key (`STRIPE_SECRET_KEY`), S3/Tigris artifact bucket credentials, HSM/KMS-backed Ed25519 signing keys, and independent archive RPC endpoints.
