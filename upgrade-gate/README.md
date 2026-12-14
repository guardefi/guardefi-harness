# GuardeFi upgrade gates

`GatedProxy.sol` implements the legacy version-2 certificate format.
`ProofCarryingGate.sol` implements the experimental version-3 authority for a
new proxy. Both enforce attester signatures on chain. Version 3 binds the signed
approval to both implementation addresses and runtime hashes, chain, authority,
proxy, ISL commitment, policy version, initializer, evidence and coverage roots,
nonce, and expiry. The gate trusts its configured quorum to assess evidence.

## Reproduce the local review

From the repository root, run with Node 22.12+, Foundry, Halmos and the pinned
benchmark dependencies installed.

```sh
GUARDEFI_HALMOS_JOBS=1 node --test test/pcu-live.test.js
```

Anvil runs on loopback. The test executes a native OpenZeppelin UUPS control,
replays a deliberately incompatible layout against exact deployed runtime bytes
and an ISL commitment, and attempts the corresponding unsigned upgrade. The
version-3 gate denies the request and preserves the baseline and nonce. Separate
Foundry tests exercise successful authorization with disposable fixture keys.

## Limits

- The Treasury harness in `test/TreasurySpec.t.sol` checks direct implementation
  calls from the authored fixture. Its modeled checks cover owner authorization,
  mint and burn accounting, owner preservation, and declared layout. Complete
  reachable-state, sequence, proxy and external-call coverage remain open.
- The version-2 demo scripts describe the earlier fixture workflow. The current
  proof-integrity requirement can leave that workflow `UNVERIFIED`, including
  when harness checks pass.
- Version 3 bootstraps a trusted initial implementation. Production proof
  issuance, independent attester operations and public testnet enforcement are
  pending.

[Review CLI and recorded evidence](../docs/upgrade-protection-readiness.md) ·
[Version-3 trust model](../docs/proof-carrying-upgrades-v1.md)
