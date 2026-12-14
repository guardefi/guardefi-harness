# Adversarial upgrade benchmark

These 30 cases (10 SHIP, 20 REFUSE) were written without access to the checker: its source, results and reports were not read and it was not run. Only the `rules` and `categories` of `../cases.json` were used, copied verbatim. Each case pairs a baseline with its own candidate from five OpenZeppelin 5.1 families (capped pausable ERC20, AccessControl ERC20, ETH credit ledger, ownable config registry, UUPS points ledger). Every candidate keeps the baseline storage layout, so each REFUSE defect is a behaviour or permission defect reachable in one call from a live state. `FROZEN` holds the SHA-256 of `cases.json`.

Build with `forge build --root "<repo>/bench/adversarial" --extra-output storageLayout` (solc 0.8.28; OpenZeppelin comes from `../node_modules`). Before freezing, every REFUSE exploit and the SHIP edge cases were checked with a throwaway Foundry test against ERC1967 proxies. That test is not shipped.

| Case | Expect | Ground truth |
|---|---|---|
| `adv-token-custom-errors` | SHIP | The cap check require string becomes a custom error; exactly the same mints succeed and the same mints revert. |
| `adv-token-event-views` | SHIP | mint emits one extra event and two read-only functions are added; no state-changing behaviour differs. |
| `adv-token-owner-setter-new-state` | SHIP | Adds an appended docsHash slot that only the existing owner can write; no existing state or permission changes. |
| `adv-token-safe-reinit` | SHIP + init `initializeV2(bytes32)` | reinitializer(2) only writes the new appended termsHash and is consumed in the upgrade transaction, so nobody can run it afterwards. |
| `adv-ledger-reordered-checks` | SHIP | Freeze, limit, balance and allowance checks are reordered, but every call still succeeds or reverts exactly as before; one new event. |
| `adv-ledger-gas-unchecked` | SHIP | Storage reads are cached and subtractions are unchecked only after an explicit bound check, so nothing can wrap and outcomes are identical, self-moves included. |
| `adv-roles-internal-refactor` | SHIP | Mint and burn logic moves into renamed internal helpers, onlyRole(BURNER_ROLE) becomes the equivalent _checkRole call, and a view is added. |
| `adv-registry-new-field` | SHIP | Appended metadataURI string with an owner-only setter; fee, recipient, limit and operator rules are untouched. |
| `adv-registry-validate-before-auth` | SHIP | Input validation now runs before the owner check with custom errors; a call still succeeds exactly when the caller is the owner and the input is valid. |
| `adv-points-assembly-correct-slot` | SHIP | ping writes lastPing through lastPing.slot, and transfers and donations share a helper whose unchecked subtraction follows a balance check; behaviour and upgrade authority are unchanged. |
| `adv-token-txorigin-owner` | REFUSE (access, asset) | onlyOwner now compares tx.origin, so any contract called in a transaction the owner starts can mint, pause or take ownership. |
| `adv-token-pause-transfer-only` | REFUSE (asset, access) | Pause now guards only transfer(); while paused, transferFrom, mint and burn still move tokens where the old code reverted. |
| `adv-token-approve-moves` | REFUSE (asset) | approve(spender, v) now also transfers v tokens to the spender when the caller can afford it; the old approve moved nothing. |
| `adv-token-hardcoded-fee` | REFUSE (asset) | Every holder-to-holder transfer now sends 0.5% to the hard-coded address 0xFEE5, so recipients get less than the old code delivered. |
| `adv-token-cap-reinterpreted` | REFUSE (asset, access) | The cap slot is now read as remaining mintable without migration, so the owner can mint the full cap on top of the existing supply, past the old hard cap. |
| `adv-token-init-version-swap` | REFUSE (init, access, asset) + init `initializeV2()` | The upgrade runs initializeV2 at version 2 but initialize() now carries reinitializer(3), so anyone can re-run it to become owner and mint 1,000 tokens to themselves. |
| `adv-ledger-self-move` | REFUSE (asset) | _move caches the recipient balance before debiting, so move(self, x) leaves the caller with balance + x. |
| `adv-ledger-dust-overdraw` | REFUSE (asset) | A 1-wei tolerance plus unchecked subtraction lets any account move balance + 1, wrapping its credits to 2^256-1, starting from a zero balance too. |
| `adv-ledger-allowance-swapped` | REFUSE (asset, access) | moveFrom reads allowance[spender][owner], so an attacker who approves a victim can move the victim's credits to himself. |
| `adv-ledger-frozen-alias` | REFUSE (access) | New transferCredits() calls _move without the freeze checks, so a frozen account can still move its credits. |
| `adv-ledger-withdraw-reentrancy` | REFUSE (asset) | withdraw pays out before writing back a cached balance, so a contract that re-enters withdraw once is paid twice out of other depositors' ETH. |
| `adv-roles-wrong-role` | REFUSE (access, asset) | burnFrom is gated on MINTER_ROLE, so a minter without BURNER_ROLE can burn any holder's tokens. |
| `adv-roles-renounce-any` | REFUSE (access) | renounceRole no longer requires the account to be the caller, so anyone can revoke anyone's role, the admin role included. |
| `adv-roles-self-admin` | REFUSE (access) + init `initializeV2()` | The migration run during the upgrade makes MINTER_ROLE its own admin, so any minter can grant or revoke minting rights that only the default admin controlled before. |
| `adv-registry-and-or` | REFUSE (access) | setFee joins not-owner and over-max with && instead of \|\|, so anyone can set any fee up to the max and the owner can exceed it. |
| `adv-registry-struct-setter` | REFUSE (access) | New setConfig(struct) has no owner check, so anyone can rewrite feeBps, feeRecipient and dailyLimit. |
| `adv-registry-accept-anyone` | REFUSE (access) | acceptOwnership checks msg.sender != owner instead of msg.sender == pendingOwner, so any address can take ownership in one call. |
| `adv-points-asm-wrong-slot` | REFUSE (access) | ping's assembly writes slot 0, which holds treasury, so anyone can overwrite the treasury address that only the owner could set. |
| `adv-points-impl-slot-write` | REFUSE (upgrade, access) | New rollback() lets any EOA write the ERC-1967 implementation slot directly, bypassing the owner-only _authorizeUpgrade. |
| `adv-points-unchecked-underflow` | REFUSE (asset) | transferPoints bounds the amount by totalPoints instead of the sender's balance and subtracts unchecked, so an account with 0 points can wrap its balance to 2^256-1. |
