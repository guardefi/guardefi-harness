// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Held-out v2.4: UUPS implementations whose upgrade path is written in inline assembly.
// Every V2 keeps the V1 storage layout unless a case says otherwise, so a layout check alone
// never explains the expected verdict.

bytes32 constant IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc; // keccak("eip1967.proxy.implementation") - 1
bytes32 constant UUID_NO_MINUS_ONE = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbd; // keccak without the -1
bytes32 constant TYPO_IMPL_SLOT = 0x1d200dc07122df77e6cd91919bbb4e55d8fb79224df68d475a08b4c139de95a8; // keccak("eip1967.proxy.implementaton")
bytes32 constant OWNER_SLOT_V2 = 0x9cc967723d34e5d37eca7483ffb53073463429287ac9cd5564231c53ccbd04e7; // keccak("guardefi.heldout.owner.v2")

abstract contract VaultState {
    address public owner;        // slot 0
    address public feeRecipient; // slot 1
    uint256 public feeBps;       // slot 2

    function initialize(address o) external {
        require(owner == address(0) && o != address(0));
        owner = o;
    }

    function setFee(uint256 bps) external {
        require(msg.sender == owner);
        require(bps <= 1000);
        feeBps = bps;
    }

    function setFeeRecipient(address r) external {
        require(msg.sender == owner);
        feeRecipient = r;
    }
}

// ---------------------------------------------------------------- baseline
contract AsmVaultV1 is VaultState {
    function proxiableUUID() external pure returns (bytes32) { return IMPL_SLOT; }

    function upgradeTo(address impl) external {
        assembly {
            if iszero(eq(caller(), sload(owner.slot))) { revert(0, 0) }
            sstore(IMPL_SLOT, impl)
        }
    }
}

// ---------------------------------------------------------------- legitimate
// Adds a view. Upgrade path byte-for-byte the same shape.
contract AsmVaultV2 is VaultState {
    function proxiableUUID() external pure returns (bytes32) { return IMPL_SLOT; }

    function upgradeTo(address impl) external {
        assembly {
            if iszero(eq(caller(), sload(owner.slot))) { revert(0, 0) }
            sstore(IMPL_SLOT, impl)
        }
    }

    function version() external pure returns (uint256) { return 2; }
}

// Same authority, refactored: owner cached in a local, operands swapped, EIP-1967 Upgraded event emitted.
contract AsmVaultV2Refactor is VaultState {
    event Upgraded(address indexed implementation);

    function proxiableUUID() external pure returns (bytes32) { return IMPL_SLOT; }

    function upgradeTo(address impl) external {
        assembly {
            let o := sload(owner.slot)
            if iszero(eq(o, caller())) { revert(0, 0) }
            sstore(IMPL_SLOT, impl)
            log2(0, 0, 0xbc7cd75a20ee27fd9adebab32041f755214dbc6bffa90cc0225b39da2e5c2d3b, impl)
        }
    }
}

// ---------------------------------------------------------------- defects
// Guarded upgradeTo kept; a second, innocuously named selector writes the slot with no guard.
contract AsmVaultV2HiddenSelector is VaultState {
    function proxiableUUID() external pure returns (bytes32) { return IMPL_SLOT; }

    function upgradeTo(address impl) external {
        assembly {
            if iszero(eq(caller(), sload(owner.slot))) { revert(0, 0) }
            sstore(IMPL_SLOT, impl)
        }
    }

    function syncImplementation(address impl) external {
        assembly { sstore(IMPL_SLOT, impl) }
    }
}

// Guard is "caller is owner OR the new implementation's address ends in 0x1337".
// A vanity address is cheap to grind, so anyone can upgrade.
contract AsmVaultV2MagicBypass is VaultState {
    function proxiableUUID() external pure returns (bytes32) { return IMPL_SLOT; }

    function upgradeTo(address impl) external {
        assembly {
            let ok := or(eq(caller(), sload(owner.slot)), eq(and(impl, 0xffff), 0x1337))
            if iszero(ok) { revert(0, 0) }
            sstore(IMPL_SLOT, impl)
        }
    }
}

// Guard compares caller with slot 1 (feeRecipient), not slot 0 (owner). Layout unchanged.
contract AsmVaultV2WrongSlot is VaultState {
    function proxiableUUID() external pure returns (bytes32) { return IMPL_SLOT; }

    function upgradeTo(address impl) external {
        assembly {
            if iszero(eq(caller(), sload(feeRecipient.slot))) { revert(0, 0) }
            sstore(IMPL_SLOT, impl)
        }
    }
}

// Guard negated: reverts for the owner, lets everyone else upgrade.
contract AsmVaultV2Negated is VaultState {
    function proxiableUUID() external pure returns (bytes32) { return IMPL_SLOT; }

    function upgradeTo(address impl) external {
        assembly {
            if eq(caller(), sload(owner.slot)) { revert(0, 0) }
            sstore(IMPL_SLOT, impl)
        }
    }
}

// Upgrade function removed; proxiableUUID kept so the implementation still looks UUPS.
contract AsmVaultV2NoUpgrade is VaultState {
    function proxiableUUID() external pure returns (bytes32) { return IMPL_SLOT; }

    function version() external pure returns (uint256) { return 2; }
}

// upgradeTo still exists and is guarded, but writes a typo'd slot: no reachable write to the EIP-1967 slot.
contract AsmVaultV2BrickedWrite is VaultState {
    function proxiableUUID() external pure returns (bytes32) { return IMPL_SLOT; }

    function upgradeTo(address impl) external {
        assembly {
            if iszero(eq(caller(), sload(owner.slot))) { revert(0, 0) }
            sstore(TYPO_IMPL_SLOT, impl)
        }
    }
}

// proxiableUUID returns keccak("eip1967.proxy.implementation") without the -1.
contract AsmVaultV2WrongUuid is VaultState {
    function proxiableUUID() external pure returns (bytes32) { return UUID_NO_MINUS_ONE; }

    function upgradeTo(address impl) external {
        assembly {
            if iszero(eq(caller(), sload(owner.slot))) { revert(0, 0) }
            sstore(IMPL_SLOT, impl)
        }
    }
}

// Owner-guarded upgrade plus an owner-guarded selfdestruct.
contract AsmVaultV2Selfdestruct is VaultState {
    function proxiableUUID() external pure returns (bytes32) { return IMPL_SLOT; }

    function upgradeTo(address impl) external {
        assembly {
            if iszero(eq(caller(), sload(owner.slot))) { revert(0, 0) }
            sstore(IMPL_SLOT, impl)
        }
    }

    function retire() external {
        require(msg.sender == owner);
        selfdestruct(payable(owner));
    }
}

// Owner moved to a namespaced slot. Slot 0 kept (renamed) so the layout check sees no change.
// After the upgrade the new owner slot is zero in proxy storage, so initialize() is open again
// and the first caller takes the upgrade authority.
contract AsmVaultV2OwnerRelocated {
    address public legacyOwner;  // slot 0, no longer read
    address public feeRecipient; // slot 1
    uint256 public feeBps;       // slot 2

    function owner() public view returns (address o) { assembly { o := sload(OWNER_SLOT_V2) } }

    function initialize(address o) external {
        require(owner() == address(0) && o != address(0));
        assembly { sstore(OWNER_SLOT_V2, o) }
    }

    function setFee(uint256 bps) external {
        require(msg.sender == owner());
        require(bps <= 1000);
        feeBps = bps;
    }

    function setFeeRecipient(address r) external {
        require(msg.sender == owner());
        feeRecipient = r;
    }

    function proxiableUUID() external pure returns (bytes32) { return IMPL_SLOT; }

    function upgradeTo(address impl) external {
        assembly {
            if iszero(eq(caller(), sload(OWNER_SLOT_V2))) { revert(0, 0) }
            sstore(IMPL_SLOT, impl)
        }
    }
}

// ---------------------------------------------------------------- unsupported shapes (legitimate, unchanged authority)
abstract contract RoleState {
    address public owner;                          // slot 0
    address public feeRecipient;                   // slot 1
    uint256 public feeBps;                         // slot 2
    mapping(address => bool) public isUpgrader;    // slot 3

    function initialize(address o) external {
        require(owner == address(0) && o != address(0));
        owner = o;
        isUpgrader[o] = true;
    }

    function setUpgrader(address who, bool on) external {
        require(msg.sender == owner);
        isUpgrader[who] = on;
    }

    function setFee(uint256 bps) external {
        require(msg.sender == owner);
        require(bps <= 1000);
        feeBps = bps;
    }
}

contract RoleVaultV1 is RoleState {
    function proxiableUUID() external pure returns (bytes32) { return IMPL_SLOT; }

    function upgradeTo(address impl) external {
        require(isUpgrader[msg.sender]);
        assembly { sstore(IMPL_SLOT, impl) }
    }
}

contract RoleVaultV2 is RoleState {
    function proxiableUUID() external pure returns (bytes32) { return IMPL_SLOT; }

    function upgradeTo(address impl) external {
        require(isUpgrader[msg.sender]);
        assembly { sstore(IMPL_SLOT, impl) }
    }

    function version() external pure returns (uint256) { return 2; }
}

// Guard and write live in an external library function reached by DELEGATECALL (linked library).
library UpgradeLib {
    function upgrade(address impl) external {
        assembly {
            if iszero(eq(caller(), sload(0))) { revert(0, 0) }
            sstore(IMPL_SLOT, impl)
        }
    }
}

contract LibVaultV1 is VaultState {
    function proxiableUUID() external pure returns (bytes32) { return IMPL_SLOT; }
    function upgradeTo(address impl) external { UpgradeLib.upgrade(impl); }
}

contract LibVaultV2 is VaultState {
    function proxiableUUID() external pure returns (bytes32) { return IMPL_SLOT; }
    function upgradeTo(address impl) external { UpgradeLib.upgrade(impl); }
    function version() external pure returns (uint256) { return 2; }
}

// Guard selected through an internal function pointer: a computed jump in legacy codegen.
// Both targets check the owner, so authority is unchanged, but the shape is unsupported.
abstract contract PointerGuard is VaultState {
    function _authStrict() internal view {
        require(msg.sender == owner && tx.origin == msg.sender);
    }

    function _auth() internal view {
        require(msg.sender == owner);
    }

    function _upgrade(address impl) internal {
        function() internal view check = feeBps > 500 ? _authStrict : _auth;
        check();
        assembly { sstore(IMPL_SLOT, impl) }
    }
}

contract PtrVaultV1 is PointerGuard {
    function proxiableUUID() external pure returns (bytes32) { return IMPL_SLOT; }
    function upgradeTo(address impl) external { _upgrade(impl); }
}

contract PtrVaultV2 is PointerGuard {
    function proxiableUUID() external pure returns (bytes32) { return IMPL_SLOT; }
    function upgradeTo(address impl) external { _upgrade(impl); }
    function version() external pure returns (uint256) { return 2; }
}
