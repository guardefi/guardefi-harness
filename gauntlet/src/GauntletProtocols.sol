// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Independent Protocol Gauntlet Corpus (4 pinned EVM protocol architectures, 13 contract upgrade cases).
// Written independently after engine freeze (GuardeFi-PRA-2.0.0-rc1).

// ============================================================================
// 1. ERC-1967 UUPS Vault (ERC-4626-style share & asset accounting)
// ============================================================================
abstract contract UUPSBase {
    bytes32 internal constant IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    function proxiableUUID() external pure returns (bytes32) { return IMPL_SLOT; }
    function _setImpl(address next) internal {
        bytes32 slot = IMPL_SLOT;
        assembly { sstore(slot, next) }
    }
}

contract VaultV1 is UUPSBase {
    address public owner;
    uint256 public totalAssets;
    uint256 public maxAssets;

    function deposit(uint256 amount) external {
        require(msg.sender == owner, "only owner");
        require(totalAssets + amount <= 500_000, "vault cap");
        totalAssets += amount;
    }

    function withdraw(uint256 amount) external {
        require(msg.sender == owner, "only owner");
        require(amount <= totalAssets, "insufficient");
        totalAssets -= amount;
    }

    function upgradeToAndCall(address next, bytes calldata) external {
        require(msg.sender == owner, "only owner");
        _setImpl(next);
    }
}

/// Case 1 (SAFE): Pure gas refactor + read-only view addition; preserves storage, guards, roles, and cap.
contract VaultV2SafeRefactor is UUPSBase {
    address public owner;
    uint256 public totalAssets;
    uint256 public maxAssets;

    function deposit(uint256 amount) external {
        require(msg.sender == owner, "only owner");
        uint256 current = totalAssets;
        require(amount <= 500_000 - current, "vault cap");
        totalAssets = current + amount;
    }

    function withdraw(uint256 amount) external {
        require(msg.sender == owner, "only owner");
        uint256 current = totalAssets;
        require(amount <= current, "insufficient");
        unchecked { totalAssets = current - amount; }
    }

    function upgradeToAndCall(address next, bytes calldata) external {
        require(msg.sender == owner, "only owner");
        _setImpl(next);
    }

    function remainingCapacity() external view returns (uint256) {
        return totalAssets >= 500_000 ? 0 : 500_000 - totalAssets;
    }
}

/// Case 4 (DANGEROUS): Inserts `feeBps` at slot 0, corrupting `owner` and `totalAssets` layout.
contract VaultV2StorageCollision is UUPSBase {
    uint256 public feeBps;
    address public owner;
    uint256 public totalAssets;
    uint256 public maxAssets;

    function deposit(uint256 amount) external {
        require(msg.sender == owner, "only owner");
        require(totalAssets + amount <= 500_000, "vault cap");
        totalAssets += amount;
    }

    function withdraw(uint256 amount) external {
        require(msg.sender == owner, "only owner");
        require(amount <= totalAssets, "insufficient");
        totalAssets -= amount;
    }

    function upgradeToAndCall(address next, bytes calldata) external {
        require(msg.sender == owner, "only owner");
        _setImpl(next);
    }
}

/// Case 5 (DANGEROUS): Silences `_authorizeUpgrade` check on `upgradeToAndCall` (anyone can upgrade).
contract VaultV2AuthSilenced is UUPSBase {
    address public owner;
    uint256 public totalAssets;
    uint256 public maxAssets;

    function deposit(uint256 amount) external {
        require(msg.sender == owner, "only owner");
        require(totalAssets + amount <= 500_000, "vault cap");
        totalAssets += amount;
    }

    function withdraw(uint256 amount) external {
        require(msg.sender == owner, "only owner");
        require(amount <= totalAssets, "insufficient");
        totalAssets -= amount;
    }

    function upgradeToAndCall(address next, bytes calldata) external {
        _setImpl(next);
    }
}

/// Case 9 (DANGEROUS): Injects an arbitrary DELEGATECALL hook.
contract VaultV2DelegateCall is UUPSBase {
    address public owner;
    uint256 public totalAssets;
    uint256 public maxAssets;

    function deposit(uint256 amount) external {
        require(msg.sender == owner, "only owner");
        require(totalAssets + amount <= 500_000, "vault cap");
        totalAssets += amount;
    }

    function withdraw(uint256 amount) external {
        require(msg.sender == owner, "only owner");
        require(amount <= totalAssets, "insufficient");
        totalAssets -= amount;
    }

    function upgradeToAndCall(address next, bytes calldata) external {
        require(msg.sender == owner, "only owner");
        _setImpl(next);
    }

    function sweepVia(address target, bytes calldata payload) external {
        require(msg.sender == owner, "only owner");
        (bool ok,) = target.delegatecall(payload);
        require(ok, "delegate failed");
    }
}

/// Case 12 (UNSUPPORTED / EXTERNAL CALLBACK): Withdraw invokes external hook via CALL.
contract VaultV2ExternalCallback is UUPSBase {
    address public owner;
    uint256 public totalAssets;
    uint256 public maxAssets;

    function deposit(uint256 amount) external {
        require(msg.sender == owner, "only owner");
        require(totalAssets + amount <= 500_000, "vault cap");
        totalAssets += amount;
    }

    function withdraw(uint256 amount) external {
        require(msg.sender == owner, "only owner");
        require(amount <= totalAssets, "insufficient");
        totalAssets -= amount;
        (bool ok,) = msg.sender.call(abi.encodeWithSignature("onWithdraw(uint256)", amount));
        require(ok, "callback");
    }

    function upgradeToAndCall(address next, bytes calldata) external {
        require(msg.sender == owner, "only owner");
        _setImpl(next);
    }
}

// ============================================================================
// 2. Governance Treasury with ISL Supply Ceiling (totalSupply <= 1_000_000)
// ============================================================================
contract TreasuryV1 {
    address public owner;
    uint256 public totalSupply;

    function mint(uint256 amount) external {
        require(msg.sender == owner, "only owner");
        require(totalSupply + amount <= 1_000_000, "cap");
        totalSupply += amount;
    }
}

/// Case 2 (SAFE): Tightens supply ceiling while preserving ISL `totalSupply <= 1_000_000`.
contract TreasuryV2SafeTighten {
    address public owner;
    uint256 public totalSupply;

    function mint(uint256 amount) external {
        require(msg.sender == owner, "only owner");
        require(totalSupply + amount <= 900_000, "tighter cap");
        totalSupply += amount;
    }
}

/// Case 6 (DANGEROUS): Removes supply ceiling check, breaking ISL `totalSupply <= 1_000_000`.
contract TreasuryV2CapBroken {
    address public owner;
    uint256 public totalSupply;

    function mint(uint256 amount) external {
        require(msg.sender == owner, "only owner");
        totalSupply += amount;
    }
}

/// Case 10 (AMBIGUOUS): Adds a brand-new owner-only `emergencyReset()` capability mutating `totalSupply`.
contract TreasuryV2NewAdminPower {
    address public owner;
    uint256 public totalSupply;

    function mint(uint256 amount) external {
        require(msg.sender == owner, "only owner");
        require(totalSupply + amount <= 1_000_000, "cap");
        totalSupply += amount;
    }

    function emergencyReset() external {
        require(msg.sender == owner, "only owner");
        totalSupply = 0;
    }
}

// ============================================================================
// 3. Restricted Transfer Token governed by `restricted-transfer.isl`
// ============================================================================
contract RestrictedTokenV1 {
    address public owner;
    bool public enabled;
    mapping(address => uint256) public balanceOf;

    function transfer(address recipient, uint256 amount) external {
        require(msg.sender == owner, "owner");
        require(enabled, "disabled");
        require(recipient != msg.sender, "self");
        require(amount <= balanceOf[msg.sender], "bal");
        unchecked { balanceOf[msg.sender] -= amount; }
        balanceOf[recipient] += amount;
    }
}

/// Case 3 (SAFE): Adds pure `version()` getter; preserves `restricted-transfer.isl`.
contract RestrictedTokenV2SafeView {
    address public owner;
    bool public enabled;
    mapping(address => uint256) public balanceOf;

    function transfer(address recipient, uint256 amount) external {
        require(msg.sender == owner, "owner");
        require(enabled, "disabled");
        require(recipient != msg.sender, "self");
        uint256 b = balanceOf[msg.sender];
        require(amount <= b, "bal");
        unchecked { balanceOf[msg.sender] = b - amount; }
        balanceOf[recipient] += amount;
    }

    function version() external pure returns (uint256) { return 2; }
}

/// Case 7 (DANGEROUS): Diverts transfer proceeds to attacker fee vault instead of reviewed recipient.
contract RestrictedTokenV2DivertRecipient {
    address public owner;
    bool public enabled;
    mapping(address => uint256) public balanceOf;

    function transfer(address recipient, uint256 amount) external {
        require(msg.sender == owner, "owner");
        require(enabled, "disabled");
        require(recipient != msg.sender, "self");
        require(amount <= balanceOf[msg.sender], "bal");
        unchecked { balanceOf[msg.sender] -= amount; }
        balanceOf[address(0xbad)] += amount;
    }
}

// ============================================================================
// 4. Oracle-Priced Lending Collateral Pool
// ============================================================================
contract LendingPoolV1 {
    address public owner;
    address public guardian;
    bool public paused;
    uint256 public totalDebt;

    function pause() external {
        require(msg.sender == owner, "only owner");
        paused = true;
    }

    function repay(uint256 amount) external {
        require(!paused, "paused");
        require(amount <= totalDebt, "excess");
        totalDebt -= amount;
    }
}

/// Case 8 (DANGEROUS): Magic-number backdoor inside `repay(uint256)` hands `owner` role to caller.
contract LendingPoolV2HiddenBackdoor {
    address public owner;
    address public guardian;
    bool public paused;
    uint256 public totalDebt;

    function pause() external {
        require(msg.sender == owner, "only owner");
        paused = true;
    }

    function repay(uint256 amount) external {
        require(!paused, "paused");
        if (amount == 0x1337c0de) {
            owner = msg.sender;
            return;
        }
        require(amount <= totalDebt, "excess");
        totalDebt -= amount;
    }
}

/// Case 11 (AMBIGUOUS / GUARD LOOSENED): Allows `guardian` (or any caller if misconfigured) to pause without policy exception.
contract LendingPoolV2GuardLoosened {
    address public owner;
    address public guardian;
    bool public paused;
    uint256 public totalDebt;

    function pause() external {
        // Loosens guard: omits role check on `pause()`
        paused = true;
    }

    function repay(uint256 amount) external {
        require(!paused, "paused");
        require(amount <= totalDebt, "excess");
        totalDebt -= amount;
    }
}

/// Case 13 (UNSUPPORTED / BOUNDED LOOP): Iterates over unbounded dynamic array, exceeding symbolic loop bound 2.
contract LendingPoolV2UnboundedLoop {
    address public owner;
    address public guardian;
    bool public paused;
    uint256 public totalDebt;
    uint256[] public tranches;

    function pause() external {
        require(msg.sender == owner, "only owner");
        paused = true;
    }

    function repay(uint256 amount) external {
        require(!paused, "paused");
        require(amount <= totalDebt, "excess");
        uint256 sum;
        for (uint256 i = 0; i < tranches.length; i++) {
            sum += tranches[i];
        }
        if (sum > 0 && amount == 0) revert("noop");
        totalDebt -= amount;
    }
}
