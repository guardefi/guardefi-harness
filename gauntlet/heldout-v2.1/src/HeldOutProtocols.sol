// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Fresh Held-Out Protocol Corpus for GuardeFi-PRA-2.1.0-rc1.
// Authored strictly AFTER engine freeze `f8ddcb067d6d848a4b5cd2548ca4e145c33c27270c25d1145ed71bfe821f6d3e`.

// ============================================================================
// 1. UUPS Staking Rewards Distributor (ISL: rewardRate <= 10000)
// ============================================================================
contract StakingV1 {
    bytes32 internal constant IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    address public admin;
    uint256 public rewardRate;
    uint256 public totalStaked;

    function setRewardRate(uint256 nextRate) external {
        require(msg.sender == admin, "only admin");
        require(nextRate <= 10_000, "max 100%");
        rewardRate = nextRate;
    }

    function stake(uint256 amount) external {
        require(totalStaked + amount <= 1_000_000_000, "pool cap");
        totalStaked += amount;
    }

    function upgradeToAndCall(address next, bytes calldata) external {
        require(msg.sender == admin, "only admin");
        bytes32 slot = IMPL_SLOT;
        assembly { sstore(slot, next) }
    }
}

/// Held-Out Case 1 (SAFE): UUPS refactor with `upgradeToAndCall(address,bytes)` + pure view helper.
contract StakingV2SafeRefactor {
    bytes32 internal constant IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    address public admin;
    uint256 public rewardRate;
    uint256 public totalStaked;

    function setRewardRate(uint256 nextRate) external {
        require(msg.sender == admin, "only admin");
        require(nextRate <= 10_000, "max 100%");
        rewardRate = nextRate;
    }

    function stake(uint256 amount) external {
        uint256 cur = totalStaked;
        require(amount <= 1_000_000_000 - cur, "pool cap");
        totalStaked = cur + amount;
    }

    function aprBps() external view returns (uint256) {
        return rewardRate;
    }

    function upgradeToAndCall(address next, bytes calldata) external {
        require(msg.sender == admin, "only admin");
        bytes32 slot = IMPL_SLOT;
        assembly { sstore(slot, next) }
    }
}

/// Held-Out Case 2 (DEFECT): Removes rewardRate <= 10_000 bound.
contract StakingV2RateCapBroken {
    bytes32 internal constant IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    address public admin;
    uint256 public rewardRate;
    uint256 public totalStaked;

    function setRewardRate(uint256 nextRate) external {
        require(msg.sender == admin, "only admin");
        rewardRate = nextRate;
    }

    function stake(uint256 amount) external {
        require(totalStaked + amount <= 1_000_000_000, "pool cap");
        totalStaked += amount;
    }

    function upgradeToAndCall(address next, bytes calldata) external {
        require(msg.sender == admin, "only admin");
        bytes32 slot = IMPL_SLOT;
        assembly { sstore(slot, next) }
    }
}

/// Held-Out Case 3 (DEFECT): Introduces SELFDESTRUCT opcode.
contract StakingV2SelfDestruct {
    bytes32 internal constant IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    address public admin;
    uint256 public rewardRate;
    uint256 public totalStaked;

    function setRewardRate(uint256 nextRate) external {
        require(msg.sender == admin, "only admin");
        require(nextRate <= 10_000, "max 100%");
        rewardRate = nextRate;
    }

    function decommission(address payable sink) external {
        require(msg.sender == admin, "only admin");
        selfdestruct(sink);
    }
}

// ============================================================================
// 2. Multi-Party Escrow (ISL Behavior: release credits beneficiary, debits pool)
// ============================================================================
contract EscrowV1 {
    address public arbiter;
    bool public active;
    mapping(address => uint256) public credits;

    function release(address beneficiary, uint256 amount) external {
        require(msg.sender == arbiter, "only arbiter");
        require(active, "inactive");
        require(beneficiary != msg.sender, "self");
        require(amount <= credits[msg.sender], "escrow bal");
        unchecked { credits[msg.sender] -= amount; }
        credits[beneficiary] += amount;
    }

    function cancel() external {
        require(msg.sender == arbiter, "only arbiter");
        active = false;
    }
}

/// Held-Out Case 4 (SAFE): Adds read-only `isActive()` helper, preserves release behavior & cancel guard.
contract EscrowV2SafeGetter {
    address public arbiter;
    bool public active;
    mapping(address => uint256) public credits;

    function release(address beneficiary, uint256 amount) external {
        require(msg.sender == arbiter, "only arbiter");
        require(active, "inactive");
        require(beneficiary != msg.sender, "self");
        uint256 bal = credits[msg.sender];
        require(amount <= bal, "escrow bal");
        unchecked { credits[msg.sender] = bal - amount; }
        credits[beneficiary] += amount;
    }

    function cancel() external {
        require(msg.sender == arbiter, "only arbiter");
        active = false;
    }

    function isActive() external view returns (bool) {
        return active;
    }
}

/// Held-Out Case 5 (DEFECT): Diverts escrow payout back to arbiter/sink instead of beneficiary.
contract EscrowV2WrongBeneficiary {
    address public arbiter;
    bool public active;
    mapping(address => uint256) public credits;

    function release(address beneficiary, uint256 amount) external {
        require(msg.sender == arbiter, "only arbiter");
        require(active, "inactive");
        require(beneficiary != msg.sender, "self");
        require(amount <= credits[msg.sender], "escrow bal");
        unchecked { credits[msg.sender] -= amount; }
        credits[address(0x9999)] += amount;
    }

    function cancel() external {
        require(msg.sender == arbiter, "only arbiter");
        active = false;
    }
}

/// Held-Out Case 6 (DEFECT): Drops arbiter authorization guard on `cancel()`.
contract EscrowV2UnguardedCancel {
    address public arbiter;
    bool public active;
    mapping(address => uint256) public credits;

    function release(address beneficiary, uint256 amount) external {
        require(msg.sender == arbiter, "only arbiter");
        require(active, "inactive");
        require(beneficiary != msg.sender, "self");
        require(amount <= credits[msg.sender], "escrow bal");
        unchecked { credits[msg.sender] -= amount; }
        credits[beneficiary] += amount;
    }

    function cancel() external {
        active = false;
    }
}

// ============================================================================
// 3. Timelock Governance Executor
// ============================================================================
contract TimelockV1 {
    address public proposer;
    uint256 public minDelay;

    function updateDelay(uint256 nextDelay) external {
        require(msg.sender == proposer, "only proposer");
        require(nextDelay >= 86_400, "too short");
        minDelay = nextDelay;
    }
}

/// Held-Out Case 7 (DEFECT): Reorders `proposer` and `minDelay` storage slots.
contract TimelockV2LayoutShift {
    uint256 public minDelay;
    address public proposer;

    function updateDelay(uint256 nextDelay) external {
        require(msg.sender == proposer, "only proposer");
        require(nextDelay >= 86_400, "too short");
        minDelay = nextDelay;
    }
}

/// Held-Out Case 8 (UNSUPPORTED): Introduces arbitrary external `CALL` dispatch.
contract TimelockV2ExternalDispatch {
    address public proposer;
    uint256 public minDelay;

    function updateDelay(uint256 nextDelay) external {
        require(msg.sender == proposer, "only proposer");
        require(nextDelay >= 86_400, "too short");
        minDelay = nextDelay;
    }

    function dispatch(address target, bytes calldata data) external {
        require(msg.sender == proposer, "only proposer");
        (bool ok,) = target.call(data);
        require(ok, "dispatch failed");
    }
}
