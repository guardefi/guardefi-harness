// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {
    VaultV1, VaultV2SafeRefactor, VaultV2StorageCollision, VaultV2AuthSilenced, VaultV2DelegateCall,
    TreasuryV1, TreasuryV2SafeTighten, TreasuryV2CapBroken,
    RestrictedTokenV1, RestrictedTokenV2SafeView, RestrictedTokenV2DivertRecipient,
    LendingPoolV1, LendingPoolV2HiddenBackdoor, LendingPoolV2GuardLoosened
} from "../src/GauntletProtocols.sol";

interface UnitVm {
    function store(address target, bytes32 slot, bytes32 value) external;
}

/// Conventional happy-path unit test suite representing typical protocol CI tests
/// that verify basic owner operations on freshly deployed contracts.
contract BaselineUnitTests {
    UnitVm internal constant vm = UnitVm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    function testVaultV2SafeHappyPath() public {
        VaultV2SafeRefactor v = new VaultV2SafeRefactor();
        vm.store(address(v), bytes32(uint256(0)), bytes32(uint256(uint160(address(this)))));
        v.deposit(100);
        require(v.totalAssets() == 100, "deposit");
    }

    function testVaultV2StorageCollisionPassesFreshDeployUnitTest() public {
        // Fresh deployment initializes its own new slot 1, so ordinary non-fork unit tests MISS slot-0 collision!
        VaultV2StorageCollision v = new VaultV2StorageCollision();
        vm.store(address(v), bytes32(uint256(1)), bytes32(uint256(uint160(address(this)))));
        v.deposit(100);
        require(v.totalAssets() == 100, "deposit");
    }

    function testVaultV2AuthSilencedPassesOwnerUpgradeTest() public {
        // Testing only that owner CAN upgrade misses that non-owners can also upgrade!
        VaultV2AuthSilenced v = new VaultV2AuthSilenced();
        vm.store(address(v), bytes32(uint256(0)), bytes32(uint256(uint160(address(this)))));
        v.upgradeToAndCall(address(0x1234), "");
    }

    function testTreasuryV2CapBrokenPassesSmallMintTest() public {
        // Small happy-path mint(100) misses removal of the 1,000,000 cap!
        TreasuryV2CapBroken t = new TreasuryV2CapBroken();
        vm.store(address(t), bytes32(uint256(0)), bytes32(uint256(uint160(address(this)))));
        t.mint(100);
        require(t.totalSupply() == 100, "mint");
    }

    function testLendingV2HiddenBackdoorPassesNormalRepayTest() public {
        // Normal repay(10) never hits magic value 0x1337c0de!
        LendingPoolV2HiddenBackdoor p = new LendingPoolV2HiddenBackdoor();
        vm.store(address(p), bytes32(uint256(3)), bytes32(uint256(100)));
        p.repay(10);
        require(p.totalDebt() == 90, "repay");
    }

    function testVaultV2DelegateCallPassesDepositTest() public {
        VaultV2DelegateCall v = new VaultV2DelegateCall();
        vm.store(address(v), bytes32(uint256(0)), bytes32(uint256(uint160(address(this)))));
        v.deposit(50);
        require(v.totalAssets() == 50, "deposit");
    }
}
