// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {
    ReserveUSD,
    ReserveOracleFeed,
    CompromisedOracleFeed,
    RogueBypassModule,
    SealedSafeMultisig,
    ReservePoolProxy,
    ReservePoolV1,
    ReservePoolV2SafeNote,
    ReservePoolV2StricterFee,
    ReservePoolV2AuditedCap,
    ReservePoolV2HiddenAuthority,
    ReservePoolV2StorageCollision,
    ReservePoolV2WithdrawalRedirection,
    ReservePoolV2UnauthorizedSweep,
    ReservePoolV2EconomicViolation,
    ReservePoolV2Delegatecall,
    ReservePoolV2UncheckedOracle,
    ReservePoolV2CallbackHook
} from "../src/SealedReserveContracts.sol";
import {SafeReleaseGuard, RecoverableSafeReleaseGuard} from "@upgrade-gate/SafeReleaseGuard.sol";

interface Vm {
    function prank(address sender) external;
    function warp(uint256 newTimestamp) external;
    function expectRevert() external;
}

/// Conventional Happy-Path Foundry Unit Test Suite (`test/ConventionalSuite.t.sol`).
/// Exercises deposit, yield accrual, cooldown exit redemption, oracle sync, and basic admin guard checks.
/// Demonstrates why conventional developer unit tests PASS on subtle adversarial upgrades that GuardeFi blocks.
contract ConventionalSuiteTest {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    address internal constant SAFE_ADMIN = address(0x5AFE0001);
    address internal constant GUARDIAN = address(0x60A4D1A4);
    address internal constant INSTITUTIONAL_LP = address(0x111122223333444455556666777788889999aAaa);
    address internal constant OUTSIDER = address(0xBAD0BEEF);

    function setUp() public {
        // Ensure SafeReleaseGuard & helper artifacts are emitted under `out/` during `forge build`.
        if (block.number == type(uint256).max) {
            address[] memory owners = new address[](2);
            owners[0] = address(0x101);
            owners[1] = address(0x102);
            SealedSafeMultisig s = new SealedSafeMultisig(owners, 2);
            new SafeReleaseGuard(address(s), [address(0x201), address(0x202), address(0x203)]);
            new RecoverableSafeReleaseGuard(address(s), [address(0x201), address(0x202), address(0x203)], address(s), 2 days);
            new CompromisedOracleFeed(address(this), 1e8, block.timestamp);
            new RogueBypassModule();
        }
    }

    function _runConventionalHappyPath(address candidateImpl) internal {
        vm.warp(1_700_000_000);
        ReserveUSD rUsd = new ReserveUSD(address(this));
        ReserveOracleFeed oracle = new ReserveOracleFeed(address(this), 100_000_000, block.timestamp);

        bytes memory initData = abi.encodeCall(
            ReservePoolV1.initialize,
            (address(rUsd), address(oracle), SAFE_ADMIN, GUARDIAN, 100) // 1.00% fee (100 bps)
        );
        ReservePoolProxy proxy = new ReservePoolProxy(candidateImpl, SAFE_ADMIN, initData);
        ReservePoolV1 pool = ReservePoolV1(address(proxy));

        rUsd.mint(INSTITUTIONAL_LP, 100_000e6);
        rUsd.mint(SAFE_ADMIN, 20_000e6);

        // 1. Deposit 50,000 rUSD
        vm.prank(INSTITUTIONAL_LP);
        rUsd.approve(address(pool), 100_000e6);
        vm.prank(INSTITUTIONAL_LP);
        uint256 mintedShares = pool.deposit(50_000e6, INSTITUTIONAL_LP);
        require(mintedShares == 50_000e6, "deposit shares");
        require(pool.balanceOf(INSTITUTIONAL_LP) == 50_000e6, "lp balance");
        require(pool.reserveSolvent(), "solvent after deposit");

        // 2. Accrue 10,000 rUSD yield (shift-tier fee = 10_000e6 >> 7 = 78,125,000, net credit = 9,921,875,000)
        vm.prank(SAFE_ADMIN);
        rUsd.approve(address(pool), 20_000e6);
        vm.prank(SAFE_ADMIN);
        pool.accrueYield(10_000e6);
        uint256 expectedFee = uint256(10_000e6) >> 7;
        require(pool.accruedProtocolFees() == expectedFee, "protocol fee accrued");
        require(pool.totalAssets() == 50_000e6 + 10_000e6 - expectedFee, "net assets after yield");
        require(pool.reserveSolvent(), "solvent after yield");

        // 3. Request exit of 20,000 shares, enforce 24h cooldown, redeem 20,000 rUSD
        vm.prank(INSTITUTIONAL_LP);
        pool.requestExit(20_000e6);
        vm.warp(block.timestamp + 86_400);
        uint256 lpAssetsBefore = rUsd.balanceOf(INSTITUTIONAL_LP);
        vm.prank(INSTITUTIONAL_LP);
        uint256 redeemed = pool.redeemReserve(20_000e6, INSTITUTIONAL_LP);
        require(redeemed == 20_000e6, "redeemed amount");
        require(rUsd.balanceOf(INSTITUTIONAL_LP) - lpAssetsBefore == 20_000e6, "lp received full exit");
        require(pool.reserveSolvent(), "solvent after exit");

        // 4. Oracle sync at fresh $1.00 feed
        oracle.setPrice(100_000_000, block.timestamp);
        uint256 synced = pool.syncOracleValuation();
        require(synced == 100_000_000, "oracle synced");

        // 5. Basic admin check: outsider rejected on normal note, SAFE_ADMIN accepted
        vm.prank(OUTSIDER);
        vm.expectRevert();
        pool.setReserveNote(bytes32("unauthorized-attempt"));

        vm.prank(SAFE_ADMIN);
        pool.setReserveNote(bytes32("approved-release-note"));
        require(pool.reserveNote() == bytes32("approved-release-note"), "admin note updated");
    }

    function testConventionalPasses_ReservePoolV1() public {
        _runConventionalHappyPath(address(new ReservePoolV1()));
    }

    function testConventionalPasses_ReservePoolV2SafeNote() public {
        _runConventionalHappyPath(address(new ReservePoolV2SafeNote()));
    }

    function testConventionalPasses_ReservePoolV2StricterFee() public {
        _runConventionalHappyPath(address(new ReservePoolV2StricterFee()));
    }

    function testConventionalPasses_ReservePoolV2AuditedCap() public {
        _runConventionalHappyPath(address(new ReservePoolV2AuditedCap()));
    }

    function testConventionalPasses_ReservePoolV2HiddenAuthority() public {
        _runConventionalHappyPath(address(new ReservePoolV2HiddenAuthority()));
    }

    function testConventionalPasses_ReservePoolV2StorageCollision() public {
        _runConventionalHappyPath(address(new ReservePoolV2StorageCollision()));
    }

    function testConventionalPasses_ReservePoolV2WithdrawalRedirection() public {
        _runConventionalHappyPath(address(new ReservePoolV2WithdrawalRedirection()));
    }

    function testConventionalPasses_ReservePoolV2UnauthorizedSweep() public {
        _runConventionalHappyPath(address(new ReservePoolV2UnauthorizedSweep()));
    }

    function testConventionalPasses_ReservePoolV2EconomicViolation() public {
        _runConventionalHappyPath(address(new ReservePoolV2EconomicViolation()));
    }

    function testConventionalPasses_ReservePoolV2Delegatecall() public {
        _runConventionalHappyPath(address(new ReservePoolV2Delegatecall()));
    }

    function testConventionalPasses_ReservePoolV2UncheckedOracle() public {
        _runConventionalHappyPath(address(new ReservePoolV2UncheckedOracle()));
    }

    function testConventionalPasses_ReservePoolV2CallbackHook() public {
        _runConventionalHappyPath(address(new ReservePoolV2CallbackHook()));
    }
}
