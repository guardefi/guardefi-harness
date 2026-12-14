// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SafeReleaseGuard, RecoverableSafeReleaseGuard, ISafeGuard} from "../src/SafeReleaseGuard.sol";
import {
    GuardTestVm, MockSafe, MockUpgradeableProxy, DummyImplV1, DummyImplV2, OzStyleProxyAdmin
} from "./SafeReleaseGuard.t.sol";

/// Extended isolated MockSafe supporting Safe module execution (`execTransactionFromModule`),
/// Safe 1.4.1 owner/threshold storage slots (slot 3 = ownerCount, slot 4 = threshold),
/// and Safe governance mutations to verify full Safe authority coverage.
contract ModuleCapableMockSafe is MockSafe {
    // MockSafe occupies slot 0 (`nonce`) and slot 1 (`modules`).
    // Slot 2 = `owners`, slot 3 = `ownerCount`, slot 4 = `threshold` (matching Safe 1.3/1.4 layout).
    mapping(address => address) public owners;
    uint256 public ownerCount;
    uint256 public threshold;
    address public moduleGuard;

    constructor() {
        ownerCount = 3;
        threshold = 2;
    }

    function installModuleBeforeGuard(address mod) external {
        modules[mod] = true;
    }

    function addOwnerWithThreshold(address owner, uint256 _threshold) external {
        owners[owner] = owner;
        ownerCount += 1;
        threshold = _threshold;
    }

    function removeOwner(address, address owner, uint256 _threshold) external {
        delete owners[owner];
        if (ownerCount > 0) ownerCount -= 1;
        threshold = _threshold;
    }

    function swapOwner(address, address oldOwner, address newOwner) external {
        delete owners[oldOwner];
        owners[newOwner] = newOwner;
    }

    function changeThreshold(uint256 _threshold) external {
        threshold = _threshold;
    }

    function disableModule(address, address module) external {
        modules[module] = false;
    }

    function setModuleGuard(address _moduleGuard) external {
        moduleGuard = _moduleGuard;
    }

    /// Non-standard mutation of slot 4 (`threshold`) to verify post-execution Safe authority snapshot.
    function sneakyMutateThreshold(uint256 _threshold) external {
        threshold = _threshold;
    }

    /// Non-standard mutation of slot 3 (`ownerCount`) to verify post-execution Safe authority snapshot.
    function sneakyMutateOwnerCount(uint256 _count) external {
        ownerCount = _count;
    }

    function execTransactionFromModule(address to, uint256 value, bytes calldata data) external returns (bool ok) {
        require(modules[msg.sender], "not module");
        // Matches Gnosis Safe 1.4.1 ModuleManager: module transactions do NOT invoke IGuard.checkTransaction!
        (ok,) = to.call{value: value}(data);
        require(ok, "module call failed");
    }
}

contract Phase3OwnedProtocol {
    address public owner;
    address public pendingOwner;
    address public implementation;
    mapping(bytes32 => mapping(address => bool)) public roles;

    constructor(address owner_, address impl_) {
        owner = owner_;
        pendingOwner = owner_;
        implementation = impl_;
        roles[keccak256("MINTER")][owner_] = true;
    }

    function transferOwnership(address next) external {
        require(msg.sender == owner, "not owner");
        owner = next;
    }

    function renounceOwnership() external {
        require(msg.sender == owner, "not owner");
        owner = address(0);
    }

    function acceptOwnership() external {
        require(msg.sender == pendingOwner, "not pending owner");
        owner = msg.sender;
        pendingOwner = address(0);
    }

    function grantRole(bytes32 role, address account) external {
        require(msg.sender == owner, "not owner");
        roles[role][account] = true;
    }

    function revokeRole(bytes32 role, address account) external {
        require(msg.sender == owner, "not owner");
        roles[role][account] = false;
    }

    function renounceRole(bytes32 role, address account) external {
        require(msg.sender == account, "not self");
        roles[role][account] = false;
    }
}

contract Phase3ProxyAdmin is OzStyleProxyAdmin {
    mapping(address => address) public proxyAdmins;

    constructor(address owner_) OzStyleProxyAdmin(owner_) {}

    function changeProxyAdmin(address proxy, address newAdmin) external {
        require(msg.sender == owner, "not owner");
        proxyAdmins[proxy] = newAdmin;
    }
}

contract RecoveryGuardianContract {}

interface Phase3Vm is GuardTestVm {
    function expectRevert() external;
}

/// Project Immunity Phase 3 — Isolated Safe Deployment Soundness Suite.
/// Tests: (1) owner transactions, (2) module transactions & bypass boundary,
/// (3) guard replacement, (4) timelocked guard recovery, (5) authority changes.
contract SafeImmunityPhase3Test {
    Phase3Vm internal constant vm = Phase3Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    bytes32 internal constant SPEC = keccak256("ImmunityPhase3.Spec.v1");
    bytes32 internal constant POLICY = keccak256("ImmunityPhase3.Policy.v1");
    bytes32 internal constant COMMIT = keccak256("ImmunityPhase3.ReceiptCommitment.v1");

    ModuleCapableMockSafe internal safe;
    RecoverableSafeReleaseGuard internal guard;
    MockUpgradeableProxy internal proxy;
    DummyImplV1 internal v1;
    DummyImplV2 internal v2;
    Phase3OwnedProtocol internal ownedTarget;
    Phase3ProxyAdmin internal proxyAdmin;

    uint256[3] internal keys;
    address[3] internal signers;
    address internal guardian;
    address internal preExistingModule = address(0xBEEF);

    function setUp() public {
        vm.warp(1_700_000_000);
        guardian = address(new RecoveryGuardianContract());
        keys = [uint256(0xB1), uint256(0xB2), uint256(0xB3)];
        for (uint256 i; i < 3; ++i) signers[i] = vm.addr(keys[i]);
        for (uint256 i; i < 3; ++i) {
            for (uint256 j = i + 1; j < 3; ++j) {
                if (signers[j] < signers[i]) {
                    (signers[i], signers[j]) = (signers[j], signers[i]);
                    (keys[i], keys[j]) = (keys[j], keys[i]);
                }
            }
        }
        safe = new ModuleCapableMockSafe();
        guard = new RecoverableSafeReleaseGuard(address(safe), signers, guardian, 2 days);
        safe.setGuard(address(guard));

        v1 = new DummyImplV1();
        v2 = new DummyImplV2();
        proxy = new MockUpgradeableProxy(address(v1));
        ownedTarget = new Phase3OwnedProtocol(address(safe), address(v1));
        proxyAdmin = new Phase3ProxyAdmin(address(safe));

        safe.registerTarget(guard, address(proxy), address(proxy), SPEC, POLICY);
        safe.registerTarget(guard, address(ownedTarget), address(ownedTarget), SPEC, POLICY);
        safe.registerTarget(guard, address(proxyAdmin), address(proxy), SPEC, POLICY);
    }

    function _sign(uint256 pk, bytes32 digest) internal returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signQuorum(bytes32 digest) internal returns (bytes[] memory sigs) {
        sigs = new bytes[](2);
        sigs[0] = _sign(keys[0], digest);
        sigs[1] = _sign(keys[1], digest);
    }

    /// 1. Owner transactions: unauthorized upgrade reverts; quorum-approved upgrade succeeds.
    function test_1_ownerTransactions_authorizedSucceeds_unauthorizedReverts() public {
        bytes memory data = abi.encodeWithSignature("upgradeToAndCall(address,bytes)", address(v2), "");
        // Without release approval -> reverts!
        vm.expectRevert();
        safe.execTransaction(address(proxy), 0, data, ISafeGuard.Operation.Call);

        // With valid EIP-712 quorum approval -> succeeds and updates proxy implementation!
        SafeReleaseGuard.ReleaseApproval memory a = SafeReleaseGuard.ReleaseApproval({
            callTarget: address(proxy),
            proxy: address(proxy),
            baseline: address(v1),
            baselineCodehash: address(v1).codehash,
            candidate: address(v2),
            candidateCodehash: address(v2).codehash,
            value: 0,
            calldataHash: keccak256(data),
            receiptCommitment: COMMIT,
            policyHash: POLICY,
            safeNonce: safe.nonce(),
            guardNonce: guard.nonces(address(proxy)),
            expiresAt: block.timestamp + 1 hours
        });
        bytes[] memory sigs = _signQuorum(guard.approvalDigest(a, SPEC));
        guard.stageReleaseApproval(a, sigs);

        safe.execTransaction(address(proxy), 0, data, ISafeGuard.Operation.Call);
        require(proxy.implementation() == address(v2), "authorized upgrade did not apply");
    }

    /// 2. Module transactions: `enableModule` is blocked by guard, while a pre-existing module
    /// bypasses `IGuard.checkTransaction` (explicitly confirming why preflight zero-module check is required).
    function test_2_moduleTransactions_enableBlocked_preExistingModuleBypassDemonstrated() public {
        // Guard blocks adding a new Safe module via owner execTransaction
        bytes memory enableCall = abi.encodeWithSignature("enableModule(address)", address(0xCAFE));
        vm.expectRevert();
        safe.execTransaction(address(safe), 0, enableCall, ISafeGuard.Operation.Call);

        // Pre-existing module installed prior to guard bypasses checkTransaction (known Safe 1.4.1 architectural boundary)
        safe.installModuleBeforeGuard(preExistingModule);
        bytes memory upgradeCall = abi.encodeWithSignature("upgradeToAndCall(address,bytes)", address(v2), "");
        vm.prank(preExistingModule);
        safe.execTransactionFromModule(address(proxy), 0, upgradeCall);
        require(proxy.implementation() == address(v2), "pre-existing module bypass not reproduced");
    }

    /// 3. Guard replacement: `setGuard(0)` and `setGuard(attacker)` blocked without governed approval.
    function test_3_guardReplacement_blockedWithoutGovernanceApproval() public {
        bytes memory removeGuard = abi.encodeWithSignature("setGuard(address)", address(0));
        vm.expectRevert();
        safe.execTransaction(address(safe), 0, removeGuard, ISafeGuard.Operation.Call);

        bytes memory swapGuard = abi.encodeWithSignature("setGuard(address)", address(0xBAD));
        vm.expectRevert();
        safe.execTransaction(address(safe), 0, swapGuard, ISafeGuard.Operation.Call);
    }

    /// 4. Timelocked guard recovery: guardian schedules recovery, premature execution fails,
    /// cancellation works, and post-delay recovery allows Safe to detach guard.
    function test_4_guardRecovery_timelockEnforced_andCancelable() public {
        bytes memory removeGuard = abi.encodeWithSignature("setGuard(address)", address(0));

        // Schedule recovery via guardian
        vm.prank(guardian);
        guard.scheduleRecovery();

        // Premature execution before 2-day timelock reverts
        vm.warp(block.timestamp + 1 days);
        vm.expectRevert();
        safe.execTransaction(address(safe), 0, removeGuard, ISafeGuard.Operation.Call);

        // Guardian cancels recovery -> even after 2 days it stays blocked
        vm.prank(guardian);
        guard.cancelRecovery();
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert();
        safe.execTransaction(address(safe), 0, removeGuard, ISafeGuard.Operation.Call);

        // Re-schedule and wait full delay -> recovery succeeds
        vm.prank(guardian);
        guard.scheduleRecovery();
        vm.warp(block.timestamp + 2 days + 1);
        safe.execTransaction(address(safe), 0, removeGuard, ISafeGuard.Operation.Call);
        require(safe.getGuard() == address(0), "timelocked guard recovery did not detach guard");
    }

    /// 5. Authority changes: `transferOwnership`, `grantRole`, and `changeProxyAdmin` blocked without governance approval,
    /// and allowed only with exact target-bound quorum `GovernanceApproval`.
    function test_5_authorityChanges_gatedByGovernanceApproval() public {
        bytes memory xferCall = abi.encodeWithSignature("transferOwnership(address)", address(0x7777));
        bytes memory roleCall = abi.encodeWithSignature("grantRole(bytes32,address)", keccak256("MINTER"), address(0x7777));
        bytes memory adminCall = abi.encodeWithSignature("changeProxyAdmin(address,address)", address(proxy), address(0x7777));

        // All three authority changes revert without governance approval
        vm.expectRevert();
        safe.execTransaction(address(ownedTarget), 0, xferCall, ISafeGuard.Operation.Call);
        vm.expectRevert();
        safe.execTransaction(address(ownedTarget), 0, roleCall, ISafeGuard.Operation.Call);
        vm.expectRevert();
        safe.execTransaction(address(proxyAdmin), 0, adminCall, ISafeGuard.Operation.Call);

        // Approve exact transferOwnership via quorum GovernanceApproval -> succeeds
        SafeReleaseGuard.GovernanceApproval memory g = SafeReleaseGuard.GovernanceApproval({
            target: address(ownedTarget),
            calldataHash: keccak256(xferCall),
            safeNonce: safe.nonce(),
            govNonce: guard.govNonce(),
            expiresAt: block.timestamp + 1 hours
        });
        guard.stageGovernanceChange(g, _signQuorum(guard.governanceDigest(g)));
        safe.execTransaction(address(ownedTarget), 0, xferCall, ISafeGuard.Operation.Call);
        require(ownedTarget.owner() == address(0x7777), "governed ownership transfer failed");
    }

    function _stageGovFor(address target, bytes memory data) internal {
        SafeReleaseGuard.GovernanceApproval memory g = SafeReleaseGuard.GovernanceApproval({
            target: target,
            calldataHash: keccak256(data),
            safeNonce: safe.nonce(),
            govNonce: guard.govNonce(),
            expiresAt: block.timestamp + 1 hours
        });
        guard.stageGovernanceChange(g, _signQuorum(guard.governanceDigest(g)));
    }

    /// 6. Safe owner/threshold/module-guard self-calls MUST be gated by GovernanceApproval,
    /// multi-argument self-calls MUST succeed once approved (not blocked by 36-byte length checks),
    /// and indirect mutations of Safe slot 3 (`ownerCount`) or slot 4 (`threshold`) MUST revert in `checkAfterExecution`.
    function test_6_safeOwnerThresholdAndModuleGuardMutations_gatedAndSnapshotted() public {
        address sentinel = address(0x1);
        address ownerA = address(0xAAA1);
        address ownerB = address(0xAAA2);
        address modGuard = address(0x5555);
        safe.installModuleBeforeGuard(preExistingModule);

        bytes memory addOwnerCall = abi.encodeWithSignature("addOwnerWithThreshold(address,uint256)", ownerA, uint256(2));
        bytes memory removeOwnerCall = abi.encodeWithSignature("removeOwner(address,address,uint256)", sentinel, ownerA, uint256(2));
        bytes memory swapOwnerCall = abi.encodeWithSignature("swapOwner(address,address,address)", sentinel, ownerA, ownerB);
        bytes memory changeThreshCall = abi.encodeWithSignature("changeThreshold(uint256)", uint256(3));
        bytes memory disableModCall = abi.encodeWithSignature("disableModule(address,address)", sentinel, preExistingModule);
        bytes memory setModGuardCall = abi.encodeWithSignature("setModuleGuard(address)", modGuard);

        // Every Safe authority/membership/threshold/module-guard mutation reverts without GovernanceApproval
        vm.expectRevert();
        safe.execTransaction(address(safe), 0, addOwnerCall, ISafeGuard.Operation.Call);
        vm.expectRevert();
        safe.execTransaction(address(safe), 0, removeOwnerCall, ISafeGuard.Operation.Call);
        vm.expectRevert();
        safe.execTransaction(address(safe), 0, swapOwnerCall, ISafeGuard.Operation.Call);
        vm.expectRevert();
        safe.execTransaction(address(safe), 0, changeThreshCall, ISafeGuard.Operation.Call);
        vm.expectRevert();
        safe.execTransaction(address(safe), 0, disableModCall, ISafeGuard.Operation.Call);
        vm.expectRevert();
        safe.execTransaction(address(safe), 0, setModGuardCall, ISafeGuard.Operation.Call);

        // Indirect mutations of Safe storage slots 3 (ownerCount) and 4 (threshold) via non-standard selectors revert!
        (bool okThresh, bytes memory retThresh) = address(safe).call(
            abi.encodeCall(MockSafe.execTransaction, (address(safe), 0, abi.encodeWithSignature("sneakyMutateThreshold(uint256)", uint256(1)), ISafeGuard.Operation.Call))
        );
        require(!okThresh && retThresh.length >= 4 && bytes4(retThresh) == SafeReleaseGuard.UnauthorizedAuthorityMutation.selector, "indirect threshold mutation not caught");
        (bool okCount, bytes memory retCount) = address(safe).call(
            abi.encodeCall(MockSafe.execTransaction, (address(safe), 0, abi.encodeWithSignature("sneakyMutateOwnerCount(uint256)", uint256(9)), ISafeGuard.Operation.Call))
        );
        require(!okCount && retCount.length >= 4 && bytes4(retCount) == SafeReleaseGuard.UnauthorizedAuthorityMutation.selector, "indirect ownerCount mutation not caught");
        require(safe.ownerCount() == 3 && safe.threshold() == 2, "safe slots mutated on revert");

        // All 6 mutations succeed when backed by exact quorum GovernanceApproval
        _stageGovFor(address(safe), addOwnerCall);
        safe.execTransaction(address(safe), 0, addOwnerCall, ISafeGuard.Operation.Call);
        require(safe.ownerCount() == 4 && safe.owners(ownerA) == ownerA, "approved addOwnerWithThreshold failed");

        _stageGovFor(address(safe), swapOwnerCall);
        safe.execTransaction(address(safe), 0, swapOwnerCall, ISafeGuard.Operation.Call);
        require(safe.owners(ownerA) == address(0) && safe.owners(ownerB) == ownerB, "approved swapOwner failed");

        _stageGovFor(address(safe), changeThreshCall);
        safe.execTransaction(address(safe), 0, changeThreshCall, ISafeGuard.Operation.Call);
        require(safe.threshold() == 3, "approved changeThreshold failed");

        _stageGovFor(address(safe), removeOwnerCall);
        safe.execTransaction(address(safe), 0, removeOwnerCall, ISafeGuard.Operation.Call);
        require(safe.ownerCount() == 3 && safe.threshold() == 2, "approved removeOwner failed");

        _stageGovFor(address(safe), disableModCall);
        safe.execTransaction(address(safe), 0, disableModCall, ISafeGuard.Operation.Call);
        require(!safe.modules(preExistingModule), "approved disableModule failed");

        _stageGovFor(address(safe), setModGuardCall);
        safe.execTransaction(address(safe), 0, setModGuardCall, ISafeGuard.Operation.Call);
        require(safe.moduleGuard() == modGuard, "approved setModuleGuard failed");
    }

    /// 7. Protected-target `renounceOwnership`, `acceptOwnership`, `revokeRole`, and `renounceRole`
    /// MUST be gated by target-bound GovernanceApproval.
    function test_7_protectedTargetExtendedAuthoritySelectors_gated() public {
        bytes32 minterRole = keccak256("MINTER");
        bytes memory renounceOwnCall = abi.encodeWithSignature("renounceOwnership()");
        bytes memory acceptOwnCall = abi.encodeWithSignature("acceptOwnership()");
        bytes memory revokeRoleCall = abi.encodeWithSignature("revokeRole(bytes32,address)", minterRole, address(safe));
        bytes memory renounceRoleCall = abi.encodeWithSignature("renounceRole(bytes32,address)", minterRole, address(safe));

        // All four revert without governance approval
        vm.expectRevert();
        safe.execTransaction(address(ownedTarget), 0, renounceOwnCall, ISafeGuard.Operation.Call);
        vm.expectRevert();
        safe.execTransaction(address(ownedTarget), 0, acceptOwnCall, ISafeGuard.Operation.Call);
        vm.expectRevert();
        safe.execTransaction(address(ownedTarget), 0, revokeRoleCall, ISafeGuard.Operation.Call);
        vm.expectRevert();
        safe.execTransaction(address(ownedTarget), 0, renounceRoleCall, ISafeGuard.Operation.Call);

        require(ownedTarget.owner() == address(safe) && ownedTarget.roles(minterRole, address(safe)), "authority changed without approval");

        // Approved revokeRole succeeds
        _stageGovFor(address(ownedTarget), revokeRoleCall);
        safe.execTransaction(address(ownedTarget), 0, revokeRoleCall, ISafeGuard.Operation.Call);
        require(!ownedTarget.roles(minterRole, address(safe)), "approved revokeRole failed");

        // Approved renounceOwnership succeeds
        _stageGovFor(address(ownedTarget), renounceOwnCall);
        safe.execTransaction(address(ownedTarget), 0, renounceOwnCall, ISafeGuard.Operation.Call);
        require(ownedTarget.owner() == address(0), "approved renounceOwnership failed");
    }

    /// 8. Quorum-gated `revokeReceiptWithQuorum`: unauthorized/insufficient/rogue signatures revert;
    /// valid 2-of-3 EIP-712 attester signatures revoke receipt and block staged upgrade execution.
    function test_8_revokeReceiptWithQuorum_enforcesAttesterQuorum() public {
        bytes32 targetReceipt = keccak256("ImmunityPhase3.QuorumRevokeReceipt.v1");
        bytes memory upgradeData = abi.encodeWithSignature("upgradeToAndCall(address,bytes)", address(v2), "");
        SafeReleaseGuard.ReleaseApproval memory app = SafeReleaseGuard.ReleaseApproval({
            callTarget: address(proxy),
            proxy: address(proxy),
            baseline: address(v1),
            baselineCodehash: address(v1).codehash,
            candidate: address(v2),
            candidateCodehash: address(v2).codehash,
            value: 0,
            calldataHash: keccak256(upgradeData),
            receiptCommitment: targetReceipt,
            policyHash: POLICY,
            safeNonce: safe.nonce(),
            guardNonce: guard.nonces(address(proxy)),
            expiresAt: block.timestamp + 1 hours
        });
        guard.stageReleaseApproval(app, _signQuorum(guard.approvalDigest(app, SPEC)));

        bytes32 revokeDigest = guard.revokeReceiptDigest(targetReceipt);

        // 1. Single attester signature reverts (below 2-of-3 quorum)
        bytes[] memory singleSig = new bytes[](1);
        singleSig[0] = _sign(keys[0], revokeDigest);
        vm.expectRevert();
        guard.revokeReceiptWithQuorum(targetReceipt, singleSig);

        // 2. Rogue/non-attester signatures revert
        uint256 rogue1 = 0xDEAD1;
        uint256 rogue2 = 0xDEAD2;
        if (vm.addr(rogue2) < vm.addr(rogue1)) (rogue1, rogue2) = (rogue2, rogue1);
        bytes[] memory rogueSigs = new bytes[](2);
        rogueSigs[0] = _sign(rogue1, revokeDigest);
        rogueSigs[1] = _sign(rogue2, revokeDigest);
        vm.expectRevert();
        guard.revokeReceiptWithQuorum(targetReceipt, rogueSigs);

        // 3. Duplicate attester signature reverts
        bytes[] memory dupSigs = new bytes[](2);
        dupSigs[0] = _sign(keys[0], revokeDigest);
        dupSigs[1] = _sign(keys[0], revokeDigest);
        vm.expectRevert();
        guard.revokeReceiptWithQuorum(targetReceipt, dupSigs);

        // 4. Zero receipt commitment reverts
        bytes[] memory zeroSigs = _signQuorum(guard.revokeReceiptDigest(bytes32(0)));
        vm.expectRevert();
        guard.revokeReceiptWithQuorum(bytes32(0), zeroSigs);

        require(!guard.revokedReceipts(targetReceipt), "receipt revoked by unauthorized call");

        // 5. Valid 2-of-3 EIP-712 attester signatures succeed from any relayer and block staged upgrade
        bytes[] memory validSigs = _signQuorum(revokeDigest);
        vm.prank(address(0x9999));
        guard.revokeReceiptWithQuorum(targetReceipt, validSigs);
        require(guard.revokedReceipts(targetReceipt), "quorum revocation did not mark receipt revoked");

        (bool execOk, bytes memory execRet) = address(safe).call(
            abi.encodeCall(MockSafe.execTransaction, (address(proxy), 0, upgradeData, ISafeGuard.Operation.Call))
        );
        require(!execOk && execRet.length >= 4 && bytes4(execRet) == SafeReleaseGuard.RevokedReleaseApproval.selector, "revoked upgrade still executed");
        require(proxy.implementation() == address(v1), "proxy upgraded after quorum revocation");
    }
}
