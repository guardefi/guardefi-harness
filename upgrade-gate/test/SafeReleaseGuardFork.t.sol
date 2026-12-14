// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SafeReleaseGuard} from "../src/SafeReleaseGuard.sol";
import {MockUpgradeableProxy, DummyImplV1, DummyImplV2, DummyImplMalicious, GuardWiper} from "./SafeReleaseGuard.t.sol";

/// Runs the SafeReleaseGuard attack suite against the canonical Safe 1.4.1 deployment on an
/// Ethereum mainnet fork: the real singleton (Safe and SafeL2), the real SafeProxyFactory and the
/// real MultiSendCallOnly. Each Safe transaction is signed by two of three owners and goes through
/// the upstream execTransaction, signature check and guard hooks.
///
///   GUARDEFI_FORK_RPC_URL=https://ethereum-rpc.publicnode.com \
///     forge test --root upgrade-gate --match-contract SafeReleaseGuardFork
///
/// Without GUARDEFI_FORK_RPC_URL every test is skipped. GUARDEFI_FORK_BLOCK pins the fork block.
interface ForkVm {
    function addr(uint256 key) external returns (address);
    function sign(uint256 key, bytes32 digest) external returns (uint8, bytes32, bytes32);
    function prank(address caller) external;
    function warp(uint256 timestamp) external;
    function deal(address account, uint256 newBalance) external;
    function envOr(string calldata name, string calldata defaultValue) external view returns (string memory);
    function envOr(string calldata name, uint256 defaultValue) external view returns (uint256);
    function createSelectFork(string calldata urlOrAlias) external returns (uint256);
    function createSelectFork(string calldata urlOrAlias, uint256 blockNumber) external returns (uint256);
    function rollFork(uint256 blockNumber) external;
    function skip(bool skipTest) external;
}

interface ISafe141 {
    function setup(
        address[] calldata owners,
        uint256 threshold,
        address to,
        bytes calldata data,
        address fallbackHandler,
        address paymentToken,
        uint256 payment,
        address payable paymentReceiver
    ) external;
    function execTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures
    ) external payable returns (bool);
    function execTransactionFromModule(address to, uint256 value, bytes memory data, uint8 operation)
        external
        returns (bool);
    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 nonce
    ) external view returns (bytes32);
    function nonce() external view returns (uint256);
    function getStorageAt(uint256 offset, uint256 length) external view returns (bytes memory);
    function isModuleEnabled(address module) external view returns (bool);
    function VERSION() external view returns (string memory);
}

interface ISafeProxyFactory141 {
    function createProxyWithNonce(address singleton, bytes memory initializer, uint256 saltNonce)
        external
        returns (address proxy);
}

/// A module the Safe owners enabled before the guard was installed.
contract PreexistingModule {
    function upgradeVia(ISafe141 safe, address proxy, address next) external returns (bool) {
        return safe.execTransactionFromModule(
            proxy, 0, abi.encodeWithSignature("upgradeToAndCall(address,bytes)", next, bytes("")), 0
        );
    }
}

/// Upgradeable target whose upgrade authority is an owner address (UUPS / Ownable admin pattern).
contract OwnedUpgradeTarget {
    address public owner;
    address public implementation;

    constructor(address owner_, address initial) {
        owner = owner_;
        implementation = initial;
    }

    function transferOwnership(address next) external {
        require(msg.sender == owner, "not owner");
        owner = next;
    }

    /// Non-standard owner setter: caught by the authority snapshot, not by the selector list.
    function sneakySetOwner(address next) external {
        require(msg.sender == owner, "not owner");
        owner = next;
    }

    function upgradeTo(address next) external {
        require(msg.sender == owner, "not owner");
        implementation = next;
    }
}

abstract contract SafeReleaseGuardForkBase {
    ForkVm internal constant vm = ForkVm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    // Canonical Safe 1.4.1 deployments (safe-deployments registry, v1.4.1). The runtime hashes equal
    // keccak256(deployedBytecode) of the @safe-global/safe-contracts@1.4.1 npm artifacts.
    address internal constant SAFE_SINGLETON = 0x41675C099F32341bf84BFc5382aF534df5C7461a;
    bytes32 internal constant SAFE_SINGLETON_CODEHASH = 0x1fe2df852ba3299d6534ef416eefa406e56ced995bca886ab7a553e6d0c5e1c4;
    address internal constant SAFE_L2_SINGLETON = 0x29fcB43b46531BcA003ddC8FCB67FFE91900C762;
    bytes32 internal constant SAFE_L2_SINGLETON_CODEHASH = 0xb1f926978a0f44a2c0ec8fe822418ae969bd8c3f18d61e5103100339894f81ff;
    address internal constant PROXY_FACTORY = 0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67;
    bytes32 internal constant PROXY_FACTORY_CODEHASH = 0x50c3cdc4074750a7a974204a716c999edd37482f907608d960b2b025ee0b3317;
    address internal constant MULTI_SEND_CALL_ONLY = 0x9641d764fc13c8B624c04430C7356C1C7C8102e2;
    bytes32 internal constant MULTI_SEND_CALL_ONLY_CODEHASH = 0xecd5bd14a08c5d2122379900b2f272bdf107a7e92423c10dd5fe3254386c9939;

    uint256 internal constant GUARD_SLOT = 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8;
    bytes32 internal constant SPEC = keccak256("Treasury.ISL.v1");
    bytes32 internal constant POLICY = keccak256("OrgPolicy.Strict.v1");
    bytes32 internal constant RECEIPT_1 = keccak256("guardefi-fork-receipt-1");
    bytes32 internal constant RECEIPT_2 = keccak256("guardefi-fork-receipt-2");

    bool internal forked;
    ISafe141 internal safe;
    SafeReleaseGuard internal guard;
    MockUpgradeableProxy internal proxy;
    DummyImplV1 internal v1;
    DummyImplV2 internal v2;
    DummyImplMalicious internal malicious;
    GuardWiper internal wiper;
    PreexistingModule internal module;
    uint256[3] internal ownerKeys;
    uint256[3] internal attesterKeys;

    function singleton() internal pure virtual returns (address);
    function singletonCodehash() internal pure virtual returns (bytes32);

    modifier onFork() {
        if (!forked) vm.skip(true);
        _;
    }

    function setUp() public {
        string memory rpc = vm.envOr("GUARDEFI_FORK_RPC_URL", string(""));
        if (bytes(rpc).length == 0) return;
        uint256 pinned = vm.envOr("GUARDEFI_FORK_BLOCK", uint256(0));
        if (pinned == 0) {
            // Load-balanced public RPCs can lag the head; 32 blocks back is served by every backend.
            vm.createSelectFork(rpc);
            vm.rollFork(block.number - 32);
        } else {
            vm.createSelectFork(rpc, pinned);
        }
        forked = true;

        require(singleton().codehash == singletonCodehash(), "fork: Safe singleton runtime differs from 1.4.1");
        require(PROXY_FACTORY.codehash == PROXY_FACTORY_CODEHASH, "fork: SafeProxyFactory runtime differs from 1.4.1");

        _sortedKeys(ownerKeys, [uint256(0xB1), uint256(0xB2), uint256(0xB3)]);
        _sortedKeys(attesterKeys, [uint256(0xA1), uint256(0xA2), uint256(0xA3)]);

        v1 = new DummyImplV1();
        v2 = new DummyImplV2();
        malicious = new DummyImplMalicious();
        wiper = new GuardWiper();
        module = new PreexistingModule();
        proxy = new MockUpgradeableProxy(address(v1));

        safe = _deploySafe(1);
        _installGuard();
    }

    // ---------- helpers ----------

    function _deploySafe(uint256 salt) internal returns (ISafe141 s) {
        address[] memory owners = new address[](3);
        for (uint256 i; i < 3; ++i) owners[i] = vm.addr(ownerKeys[i]);
        bytes memory init = abi.encodeCall(
            ISafe141.setup, (owners, 2, address(0), bytes(""), address(0), address(0), 0, payable(address(0)))
        );
        s = ISafe141(ISafeProxyFactory141(PROXY_FACTORY).createProxyWithNonce(singleton(), init, salt));
        require(keccak256(bytes(s.VERSION())) == keccak256("1.4.1"), "fork: unexpected Safe version");
        vm.deal(address(s), 10 ether);
    }

    /// Owners install a fresh guard on `safe` and register `proxy` through ordinary Safe transactions.
    function _installGuard() internal {
        address[3] memory attesters;
        for (uint256 i; i < 3; ++i) attesters[i] = vm.addr(attesterKeys[i]);
        guard = new SafeReleaseGuard(address(safe), attesters);
        _mustExec(address(safe), 0, abi.encodeWithSignature("setGuard(address)", address(guard)), 0);
        require(_activeGuard() == address(guard), "fork: guard not installed");
        _mustExec(
            address(guard),
            0,
            abi.encodeCall(SafeReleaseGuard.registerProtectedTarget, (address(proxy), address(proxy), SPEC, POLICY)),
            0
        );
    }

    function _sortedKeys(uint256[3] storage out, uint256[3] memory keys) private {
        for (uint256 i; i < 3; ++i) {
            for (uint256 j = i + 1; j < 3; ++j) {
                if (vm.addr(keys[j]) < vm.addr(keys[i])) (keys[i], keys[j]) = (keys[j], keys[i]);
            }
        }
        for (uint256 i; i < 3; ++i) out[i] = keys[i];
    }

    function _sig(uint256 key, bytes32 digest) internal returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _execWithGas(address to, uint256 value, bytes memory data, uint8 op, uint256 safeTxGas, uint256 gasPrice)
        internal
        returns (bool ok, bytes memory ret)
    {
        bytes32 h = safe.getTransactionHash(to, value, data, op, safeTxGas, 0, gasPrice, address(0), address(0), safe.nonce());
        bytes memory sigs = abi.encodePacked(_sig(ownerKeys[0], h), _sig(ownerKeys[1], h));
        (ok, ret) = address(safe).call(
            abi.encodeCall(
                ISafe141.execTransaction,
                (to, value, data, op, safeTxGas, 0, gasPrice, address(0), payable(address(0)), sigs)
            )
        );
    }

    function _exec(address to, uint256 value, bytes memory data, uint8 op) internal returns (bool, bytes memory) {
        return _execWithGas(to, value, data, op, 0, 0);
    }

    function _mustExec(address to, uint256 value, bytes memory data, uint8 op) internal {
        (bool ok,) = _exec(to, value, data, op);
        require(ok, "fork: owner transaction failed");
    }

    /// The Safe transaction must revert with exactly this guard error, so an unrelated
    /// failure (bad signature, GS013, out of gas) cannot pass as a block.
    function _expectGuardRevert(address to, uint256 value, bytes memory data, uint8 op, bytes4 err) internal {
        uint256 nonceBefore = safe.nonce();
        (bool ok, bytes memory ret) = _exec(to, value, data, op);
        require(!ok, "fork: guarded transaction succeeded");
        require(ret.length >= 4 && bytes4(ret) == err, "fork: reverted for a reason other than the guard");
        require(safe.nonce() == nonceBefore, "fork: reverted transaction consumed a Safe nonce");
    }

    function _activeGuard() internal view returns (address) {
        return abi.decode(safe.getStorageAt(GUARD_SLOT, 1), (address));
    }

    function _approval(bytes memory data, uint256 value, bytes32 receipt, uint256 safeNonce_)
        internal
        view
        returns (SafeReleaseGuard.ReleaseApproval memory)
    {
        return SafeReleaseGuard.ReleaseApproval({
            callTarget: address(proxy),
            proxy: address(proxy),
            baseline: address(v1),
            baselineCodehash: address(v1).codehash,
            candidate: address(v2),
            candidateCodehash: address(v2).codehash,
            value: value,
            calldataHash: keccak256(data),
            receiptCommitment: receipt,
            policyHash: POLICY,
            safeNonce: safeNonce_,
            guardNonce: guard.nonces(address(proxy)),
            expiresAt: block.timestamp + 3600
        });
    }

    function _stage(SafeReleaseGuard.ReleaseApproval memory app) internal {
        bytes32 d = guard.approvalDigest(app, SPEC);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = _sig(attesterKeys[0], d);
        sigs[1] = _sig(attesterKeys[1], d);
        guard.stageReleaseApproval(app, sigs);
    }

    function _stageGov(address target, bytes memory data) internal {
        SafeReleaseGuard.GovernanceApproval memory g = SafeReleaseGuard.GovernanceApproval({
            target: target,
            calldataHash: keccak256(data),
            safeNonce: safe.nonce(),
            govNonce: guard.govNonce(),
            expiresAt: block.timestamp + 3600
        });
        bytes32 d = guard.governanceDigest(g);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = _sig(attesterKeys[1], d);
        sigs[1] = _sig(attesterKeys[2], d);
        guard.stageGovernanceChange(g, sigs);
    }

    function _batch(address to, bytes memory inner) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(0), to, uint256(0), inner.length, inner);
    }

    function _upgradeData(address next) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("upgradeToAndCall(address,bytes)", next, bytes(""));
    }

    // ---------- attack suite on the real Safe ----------

    function testForkBlocksUnapprovedUpgradeAndAllowsRegularCalls() public onFork {
        _mustExec(address(proxy), 0, abi.encodeWithSignature("regularAction()"), 0);
        _expectGuardRevert(address(proxy), 0, _upgradeData(address(v2)), 0, SafeReleaseGuard.MissingReleaseApproval.selector);
        require(proxy.implementation() == address(v1), "unapproved upgrade landed");
    }

    function testForkBlocksDelegateCallGuardWipe() public onFork {
        _expectGuardRevert(address(wiper), 0, abi.encodeWithSignature("wipe()"), 1, SafeReleaseGuard.DelegateCallBlocked.selector);
        require(_activeGuard() == address(guard), "guard slot wiped");
    }

    /// L-3: Transaction Builder batches through the canonical MultiSendCallOnly execute when no
    /// inner call reaches the Safe, the guard or a protected target.
    function testForkAllowsMultiSendBatchOfUnprotectedCalls() public onFork {
        require(MULTI_SEND_CALL_ONLY.codehash == MULTI_SEND_CALL_ONLY_CODEHASH, "fork: MultiSendCallOnly differs from 1.4.1");
        address a = address(uint160(uint256(keccak256("guardefi-fork-batch-a"))));
        address b = address(uint160(uint256(keccak256("guardefi-fork-batch-b"))));
        bytes memory packed = abi.encodePacked(
            abi.encodePacked(uint8(0), a, uint256(1 ether), uint256(0)),
            abi.encodePacked(uint8(0), b, uint256(2 ether), uint256(0))
        );
        (uint256 a0, uint256 b0) = (a.balance, b.balance);
        _mustExec(MULTI_SEND_CALL_ONLY, 0, abi.encodeWithSignature("multiSend(bytes)", packed), 1);
        require(a.balance - a0 == 1 ether && b.balance - b0 == 2 ether, "batch did not execute");
        require(_activeGuard() == address(guard), "guard slot changed by batch");
    }

    function testForkBlocksMultiSendBatchTouchingGovernedTargets() public onFork {
        bytes memory transfer = _batch(vm.addr(0xC1), "");
        bytes4 err = SafeReleaseGuard.BatchTouchesGovernedTarget.selector;
        // Protected proxy (upgrade inside a batch).
        _expectGuardRevert(MULTI_SEND_CALL_ONLY, 0, abi.encodeWithSignature("multiSend(bytes)",
            abi.encodePacked(transfer, _batch(address(proxy), _upgradeData(address(v2))))), 1, err);
        // The Safe itself, explicitly and through MultiSend's address(0) alias.
        bytes memory detach = abi.encodeWithSignature("setGuard(address)", address(0));
        _expectGuardRevert(MULTI_SEND_CALL_ONLY, 0, abi.encodeWithSignature("multiSend(bytes)", _batch(address(safe), detach)), 1, err);
        _expectGuardRevert(MULTI_SEND_CALL_ONLY, 0, abi.encodeWithSignature("multiSend(bytes)", _batch(address(0), detach)), 1, err);
        // The guard.
        _expectGuardRevert(MULTI_SEND_CALL_ONLY, 0, abi.encodeWithSignature("multiSend(bytes)",
            _batch(address(guard), abi.encodeCall(SafeReleaseGuard.registerProtectedTarget, (address(proxy), address(v1), SPEC, POLICY)))), 1, err);
        // DelegateCall to anything else is still blocked.
        _expectGuardRevert(address(wiper), 0, abi.encodeWithSignature("multiSend(bytes)", transfer), 1,
            SafeReleaseGuard.DelegateCallBlocked.selector);
        require(proxy.implementation() == address(v1) && _activeGuard() == address(guard), "batched mutation landed");
    }

    function testForkBlocksGovernanceMutationsWithoutAttesterQuorum() public onFork {
        _expectGuardRevert(
            address(safe), 0, abi.encodeWithSignature("setGuard(address)", address(0)), 0, SafeReleaseGuard.SafeSelfCallBlocked.selector
        );
        _expectGuardRevert(
            address(safe), 0, abi.encodeWithSignature("enableModule(address)", address(module)), 0, SafeReleaseGuard.SafeSelfCallBlocked.selector
        );
        _expectGuardRevert(
            address(safe), 0, abi.encodeWithSignature("setFallbackHandler(address)", address(wiper)), 0, SafeReleaseGuard.SafeSelfCallBlocked.selector
        );
        require(_activeGuard() == address(guard) && !safe.isModuleEnabled(address(module)), "governance mutation landed");
    }

    function testForkAttesterApprovedGuardRemovalSucceeds() public onFork {
        bytes memory detach = abi.encodeWithSignature("setGuard(address)", address(0));
        _stageGov(address(safe), detach);
        _mustExec(address(safe), 0, detach, 0);
        require(_activeGuard() == address(0) && guard.govNonce() == 1, "approved removal failed");
    }

    function testForkBlocksAlternateUpgradeSelector() public onFork {
        _expectGuardRevert(
            address(proxy),
            0,
            abi.encodeWithSignature("sneakySetImpl(address)", address(malicious)),
            0,
            SafeReleaseGuard.UnauthorizedImplementationMutation.selector
        );
        require(proxy.implementation() == address(v1), "hidden upgrade landed");
    }

    function testForkBlocksValueCalldataAndNonceSubstitution() public onFork {
        bytes memory good = _upgradeData(address(v2));
        _stage(_approval(good, 0, RECEIPT_1, safe.nonce()));

        _expectGuardRevert(address(proxy), 1 ether, good, 0, SafeReleaseGuard.InvalidReleaseApproval.selector);
        _expectGuardRevert(address(proxy), 0, _upgradeData(address(malicious)), 0, SafeReleaseGuard.InvalidReleaseApproval.selector);

        // Signers execute an unrelated transaction first, so the staged Safe nonce is stale.
        _mustExec(address(proxy), 0, abi.encodeWithSignature("regularAction()"), 0);
        _expectGuardRevert(address(proxy), 0, good, 0, SafeReleaseGuard.InvalidReleaseApproval.selector);
        require(proxy.implementation() == address(v1), "substituted upgrade landed");
    }

    function testForkBlocksNonZeroGasRefundProfileOnProtectedTarget() public onFork {
        bytes memory good = _upgradeData(address(v2));
        _stage(_approval(good, 0, RECEIPT_1, safe.nonce()));
        (bool ok, bytes memory ret) = _execWithGas(address(proxy), 0, good, 0, 100_000, 0);
        require(!ok && bytes4(ret) == SafeReleaseGuard.InvalidReleaseApproval.selector, "safeTxGas profile accepted");
        (ok, ret) = _execWithGas(address(proxy), 0, good, 0, 0, 1 gwei);
        require(!ok && bytes4(ret) == SafeReleaseGuard.InvalidReleaseApproval.selector, "gasPrice refund profile accepted");
        require(proxy.implementation() == address(v1), "refund-profile upgrade landed");
    }

    function testForkBlocksRevokedAndExpiredApprovals() public onFork {
        bytes memory good = _upgradeData(address(v2));
        _stage(_approval(good, 0, RECEIPT_1, safe.nonce()));
        vm.prank(vm.addr(attesterKeys[2]));
        guard.revokeReceipt(RECEIPT_1);
        _expectGuardRevert(address(proxy), 0, good, 0, SafeReleaseGuard.RevokedReleaseApproval.selector);

        _stage(_approval(good, 0, RECEIPT_2, safe.nonce()));
        vm.warp(block.timestamp + 3601);
        _expectGuardRevert(address(proxy), 0, good, 0, SafeReleaseGuard.ExpiredReleaseApproval.selector);
        require(proxy.implementation() == address(v1), "revoked or expired upgrade landed");
    }

    function testForkExecutesApprovedUpgradeAndBlocksReplay() public onFork {
        bytes memory good = _upgradeData(address(v2));
        _stage(_approval(good, 0, RECEIPT_1, safe.nonce()));
        _mustExec(address(proxy), 0, good, 0);
        require(proxy.implementation() == address(v2), "approved upgrade failed");
        require(guard.nonces(address(proxy)) == 1 && guard.usedReceipts(RECEIPT_1), "guard nonce or receipt not consumed");
        _expectGuardRevert(address(proxy), 0, good, 0, SafeReleaseGuard.MissingReleaseApproval.selector);
    }

    /// Attesters signed calldata that installs a different contract than the approval's candidate
    /// (a tooling or attester mistake). The post-execution identity check must reject it.
    function testForkRejectsUpgradeThatInstallsAnythingButTheCandidate() public onFork {
        bytes memory mismatched = _upgradeData(address(malicious));
        _stage(_approval(mismatched, 0, RECEIPT_1, safe.nonce()));
        _expectGuardRevert(address(proxy), 0, mismatched, 0, SafeReleaseGuard.PostUpgradeVerificationFailed.selector);
        require(proxy.implementation() == address(v1) && !guard.usedReceipts(RECEIPT_1), "mismatched upgrade landed");
    }

    function _ownedTarget() internal returns (OwnedUpgradeTarget target) {
        target = new OwnedUpgradeTarget(address(safe), address(v1));
        _mustExec(
            address(guard),
            0,
            abi.encodeCall(SafeReleaseGuard.registerProtectedTarget, (address(target), address(target), SPEC, POLICY)),
            0
        );
    }

    /// L-1 (fixed): handing upgrade authority away needs a governance approval bound to the target,
    /// through the standard selector or through a non-standard owner setter.
    function testForkBlocksAuthorityTransferWithoutQuorum() public onFork {
        OwnedUpgradeTarget target = _ownedTarget();
        address outsider = vm.addr(0xBAD);
        _expectGuardRevert(address(target), 0, abi.encodeWithSignature("transferOwnership(address)", outsider), 0,
            SafeReleaseGuard.SafeSelfCallBlocked.selector);
        _expectGuardRevert(address(target), 0, abi.encodeWithSignature("sneakySetOwner(address)", outsider), 0,
            SafeReleaseGuard.UnauthorizedAuthorityMutation.selector);
        // An approval staged for another target does not transfer authority here.
        _stageGov(address(proxy), abi.encodeWithSignature("transferOwnership(address)", outsider));
        _expectGuardRevert(address(target), 0, abi.encodeWithSignature("transferOwnership(address)", outsider), 0,
            SafeReleaseGuard.SafeSelfCallBlocked.selector);
        require(target.owner() == address(safe), "authority moved without quorum");
    }

    function testForkAllowsAttesterApprovedAuthorityTransfer() public onFork {
        OwnedUpgradeTarget target = _ownedTarget();
        address next = vm.addr(0xBEEF);
        bytes memory data = abi.encodeWithSignature("transferOwnership(address)", next);
        _stageGov(address(target), data);
        _mustExec(address(target), 0, data, 0);
        require(target.owner() == next && guard.govNonce() == 1, "approved authority transfer failed");
    }

    /// Known limitation, kept as a test so the documentation stays evidence-based: Safe 1.4.1 does
    /// not call the transaction guard for module transactions. A module enabled before the guard was
    /// installed can upgrade a protected proxy. `safe-preflight` must reject such Safes.
    function testForkKnownLimitationPreexistingModuleBypassesGuard() public onFork {
        safe = _deploySafe(2);
        _mustExec(address(safe), 0, abi.encodeWithSignature("enableModule(address)", address(module)), 0);
        _installGuard();

        // Through execTransaction the guard still blocks the unapproved upgrade.
        _expectGuardRevert(address(proxy), 0, _upgradeData(address(v2)), 0, SafeReleaseGuard.MissingReleaseApproval.selector);
        // Through the module path it never runs.
        require(module.upgradeVia(safe, address(proxy), address(malicious)), "module transaction failed");
        require(proxy.implementation() == address(malicious), "expected the documented module bypass");
        require(guard.nonces(address(proxy)) == 0, "guard unexpectedly observed the module transaction");
    }
}

contract SafeReleaseGuardForkSafeTest is SafeReleaseGuardForkBase {
    function singleton() internal pure override returns (address) { return SAFE_SINGLETON; }
    function singletonCodehash() internal pure override returns (bytes32) { return SAFE_SINGLETON_CODEHASH; }
}

contract SafeReleaseGuardForkSafeL2Test is SafeReleaseGuardForkBase {
    function singleton() internal pure override returns (address) { return SAFE_L2_SINGLETON; }
    function singletonCodehash() internal pure override returns (bytes32) { return SAFE_L2_SINGLETON_CODEHASH; }
}
