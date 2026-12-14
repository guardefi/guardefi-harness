// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SafeReleaseGuard, ISafeGuard} from "../src/SafeReleaseGuard.sol";

interface GuardTestVm {
    function addr(uint256 key) external returns (address);
    function sign(uint256 key, bytes32 digest) external returns (uint8, bytes32, bytes32);
    function prank(address caller) external;
    function warp(uint256 timestamp) external;
    function deal(address account, uint256 newBalance) external;
}

contract MockUpgradeableProxy {
    address public implementation;

    constructor(address initial) {
        implementation = initial;
    }

    function upgradeToAndCall(address next, bytes calldata) external payable {
        implementation = next;
    }

    /// Adversarial alternate upgrade path that avoids standard EIP-1967 selectors!
    function sneakySetImpl(address next) external {
        implementation = next;
    }

    function regularAction() external pure returns (uint256) {
        return 1;
    }
}

contract DummyImplV1 {
    function version() external pure returns (uint256) { return 1; }
}

contract DummyImplV2 {
    function version() external pure returns (uint256) { return 2; }
}

contract DummyImplMalicious {
    function version() external pure returns (uint256) { return 666; }
}

/// Malicious helper that tries to wipe Safe's GUARD_STORAGE_SLOT via DelegateCall.
contract GuardWiper {
    bytes32 private constant GUARD_SLOT = 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8;
    function wipe() external {
        bytes32 slot = GUARD_SLOT;
        assembly { sstore(slot, 0) }
    }
}

/// Safe v1.3/v1.4-compatible execution semantics: increments `nonce++` BEFORE `guard.checkTransaction`.
contract MockSafe {
    bytes32 private constant GUARD_SLOT = 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8;
    uint256 public nonce;
    mapping(address => bool) public modules;

    function getGuard() public view returns (address g) {
        bytes32 slot = GUARD_SLOT;
        assembly { g := sload(slot) }
    }

    function setGuard(address guard_) external {
        bytes32 slot = GUARD_SLOT;
        assembly { sstore(slot, guard_) }
    }

    function enableModule(address module) external {
        modules[module] = true;
    }

    function getStorageAt(uint256 offset, uint256 length) external view returns (bytes memory result) {
        result = new bytes(length * 32);
        for (uint256 i; i < length; ++i) {
            bytes32 word;
            assembly { word := sload(add(offset, i)) }
            assembly { mstore(add(add(result, 32), mul(i, 32)), word) }
        }
    }

    function registerTarget(SafeReleaseGuard g, address callTarget, address proxy, bytes32 specHash, bytes32 policyHash) external {
        g.registerProtectedTarget(callTarget, proxy, specHash, policyHash);
    }

    function execTransaction(address to, uint256 value, bytes memory data, ISafeGuard.Operation op) external returns (bool ok) {
        uint256 usedNonce = nonce++;
        bytes32 txHash = keccak256(abi.encode(to, value, keccak256(data), op, usedNonce));
        address guardAddr = getGuard();
        if (guardAddr != address(0)) {
            ISafeGuard(guardAddr).checkTransaction(to, value, data, op, 0, 0, 0, address(0), payable(address(0)), "", msg.sender);
        }
        if (op == ISafeGuard.Operation.DelegateCall) {
            (ok,) = to.delegatecall(data);
        } else {
            (ok,) = to.call{value: value}(data);
        }
        require(ok, "exec failed");
        if (guardAddr != address(0)) {
            ISafeGuard(guardAddr).checkAfterExecution(txHash, ok);
        }
    }

    receive() external payable {}
}

contract SafeReleaseGuardTest {
    GuardTestVm internal constant vm = GuardTestVm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    bytes32 internal constant SPEC = keccak256("Treasury.ISL.v1");
    bytes32 internal constant POLICY = keccak256("OrgPolicy.Strict.v1");
    bytes32 internal constant RECEIPT_1 = keccak256("guardefi-receipt-1");
    bytes32 internal constant RECEIPT_2 = keccak256("guardefi-receipt-2");

    MockSafe internal safe;
    SafeReleaseGuard internal guard;
    MockUpgradeableProxy internal proxy;
    DummyImplV1 internal v1;
    DummyImplV2 internal v2;
    DummyImplMalicious internal malicious;
    GuardWiper internal wiper;
    uint256[3] internal keys;
    address[3] internal signers;

    function setUp() public {
        vm.warp(1_700_000_000);
        keys = [uint256(0xA1), uint256(0xA2), uint256(0xA3)];
        for (uint256 i; i < 3; ++i) signers[i] = vm.addr(keys[i]);
        for (uint256 i; i < 3; ++i) {
            for (uint256 j = i + 1; j < 3; ++j) {
                if (signers[j] < signers[i]) {
                    (signers[i], signers[j]) = (signers[j], signers[i]);
                    (keys[i], keys[j]) = (keys[j], keys[i]);
                }
            }
        }
        safe = new MockSafe();
        vm.deal(address(safe), 10 ether);
        guard = new SafeReleaseGuard(address(safe), signers);
        safe.setGuard(address(guard));

        v1 = new DummyImplV1();
        v2 = new DummyImplV2();
        malicious = new DummyImplMalicious();
        wiper = new GuardWiper();
        proxy = new MockUpgradeableProxy(address(v1));
        safe.registerTarget(guard, address(proxy), address(proxy), SPEC, POLICY);
    }

    function _sig(uint256 key, bytes32 digest) internal returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signTwo(bytes32 digest) internal returns (bytes[] memory sigs) {
        sigs = new bytes[](2);
        sigs[0] = _sig(keys[0], digest);
        sigs[1] = _sig(keys[1], digest);
    }

    function _makeApproval(
        bytes memory calldataBytes,
        uint256 value,
        bytes32 receipt,
        uint256 safeNonce_,
        uint256 guardNonce_
    ) internal view returns (SafeReleaseGuard.ReleaseApproval memory) {
        return SafeReleaseGuard.ReleaseApproval({
            callTarget: address(proxy),
            proxy: address(proxy),
            baseline: address(v1),
            baselineCodehash: address(v1).codehash,
            candidate: address(v2),
            candidateCodehash: address(v2).codehash,
            value: value,
            calldataHash: keccak256(calldataBytes),
            receiptCommitment: receipt,
            policyHash: POLICY,
            safeNonce: safeNonce_,
            guardNonce: guardNonce_,
            expiresAt: block.timestamp + 3600
        });
    }

    function testBlocksUnapprovedSafeUpgradeAndAllowsRegularCalls() public {
        bool regularOk = safe.execTransaction(
            address(proxy), 0, abi.encodeWithSignature("regularAction()"), ISafeGuard.Operation.Call
        );
        require(regularOk, "regular call blocked");

        bytes memory upg = abi.encodeWithSignature("upgradeToAndCall(address,bytes)", address(v2), bytes(""));
        (bool upgOk,) = address(safe).call(
            abi.encodeWithSelector(MockSafe.execTransaction.selector, address(proxy), 0, upg, ISafeGuard.Operation.Call)
        );
        require(!upgOk && proxy.implementation() == address(v1), "unapproved upgrade succeeded");
    }

    function testBlocksGlobalDelegateCallAndSafeGuardRemovalBypass() public {
        // 1. DelegateCall to an UNREGISTERED external helper attempting to wipe GUARD_SLOT MUST revert!
        bytes memory wipeCall = abi.encodeWithSignature("wipe()");
        (bool wipeOk,) = address(safe).call(
            abi.encodeWithSelector(MockSafe.execTransaction.selector, address(wiper), 0, wipeCall, ISafeGuard.Operation.DelegateCall)
        );
        require(!wipeOk && safe.getGuard() == address(guard), "delegatecall guard wipe bypassed");

        // 2. Direct Safe self-call `setGuard(address(0))` without attester quorum MUST revert!
        bytes memory detach = abi.encodeWithSignature("setGuard(address)", address(0));
        (bool detachOk,) = address(safe).call(
            abi.encodeWithSelector(MockSafe.execTransaction.selector, address(safe), 0, detach, ISafeGuard.Operation.Call)
        );
        require(!detachOk && safe.getGuard() == address(guard), "unapproved setGuard(0) bypassed");

        // 3. Direct Safe self-call `enableModule(attacker)` without attester quorum MUST revert!
        bytes memory addMod = abi.encodeWithSignature("enableModule(address)", address(wiper));
        (bool modOk,) = address(safe).call(
            abi.encodeWithSelector(MockSafe.execTransaction.selector, address(safe), 0, addMod, ISafeGuard.Operation.Call)
        );
        require(!modOk && !safe.modules(address(wiper)), "unapproved enableModule bypassed");
    }

    function testBlocksAlternateHiddenUpgradeSelectorInCheckAfterExecution() public {
        // Calls a non-standard selector `sneakySetImpl` that bypasses standard upgrade selector checks;
        // checkAfterExecution MUST detect the unauthorized implementation mutation and revert!
        bytes memory sneaky = abi.encodeWithSignature("sneakySetImpl(address)", address(malicious));
        (bool ok,) = address(safe).call(
            abi.encodeWithSelector(MockSafe.execTransaction.selector, address(proxy), 0, sneaky, ISafeGuard.Operation.Call)
        );
        require(!ok && proxy.implementation() == address(v1), "alternate selector upgrade bypassed guard");
    }

    function testBlocksTransactionSubstitutionOnCalldataValueAndSafeNonce() public {
        bytes memory goodData = abi.encodeWithSignature("upgradeToAndCall(address,bytes)", address(v2), bytes(""));
        SafeReleaseGuard.ReleaseApproval memory app = _makeApproval(goodData, 0, RECEIPT_1, safe.nonce(), 0);
        guard.stageReleaseApproval(app, _signTwo(guard.approvalDigest(app, SPEC)));

        // Substitution 1: non-zero ETH value injection when receipt authorized value == 0
        (bool valOk,) = address(safe).call(
            abi.encodeWithSelector(MockSafe.execTransaction.selector, address(proxy), 1 ether, goodData, ISafeGuard.Operation.Call)
        );
        require(!valOk, "value substitution succeeded");

        // Substitution 2: swapped candidate address inside calldata
        bytes memory evilData = abi.encodeWithSignature("upgradeToAndCall(address,bytes)", address(malicious), bytes(""));
        (bool dataOk,) = address(safe).call(
            abi.encodeWithSelector(MockSafe.execTransaction.selector, address(proxy), 0, evilData, ISafeGuard.Operation.Call)
        );
        require(!dataOk, "calldata substitution succeeded");

        // Substitution 3: advance Safe nonce with an unrelated tx so staged safeNonce is stale
        safe.execTransaction(address(proxy), 0, abi.encodeWithSignature("regularAction()"), ISafeGuard.Operation.Call);
        (bool nonceOk,) = address(safe).call(
            abi.encodeWithSelector(MockSafe.execTransaction.selector, address(proxy), 0, goodData, ISafeGuard.Operation.Call)
        );
        require(!nonceOk && proxy.implementation() == address(v1), "stale safeNonce succeeded");
    }

    function testBlocksRevokedAndExpiredApprovals() public {
        bytes memory goodData = abi.encodeWithSignature("upgradeToAndCall(address,bytes)", address(v2), bytes(""));
        SafeReleaseGuard.ReleaseApproval memory app = _makeApproval(goodData, 0, RECEIPT_1, safe.nonce(), 0);
        guard.stageReleaseApproval(app, _signTwo(guard.approvalDigest(app, SPEC)));

        // Attester revokes receipt before Safe executes
        vm.prank(signers[0]);
        guard.revokeReceipt(RECEIPT_1);

        (bool revOk,) = address(safe).call(
            abi.encodeWithSelector(MockSafe.execTransaction.selector, address(proxy), 0, goodData, ISafeGuard.Operation.Call)
        );
        require(!revOk && proxy.implementation() == address(v1), "revoked receipt succeeded");

        // Fresh receipt expires before execution
        SafeReleaseGuard.ReleaseApproval memory app2 = _makeApproval(goodData, 0, RECEIPT_2, safe.nonce(), 0);
        guard.stageReleaseApproval(app2, _signTwo(guard.approvalDigest(app2, SPEC)));
        vm.warp(block.timestamp + 3601);
        (bool expOk,) = address(safe).call(
            abi.encodeWithSelector(MockSafe.execTransaction.selector, address(proxy), 0, goodData, ISafeGuard.Operation.Call)
        );
        require(!expOk && proxy.implementation() == address(v1), "expired receipt succeeded");
    }

    function testExecutesQuorumApprovedUpgradeAndPreventsReplay() public {
        bytes memory goodData = abi.encodeWithSignature("upgradeToAndCall(address,bytes)", address(v2), bytes(""));
        SafeReleaseGuard.ReleaseApproval memory app = _makeApproval(goodData, 0, RECEIPT_1, safe.nonce(), 0);
        guard.stageReleaseApproval(app, _signTwo(guard.approvalDigest(app, SPEC)));

        bool ok = safe.execTransaction(address(proxy), 0, goodData, ISafeGuard.Operation.Call);
        require(ok && proxy.implementation() == address(v2), "verified upgrade failed");
        require(guard.nonces(address(proxy)) == 1 && guard.usedReceipts(RECEIPT_1), "nonce/used receipt not updated");

        // Replay MUST revert
        (bool replayOk,) = address(safe).call(
            abi.encodeWithSelector(MockSafe.execTransaction.selector, address(proxy), 0, goodData, ISafeGuard.Operation.Call)
        );
        require(!replayOk, "replay upgrade succeeded");
    }

    function testSupportsOpenZeppelinTransparentProxyViaProxyAdminReader() public {
        OzStyleTransparentProxy ozProxy = new OzStyleTransparentProxy(address(v1), address(0xDEAD));
        OzStyleProxyAdmin proxyAdmin = new OzStyleProxyAdmin(address(safe));
        ozProxy.initAdmin(address(proxyAdmin));

        // Direct proxy.implementation() reverts for non-admin callers (standard OZ TransparentUpgradeableProxy behavior)
        (bool directOk,) = address(ozProxy).staticcall(abi.encodeWithSignature("implementation()"));
        require(!directOk, "expected direct implementation() to revert for non-admin");

        // Register ProxyAdmin callTarget with ProxyAdmin as implementationReader
        bytes memory regCall = abi.encodeWithSelector(
            SafeReleaseGuard.registerProtectedTargetWithReader.selector,
            address(proxyAdmin),
            address(ozProxy),
            address(proxyAdmin),
            SPEC,
            POLICY
        );
        require(safe.execTransaction(address(guard), 0, regCall, ISafeGuard.Operation.Call), "register with reader failed");

        bytes memory upgradeCall = abi.encodeWithSignature(
            "upgradeAndCall(address,address,bytes)",
            address(ozProxy),
            address(v2),
            bytes("")
        );
        // Unapproved ProxyAdmin upgrade MUST revert
        (bool unapprovedOk,) = address(safe).call(
            abi.encodeWithSelector(MockSafe.execTransaction.selector, address(proxyAdmin), 0, upgradeCall, ISafeGuard.Operation.Call)
        );
        require(!unapprovedOk, "unapproved OZ ProxyAdmin upgrade bypassed guard");

        SafeReleaseGuard.ReleaseApproval memory app = SafeReleaseGuard.ReleaseApproval({
            callTarget: address(proxyAdmin),
            proxy: address(ozProxy),
            baseline: address(v1),
            baselineCodehash: address(v1).codehash,
            candidate: address(v2),
            candidateCodehash: address(v2).codehash,
            value: 0,
            calldataHash: keccak256(upgradeCall),
            receiptCommitment: keccak256("oz-receipt-1"),
            policyHash: POLICY,
            safeNonce: safe.nonce(),
            guardNonce: 0,
            expiresAt: block.timestamp + 3600
        });
        guard.stageReleaseApproval(app, _signTwo(guard.approvalDigest(app, SPEC)));

        bool execOk = safe.execTransaction(address(proxyAdmin), 0, upgradeCall, ISafeGuard.Operation.Call);
        require(execOk && proxyAdmin.getProxyImplementation(address(ozProxy)) == address(v2), "approved OZ upgrade failed");
    }
}

contract OzStyleTransparentProxy {
    address private _impl;
    address private _admin;
    bool private _adminSet;

    constructor(address impl_, address placeholderAdmin_) {
        _impl = impl_;
        _admin = placeholderAdmin_;
    }

    function initAdmin(address realAdmin) external {
        require(!_adminSet, "already set");
        _adminSet = true;
        _admin = realAdmin;
    }

    function implementation() external view returns (address) {
        require(msg.sender == _admin, "TransparentUpgradeableProxy: caller is not admin");
        return _impl;
    }

    function upgradeToAndCall(address nextImpl, bytes calldata) external {
        require(msg.sender == _admin, "TransparentUpgradeableProxy: caller is not admin");
        _impl = nextImpl;
    }
}

contract OzStyleProxyAdmin {
    address public owner;

    constructor(address owner_) {
        owner = owner_;
    }

    function getProxyImplementation(address proxy) external view returns (address) {
        (bool ok, bytes memory ret) = proxy.staticcall(abi.encodeWithSignature("implementation()"));
        require(ok && ret.length == 32, "admin read failed");
        return abi.decode(ret, (address));
    }

    function upgradeAndCall(address proxy, address nextImpl, bytes calldata data) external {
        require(msg.sender == owner, "Ownable: caller is not owner");
        OzStyleTransparentProxy(proxy).upgradeToAndCall(nextImpl, data);
    }
}
