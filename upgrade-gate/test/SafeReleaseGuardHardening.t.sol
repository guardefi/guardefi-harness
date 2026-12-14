// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SafeReleaseGuard, RecoverableSafeReleaseGuard, ISafeGuard} from "../src/SafeReleaseGuard.sol";
import {
    GuardTestVm, MockSafe, MockUpgradeableProxy, DummyImplV1, DummyImplV2, OzStyleProxyAdmin
} from "./SafeReleaseGuard.t.sol";

/// Same parsing as Safe 1.4.1 MultiSendCallOnly, deployed locally because the unit suite has no fork.
/// The fork suite runs the same checks against the canonical deployment.
contract LocalMultiSendCallOnly {
    function multiSend(bytes memory transactions) public payable {
        assembly {
            let length := mload(transactions)
            let i := 0x20
            for { } lt(i, length) { } {
                let operation := shr(0xf8, mload(add(transactions, i)))
                let to := shr(0x60, mload(add(transactions, add(i, 0x01))))
                to := or(to, mul(iszero(to), address()))
                let value := mload(add(transactions, add(i, 0x15)))
                let dataLength := mload(add(transactions, add(i, 0x35)))
                let data := add(transactions, add(i, 0x55))
                let success := 0
                switch operation
                case 0 { success := call(gas(), to, value, data, dataLength, 0, 0) }
                case 1 { revert(0, 0) }
                if eq(success, 0) { revert(0, 0) }
                i := add(i, add(0x55, dataLength))
            }
        }
    }
}

/// Guard that accepts the local MultiSendCallOnly in place of the canonical address and codehash.
contract HarnessGuard is SafeReleaseGuard {
    address private immutable localMultiSend;

    constructor(address safe_, address[3] memory attesters_, address multiSend_) SafeReleaseGuard(safe_, attesters_) {
        localMultiSend = multiSend_;
    }

    function _isMultiSendCallOnly(address to) internal view override returns (bool) {
        return to == localMultiSend;
    }
}

contract OwnedTarget {
    address public owner;
    address public implementation;
    mapping(bytes32 => mapping(address => bool)) public hasRole;

    constructor(address owner_, address impl_) {
        owner = owner_;
        implementation = impl_;
    }

    function transferOwnership(address next) external { require(msg.sender == owner); owner = next; }
    function sneakySetOwner(address next) external { require(msg.sender == owner); owner = next; }
    function grantRole(bytes32 role, address who) external { require(msg.sender == owner); hasRole[role][who] = true; }
    function poke() external pure returns (uint256) { return 1; }
}

contract OzProxyAdminWithAdminRead is OzStyleProxyAdmin {
    mapping(address => address) public admins;
    constructor(address owner_) OzStyleProxyAdmin(owner_) {}
    function getProxyAdmin(address proxy) external view returns (address) {
        return admins[proxy] == address(0) ? address(this) : admins[proxy];
    }
    function changeProxyAdmin(address proxy, address next) external { require(msg.sender == owner); admins[proxy] = next; }
}

contract SafeReleaseGuardHardeningTest {
    GuardTestVm internal constant vm = GuardTestVm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    bytes32 internal constant SPEC = keccak256("Treasury.ISL.v1");
    bytes32 internal constant POLICY = keccak256("OrgPolicy.Strict.v1");

    MockSafe internal safe;
    HarnessGuard internal guard;
    LocalMultiSendCallOnly internal multiSend;
    MockUpgradeableProxy internal proxy;
    DummyImplV1 internal v1;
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
        multiSend = new LocalMultiSendCallOnly();
        guard = new HarnessGuard(address(safe), signers, address(multiSend));
        safe.setGuard(address(guard));
        v1 = new DummyImplV1();
        proxy = new MockUpgradeableProxy(address(v1));
        safe.registerTarget(guard, address(proxy), address(proxy), SPEC, POLICY);
    }

    // ---------- helpers ----------

    function _signTwo(bytes32 digest) internal returns (bytes[] memory sigs) {
        sigs = new bytes[](2);
        for (uint256 i; i < 2; ++i) {
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(keys[i], digest);
            sigs[i] = abi.encodePacked(r, s, v);
        }
    }

    function _exec(address to, bytes memory data, ISafeGuard.Operation op) internal returns (bool ok, bytes memory ret) {
        (ok, ret) = address(safe).call(abi.encodeCall(MockSafe.execTransaction, (to, 0, data, op)));
    }

    function _expectRevert(address to, bytes memory data, ISafeGuard.Operation op, bytes4 err) internal {
        (bool ok, bytes memory ret) = _exec(to, data, op);
        require(!ok, "guarded call succeeded");
        require(ret.length >= 4 && bytes4(ret) == err, "reverted for another reason");
    }

    function _stageGov(address target, bytes memory data) internal {
        SafeReleaseGuard.GovernanceApproval memory g = SafeReleaseGuard.GovernanceApproval({
            target: target,
            calldataHash: keccak256(data),
            safeNonce: safe.nonce(),
            govNonce: guard.govNonce(),
            expiresAt: block.timestamp + 3600
        });
        guard.stageGovernanceChange(g, _signTwo(guard.governanceDigest(g)));
    }

    function _register(address target, address proxy_) internal {
        require(safe.execTransaction(address(guard), 0,
            abi.encodeCall(SafeReleaseGuard.registerProtectedTarget, (target, proxy_, SPEC, POLICY)),
            ISafeGuard.Operation.Call), "register failed");
    }

    function _tx(address to, uint256 value, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(0), to, value, data.length, data);
    }

    function _multi(bytes memory packed) internal pure returns (bytes memory) {
        return abi.encodeWithSignature("multiSend(bytes)", packed);
    }

    /// Every build path (flagship, exploit lab, sealed suite, upgrade-gate) compiles the guard without the
    /// optimizer. Both profiles must stay deployable there (EIP-170).
    function testBothProfilesFitEip170WithoutOptimizer() public {
        RecoverableSafeReleaseGuard recoverable =
            new RecoverableSafeReleaseGuard(address(safe), signers, address(multiSend), 2 days);
        require(address(guard).code.length <= 24576, "SafeReleaseGuard exceeds EIP-170");
        require(address(recoverable).code.length <= 24576, "RecoverableSafeReleaseGuard exceeds EIP-170");
    }

    // ---------- L-5: EIP-712 ----------

    function testApprovalDigestIsEip712() public view {
        SafeReleaseGuard.ReleaseApproval memory a = SafeReleaseGuard.ReleaseApproval({
            callTarget: address(proxy), proxy: address(proxy), baseline: address(v1), baselineCodehash: bytes32(uint256(1)),
            candidate: address(0xC0FFEE), candidateCodehash: bytes32(uint256(2)), value: 3, calldataHash: bytes32(uint256(4)),
            receiptCommitment: bytes32(uint256(5)), policyHash: POLICY, safeNonce: 6, guardNonce: 7, expiresAt: 8
        });
        bytes32 domain = keccak256(abi.encode(
            keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
            keccak256("GuardeFi SafeReleaseGuard"), keccak256("3"), block.chainid, address(guard)
        ));
        bytes32 typeHash = keccak256(
            "ReleaseApproval(address safe,bytes32 specHash,address callTarget,address proxy,address baseline,"
            "bytes32 baselineCodehash,address candidate,bytes32 candidateCodehash,uint256 value,bytes32 calldataHash,"
            "bytes32 receiptCommitment,bytes32 policyHash,uint256 safeNonce,uint256 guardNonce,uint256 expiresAt)"
        );
        // Field by field, as an EIP-712 library would encode it.
        bytes memory enc = abi.encodePacked(
            abi.encode(typeHash, address(safe), SPEC, a.callTarget, a.proxy, a.baseline, a.baselineCodehash),
            abi.encode(a.candidate, a.candidateCodehash, a.value, a.calldataHash, a.receiptCommitment, a.policyHash),
            abi.encode(a.safeNonce, a.guardNonce, a.expiresAt)
        );
        bytes32 expected = keccak256(abi.encodePacked(hex"1901", domain, keccak256(enc)));
        require(guard.domainSeparator() == domain, "domain separator differs");
        require(guard.approvalDigest(a, SPEC) == expected, "approval digest is not EIP-712");
    }

    function testGovernanceDigestIsEip712() public view {
        SafeReleaseGuard.GovernanceApproval memory g = SafeReleaseGuard.GovernanceApproval({
            target: address(safe), calldataHash: bytes32(uint256(9)), safeNonce: 1, govNonce: 0, expiresAt: 2
        });
        bytes32 typeHash = keccak256(
            "GovernanceApproval(address safe,address target,bytes32 calldataHash,uint256 safeNonce,uint256 govNonce,"
            "uint256 expiresAt)"
        );
        bytes32 structHash = keccak256(abi.encode(typeHash, address(safe), g.target, g.calldataHash, g.safeNonce, g.govNonce, g.expiresAt));
        require(guard.governanceDigest(g) == keccak256(abi.encodePacked(hex"1901", guard.domainSeparator(), structHash)), "gov digest");

    }

    function testDigestsDifferAcrossGuardsOnTheSameSafe() public {
        HarnessGuard other = new HarnessGuard(address(safe), signers, address(multiSend));
        SafeReleaseGuard.GovernanceApproval memory g = SafeReleaseGuard.GovernanceApproval({
            target: address(safe), calldataHash: bytes32(uint256(9)), safeNonce: 1, govNonce: 0, expiresAt: 2
        });
        require(other.governanceDigest(g) != guard.governanceDigest(g), "digest replayable across guards");
    }

    // ---------- L-1: authority transfers ----------

    function testAuthorityTransfersNeedTargetBoundGovernance() public {
        OwnedTarget t = new OwnedTarget(address(safe), address(v1));
        _register(address(t), address(t));
        address outsider = address(0xBAD);
        bytes4 selfBlocked = SafeReleaseGuard.SafeSelfCallBlocked.selector;

        _expectRevert(address(t), abi.encodeCall(OwnedTarget.transferOwnership, (outsider)), ISafeGuard.Operation.Call, selfBlocked);
        _expectRevert(address(t), abi.encodeCall(OwnedTarget.grantRole, (bytes32(0), outsider)), ISafeGuard.Operation.Call, selfBlocked);
        _expectRevert(address(t), abi.encodeCall(OwnedTarget.sneakySetOwner, (outsider)), ISafeGuard.Operation.Call,
            SafeReleaseGuard.UnauthorizedAuthorityMutation.selector);
        require(t.owner() == address(safe) && !t.hasRole(bytes32(0), outsider), "authority moved");

        // Ordinary calls still pass, and an approval bound to the Safe does not move authority on the target.
        require(safe.execTransaction(address(t), 0, abi.encodeCall(OwnedTarget.poke, ()), ISafeGuard.Operation.Call), "poke");
        bytes memory transfer = abi.encodeCall(OwnedTarget.transferOwnership, (outsider));
        _stageGov(address(safe), transfer);
        _expectRevert(address(t), transfer, ISafeGuard.Operation.Call, selfBlocked);

        _stageGov(address(t), transfer);
        require(safe.execTransaction(address(t), 0, transfer, ISafeGuard.Operation.Call), "approved transfer failed");
        require(t.owner() == outsider, "approved transfer did not land");
    }

    function testProxyAdminChangeIsGated() public {
        OzProxyAdminWithAdminRead admin = new OzProxyAdminWithAdminRead(address(safe));
        MockUpgradeableProxy p = new MockUpgradeableProxy(address(v1));
        // MockUpgradeableProxy.implementation() is public, so the adapter path `implementation(address)` is not needed;
        // register through the reader so the authority snapshot includes getProxyAdmin(proxy).
        require(safe.execTransaction(address(guard), 0, abi.encodeCall(
            SafeReleaseGuard.registerProtectedTargetWithReader, (address(admin), address(p), address(admin), SPEC, POLICY)
        ), ISafeGuard.Operation.Call), "register failed");
        _expectRevert(address(admin), abi.encodeCall(OzProxyAdminWithAdminRead.changeProxyAdmin, (address(p), address(0xBAD))),
            ISafeGuard.Operation.Call, SafeReleaseGuard.SafeSelfCallBlocked.selector);
        require(admin.getProxyAdmin(address(p)) == address(admin), "proxy admin moved");
    }

    // ---------- L-3: MultiSendCallOnly batches ----------

    function testAllowsBatchOfUnprotectedCalls() public {
        bytes memory packed = abi.encodePacked(_tx(address(0xC1), 1 ether, ""), _tx(address(0xC2), 2 ether, ""));
        require(safe.execTransaction(address(multiSend), 0, _multi(packed), ISafeGuard.Operation.DelegateCall), "batch failed");
        require(address(0xC1).balance == 1 ether && address(0xC2).balance == 2 ether, "batch did not execute");
        require(safe.getGuard() == address(guard), "guard changed");
    }

    function testBlocksBatchesThatReachGovernedTargets() public {
        bytes4 err = SafeReleaseGuard.BatchTouchesGovernedTarget.selector;
        ISafeGuard.Operation dc = ISafeGuard.Operation.DelegateCall;
        bytes memory pay = _tx(address(0xC1), 1, "");
        bytes memory upgrade = abi.encodeWithSignature("upgradeToAndCall(address,bytes)", address(0xC0FFEE), bytes(""));
        bytes memory detach = abi.encodeWithSignature("setGuard(address)", address(0));

        _expectRevert(address(multiSend), _multi(abi.encodePacked(pay, _tx(address(proxy), 0, upgrade))), dc, err);
        _expectRevert(address(multiSend), _multi(_tx(address(safe), 0, detach)), dc, err);
        _expectRevert(address(multiSend), _multi(_tx(address(0), 0, detach)), dc, err);
        _expectRevert(address(multiSend), _multi(_tx(address(guard), 0, "")), dc, err);

        // An inner DelegateCall, a truncated entry, and an entry whose length overruns the buffer.
        _expectRevert(address(multiSend), _multi(abi.encodePacked(uint8(1), address(0xC1), uint256(0), uint256(0))), dc, err);
        _expectRevert(address(multiSend), _multi(abi.encodePacked(pay, uint8(0), address(0xC1))), dc, err);
        _expectRevert(address(multiSend), _multi(abi.encodePacked(uint8(0), address(0xC1), uint256(0), uint256(64), bytes32(0))), dc, err);

        // Anything but multiSend, and DelegateCall to anything but MultiSendCallOnly.
        _expectRevert(address(multiSend), abi.encodeWithSignature("other(bytes)", pay), dc, SafeReleaseGuard.DelegateCallBlocked.selector);
        _expectRevert(address(proxy), _multi(pay), dc, SafeReleaseGuard.DelegateCallBlocked.selector);
        require(safe.getGuard() == address(guard) && address(0xC1).balance == 0, "blocked batch had an effect");
    }

    /// Valid ABI with a non-canonical offset: a walker reading from offset 0x20 would see an empty batch
    /// while MultiSend's decoder follows the offset to the real upgrade. The guard accepts offset 0x20 only.
    function testBlocksNonCanonicalBatchEncodingThatHidesCalls() public {
        bytes memory upgrade = abi.encodeWithSignature("upgradeToAndCall(address,bytes)", address(0xC0FFEE), bytes(""));
        bytes memory hidden = _tx(address(proxy), 0, upgrade);
        bytes memory data = abi.encodePacked(bytes4(0x8d80ff0a), uint256(0x40), uint256(0), uint256(hidden.length), hidden);
        _expectRevert(address(multiSend), data, ISafeGuard.Operation.DelegateCall, SafeReleaseGuard.DelegateCallBlocked.selector);
        // Trailing bytes after the padded payload are rejected too.
        _expectRevert(address(multiSend), abi.encodePacked(_multi(_tx(address(0xC1), 0, "")), bytes32(0)),
            ISafeGuard.Operation.DelegateCall, SafeReleaseGuard.DelegateCallBlocked.selector);
        require(proxy.implementation() == address(v1), "hidden batched upgrade landed");
    }

    /// A protected proxy registered behind a ProxyAdmin call target is still off-limits inside a batch.
    function testBlocksBatchCallingProxyBehindProtectedAdmin() public {
        OwnedTarget admin = new OwnedTarget(address(safe), address(v1));
        MockUpgradeableProxy p = new MockUpgradeableProxy(address(v1));
        _register(address(admin), address(p));
        _expectRevert(address(multiSend), _multi(_tx(address(p), 0, abi.encodeWithSignature("sneakySetImpl(address)", address(0xC0FFEE)))),
            ISafeGuard.Operation.DelegateCall, SafeReleaseGuard.BatchTouchesGovernedTarget.selector);
        require(p.implementation() == address(v1), "batched proxy mutation landed");
    }
}
