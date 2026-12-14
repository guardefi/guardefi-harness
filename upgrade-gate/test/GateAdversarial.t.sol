// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {GatedProxy} from "../src/GatedProxy.sol";

interface GateVm {
    function addr(uint256 key) external returns (address);
    function sign(uint256 key, bytes32 digest) external returns (uint8, bytes32, bytes32);
    function prank(address caller) external;
    function warp(uint256 timestamp) external;
    function chainId(uint256 id) external;
    function etch(address target, bytes calldata runtime) external;
    function store(address target, bytes32 slot, bytes32 value) external;
}

contract AlternateUpgrade {
    uint256 public value;
    function setValue(uint256 next) external { value = next; }
    function upgradeToAndCall(address next, bytes calldata) external {
        bytes32 slot = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
        assembly { sstore(slot, next) }
    }
    function corruptNonce() external {
        bytes32 slot = bytes32(uint256(keccak256("guardefi.proxy.nonce")) - 1);
        assembly { sstore(slot, 0) }
    }
}

contract GateLegacyAdversarial {
    GateVm internal constant vm = GateVm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    bytes32 internal constant SPEC = keccak256("gate-regression-spec");
    GatedProxy internal gate;
    AlternateUpgrade internal first;
    AlternateUpgrade internal next;
    address[3] internal attesters;

    function setUp() public {
        for (uint256 i; i < 3; i++) attesters[i] = vm.addr(i + 1);
        first = new AlternateUpgrade();
        next = new AlternateUpgrade();
        gate = new GatedProxy(address(this), SPEC, attesters, address(first), "");
    }

    function signatures(bytes32 digest) internal returns (bytes[] memory sigs) {
        sigs = new bytes[](2);
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(1, digest);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(2, digest);
        bytes memory one = abi.encodePacked(r1, s1, v1);
        bytes memory two = abi.encodePacked(r2, s2, v2);
        (sigs[0], sigs[1]) = attesters[0] < attesters[1] ? (one, two) : (two, one);
    }

    function testLegacyThresholdUpgradeStillWorks() public {
        bytes[] memory sigs = signatures(gate.certDigest(address(next).codehash, bytes32(0), ""));
        gate.upgradeTo(address(next), bytes32(0), "", sigs);
        require(gate.implementation() == address(next) && gate.nonce() == 1);
    }

    function testLegacyAlternateEntryCannotBypassGate() public {
        vm.prank(address(0xBAD));
        (bool ok,) = address(gate).call(abi.encodeCall(first.upgradeToAndCall, (address(next), bytes(""))));
        require(!ok, "alternate implementation entry bypassed the gate");
        require(gate.implementation() == address(first));
    }

    function testLegacyReplayAndStaleBaselineReject() public {
        bytes[] memory sigs = signatures(gate.certDigest(address(next).codehash, bytes32(0), ""));
        gate.upgradeTo(address(next), bytes32(0), "", sigs);
        (bool replay,) = address(gate).call(abi.encodeCall(gate.upgradeTo, (address(next), bytes32(0), bytes(""), sigs)));
        require(!replay, "replayed certificate accepted");
        bytes32 nonceSlot = bytes32(uint256(keccak256("guardefi.proxy.nonce")) - 1);
        vm.store(address(gate), nonceSlot, bytes32(0));
        // Identical implementations share a code hash, so change the active
        // baseline's bytes to isolate baseline binding from nonce binding.
        vm.etch(address(next), hex"60006000fd");
        (bool stale,) = address(gate).call(abi.encodeCall(gate.upgradeTo, (address(first), bytes32(0), bytes(""), sigs)));
        require(!stale, "stale baseline accepted");
    }

    function testLegacyInitializerCannotChangeImplementation() public {
        bytes memory init = abi.encodeCall(next.upgradeToAndCall, (address(first), bytes("")));
        bytes[] memory sigs = signatures(gate.certDigest(address(next).codehash, bytes32(0), init));
        (bool ok,) = address(gate).call(abi.encodeCall(gate.upgradeTo, (address(next), bytes32(0), init, sigs)));
        require(!ok && gate.nonce() == 0 && gate.implementation() == address(first));
    }

    function testLegacyDeploymentInitializerCannotChangeImplementation() public {
        bytes memory init = abi.encodeCall(first.upgradeToAndCall, (address(next), bytes("")));
        try new GatedProxy(address(this), SPEC, attesters, address(first), init) {
            revert("constructor initializer bypassed first implementation binding");
        } catch {}
    }
}
