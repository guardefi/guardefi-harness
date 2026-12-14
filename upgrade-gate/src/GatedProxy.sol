// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// Upgradeable proxy that accepts a new implementation only when enough
/// attesters have signed a certificate for that implementation's exact
/// runtime bytecode hash. The admin key alone cannot upgrade.
contract GatedProxy {
    // EIP-1967 implementation slot.
    bytes32 private constant IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    bytes32 private constant NONCE_SLOT = bytes32(uint256(keccak256("guardefi.proxy.nonce")) - 1);
    bytes32 private constant CERT_TYPE = keccak256("ShipGate.UpgradeCert.v2");
    uint256 public constant POLICY_VERSION = 2;
    uint256 public constant THRESHOLD = 2;

    // Immutables live in code, not storage, so they cannot collide with the
    // implementation's storage layout.
    address public immutable admin;
    bytes32 public immutable specHash;
    address public immutable attester0;
    address public immutable attester1;
    address public immutable attester2;

    event Upgraded(address indexed implementation, bytes32 codehash);

    error NotAdmin();
    error NoCode();
    error BadSignatureOrder();
    error NotEnoughProofs(uint256 valid, uint256 needed);
    error GateStateChanged();

    constructor(address admin_, bytes32 specHash_, address[3] memory attesters, address firstImpl, bytes memory initCall) {
        require(attesters[0] != address(0) && attesters[1] != address(0) && attesters[2] != address(0));
        admin = admin_;
        specHash = specHash_;
        attester0 = attesters[0];
        attester1 = attesters[1];
        attester2 = attesters[2];
        // The first implementation is not gated: the certificate binds the
        // proxy address, which does not exist before deployment.
        if (firstImpl.code.length == 0) revert NoCode();
        _setImpl(firstImpl);
        if (initCall.length > 0) {
            (bool ok,) = firstImpl.delegatecall(initCall);
            require(ok);
        }
        if (implementation() != firstImpl || nonce() != 0) revert GateStateChanged();
    }

    function implementation() public view returns (address impl) {
        bytes32 slot = IMPL_SLOT;
        assembly {
            impl := sload(slot)
        }
    }

    function nonce() public view returns (uint256 value) {
        bytes32 slot = NONCE_SLOT;
        assembly { value := sload(slot) }
    }

    /// The 32-byte value attesters sign for a given bytecode hash.
    function certDigest(bytes32 codehash, bytes32 policyHash, bytes calldata initCall) public view returns (bytes32) {
        return keccak256(abi.encode(
            CERT_TYPE, POLICY_VERSION, block.chainid, address(this), specHash,
            implementation().codehash, codehash, policyHash, keccak256(initCall), nonce()
        ));
    }

    /// How many of `sigs` are attester signatures over the certificate for
    /// `codehash`. `sigs` are 65-byte (r,s,v), ordered by signer address ascending.
    function validProofs(bytes32 codehash, bytes32 policyHash, bytes calldata initCall, bytes[] calldata sigs) public view returns (uint256 valid) {
        bytes32 digest = certDigest(codehash, policyHash, initCall);
        address last;
        for (uint256 i = 0; i < sigs.length; i++) {
            address signer = _recover(digest, sigs[i]);
            if (signer <= last) revert BadSignatureOrder();
            last = signer;
            if (signer == attester0 || signer == attester1 || signer == attester2) valid++;
        }
    }

    function upgradeTo(address newImpl, bytes32 policyHash, bytes calldata initCall, bytes[] calldata sigs) external {
        if (msg.sender != admin) revert NotAdmin();
        if (newImpl.code.length == 0) revert NoCode();
        uint256 valid = validProofs(newImpl.codehash, policyHash, initCall, sigs);
        if (valid < THRESHOLD) revert NotEnoughProofs(valid, THRESHOLD);

        uint256 nextNonce = nonce() + 1;
        bytes32 slot = NONCE_SLOT;
        assembly { sstore(slot, nextNonce) }
        _setImpl(newImpl);
        if (initCall.length > 0) {
            (bool ok, bytes memory reason) = newImpl.delegatecall(initCall);
            if (!ok) assembly { revert(add(reason, 0x20), mload(reason)) }
        }
        if (nonce() != nextNonce || implementation() != newImpl) revert GateStateChanged();
        emit Upgraded(newImpl, newImpl.codehash);
    }

    function _recover(bytes32 digest, bytes calldata sig) private pure returns (address) {
        if (sig.length != 65) return address(0);
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        return ecrecover(digest, v, r, s);
    }

    function _setImpl(address impl) private {
        bytes32 slot = IMPL_SLOT;
        assembly {
            sstore(slot, impl)
        }
    }

    fallback() external payable {
        address impl = implementation();
        uint256 beforeNonce = nonce();
        (bool ok, bytes memory result) = impl.delegatecall(msg.data);
        if (ok && (implementation() != impl || nonce() != beforeNonce)) revert GateStateChanged();
        assembly {
            switch ok
            case 0 { revert(add(result, 0x20), mload(result)) }
            default { return(add(result, 0x20), mload(result)) }
        }
    }
}
