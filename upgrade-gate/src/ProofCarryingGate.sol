// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// Certificate-gated dispatch for ERC-1822 implementations. The authority's
/// state lives outside the proxy's delegated execution context.
contract ProofCarryingGate {
    uint256 public constant POLICY_VERSION = 3;
    uint256 public constant THRESHOLD = 2;
    bytes32 private constant CERT_TYPE = keccak256("GuardeFi.ProofCarryingUpgrade.v1");
    bytes32 internal constant IMPLEMENTATION_SLOT =
        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    uint256 private constant MAX_LOW_S = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    struct Approval {
        address baseline;
        bytes32 baselineHash;
        address candidate;
        bytes32 candidateHash;
        bytes32 initHash;
        uint256 policyVersion;
        uint256 nonce;
        uint256 expiresAt;
        bytes32 evidenceRoot;
        bytes32 coverageRoot;
    }

    address public immutable admin;
    address public immutable attester0;
    address public immutable attester1;
    address public immutable attester2;
    bytes32 public immutable specHash;
    bytes32 public immutable requiredCoverage;

    ProofCarryingProxy public proxy;
    address public implementation;
    bytes32 public implementationHash;
    uint256 public nonce;
    bool private transitioning;

    error Unauthorized();
    error InvalidConfiguration();
    error UnavailableDispatch();
    error InvalidIdentity();
    error InvalidPolicy();
    error StaleApproval();
    error ExpiredApproval();
    error InsufficientAttesters();
    error IncompatibleImplementation();

    event Upgraded(address indexed implementation, bytes32 codehash, bytes32 indexed evidenceRoot, uint256 nonce);

    constructor(address admin_, address[3] memory signers, bytes32 specHash_, bytes32 requiredCoverage_) {
        if (
            admin_ == address(0) || specHash_ == bytes32(0) || requiredCoverage_ == bytes32(0)
            || signers[0] == address(0) || signers[1] == address(0) || signers[2] == address(0)
            || signers[0] == admin_ || signers[1] == admin_ || signers[2] == admin_
            || signers[0] == signers[1] || signers[0] == signers[2] || signers[1] == signers[2]
        ) revert InvalidConfiguration();
        admin = admin_;
        attester0 = signers[0];
        attester1 = signers[1];
        attester2 = signers[2];
        specHash = specHash_;
        requiredCoverage = requiredCoverage_;
    }

    /// The initial implementation is a deployment trust input.
    function bootstrap(address first, bytes calldata init) external returns (address) {
        if (msg.sender != admin) revert Unauthorized();
        if (address(proxy) != address(0) || transitioning) revert StaleApproval();
        _requireCompatible(first);
        transitioning = true;
        proxy = new ProofCarryingProxy();
        if (address(proxy) == admin) revert InvalidConfiguration();
        implementation = first;
        implementationHash = first.codehash;
        proxy.activate(first, init);
        transitioning = false;
        return address(proxy);
    }

    function dispatch() external view returns (address target, bytes32 codehash) {
        if (transitioning || address(proxy) == address(0)) revert UnavailableDispatch();
        return (implementation, implementationHash);
    }

    function certificateDigest(Approval calldata approval) public view returns (bytes32) {
        return keccak256(abi.encode(CERT_TYPE, block.chainid, address(this), address(proxy), specHash, approval));
    }

    function upgrade(Approval calldata approval, bytes calldata init, bytes[] calldata signatures) external {
        if (msg.sender != admin) revert Unauthorized();
        if (transitioning || address(proxy) == address(0) || approval.nonce != nonce) revert StaleApproval();
        if (approval.expiresAt < block.timestamp) revert ExpiredApproval();
        if (
            approval.policyVersion != POLICY_VERSION || approval.coverageRoot != requiredCoverage
            || approval.evidenceRoot == bytes32(0) || approval.initHash != keccak256(init)
        ) revert InvalidPolicy();
        if (
            approval.baseline != implementation || approval.baselineHash != implementationHash
            || implementation.codehash != implementationHash || approval.candidate == implementation
            || approval.candidate.codehash != approval.candidateHash
        ) revert InvalidIdentity();
        _requireAttesters(certificateDigest(approval), signatures);
        _requireCompatible(approval.candidate);

        transitioning = true;
        nonce++;
        implementation = approval.candidate;
        implementationHash = approval.candidateHash;
        proxy.activate(approval.candidate, init);
        transitioning = false;
        emit Upgraded(implementation, implementationHash, approval.evidenceRoot, nonce);
    }

    function _requireCompatible(address candidate) private view {
        if (candidate.code.length == 0) revert InvalidIdentity();
        bytes32 slot;
        bool ok;
        // Bound copied data and require the exact ABI result.
        assembly {
            mstore(0, shl(224, 0x52d1902d))
            ok := staticcall(100000, candidate, 0, 4, 0, 32)
            ok := and(ok, eq(returndatasize(), 32))
            slot := mload(0)
        }
        if (!ok || slot != IMPLEMENTATION_SLOT) revert IncompatibleImplementation();
    }

    function _requireAttesters(bytes32 digest, bytes[] calldata signatures) private view {
        if (signatures.length < THRESHOLD || signatures.length > 3) revert InsufficientAttesters();
        address last;
        for (uint256 i; i < signatures.length; ++i) {
            bytes calldata sig = signatures[i];
            if (sig.length != 65) revert InsufficientAttesters();
            bytes32 r;
            bytes32 s;
            uint8 v;
            assembly {
                r := calldataload(sig.offset)
                s := calldataload(add(sig.offset, 32))
                v := byte(0, calldataload(add(sig.offset, 64)))
            }
            if (uint256(s) > MAX_LOW_S || (v != 27 && v != 28)) revert InsufficientAttesters();
            address signer = ecrecover(digest, v, r, s);
            if (signer <= last || (signer != attester0 && signer != attester1 && signer != attester2)) {
                revert InsufficientAttesters();
            }
            last = signer;
        }
    }
}

contract ProofCarryingProxy {
    bytes32 private constant IMPLEMENTATION_SLOT =
        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    ProofCarryingGate public immutable authority;

    error Unauthorized();
    error ReservedUpgradeSelector();
    error DispatchIdentityChanged();

    constructor() {
        authority = ProofCarryingGate(msg.sender);
    }

    function implementation() external view returns (address) {
        return authority.implementation();
    }

    function activate(address target, bytes calldata init) external {
        if (msg.sender != address(authority)) revert Unauthorized();
        bytes32 slot = IMPLEMENTATION_SLOT;
        assembly { sstore(slot, target) }
        if (init.length != 0) {
            (bool ok, bytes memory data) = target.delegatecall(init);
            if (!ok) assembly { revert(add(data, 32), mload(data)) }
        }
        if (_mirror() != bytes32(uint256(uint160(target)))) revert DispatchIdentityChanged();
    }

    function _mirror() private view returns (bytes32 value) {
        bytes32 slot = IMPLEMENTATION_SLOT;
        assembly { value := sload(slot) }
    }

    receive() external payable { _forward(); }

    fallback() external payable { _forward(); }

    function _forward() private {
        if (msg.sig == 0x3659cfe6 || msg.sig == 0x4f1ef286) revert ReservedUpgradeSelector();
        (address target, bytes32 codehash) = authority.dispatch();
        bytes32 mirror = bytes32(uint256(uint160(target)));
        if (_mirror() != mirror || target.codehash != codehash) revert DispatchIdentityChanged();
        (bool ok, bytes memory result) = target.delegatecall(msg.data);
        if (!ok) assembly { revert(add(result, 32), mload(result)) }
        (address afterTarget, bytes32 afterHash) = authority.dispatch();
        if (_mirror() != mirror || target != afterTarget || codehash != afterHash || target.codehash != codehash) {
            revert DispatchIdentityChanged();
        }
        assembly { return(add(result, 32), mload(result)) }
    }
}
