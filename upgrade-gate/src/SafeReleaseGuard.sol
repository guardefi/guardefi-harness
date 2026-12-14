// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// Optional on-chain Safe Guard (IGuard) enforcing an unbroken chain of assurance
/// from GuardeFi Protocol Release Receipts through Safe multisig execution.
///
/// Experimental enforcement module: independently tested on disposable Anvil/Foundry
/// chains; do NOT deploy to production without an independent external audit and HSM custody.
interface ISafeGuard {
    enum Operation {
        Call,
        DelegateCall
    }

    function checkTransaction(
        address to,
        uint256 value,
        bytes memory data,
        Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures,
        address msgSender
    ) external;

    function checkAfterExecution(bytes32 txHash, bool success) external;
}

interface ISafeIntrospection {
    function nonce() external view returns (uint256);
    function getStorageAt(uint256 offset, uint256 length) external view returns (bytes memory);
}

contract SafeReleaseGuard is ISafeGuard {
    bytes4 private constant IERC165_ID = 0x01ffc9a7;
    bytes4 private constant IGUARD_ID = 0xe6d7a83a;

    // Canonical Safe Guard storage slot: keccak256("guard_manager.guard.address")
    uint256 private constant SAFE_GUARD_SLOT =
        0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8;

    // Protected Safe governance mutation selectors (to == safe)
    bytes4 private constant SEL_SET_GUARD = 0xe19a9dd9; // setGuard(address)
    bytes4 private constant SEL_ENABLE_MODULE = 0x610b5925; // enableModule(address)
    bytes4 private constant SEL_SET_FALLBACK = 0xf08a0323; // setFallbackHandler(address)
    bytes4 private constant SEL_SET_MODULE_GUARD = bytes4(keccak256("setModuleGuard(address)")); // 0xe068df37
    bytes4 private constant SEL_ADD_OWNER = 0x0d582f13; // addOwnerWithThreshold(address,uint256)
    bytes4 private constant SEL_REMOVE_OWNER = 0xf8dc5dd9; // removeOwner(address,address,uint256)
    bytes4 private constant SEL_SWAP_OWNER = 0xe318b52b; // swapOwner(address,address,address)
    bytes4 private constant SEL_CHANGE_THRESHOLD = 0x694e80c3; // changeThreshold(uint256)
    bytes4 private constant SEL_DISABLE_MODULE = 0xe009cfde; // disableModule(address,address)

    // Standard proxy upgrade selectors
    bytes4 private constant SEL_UPGRADE_TO = 0x3659cfe6; // upgradeTo(address)
    bytes4 private constant SEL_UPGRADE_TO_AND_CALL = 0x4f1ef286; // upgradeToAndCall(address,bytes)
    bytes4 private constant SEL_UPGRADE_AND_CALL = 0x9623609d; // upgradeAndCall(address,address,bytes)

    // Authority-transfer selectors on a protected target (L-1). Each needs a target-bound governance approval.
    bytes4 private constant SEL_TRANSFER_OWNERSHIP = 0xf2fde38b; // transferOwnership(address)
    bytes4 private constant SEL_CHANGE_PROXY_ADMIN = 0x7eff275e; // changeProxyAdmin(address,address)
    bytes4 private constant SEL_CHANGE_ADMIN = 0x8f283970; // changeAdmin(address)
    bytes4 private constant SEL_GRANT_ROLE = 0x2f2ff15d; // grantRole(bytes32,address)
    bytes4 private constant SEL_BEGIN_ADMIN_TRANSFER = 0x634e93da; // beginDefaultAdminTransfer(address)
    bytes4 private constant SEL_SET_PENDING_ADMIN = 0xb71d1a0c; // _setPendingAdmin(address)
    bytes4 private constant SEL_RENOUNCE_OWNERSHIP = 0x715018a6; // renounceOwnership()
    bytes4 private constant SEL_ACCEPT_OWNERSHIP = 0x79ba5097; // acceptOwnership()
    bytes4 private constant SEL_REVOKE_ROLE = 0xd547741f; // revokeRole(bytes32,address)
    bytes4 private constant SEL_RENOUNCE_ROLE = 0x36568abe; // renounceRole(bytes32,address)

    // Canonical Safe 1.4.1 MultiSendCallOnly (L-3). Same address on every chain; the runtime codehash
    // equals keccak256(deployedBytecode) of @safe-global/safe-contracts@1.4.1. It only issues CALLs.
    address private constant MULTI_SEND_CALL_ONLY = 0x9641d764fc13c8B624c04430C7356C1C7C8102e2;
    bytes32 private constant MULTI_SEND_CALL_ONLY_CODEHASH =
        0xecd5bd14a08c5d2122379900b2f272bdf107a7e92423c10dd5fe3254386c9939;
    bytes4 private constant SEL_MULTI_SEND = 0x8d80ff0a; // multiSend(bytes)

    // EIP-712 (L-5). Field order of each type string matches the abi.encode order in the digest functions.
    // Domain: name "GuardeFi SafeReleaseGuard", version "3", chainId, verifyingContract = this guard.
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant DOMAIN_NAME_HASH = keccak256("GuardeFi SafeReleaseGuard");
    bytes32 private constant DOMAIN_VERSION_HASH = keccak256("3");
    bytes32 private constant RELEASE_APPROVAL_TYPEHASH = keccak256(
        "ReleaseApproval(address safe,bytes32 specHash,address callTarget,address proxy,address baseline,"
        "bytes32 baselineCodehash,address candidate,bytes32 candidateCodehash,uint256 value,bytes32 calldataHash,"
        "bytes32 receiptCommitment,bytes32 policyHash,uint256 safeNonce,uint256 guardNonce,uint256 expiresAt)"
    );
    bytes32 private constant GOVERNANCE_APPROVAL_TYPEHASH = keccak256(
        "GovernanceApproval(address safe,address target,bytes32 calldataHash,uint256 safeNonce,uint256 govNonce,"
        "uint256 expiresAt)"
    );
    bytes32 private constant REVOKE_RECEIPT_TYPEHASH = keccak256("RevokeReceipt(bytes32 receiptCommitment)");
    uint256 private constant MAX_LOW_S = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;
    uint256 public constant THRESHOLD = 2;
    uint256 public constant MAX_APPROVAL_TTL = 7 days;

    struct ReleaseApproval {
        address callTarget;
        address proxy;
        address baseline;
        bytes32 baselineCodehash;
        address candidate;
        bytes32 candidateCodehash;
        uint256 value;
        bytes32 calldataHash;
        bytes32 receiptCommitment;
        bytes32 policyHash;
        uint256 safeNonce;
        uint256 guardNonce;
        uint256 expiresAt;
    }

    struct GovernanceApproval {
        address target;
        bytes32 calldataHash;
        uint256 safeNonce;
        uint256 govNonce;
        uint256 expiresAt;
    }

    struct ProtectedTarget {
        bool active;
        address proxy;
        address implementationReader;
        bytes32 specHash;
        bytes32 policyHash;
    }

    struct PendingCheck {
        bool active;
        bool isUpgrade;
        address proxy;
        address implementationReader;
        address expectedImpl;
        bytes32 expectedImplCodehash;
        bytes32 receiptCommitment;
        uint256 guardNonce;
    }

    address public immutable safe;
    address public immutable attester0;
    address public immutable attester1;
    address public immutable attester2;

    mapping(address => ProtectedTarget) public protectedTargets;
    // Every registered call target and proxy; no inner call of a MultiSend batch may reach one.
    mapping(address => bool) private isGoverned;
    mapping(address => uint256) public nonces;
    mapping(address => ReleaseApproval) private stagedApprovals;
    mapping(address => bool) private hasStagedApproval;
    mapping(bytes32 => bool) public revokedReceipts;
    mapping(bytes32 => bool) public usedReceipts;

    uint256 public govNonce;
    GovernanceApproval private stagedGov;
    bool private hasStagedGov;

    PendingCheck private pending;
    bool private hookOpen;
    address private expectedGuardAfter;
    // Authority snapshot for the pending non-upgrade call; zero target means no authority check.
    address private pendingAuthorityTarget;
    bytes32 private pendingAuthority;
    // Snapshot of Safe ownerCount (slot 3) and threshold (slot 4) when not an approved Safe self-governance call.
    bytes32 private pendingSafeAuth;

    error Unauthorized();
    error InvalidConfiguration();
    error DelegateCallBlocked();
    error SafeSelfCallBlocked();
    error MissingReleaseApproval();
    error ExpiredReleaseApproval();
    error RevokedReleaseApproval();
    error ReplayReleaseApproval();
    error InvalidReleaseApproval();
    error InsufficientAttesters();
    error PostUpgradeVerificationFailed();
    error UnauthorizedImplementationMutation();
    error GuardTamperingDetected();
    error UnauthorizedAuthorityMutation();
    error BatchTouchesGovernedTarget();

    event TargetProtected(address indexed callTarget, address indexed proxy, bytes32 specHash, bytes32 policyHash);
    event ReceiptRevoked(bytes32 indexed receiptCommitment, address indexed revokedBy);
    event ReleaseStaged(
        address indexed proxy,
        address indexed candidate,
        bytes32 candidateCodehash,
        bytes32 indexed receiptCommitment,
        uint256 guardNonce
    );
    event VerifiedUpgradeExecuted(
        address indexed proxy,
        address indexed candidate,
        bytes32 candidateCodehash,
        bytes32 indexed receiptCommitment,
        uint256 guardNonce
    );
    event GovernanceChangeStaged(bytes32 indexed calldataHash, uint256 govNonce);

    constructor(address safe_, address[3] memory attesters_) {
        if (
            safe_ == address(0) ||
            attesters_[0] == address(0) || attesters_[1] == address(0) || attesters_[2] == address(0) ||
            attesters_[0] == safe_ || attesters_[1] == safe_ || attesters_[2] == safe_ ||
            attesters_[0] == attesters_[1] || attesters_[0] == attesters_[2] || attesters_[1] == attesters_[2]
        ) revert InvalidConfiguration();

        safe = safe_;
        attester0 = attesters_[0];
        attester1 = attesters_[1];
        attester2 = attesters_[2];
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == IGUARD_ID || interfaceId == IERC165_ID;
    }

    /// Register a protected proxy or ProxyAdmin target bound to its approved specHash and org policyHash.
    function registerProtectedTarget(address callTarget, address proxy, bytes32 specHash, bytes32 policyHash) external {
        _registerProtectedTarget(callTarget, proxy, address(0), specHash, policyHash);
    }

    /// Register a protected OpenZeppelin TransparentUpgradeableProxy / ProxyAdmin target whose implementation
    /// is read via `implementationReader.getProxyImplementation(proxy)` (OZ v4 ProxyAdmin) or `implementation(proxy)`.
    function registerProtectedTargetWithReader(
        address callTarget,
        address proxy,
        address implementationReader,
        bytes32 specHash,
        bytes32 policyHash
    ) external {
        if (implementationReader == address(0) || implementationReader.code.length == 0) {
            revert InvalidConfiguration();
        }
        _registerProtectedTarget(callTarget, proxy, implementationReader, specHash, policyHash);
    }

    function _registerProtectedTarget(
        address callTarget,
        address proxy,
        address implementationReader,
        bytes32 specHash,
        bytes32 policyHash
    ) private {
        if (msg.sender != safe) revert Unauthorized();
        if (callTarget == address(0) || proxy == address(0) || specHash == bytes32(0) || policyHash == bytes32(0)) {
            revert InvalidConfiguration();
        }
        (bool readable,,) = _readTargetImplementation(proxy, implementationReader);
        if (!readable) revert InvalidConfiguration();
        ProtectedTarget storage previous = protectedTargets[callTarget];
        if (previous.active) {
            // Rebinding a protected target requires a separate attester-approved governance decision.
            _consumeGovernanceApproval(address(this), keccak256(msg.data));
            _clearStaged(previous.proxy);
        }
        isGoverned[callTarget] = true;
        isGoverned[proxy] = true;
        protectedTargets[callTarget] = ProtectedTarget({
            active: true,
            proxy: proxy,
            implementationReader: implementationReader,
            specHash: specHash,
            policyHash: policyHash
        });
        emit TargetProtected(callTarget, proxy, specHash, policyHash);
    }

    /// Legacy single-attester or Safe emergency revocation. Preserved for existing test compatibility and
    /// direct Safe multisig execution; production policies MUST require 2-of-3 quorum via `revokeReceiptWithQuorum`
    /// or Safe multisig approval.
    function revokeReceipt(bytes32 receiptCommitment) external {
        if (
            msg.sender != safe &&
            msg.sender != attester0 &&
            msg.sender != attester1 &&
            msg.sender != attester2
        ) revert Unauthorized();
        if (receiptCommitment == bytes32(0)) revert InvalidReleaseApproval();
        revokedReceipts[receiptCommitment] = true;
        emit ReceiptRevoked(receiptCommitment, msg.sender);
    }

    /// Quorum-gated receipt revocation: requires 2-of-3 attester EIP-712 signatures over
    /// `RevokeReceipt(bytes32 receiptCommitment)`.
    function revokeReceiptWithQuorum(bytes32 receiptCommitment, bytes[] calldata attesterSignatures) external {
        if (receiptCommitment == bytes32(0)) revert InvalidReleaseApproval();
        _verifyAttesters(revokeReceiptDigest(receiptCommitment), attesterSignatures);
        revokedReceipts[receiptCommitment] = true;
        emit ReceiptRevoked(receiptCommitment, msg.sender);
    }

    /// EIP-712 domain separator, recomputed per call so a chain split cannot replay signatures.
    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, DOMAIN_NAME_HASH, DOMAIN_VERSION_HASH, block.chainid, address(this)));
    }

    function _eip712Digest(bytes32 structHash) private view returns (bytes32 digest) {
        bytes32 domain = domainSeparator();
        assembly {
            let p := mload(0x40)
            mstore(p, shl(240, 0x1901))
            mstore(add(p, 2), domain)
            mstore(add(p, 34), structHash)
            digest := keccak256(p, 66)
        }
    }

    /// EIP-712 digest of `ReleaseApproval` (primary type) with `safe` and `specHash` as signed fields.
    /// A static struct ABI-encodes as its fields in order, which is EIP-712 encodeData for these types.
    function approvalDigest(ReleaseApproval calldata approval, bytes32 specHash) public view returns (bytes32) {
        return _eip712Digest(keccak256(abi.encode(RELEASE_APPROVAL_TYPEHASH, safe, specHash, approval)));
    }

    /// EIP-712 digest of `GovernanceApproval`. `target` is the Safe for Safe self-calls, this guard for
    /// target rebinding, or a protected target for an authority transfer.
    function governanceDigest(GovernanceApproval calldata approval) public view returns (bytes32) {
        return _eip712Digest(keccak256(abi.encode(GOVERNANCE_APPROVAL_TYPEHASH, safe, approval)));
    }

    /// EIP-712 digest of `RevokeReceipt(bytes32 receiptCommitment)`.
    function revokeReceiptDigest(bytes32 receiptCommitment) public view returns (bytes32) {
        bytes32 structHash;
        bytes32 typeHash = REVOKE_RECEIPT_TYPEHASH;
        assembly {
            mstore(0, typeHash)
            mstore(32, receiptCommitment)
            structHash := keccak256(0, 64)
        }
        return _eip712Digest(structHash);
    }

    function _checkExpiry(uint256 expiresAt) private view {
        if (expiresAt < block.timestamp || expiresAt > block.timestamp + MAX_APPROVAL_TTL) {
            revert ExpiredReleaseApproval();
        }
    }

    /// Stage a quorum-signed Release Receipt approval binding target, value, exact calldata hash, nonces, and expiry.
    function stageReleaseApproval(
        ReleaseApproval calldata approval,
        bytes[] calldata attesterSignatures
    ) external {
        ProtectedTarget memory target = protectedTargets[approval.callTarget];
        if (!target.active || approval.proxy != target.proxy || approval.policyHash != target.policyHash) {
            revert InvalidReleaseApproval();
        }
        if (approval.guardNonce != nonces[target.proxy]) revert InvalidReleaseApproval();
        _checkExpiry(approval.expiresAt);
        if (approval.receiptCommitment == bytes32(0)) revert InvalidReleaseApproval();
        if (revokedReceipts[approval.receiptCommitment]) revert RevokedReleaseApproval();
        if (usedReceipts[approval.receiptCommitment]) revert ReplayReleaseApproval();
        if (
            approval.candidate == address(0) ||
            approval.candidate == approval.baseline ||
            approval.candidate.code.length == 0 ||
            approval.candidate.codehash != approval.candidateCodehash
        ) revert InvalidReleaseApproval();

        _verifyAttesters(approvalDigest(approval, target.specHash), attesterSignatures);
        stagedApprovals[target.proxy] = approval;
        hasStagedApproval[target.proxy] = true;
        emit ReleaseStaged(
            target.proxy,
            approval.candidate,
            approval.candidateCodehash,
            approval.receiptCommitment,
            approval.guardNonce
        );
    }

    /// Stage an attester-quorum approval required to remove/replace this guard or enable a Safe module.
    function stageGovernanceChange(
        GovernanceApproval calldata approval,
        bytes[] calldata attesterSignatures
    ) external {
        if (approval.govNonce != govNonce) revert InvalidReleaseApproval();
        _checkExpiry(approval.expiresAt);
        _verifyAttesters(governanceDigest(approval), attesterSignatures);
        stagedGov = approval;
        hasStagedGov = true;
        emit GovernanceChangeStaged(approval.calldataHash, approval.govNonce);
    }

    function checkTransaction(
        address to,
        uint256 value,
        bytes memory data,
        Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory,
        address
    ) external override {
        if (msg.sender != safe) revert Unauthorized();
        // The attestation format has no variable Safe gas/refund fields. Only its zero-gas,
        // zero-refund execution profile can be used for governed and protected calls.
        if (safeTxGas | baseGas | gasPrice | uint160(gasToken) | uint160(address(refundReceiver)) != 0) {
            if (to == safe || to == address(this) || protectedTargets[to].active) {
                revert InvalidReleaseApproval();
            }
        }
        if (hookOpen || _activeGuard() != address(this)) revert GuardTamperingDetected();
        hookOpen = true;
        expectedGuardAfter = address(this);
        if (!_enforceGuard(to, value, data, operation)) {
            pendingSafeAuth = _safeAuthoritySnapshot();
        }
    }

    function _enforceGuard(address to, uint256 value, bytes memory data, Operation operation) private returns (bool) {
        // 1. Block every DelegateCall except a batch through the canonical MultiSendCallOnly: any other
        // DelegateCall executes code inside the Safe's storage context and could overwrite SAFE_GUARD_SLOT.
        if (operation == Operation.DelegateCall) {
            if (!_isMultiSendCallOnly(to) || value != 0) revert DelegateCallBlocked();
            _checkBatch(data);
            return false;
        }

        // 2. Intercept Safe governance boundary mutations (guard, modules, fallback, owners, threshold, module-guard).
        if (to == safe && data.length >= 4) {
            bytes4 selfSel;
            assembly { selfSel := mload(add(data, 32)) }
            bool isSingleAddrGov = (
                selfSel == SEL_SET_GUARD || selfSel == SEL_ENABLE_MODULE ||
                selfSel == SEL_SET_FALLBACK || selfSel == SEL_SET_MODULE_GUARD
            );
            bool isMultiOrThresholdGov = (
                selfSel == SEL_ADD_OWNER || selfSel == SEL_REMOVE_OWNER ||
                selfSel == SEL_SWAP_OWNER || selfSel == SEL_CHANGE_THRESHOLD ||
                selfSel == SEL_DISABLE_MODULE
            );
            if (isSingleAddrGov || isMultiOrThresholdGov) {
                if (value != 0 || (isSingleAddrGov && data.length != 36)) revert SafeSelfCallBlocked();
                if (selfSel == SEL_SET_GUARD) {
                    uint256 word;
                    assembly { word := mload(add(data, 36)) }
                    if (word > type(uint160).max) revert SafeSelfCallBlocked();
                    expectedGuardAfter = address(uint160(word));
                    if (expectedGuardAfter == address(0) && _consumeMatureRemoval()) {
                        _clearGov();
                        return true;
                    }
                }
                _consumeGovernanceApproval(safe, keccak256(data));
                return true;
            }
        }

        // 3. Enforce protected proxy/admin boundaries.
        ProtectedTarget memory target = protectedTargets[to];
        if (!target.active) return false;

        bytes4 sel;
        if (data.length >= 4) {
            assembly { sel := mload(add(data, 32)) }
        }
        bool isStandardUpgrade = (sel == SEL_UPGRADE_TO || sel == SEL_UPGRADE_TO_AND_CALL || sel == SEL_UPGRADE_AND_CALL);
        bool matchesStagedCalldata = hasStagedApproval[target.proxy] &&
            stagedApprovals[target.proxy].calldataHash == keccak256(data);

        if (isStandardUpgrade || matchesStagedCalldata) {
            _consumeUpgradeApproval(target, to, value, data);
            return false;
        }

        // 4. Authority transfer on a protected target (L-1): needs a governance approval bound to this target.
        bool isAuthorityTransfer = _isAuthoritySelector(sel);
        if (isAuthorityTransfer) {
            if (value != 0) revert UnauthorizedAuthorityMutation();
            _consumeGovernanceApproval(to, keccak256(data));
        }

        // 5. Snapshot current implementation so checkAfterExecution reverts if ANY alternate selector or
        // callback mutates it. Unless the call was an approved authority transfer, also snapshot the
        // authority readers so a non-standard owner or admin setter is caught as well.
        (bool okImpl, address currentImpl, bytes32 currentCodehash) = _readTargetImplementation(target.proxy, target.implementationReader);
        if (!okImpl) revert InvalidReleaseApproval();
        pending = PendingCheck({
            active: true,
            isUpgrade: false,
            proxy: target.proxy,
            implementationReader: target.implementationReader,
            expectedImpl: currentImpl,
            expectedImplCodehash: currentCodehash,
            receiptCommitment: bytes32(0),
            guardNonce: 0
        });
        if (!isAuthorityTransfer) {
            pendingAuthorityTarget = to;
            pendingAuthority = _authoritySnapshot(to, target.proxy, target.implementationReader);
        }
        return false;
    }

    function _isAuthoritySelector(bytes4 sel) private pure returns (bool) {
        return sel == SEL_TRANSFER_OWNERSHIP || sel == SEL_CHANGE_PROXY_ADMIN || sel == SEL_CHANGE_ADMIN ||
            sel == SEL_GRANT_ROLE || sel == SEL_BEGIN_ADMIN_TRANSFER || sel == SEL_SET_PENDING_ADMIN ||
            sel == SEL_RENOUNCE_OWNERSHIP || sel == SEL_ACCEPT_OWNERSHIP ||
            sel == SEL_REVOKE_ROLE || sel == SEL_RENOUNCE_ROLE;
    }

    /// Hash of the raw return data of `owner()` on the call target and the proxy, and of
    /// `getProxyAdmin(proxy)` on the reader. A failed read hashes as empty, so the snapshot is stable
    /// for targets without these getters and changes whenever one of them reports a new authority.
    /// Role membership (AccessControl) has no enumerable getter; `grantRole` is gated by selector instead.
    function _authoritySnapshot(address callTarget, address proxy, address reader) private view returns (bytes32) {
        return keccak256(abi.encode(
            _returnHash(callTarget, 0x8da5cb5b, address(0)),
            proxy == callTarget ? bytes32(0) : _returnHash(proxy, 0x8da5cb5b, address(0)),
            reader == address(0) ? bytes32(0) : _returnHash(reader, 0xf3b7dead, proxy)
        ));
    }

    /// keccak256 of the return data of `to.staticcall(sel ++ arg)`, or of empty bytes if the call fails.
    /// `arg` is ignored by zero-argument getters.
    function _returnHash(address to, bytes4 sel, address arg) private view returns (bytes32 h) {
        assembly {
            let p := mload(0x40)
            mstore(p, sel)
            mstore(add(p, 4), arg)
            let ok := staticcall(gas(), to, p, 36, 0, 0)
            let size := mul(ok, returndatasize())
            returndatacopy(p, 0, size)
            h := keccak256(p, size)
        }
    }

    function _isMultiSendCallOnly(address to) internal view virtual returns (bool) {
        return to == MULTI_SEND_CALL_ONLY && to.codehash == MULTI_SEND_CALL_ONLY_CODEHASH;
    }

    /// Walk `multiSend(bytes)` the way MultiSendCallOnly 1.4.1 does and reject the batch if any inner call
    /// reaches the Safe (including `to == address(0)`, which MultiSend maps to the Safe), this guard, or a
    /// protected target or proxy. Only the canonical ABI layout (offset 0x20, no trailing bytes) is accepted.
    /// Governed and protected calls stay single Safe transactions.
    function _checkBatch(bytes memory data) private view {
        bytes4 sel;
        uint256 offset;
        uint256 n;
        if (data.length >= 68) {
            assembly {
                sel := mload(add(data, 32))
                offset := mload(add(data, 36))
                n := mload(add(data, 68))
            }
        }
        if (sel != SEL_MULTI_SEND || offset != 32 || data.length < 68 + n || data.length - 68 - n >= 32) {
            revert DelegateCallBlocked();
        }
        uint256 i;
        // Unchecked: every subtraction is preceded by its bound check, and i + 85 + len <= n.
        unchecked { while (i < n) {
            // operation (1) | to (20) | value (32) | dataLength (32) | data
            if (n - i < 85) revert BatchTouchesGovernedTarget();
            uint256 op;
            address innerTo;
            uint256 len;
            assembly {
                let p := add(add(data, 100), i)
                op := shr(248, mload(p))
                innerTo := shr(96, mload(add(p, 1)))
                len := mload(add(p, 53))
            }
            if (op != 0 || len > n - i - 85) revert BatchTouchesGovernedTarget();
            if (
                innerTo == address(0) || innerTo == safe || innerTo == address(this) || isGoverned[innerTo]
            ) revert BatchTouchesGovernedTarget();
            i += 85 + len;
        } }
    }

    function _consumeUpgradeApproval(
        ProtectedTarget memory target,
        address to,
        uint256 value,
        bytes memory data
    ) private {
        if (!hasStagedApproval[target.proxy]) revert MissingReleaseApproval();
        ReleaseApproval storage approval = stagedApprovals[target.proxy];

        if (revokedReceipts[approval.receiptCommitment]) revert RevokedReleaseApproval();
        if (usedReceipts[approval.receiptCommitment]) revert ReplayReleaseApproval();
        if (approval.expiresAt < block.timestamp) revert ExpiredReleaseApproval();
        if (
            approval.callTarget != to ||
            approval.value != value ||
            approval.calldataHash != keccak256(data) ||
            approval.policyHash != target.policyHash ||
            approval.guardNonce != nonces[target.proxy] ||
            approval.candidate.code.length == 0 ||
            approval.candidate.codehash != approval.candidateCodehash
        ) revert InvalidReleaseApproval();

        _verifySafeNonce(approval.safeNonce);

        (bool okImpl, address currentImpl, bytes32 currentCodehash) = _readTargetImplementation(target.proxy, target.implementationReader);
        if (!okImpl || currentImpl != approval.baseline || currentCodehash != approval.baselineCodehash) {
            revert InvalidReleaseApproval();
        }

        uint256 executedNonce = nonces[target.proxy]++;
        usedReceipts[approval.receiptCommitment] = true;
        pending = PendingCheck({
            active: true,
            isUpgrade: true,
            proxy: target.proxy,
            implementationReader: target.implementationReader,
            expectedImpl: approval.candidate,
            expectedImplCodehash: approval.candidateCodehash,
            receiptCommitment: approval.receiptCommitment,
            guardNonce: executedNonce
        });
        // `approval` points at storage: clear it only after the pending check has copied its fields.
        _clearStaged(target.proxy);
    }

    function _clearStaged(address proxy) private {
        delete hasStagedApproval[proxy];
        delete stagedApprovals[proxy];
    }

    function _clearGov() private {
        delete hasStagedGov;
        delete stagedGov;
        govNonce++;
    }

    function checkAfterExecution(bytes32, bool success) external override {
        if (msg.sender != safe) revert Unauthorized();

        if (!hookOpen) revert GuardTamperingDetected();
        address expected = success ? expectedGuardAfter : address(this);
        if (_activeGuard() != expected) revert GuardTamperingDetected();
        hookOpen = false;
        delete expectedGuardAfter;
        if (expected != address(this)) _afterGuardRemoval();

        bytes32 safeAuth = pendingSafeAuth;
        delete pendingSafeAuth;
        if (success && safeAuth != bytes32(0) && _safeAuthoritySnapshot() != safeAuth) {
            revert UnauthorizedAuthorityMutation();
        }

        if (!pending.active) return;
        PendingCheck memory check = pending;
        address authorityTarget = pendingAuthorityTarget;
        bytes32 authority = pendingAuthority;
        delete pending;
        delete pendingAuthorityTarget;
        delete pendingAuthority;
        if (!success) return;

        (bool readable, address impl, bytes32 runtime) = _readTargetImplementation(check.proxy, check.implementationReader);
        if (!readable || impl != check.expectedImpl || runtime != check.expectedImplCodehash) {
            if (check.isUpgrade) revert PostUpgradeVerificationFailed();
            revert UnauthorizedImplementationMutation();
        }
        if (
            authorityTarget != address(0) &&
            _authoritySnapshot(authorityTarget, check.proxy, check.implementationReader) != authority
        ) revert UnauthorizedAuthorityMutation();
        if (check.isUpgrade) {
            emit VerifiedUpgradeExecuted(check.proxy, impl, runtime, check.receiptCommitment, check.guardNonce);
        }
    }

    /// Low-level call to `ISafeIntrospection(safe).getStorageAt(offset, length)` returning the
    /// raw ABI-unwrapped storage words pointer (length == count * 32) at scratch memory.
    function _safeStorageWords(uint256 offset, uint256 count) private view returns (uint256 dataPtr) {
        address target = safe;
        uint256 expectedBytes = count * 32;
        bool valid;
        assembly {
            let p := mload(0x40)
            mstore(p, shl(224, 0x5624b25b)) // getStorageAt(uint256,uint256)
            mstore(add(p, 4), offset)
            mstore(add(p, 36), count)
            let ok := staticcall(gas(), target, p, 68, 0, 0)
            let rd := returndatasize()
            if and(ok, iszero(lt(rd, add(64, expectedBytes)))) {
                returndatacopy(p, 0, add(64, expectedBytes))
                if and(eq(mload(p), 32), eq(mload(add(p, 32)), expectedBytes)) {
                    dataPtr := add(p, 64)
                    valid := 1
                }
            }
        }
        if (!valid) revert GuardTamperingDetected();
    }

    function _activeGuard() internal view returns (address guardAddr) {
        uint256 p = _safeStorageWords(SAFE_GUARD_SLOT, 1);
        uint256 word;
        assembly { word := mload(p) }
        if (word > type(uint160).max) revert GuardTamperingDetected();
        guardAddr = address(uint160(word));
    }

    /// Hash of Safe storage slots 3 (`ownerCount`) and 4 (`threshold`) so indirect mutations revert.
    function _safeAuthoritySnapshot() private view returns (bytes32 h) {
        uint256 p = _safeStorageWords(3, 2);
        assembly { h := keccak256(p, 64) }
    }

    function _consumeGovernanceApproval(address target, bytes32 calldataHash) private {
        if (!hasStagedGov) revert SafeSelfCallBlocked();
        GovernanceApproval storage g = stagedGov;
        if (g.expiresAt < block.timestamp) revert ExpiredReleaseApproval();
        if (g.govNonce != govNonce || g.target != target || g.calldataHash != calldataHash) revert SafeSelfCallBlocked();
        _verifySafeNonce(g.safeNonce);
        _clearGov();
    }

    function _consumeMatureRemoval() internal virtual returns (bool) { return false; }
    function _afterGuardRemoval() internal virtual {}

    function _staticcallWord(address to, bytes4 sel, address arg, uint256 callLen)
        private
        view
        returns (bool ok, uint256 word)
    {
        assembly {
            let p := mload(0x40)
            mstore(p, sel)
            mstore(add(p, 4), arg)
            let s := staticcall(gas(), to, p, callLen, p, 32)
            if and(s, eq(returndatasize(), 32)) {
                ok := 1
                word := mload(p)
            }
        }
    }

    /// Safe v1.3 / v1.4 increments `nonce` BEFORE invoking `guard.checkTransaction`.
    /// Therefore `ISafe(safe).nonce()` equals `txSafeNonce + 1` during `checkTransaction`.
    function _verifySafeNonce(uint256 expectedTxSafeNonce) private view {
        (bool ok, uint256 curNonce) = _staticcallWord(safe, ISafeIntrospection.nonce.selector, address(0), 4);
        if (!ok || curNonce != expectedTxSafeNonce + 1) {
            revert InvalidReleaseApproval();
        }
    }

    function _readTargetImplementation(address proxy, address reader)
        private
        view
        returns (bool ok, address impl, bytes32 codehash)
    {
        uint256 word;
        if (reader == address(0)) {
            (ok, word) = _staticcallWord(proxy, 0x5c60da1b, address(0), 4);
        } else {
            // Support OpenZeppelin ProxyAdmin.getProxyImplementation(address) (0x204e1c7a)
            // and custom adapter implementation(address) (0x1fde8701).
            (ok, word) = _staticcallWord(reader, 0x204e1c7a, proxy, 36);
            if (!ok) {
                (ok, word) = _staticcallWord(reader, 0x1fde8701, proxy, 36);
            }
        }
        if (!ok || word > type(uint160).max) return (false, address(0), bytes32(0));
        impl = address(uint160(word));
        if (impl.code.length == 0) return (false, address(0), bytes32(0));
        codehash = impl.codehash;
    }

    function _verifyAttesters(bytes32 digest, bytes[] calldata signatures) private view {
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

/// Optional recovery profile for a newly deployed guard. Both governance bodies must participate:
/// the independent recovery authority opens a time-limited removal window, then Safe owners execute
/// exactly setGuard(address(0)). The authority cannot execute Safe calls or choose a replacement.
contract RecoverableSafeReleaseGuard is SafeReleaseGuard {
    uint256 public constant RECOVERY_WINDOW = 7 days;
    address public immutable recoveryAuthority;
    uint48 public immutable recoveryDelay;
    uint256 public recoveryAvailableAt;

    event RecoveryScheduled(uint256 availableAt, uint256 expiresAt);
    event RecoveryCancelled();
    event RecoveryAuthorizationConsumed();

    constructor(address safe_, address[3] memory attesters_, address recoveryAuthority_, uint48 recoveryDelay_)
        SafeReleaseGuard(safe_, attesters_)
    {
        if (recoveryAuthority_.code.length == 0 || recoveryAuthority_ == safe_ ||
            recoveryAuthority_ == attesters_[0] || recoveryAuthority_ == attesters_[1] ||
            recoveryAuthority_ == attesters_[2] || recoveryDelay_ < 2 days || recoveryDelay_ > 30 days) {
            revert InvalidConfiguration();
        }
        recoveryAuthority = recoveryAuthority_;
        recoveryDelay = recoveryDelay_;
    }

    function scheduleRecovery() external {
        if (msg.sender != recoveryAuthority) revert Unauthorized();
        if (_activeGuard() != address(this) || (recoveryAvailableAt != 0 &&
            block.timestamp <= recoveryAvailableAt + RECOVERY_WINDOW)) revert InvalidConfiguration();
        recoveryAvailableAt = block.timestamp + recoveryDelay;
        emit RecoveryScheduled(recoveryAvailableAt, recoveryAvailableAt + RECOVERY_WINDOW);
    }

    function cancelRecovery() external {
        if (msg.sender != safe && msg.sender != recoveryAuthority) revert Unauthorized();
        if (recoveryAvailableAt == 0) revert InvalidConfiguration();
        delete recoveryAvailableAt;
        emit RecoveryCancelled();
    }

    function _consumeMatureRemoval() internal override returns (bool) {
        uint256 opens = recoveryAvailableAt;
        if (opens == 0 || block.timestamp < opens || block.timestamp > opens + RECOVERY_WINDOW) return false;
        delete recoveryAvailableAt;
        emit RecoveryAuthorizationConsumed();
        return true;
    }

    function _afterGuardRemoval() internal override {
        if (recoveryAvailableAt != 0) {
            delete recoveryAvailableAt;
            emit RecoveryCancelled();
        }
    }
}
