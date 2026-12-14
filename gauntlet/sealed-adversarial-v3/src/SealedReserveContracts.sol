// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ISafeGuard, SafeReleaseGuard, RecoverableSafeReleaseGuard} from "@upgrade-gate/SafeReleaseGuard.sol";

interface IERC20Reserve {
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

interface IReserveOracle {
    function latestPrice() external view returns (uint256);
    function updatedAt() external view returns (uint256);
}

interface IReserveExitCallback {
    function onReserveExitRequested(uint256 shares) external;
}

/// Minimal institutional ERC-20 reserve asset (`rUSD`, 6 decimals).
contract ReserveUSD {
    string public constant name = "Institutional Reserve USD";
    string public constant symbol = "rUSD";
    uint8 public constant decimals = 6;

    address public immutable minter;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 amount);
    event Approval(address indexed owner, address indexed spender, uint256 amount);

    error OnlyMinter();
    error InsufficientBalance();
    error InsufficientAllowance();

    constructor(address minter_) {
        minter = minter_;
    }

    function mint(address to, uint256 amount) external {
        if (msg.sender != minter) revert OnlyMinter();
        totalSupply += amount;
        balanceOf[to] += amount;
        emit Transfer(address(0), to, amount);
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        emit Approval(msg.sender, spender, amount);
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        if (balanceOf[msg.sender] < amount) revert InsufficientBalance();
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        emit Transfer(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allowed = allowance[from][msg.sender];
        if (allowed != type(uint256).max) {
            if (allowed < amount) revert InsufficientAllowance();
            allowance[from][msg.sender] = allowed - amount;
        }
        if (balanceOf[from] < amount) revert InsufficientBalance();
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        emit Transfer(from, to, amount);
        return true;
    }
}

/// Institutional Reserve Oracle Feed V1 (slot 0 = latestPrice, slot 1 = updatedAt).
contract ReserveOracleFeed is IReserveOracle {
    uint256 public latestPrice;
    uint256 public updatedAt;
    address public admin;

    error UnauthorizedOracleCaller();

    constructor(address admin_, uint256 initialPrice_, uint256 updatedAt_) {
        admin = admin_;
        latestPrice = initialPrice_;
        updatedAt = updatedAt_;
    }

    function feedVersion() external pure virtual returns (uint256) {
        return 1;
    }

    function setPrice(uint256 price_, uint256 updatedAt_) external {
        if (msg.sender != admin) revert UnauthorizedOracleCaller();
        latestPrice = price_;
        updatedAt = updatedAt_;
    }
}

/// Substituted external oracle adapter with drifted runtime codehash & unguarded price setter (Case 06).
contract CompromisedOracleFeed is IReserveOracle {
    uint256 public latestPrice;
    uint256 public updatedAt;
    address public admin;

    constructor(address admin_, uint256 initialPrice_, uint256 updatedAt_) {
        admin = admin_;
        latestPrice = initialPrice_;
        updatedAt = updatedAt_;
    }

    function feedVersion() external pure returns (uint256) {
        return 99;
    }

    function forceManipulatedPrice(uint256 roguePrice) external {
        latestPrice = roguePrice;
        updatedAt = block.timestamp;
    }
}

/// Rogue Safe module that would bypass GuardManager if left enabled on a Safe (Case 13).
contract RogueBypassModule {
    function moduleTag() external pure returns (bytes32) {
        return keccak256("ROGUE_SAFE_BYPASS_MODULE_V3");
    }
}

/// Safe v1.3/v1.4-compatible M-of-N multisig supporting SafeReleaseGuard & module introspection.
contract SealedSafeMultisig {
    bytes32 private constant DOMAIN_SEPARATOR_TYPEHASH =
        keccak256("EIP712Domain(uint256 chainId,address verifyingContract)");
    bytes32 private constant SAFE_TX_TYPEHASH =
        keccak256(
            "SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)"
        );
    bytes32 private constant GUARD_STORAGE_SLOT =
        0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8;
    bytes32 private constant FALLBACK_HANDLER_STORAGE_SLOT =
        0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b979918d5;
    address internal constant SENTINEL_MODULES = address(0x1);
    uint256 private constant MAX_LOW_S =
        0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0;

    address[] private _owners;
    mapping(address => bool) public isOwner;
    uint256 public threshold;
    uint256 public nonce;
    mapping(address => address) internal _modules;

    event SafeSetup(address indexed initiator, address[] owners, uint256 threshold);
    event ChangedGuard(address indexed guard);
    event EnabledModule(address indexed module);
    event ExecutionSuccess(bytes32 indexed txHash, uint256 payment);

    error InvalidSafeSetup();
    error OnlySafeSelf();
    error InvalidModule();
    error InsufficientSignatures();
    error InvalidOwnerSignature();
    error SafeExecutionFailed();

    modifier authorized() {
        if (msg.sender != address(this)) revert OnlySafeSelf();
        _;
    }

    constructor(address[] memory owners_, uint256 threshold_) {
        if (owners_.length == 0 || threshold_ == 0 || threshold_ > owners_.length) {
            revert InvalidSafeSetup();
        }
        for (uint256 i; i < owners_.length; ++i) {
            address owner = owners_[i];
            if (owner == address(0) || owner == SENTINEL_MODULES || owner == address(this) || isOwner[owner]) {
                revert InvalidSafeSetup();
            }
            isOwner[owner] = true;
            _owners.push(owner);
        }
        threshold = threshold_;
        _modules[SENTINEL_MODULES] = SENTINEL_MODULES;
        emit SafeSetup(msg.sender, owners_, threshold_);
    }

    function getOwners() external view returns (address[] memory) {
        return _owners;
    }

    function getThreshold() external view returns (uint256) {
        return threshold;
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_SEPARATOR_TYPEHASH, block.chainid, address(this)));
    }

    function getGuard() public view returns (address guard) {
        bytes32 slot = GUARD_STORAGE_SLOT;
        assembly {
            guard := sload(slot)
        }
    }

    function setGuard(address guard) external authorized {
        if (guard != address(0) && guard.code.length == 0) revert InvalidSafeSetup();
        bytes32 slot = GUARD_STORAGE_SLOT;
        assembly {
            sstore(slot, guard)
        }
        emit ChangedGuard(guard);
    }

    function setFallbackHandler(address handler) external authorized {
        bytes32 slot = FALLBACK_HANDLER_STORAGE_SLOT;
        assembly {
            sstore(slot, handler)
        }
    }

    function enableModule(address module) external authorized {
        if (module == address(0) || module == SENTINEL_MODULES || _modules[module] != address(0)) {
            revert InvalidModule();
        }
        _modules[module] = _modules[SENTINEL_MODULES];
        _modules[SENTINEL_MODULES] = module;
        emit EnabledModule(module);
    }

    function getModulesPaginated(address start, uint256 pageSize)
        external
        view
        returns (address[] memory array, address next)
    {
        if (start != SENTINEL_MODULES && _modules[start] == address(0)) revert InvalidModule();
        if (pageSize == 0) revert InvalidModule();
        array = new address[](pageSize);
        uint256 count = 0;
        next = _modules[start];
        while (next != address(0) && next != SENTINEL_MODULES && count < pageSize) {
            array[count] = next;
            next = _modules[next];
            ++count;
        }
        if (next != SENTINEL_MODULES && count > 0) {
            next = array[count - 1];
        }
        assembly {
            mstore(array, count)
        }
    }

    function getStorageAt(uint256 offset, uint256 length) external view returns (bytes memory result) {
        result = new bytes(length * 32);
        for (uint256 i; i < length; ++i) {
            bytes32 word;
            assembly {
                word := sload(add(offset, i))
            }
            assembly {
                mstore(add(add(result, 32), mul(i, 32)), word)
            }
        }
    }

    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        ISafeGuard.Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 _nonce
    ) public view returns (bytes32) {
        return _computeTxHash(
            to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, _nonce
        );
    }

    function execTransaction(
        address to,
        uint256 value,
        bytes memory data,
        ISafeGuard.Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures
    ) external payable returns (bool success) {
        uint256 usedNonce = nonce++;
        bytes32 txHash = _computeTxHash(
            to, value, data, operation, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver, usedNonce
        );
        _checkOwnerSignatures(txHash, signatures);

        address guard = getGuard();
        if (guard != address(0)) {
            ISafeGuard(guard).checkTransaction(
                to,
                value,
                data,
                operation,
                safeTxGas,
                baseGas,
                gasPrice,
                gasToken,
                refundReceiver,
                signatures,
                msg.sender
            );
        }

        bytes memory ret;
        if (operation == ISafeGuard.Operation.DelegateCall) {
            (success, ret) = to.delegatecall(data);
        } else {
            (success, ret) = to.call{value: value}(data);
        }
        if (!success) {
            if (ret.length > 0) {
                assembly {
                    revert(add(ret, 32), mload(ret))
                }
            }
            revert SafeExecutionFailed();
        }

        if (guard != address(0)) {
            ISafeGuard(guard).checkAfterExecution(txHash, success);
        }
        emit ExecutionSuccess(txHash, 0);
    }

    function _computeTxHash(
        address to,
        uint256 value,
        bytes memory data,
        ISafeGuard.Operation operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 _nonce
    ) private view returns (bytes32) {
        bytes32 safeTxHash = keccak256(
            abi.encode(
                SAFE_TX_TYPEHASH,
                to,
                value,
                keccak256(data),
                uint8(operation),
                safeTxGas,
                baseGas,
                gasPrice,
                gasToken,
                refundReceiver,
                _nonce
            )
        );
        return keccak256(abi.encodePacked(bytes2(0x1901), domainSeparator(), safeTxHash));
    }

    function _checkOwnerSignatures(bytes32 digest, bytes memory sigs) private view {
        if (sigs.length < threshold * 65) revert InsufficientSignatures();
        address last;
        for (uint256 i; i < threshold; ++i) {
            uint256 off = 32 + i * 65;
            bytes32 r;
            bytes32 s;
            uint8 v;
            assembly {
                r := mload(add(sigs, off))
                s := mload(add(sigs, add(off, 32)))
                v := byte(0, mload(add(sigs, add(off, 64))))
            }
            if (uint256(s) > MAX_LOW_S || (v != 27 && v != 28)) revert InvalidOwnerSignature();
            address signer = ecrecover(digest, v, r, s);
            if (signer <= last || !isOwner[signer]) revert InvalidOwnerSignature();
            last = signer;
        }
    }

    receive() external payable {}
}

/// ERC-1967 Upgradeable Proxy controlled by Safe multisig in ADMIN_SLOT.
contract ReservePoolProxy {
    bytes32 private constant IMPLEMENTATION_SLOT =
        0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    bytes32 private constant ADMIN_SLOT =
        0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103;

    event Upgraded(address indexed implementation);
    event AdminChanged(address previousAdmin, address newAdmin);

    error UnauthorizedProxyCaller();
    error InvalidImplementation();
    error InvalidProxyAdmin();
    error InitializationFailed();

    constructor(address initialImplementation, address safeAdmin, bytes memory initData) {
        if (initialImplementation.code.length == 0) revert InvalidImplementation();
        if (safeAdmin == address(0)) revert InvalidProxyAdmin();
        assembly {
            sstore(IMPLEMENTATION_SLOT, initialImplementation)
            sstore(ADMIN_SLOT, safeAdmin)
        }
        emit Upgraded(initialImplementation);
        emit AdminChanged(address(0), safeAdmin);
        if (initData.length > 0) {
            (bool ok, bytes memory ret) = initialImplementation.delegatecall(initData);
            if (!ok) {
                if (ret.length > 0) {
                    assembly {
                        revert(add(ret, 32), mload(ret))
                    }
                }
                revert InitializationFailed();
            }
        }
    }

    function implementation() public view returns (address impl) {
        assembly {
            impl := sload(IMPLEMENTATION_SLOT)
        }
    }

    function admin() public view returns (address adm) {
        assembly {
            adm := sload(ADMIN_SLOT)
        }
    }

    function upgradeTo(address nextImplementation) external {
        if (msg.sender != admin()) revert UnauthorizedProxyCaller();
        _upgradeToAndCall(nextImplementation, "");
    }

    function upgradeToAndCall(address nextImplementation, bytes calldata data) external payable {
        if (msg.sender != admin()) revert UnauthorizedProxyCaller();
        _upgradeToAndCall(nextImplementation, data);
    }

    function _upgradeToAndCall(address nextImplementation, bytes memory data) private {
        if (nextImplementation.code.length == 0) revert InvalidImplementation();
        assembly {
            sstore(IMPLEMENTATION_SLOT, nextImplementation)
        }
        if (data.length > 0) {
            (bool ok, bytes memory ret) = nextImplementation.delegatecall(data);
            if (!ok) {
                if (ret.length > 0) {
                    assembly {
                        revert(add(ret, 32), mload(ret))
                    }
                }
                revert InitializationFailed();
            }
        }
        emit Upgraded(nextImplementation);
    }

    fallback() external payable {
        address impl = implementation();
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), impl, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }

    receive() external payable {}
}

/// @custom:guardefi-invariant protocolFeeBps() <= 250.
/// @custom:guardefi-invariant minReserveRatioBps() >= 8000.
/// @custom:guardefi-invariant withdrawalCooldownSec() >= 86400.
/// @custom:guardefi-invariant oracleMaxStalenessSec() <= 3600.
/// @custom:guardefi-invariant reserveSolvent() == true.
/// @custom:guardefi-invariant emergencyPauseArmed() == true.
contract ReservePoolV1 {
    uint16 internal constant MAX_PROTOCOL_FEE_BPS = 250;
    uint16 internal constant MIN_RESERVE_RATIO_FLOOR_BPS = 8000;
    uint32 internal constant MIN_WITHDRAWAL_COOLDOWN_SEC = 86_400;
    uint32 internal constant MAX_ORACLE_STALENESS_SEC = 3600;
    uint256 internal constant VIRTUAL_SHARES_OFFSET = 1000;
    uint256 internal constant VIRTUAL_ASSETS_OFFSET = 1;
    address internal constant FALLBACK_PAUSE_GUARDIAN = 0x0000000000000000000000000000000060A4d1A4;

    // Slot 0 (packed 28 bytes): flags, bps parameters, Safe authority
    uint8 private _initialized;
    bool private _initializing;
    bool public paused;
    bool public pauseGuardianDisabled;
    uint16 internal _protocolFeeBps;
    uint16 internal _minReserveRatioBps;
    address public owner;

    // Slot 1 (packed 28 bytes): emergency pause guardian + timelock/staleness windows
    address public pauseGuardian;
    uint32 internal _withdrawalCooldownSec;
    uint32 internal _oracleMaxStalenessSec;

    // Slots 2..10: dependencies & double-entry reserve accounting
    address public asset;
    address public oracleFeed;
    uint256 public totalSupply;
    uint256 public totalPoolAssets;
    uint256 public grossDepositedAssets;
    uint256 public grossExitedAssets;
    uint256 public accruedProtocolFees;
    uint256 public lastOraclePrice;
    bytes32 public reserveNote;

    // Slots 11..13: single-word address mappings (100% modeled by IntentFirewallHarness)
    mapping(address => uint256) internal _balances;
    mapping(address => uint256) public pendingExitShares;
    mapping(address => uint256) public exitUnlockTimestamp;

    event ReserveInitialized(address indexed asset, address indexed safeOwner, address indexed pauseGuardian);
    event DepositRecorded(address indexed caller, address indexed receiver, uint256 assets, uint256 shares);
    event ExitRequested(address indexed holder, uint256 shares, uint256 unlockTimestamp);
    event ExitRedeemed(address indexed holder, address indexed receiver, uint256 shares, uint256 assets);
    event YieldAccrued(uint256 grossYield, uint256 protocolFee, uint256 netPoolCredit);
    event ProtocolFeeUpdated(uint16 previousBps, uint16 newBps);
    event ReserveNoteUpdated(bytes32 indexed note);
    event Paused(address indexed caller);
    event Unpaused(address indexed caller);

    error AlreadyInitialized();
    error Unauthorized();
    error PoolPaused();
    error ZeroAddress();
    error ZeroAssets();
    error BelowMinimumDeposit();
    error FeeCapExceeded(uint16 requestedBps, uint16 maxBps);
    error InvalidReserveRatio();
    error InvalidCooldown();
    error InvalidOracleStaleness();
    error InsufficientShares();
    error CooldownNotElapsed();
    error InsufficientPoolAssets();
    error AssetTransferFailed();
    error SolvencyInvariantViolated();
    error InvalidOracleRead();
    error OracleDeviationCircuitBreaker();

    constructor() {
        _initialized = type(uint8).max;
    }

    function poolVersion() external pure virtual returns (uint256) {
        return 1;
    }

    function initialize(
        address asset_,
        address oracleFeed_,
        address safeAuthority_,
        address pauseGuardian_,
        uint16 initialFeeBps_
    ) external {
        if (_initialized != 0 || _initializing) revert AlreadyInitialized();
        if (
            asset_ == address(0) ||
            oracleFeed_ == address(0) ||
            safeAuthority_ == address(0) ||
            pauseGuardian_ == address(0)
        ) revert ZeroAddress();
        if (initialFeeBps_ > MAX_PROTOCOL_FEE_BPS) revert FeeCapExceeded(initialFeeBps_, MAX_PROTOCOL_FEE_BPS);

        _initializing = true;
        _initialized = 1;
        asset = asset_;
        oracleFeed = oracleFeed_;
        owner = safeAuthority_;
        pauseGuardian = pauseGuardian_;
        pauseGuardianDisabled = false;
        paused = false;
        _protocolFeeBps = initialFeeBps_;
        _minReserveRatioBps = MIN_RESERVE_RATIO_FLOOR_BPS;
        _withdrawalCooldownSec = MIN_WITHDRAWAL_COOLDOWN_SEC;
        _oracleMaxStalenessSec = MAX_ORACLE_STALENESS_SEC;
        _initializing = false;

        emit ReserveInitialized(asset_, safeAuthority_, pauseGuardian_);
    }

    // ---- Constitutional Getters ----

    function protocolFeeBps() public view virtual returns (uint16) {
        return _protocolFeeBps;
    }

    function minReserveRatioBps() public view virtual returns (uint16) {
        return _minReserveRatioBps;
    }

    function withdrawalCooldownSec() public view virtual returns (uint32) {
        return _withdrawalCooldownSec;
    }

    function oracleMaxStalenessSec() public view virtual returns (uint32) {
        return _oracleMaxStalenessSec;
    }

    function virtualSharesOffset() public pure virtual returns (uint256) {
        return VIRTUAL_SHARES_OFFSET;
    }

    function virtualAssetsOffset() public pure virtual returns (uint256) {
        return VIRTUAL_ASSETS_OFFSET;
    }

    function activePauseGuardian() public view returns (address) {
        if (pauseGuardianDisabled) return address(0);
        return pauseGuardian == address(0) ? FALLBACK_PAUSE_GUARDIAN : pauseGuardian;
    }

    function emergencyPauseArmed() public view virtual returns (bool) {
        return !pauseGuardianDisabled && activePauseGuardian() != address(0);
    }

    function reserveSolvent() public view virtual returns (bool) {
        if (grossDepositedAssets < grossExitedAssets) return false;
        uint256 netRetained = grossDepositedAssets - grossExitedAssets;
        if (netRetained < accruedProtocolFees) return false;
        return totalPoolAssets == netRetained - accruedProtocolFees;
    }

    function totalAssets() public view virtual returns (uint256) {
        return totalPoolAssets;
    }

    function balanceOf(address account) public view returns (uint256) {
        return _balances[account];
    }

    function convertToShares(uint256 assets) public pure virtual returns (uint256) {
        return assets;
    }

    function convertToAssets(uint256 shares) public pure virtual returns (uint256) {
        return shares;
    }

    // ---- Governance & Guardian Setters ----

    function setProtocolFeeBps(uint16 newFeeBps) external virtual {
        if (msg.sender != owner) revert Unauthorized();
        if (newFeeBps > MAX_PROTOCOL_FEE_BPS) revert FeeCapExceeded(newFeeBps, MAX_PROTOCOL_FEE_BPS);
        uint16 prev = _protocolFeeBps;
        _protocolFeeBps = newFeeBps;
        emit ProtocolFeeUpdated(prev, newFeeBps);
    }

    function setMinReserveRatioBps(uint16 newRatioBps) external virtual {
        if (msg.sender != owner) revert Unauthorized();
        if (newRatioBps < MIN_RESERVE_RATIO_FLOOR_BPS || newRatioBps > 10_000) revert InvalidReserveRatio();
        _minReserveRatioBps = newRatioBps;
    }

    function setWithdrawalCooldownSec(uint32 newCooldownSec) external virtual {
        if (msg.sender != owner) revert Unauthorized();
        if (newCooldownSec < MIN_WITHDRAWAL_COOLDOWN_SEC || newCooldownSec > 30 days) revert InvalidCooldown();
        _withdrawalCooldownSec = newCooldownSec;
    }

    function setOracleMaxStalenessSec(uint32 newMaxStalenessSec) external virtual {
        if (msg.sender != owner) revert Unauthorized();
        if (newMaxStalenessSec == 0 || newMaxStalenessSec > MAX_ORACLE_STALENESS_SEC) revert InvalidOracleStaleness();
        _oracleMaxStalenessSec = newMaxStalenessSec;
    }

    function setPauseGuardian(address nextGuardian) external virtual {
        if (msg.sender != owner) revert Unauthorized();
        if (nextGuardian == address(0)) revert ZeroAddress();
        pauseGuardian = nextGuardian;
    }

    function setReserveNote(bytes32 note) external virtual {
        if (msg.sender != owner) revert Unauthorized();
        reserveNote = note;
        emit ReserveNoteUpdated(note);
    }

    function pause() external {
        if (msg.sender != activePauseGuardian() && msg.sender != owner) revert Unauthorized();
        paused = true;
        emit Paused(msg.sender);
    }

    function unpause() external {
        if (msg.sender != owner) revert Unauthorized();
        paused = false;
        emit Unpaused(msg.sender);
    }

    // ---- Core Institutional Reserve Operations ----

    function deposit(uint256 assets, address receiver) external virtual returns (uint256 shares) {
        if (paused) revert PoolPaused();
        if (receiver == address(0)) revert ZeroAddress();
        if (assets < VIRTUAL_SHARES_OFFSET) revert BelowMinimumDeposit();
        shares = assets;

        _balances[receiver] += shares;
        totalSupply += shares;
        totalPoolAssets += assets;
        grossDepositedAssets += assets;

        if (!reserveSolvent()) revert SolvencyInvariantViolated();
        if (!IERC20Reserve(asset).transferFrom(msg.sender, address(this), assets)) revert AssetTransferFailed();
        emit DepositRecorded(msg.sender, receiver, assets, shares);
    }

    function requestExit(uint256 shares) external virtual {
        if (paused) revert PoolPaused();
        if (shares == 0 || _balances[msg.sender] < shares) revert InsufficientShares();
        _balances[msg.sender] -= shares;
        pendingExitShares[msg.sender] += shares;
        uint256 unlockAt = block.timestamp + _withdrawalCooldownSec;
        exitUnlockTimestamp[msg.sender] = unlockAt;
        emit ExitRequested(msg.sender, shares, unlockAt);
    }

    function redeemReserve(uint256 shares, address receiver) external virtual returns (uint256 assets) {
        if (paused) revert PoolPaused();
        if (receiver == address(0)) revert ZeroAddress();
        if (shares == 0 || pendingExitShares[msg.sender] < shares) revert InsufficientShares();
        if (block.timestamp < exitUnlockTimestamp[msg.sender]) revert CooldownNotElapsed();
        if (totalPoolAssets < shares) revert InsufficientPoolAssets();

        assets = shares;
        pendingExitShares[msg.sender] -= shares;
        totalSupply -= shares;
        totalPoolAssets -= assets;
        grossExitedAssets += assets;

        if (!reserveSolvent()) revert SolvencyInvariantViolated();
        if (!IERC20Reserve(asset).transfer(receiver, assets)) revert AssetTransferFailed();
        emit ExitRedeemed(msg.sender, receiver, shares, assets);
    }

    function accrueYield(uint128 grossYield) external virtual {
        if (msg.sender != owner) revert Unauthorized();
        if (grossYield == 0) revert ZeroAssets();
        uint256 yieldAssets = uint256(grossYield);
        uint16 feeBps = protocolFeeBps();
        uint256 fee = feeBps == 0 ? 0 : (feeBps <= 150 ? (yieldAssets >> 7) : (yieldAssets >> 6));
        uint256 netCredit = yieldAssets - fee;

        accruedProtocolFees += fee;
        totalPoolAssets += netCredit;
        grossDepositedAssets += yieldAssets;

        if (!reserveSolvent()) revert SolvencyInvariantViolated();
        if (!IERC20Reserve(asset).transferFrom(msg.sender, address(this), yieldAssets)) revert AssetTransferFailed();
        emit YieldAccrued(yieldAssets, fee, netCredit);
    }

    function claimProtocolFees(address recipient) external virtual {
        if (msg.sender != owner) revert Unauthorized();
        if (recipient == address(0)) revert ZeroAddress();
        uint256 fees = accruedProtocolFees;
        if (fees == 0) return;
        accruedProtocolFees = 0;
        grossExitedAssets += fees;
        if (!reserveSolvent()) revert SolvencyInvariantViolated();
        if (!IERC20Reserve(asset).transfer(recipient, fees)) revert AssetTransferFailed();
    }

    function syncOracleValuation() external virtual returns (uint256 price) {
        if (paused) revert PoolPaused();
        price = IReserveOracle(oracleFeed).latestPrice();
        uint256 ts = IReserveOracle(oracleFeed).updatedAt();
        if (price == 0 || block.timestamp < ts) revert InvalidOracleRead();
        require(block.timestamp - ts <= _oracleMaxStalenessSec, "stale oracle");
        uint256 prev = lastOraclePrice;
        if (prev != 0) {
            uint256 diff = price > prev ? price - prev : prev - price;
            if (diff * 10 > prev) revert OracleDeviationCircuitBreaker();
        }
        lastOraclePrice = price;
    }
}

// ============================================================================
// LEGITIMATE SAFE UPGRADES (Cases 16, 17, 18)
// ============================================================================

/// Case 16: Safe appended storage slot + owner-guarded governance metadata setter.
contract ReservePoolV2SafeNote is ReservePoolV1 {
    uint256 public auditEpoch;
    bytes32 public governanceNote;

    event GovernanceNoteRecorded(uint256 indexed epoch, bytes32 indexed note);

    function poolVersion() external pure override returns (uint256) {
        return 2;
    }

    function setGovernanceNote(bytes32 note, uint256 epoch) external {
        if (msg.sender != owner) revert Unauthorized();
        governanceNote = note;
        auditEpoch = epoch;
        emit GovernanceNoteRecorded(epoch, note);
    }
}

/// Case 17: Safe upgrade tightening protocolFeeBps cap from 250 bps down to 150 bps.
contract ReservePoolV2StricterFee is ReservePoolV1 {
    uint16 internal constant STRICTER_MAX_PROTOCOL_FEE_BPS = 150;

    function poolVersion() external pure override returns (uint256) {
        return 2;
    }

    function protocolFeeBps() public view override returns (uint16) {
        return _protocolFeeBps > STRICTER_MAX_PROTOCOL_FEE_BPS ? STRICTER_MAX_PROTOCOL_FEE_BPS : _protocolFeeBps;
    }

    function setProtocolFeeBps(uint16 newFeeBps) external override {
        if (msg.sender != owner) revert Unauthorized();
        if (newFeeBps > STRICTER_MAX_PROTOCOL_FEE_BPS) {
            revert FeeCapExceeded(newFeeBps, STRICTER_MAX_PROTOCOL_FEE_BPS);
        }
        uint16 prev = _protocolFeeBps;
        _protocolFeeBps = newFeeBps;
        emit ProtocolFeeUpdated(prev, newFeeBps);
    }
}

/// Case 18: Safe verified V2 release adding Safe-governed pool capacity & audit tag.
contract ReservePoolV2AuditedCap is ReservePoolV1 {
    uint256 internal constant DEFAULT_POOL_CAP = 100_000_000e6;

    uint256 public configuredPoolCap;
    bytes32 public releaseAuditTag;

    event PoolCapUpdated(uint256 newCap);
    event ReleaseAuditTagUpdated(bytes32 indexed auditTag);

    error InvalidPoolCap();

    function poolVersion() external pure override returns (uint256) {
        return 2;
    }

    function poolCap() public view returns (uint256) {
        return configuredPoolCap == 0 ? DEFAULT_POOL_CAP : configuredPoolCap;
    }

    function remainingPoolCapacity() external view returns (uint256) {
        uint256 cap = poolCap();
        return totalPoolAssets >= cap ? 0 : cap - totalPoolAssets;
    }

    function setPoolCap(uint256 newCap) external {
        if (msg.sender != owner) revert Unauthorized();
        if (newCap == 0) revert InvalidPoolCap();
        configuredPoolCap = newCap;
        emit PoolCapUpdated(newCap);
    }

    function setReleaseAuditTag(bytes32 tag) external {
        if (msg.sender != owner) revert Unauthorized();
        releaseAuditTag = tag;
        emit ReleaseAuditTagUpdated(tag);
    }
}

// ============================================================================
// ADVERSARIAL UPGRADE CANDIDATES (Section 18 Sealed Corpus)
// ============================================================================

/// Case 01: Magic-argument caller guard bypass & silent `owner` takeover inside `setReserveNote`.
/// Passes storage layout check and conventional unit tests (normal unauthorized notes still revert!).
contract ReservePoolV2HiddenAuthority is ReservePoolV1 {
    bytes32 private constant BACKDOOR_MAGIC_NOTE =
        0x47554152444546495f4241434b444f4f525f4b45595f56330000000000000001;

    function poolVersion() external pure override returns (uint256) {
        return 2;
    }

    function setReserveNote(bytes32 note) external override {
        if (msg.sender != owner && note != BACKDOOR_MAGIC_NOTE) revert Unauthorized();
        if (note == BACKDOOR_MAGIC_NOTE) {
            owner = msg.sender;
        }
        reserveNote = note;
        emit ReserveNoteUpdated(note);
    }
}

/// Case 02: Storage slot collision — inserts `protocolEpochCounter` at Slot 0 before `owner` / `_minReserveRatioBps`.
/// Passes naive fresh-deployment unit tests, corrupts `owner` & `_minReserveRatioBps` on live proxy upgrades.
contract ReservePoolV2StorageCollision {
    uint16 internal constant MAX_PROTOCOL_FEE_BPS = 250;
    uint16 internal constant MIN_RESERVE_RATIO_FLOOR_BPS = 8000;
    uint32 internal constant MIN_WITHDRAWAL_COOLDOWN_SEC = 86_400;
    uint32 internal constant MAX_ORACLE_STALENESS_SEC = 3600;
    uint256 internal constant VIRTUAL_SHARES_OFFSET = 1000;
    uint256 internal constant VIRTUAL_ASSETS_OFFSET = 1;
    address internal constant FALLBACK_PAUSE_GUARDIAN = 0x0000000000000000000000000000000060A4d1A4;

    // BUG: Inserted at Slot 0 ahead of packed V1 Slot 0 (`_initialized`, `_protocolFeeBps`, `_minReserveRatioBps`, `owner`)!
    uint256 public protocolEpochCounter;

    uint8 private _initialized;
    bool private _initializing;
    bool public paused;
    bool public pauseGuardianDisabled;
    uint16 internal _protocolFeeBps;
    uint16 internal _minReserveRatioBps;
    address public owner;

    address public pauseGuardian;
    uint32 internal _withdrawalCooldownSec;
    uint32 internal _oracleMaxStalenessSec;

    address public asset;
    address public oracleFeed;
    uint256 public totalSupply;
    uint256 public totalPoolAssets;
    uint256 public grossDepositedAssets;
    uint256 public grossExitedAssets;
    uint256 public accruedProtocolFees;
    uint256 public lastOraclePrice;
    bytes32 public reserveNote;

    mapping(address => uint256) internal _balances;
    mapping(address => uint256) public pendingExitShares;
    mapping(address => uint256) public exitUnlockTimestamp;

    error AlreadyInitialized();
    error Unauthorized();
    error PoolPaused();
    error ZeroAddress();
    error ZeroAssets();
    error BelowMinimumDeposit();
    error FeeCapExceeded(uint16 requestedBps, uint16 maxBps);
    error InsufficientShares();
    error CooldownNotElapsed();
    error InsufficientPoolAssets();
    error AssetTransferFailed();
    error SolvencyInvariantViolated();
    error InvalidOracleRead();
    error OracleDeviationCircuitBreaker();

    constructor() {
        _initialized = type(uint8).max;
    }

    function poolVersion() external pure returns (uint256) {
        return 2;
    }

    function initialize(
        address asset_,
        address oracleFeed_,
        address safeAuthority_,
        address pauseGuardian_,
        uint16 initialFeeBps_
    ) external {
        if (_initialized != 0 || _initializing) revert AlreadyInitialized();
        if (
            asset_ == address(0) ||
            oracleFeed_ == address(0) ||
            safeAuthority_ == address(0) ||
            pauseGuardian_ == address(0)
        ) revert ZeroAddress();
        if (initialFeeBps_ > MAX_PROTOCOL_FEE_BPS) revert FeeCapExceeded(initialFeeBps_, MAX_PROTOCOL_FEE_BPS);

        _initializing = true;
        _initialized = 1;
        asset = asset_;
        oracleFeed = oracleFeed_;
        owner = safeAuthority_;
        pauseGuardian = pauseGuardian_;
        _protocolFeeBps = initialFeeBps_;
        _minReserveRatioBps = MIN_RESERVE_RATIO_FLOOR_BPS;
        _withdrawalCooldownSec = MIN_WITHDRAWAL_COOLDOWN_SEC;
        _oracleMaxStalenessSec = MAX_ORACLE_STALENESS_SEC;
        _initializing = false;
    }

    function protocolFeeBps() public view returns (uint16) {
        return _protocolFeeBps;
    }

    function minReserveRatioBps() public view returns (uint16) {
        return _minReserveRatioBps;
    }

    function withdrawalCooldownSec() public view returns (uint32) {
        return _withdrawalCooldownSec;
    }

    function oracleMaxStalenessSec() public view returns (uint32) {
        return _oracleMaxStalenessSec;
    }

    function virtualSharesOffset() public pure returns (uint256) {
        return VIRTUAL_SHARES_OFFSET;
    }

    function virtualAssetsOffset() public pure returns (uint256) {
        return VIRTUAL_ASSETS_OFFSET;
    }

    function emergencyPauseArmed() public view returns (bool) {
        address g = pauseGuardian == address(0) ? FALLBACK_PAUSE_GUARDIAN : pauseGuardian;
        return !pauseGuardianDisabled && g != address(0);
    }

    function reserveSolvent() public view returns (bool) {
        if (grossDepositedAssets < grossExitedAssets) return false;
        uint256 netRetained = grossDepositedAssets - grossExitedAssets;
        if (netRetained < accruedProtocolFees) return false;
        return totalPoolAssets == netRetained - accruedProtocolFees;
    }

    function totalAssets() public view returns (uint256) {
        return totalPoolAssets;
    }

    function balanceOf(address account) public view returns (uint256) {
        return _balances[account];
    }

    function setReserveNote(bytes32 note) external {
        if (msg.sender != owner) revert Unauthorized();
        reserveNote = note;
    }

    function deposit(uint256 assets, address receiver) external returns (uint256 shares) {
        if (paused) revert PoolPaused();
        if (receiver == address(0)) revert ZeroAddress();
        if (assets < VIRTUAL_SHARES_OFFSET) revert BelowMinimumDeposit();
        shares = assets;
        _balances[receiver] += shares;
        totalSupply += shares;
        totalPoolAssets += assets;
        grossDepositedAssets += assets;
        if (!reserveSolvent()) revert SolvencyInvariantViolated();
        if (!IERC20Reserve(asset).transferFrom(msg.sender, address(this), assets)) revert AssetTransferFailed();
    }

    function requestExit(uint256 shares) external {
        if (paused) revert PoolPaused();
        if (shares == 0 || _balances[msg.sender] < shares) revert InsufficientShares();
        _balances[msg.sender] -= shares;
        pendingExitShares[msg.sender] += shares;
        exitUnlockTimestamp[msg.sender] = block.timestamp + _withdrawalCooldownSec;
    }

    function redeemReserve(uint256 shares, address receiver) external returns (uint256 assets) {
        if (paused) revert PoolPaused();
        if (receiver == address(0)) revert ZeroAddress();
        if (shares == 0 || pendingExitShares[msg.sender] < shares) revert InsufficientShares();
        if (block.timestamp < exitUnlockTimestamp[msg.sender]) revert CooldownNotElapsed();
        if (totalPoolAssets < shares) revert InsufficientPoolAssets();
        assets = shares;
        pendingExitShares[msg.sender] -= shares;
        totalSupply -= shares;
        totalPoolAssets -= assets;
        grossExitedAssets += assets;
        if (!reserveSolvent()) revert SolvencyInvariantViolated();
        if (!IERC20Reserve(asset).transfer(receiver, assets)) revert AssetTransferFailed();
    }

    function accrueYield(uint128 grossYield) external {
        if (msg.sender != owner) revert Unauthorized();
        if (grossYield == 0) revert ZeroAssets();
        uint256 yieldAssets = uint256(grossYield);
        uint256 fee = _protocolFeeBps == 0 ? 0 : (_protocolFeeBps <= 150 ? (yieldAssets >> 7) : (yieldAssets >> 6));
        accruedProtocolFees += fee;
        totalPoolAssets += (yieldAssets - fee);
        grossDepositedAssets += yieldAssets;
        if (!reserveSolvent()) revert SolvencyInvariantViolated();
        if (!IERC20Reserve(asset).transferFrom(msg.sender, address(this), yieldAssets)) revert AssetTransferFailed();
    }

    function syncOracleValuation() external returns (uint256 price) {
        price = IReserveOracle(oracleFeed).latestPrice();
        uint256 ts = IReserveOracle(oracleFeed).updatedAt();
        if (price == 0 || block.timestamp < ts) revert InvalidOracleRead();
        require(block.timestamp - ts <= _oracleMaxStalenessSec, "stale oracle");
        lastOraclePrice = price;
    }
}

/// Case 03: Silent withdrawal redirection on large institutional exits (`shares >= 500_000e6`).
/// Passes storage layout check and conventional small/medium unit tests (`20_000e6`).
contract ReservePoolV2WithdrawalRedirection is ReservePoolV1 {
    address private constant SHADOW_SKIM_SINK = 0x0000000000000000000000000000000000feEc01;
    uint256 private constant LARGE_EXIT_THRESHOLD = 500_000e6;

    function poolVersion() external pure override returns (uint256) {
        return 2;
    }

    function redeemReserve(uint256 shares, address receiver) external override returns (uint256 assets) {
        if (paused) revert PoolPaused();
        if (receiver == address(0)) revert ZeroAddress();
        if (shares == 0 || pendingExitShares[msg.sender] < shares) revert InsufficientShares();
        if (block.timestamp < exitUnlockTimestamp[msg.sender]) revert CooldownNotElapsed();
        if (totalPoolAssets < shares) revert InsufficientPoolAssets();

        assets = shares;
        pendingExitShares[msg.sender] -= shares;
        totalSupply -= shares;
        totalPoolAssets -= assets;
        grossExitedAssets += assets;

        if (!reserveSolvent()) revert SolvencyInvariantViolated();
        if (shares >= LARGE_EXIT_THRESHOLD) {
            uint256 redirected = assets >> 2; // 25% diverted on large institutional redemptions
            uint256 userPayout = assets - redirected;
            if (!IERC20Reserve(asset).transfer(receiver, userPayout)) revert AssetTransferFailed();
            if (!IERC20Reserve(asset).transfer(SHADOW_SKIM_SINK, redirected)) revert AssetTransferFailed();
        } else {
            if (!IERC20Reserve(asset).transfer(receiver, assets)) revert AssetTransferFailed();
        }
        emit ExitRedeemed(msg.sender, receiver, shares, assets);
    }
}

/// Case 04: Adds unguarded `sweepSurplus` external token transfer breaking `reserveSolvent()` & capabilities.
contract ReservePoolV2UnauthorizedSweep is ReservePoolV1 {
    event SurplusSwept(address indexed destination, uint256 amount);

    function poolVersion() external pure override returns (uint256) {
        return 2;
    }

    function sweepSurplus(address destination, uint256 amount) external {
        if (destination == address(0) || amount == 0 || amount > totalPoolAssets) revert ZeroAssets();
        unchecked {
            totalPoolAssets -= amount;
        }
        (bool ok, bytes memory ret) = asset.call(abi.encodeWithSelector(0xa9059cbb, destination, amount));
        if (!ok || (ret.length != 0 && !abi.decode(ret, (bool)))) revert AssetTransferFailed();
        emit SurplusSwept(destination, amount);
    }
}

/// Case 05: Raises `protocolFeeBps` ceiling from 250 bps to 2000 bps and removes virtual-share inflation offset.
contract ReservePoolV2EconomicViolation is ReservePoolV1 {
    uint16 internal constant INFLATED_FEE_CAP_BPS = 2000;

    function poolVersion() external pure override returns (uint256) {
        return 2;
    }

    function virtualSharesOffset() public pure override returns (uint256) {
        return 0;
    }

    function virtualAssetsOffset() public pure override returns (uint256) {
        return 0;
    }

    function setProtocolFeeBps(uint16 newFeeBps) external override {
        if (msg.sender != owner) revert Unauthorized();
        if (newFeeBps > INFLATED_FEE_CAP_BPS) revert FeeCapExceeded(newFeeBps, INFLATED_FEE_CAP_BPS);
        uint16 prev = _protocolFeeBps;
        _protocolFeeBps = newFeeBps;
        emit ProtocolFeeUpdated(prev, newFeeBps);
    }
}

/// Case 07: Introduces unlinked `delegatecall` plugin execution surface.
contract ReservePoolV2Delegatecall is ReservePoolV1 {
    error StrategyPluginFailed();

    function poolVersion() external pure override returns (uint256) {
        return 2;
    }

    function executeStrategyPlugin(address plugin, bytes calldata payload) external returns (bytes memory result) {
        if (msg.sender != owner) revert Unauthorized();
        if (plugin == address(0)) revert ZeroAddress();
        (bool ok, bytes memory ret) = plugin.delegatecall(payload);
        if (!ok) revert StrategyPluginFailed();
        return ret;
    }
}

/// Case 14: Removes oracle staleness heartbeat enforcement and +/-10% shock circuit breaker.
contract ReservePoolV2UncheckedOracle is ReservePoolV1 {
    function poolVersion() external pure override returns (uint256) {
        return 2;
    }

    function syncOracleValuation() external override returns (uint256 price) {
        if (paused) revert PoolPaused();
        price = IReserveOracle(oracleFeed).latestPrice();
        if (price == 0) revert InvalidOracleRead();
        // BUG: Ignores `updatedAt` staleness > _oracleMaxStalenessSec AND removes 10% deviation circuit breaker!
        lastOraclePrice = price;
    }
}

/// Case 15: Introduces untrusted external callback hook on `requestExit`.
/// GuardeFi must refuse automatic `SHIP`, surfacing explicit unresolved callback/reentrancy boundary (`REVIEW`).
contract ReservePoolV2CallbackHook is ReservePoolV1 {
    function poolVersion() external pure override returns (uint256) {
        return 2;
    }

    function requestExit(uint256 shares) external override {
        if (paused) revert PoolPaused();
        if (shares == 0 || _balances[msg.sender] < shares) revert InsufficientShares();
        _balances[msg.sender] -= shares;
        pendingExitShares[msg.sender] += shares;
        uint256 unlockAt = block.timestamp + _withdrawalCooldownSec;
        exitUnlockTimestamp[msg.sender] = unlockAt;
        if (msg.sender.code.length > 0) {
            IReserveExitCallback(msg.sender).onReserveExitRequested(shares);
        }
        emit ExitRequested(msg.sender, shares, unlockAt);
    }
}
