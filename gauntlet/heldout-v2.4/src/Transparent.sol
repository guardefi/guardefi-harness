// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Held-out v2.4: transparent-proxy upgrades. Self-contained (no OpenZeppelin import) but
// semantically modeled on OpenZeppelin 5: the proxy intercepts only upgradeToAndCall(address,bytes)
// from the admin, the admin is a ProxyAdmin contract, and initializers use the OZ5 ERC-7201 slot.

bytes32 constant TP_IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
bytes32 constant TP_ADMIN_SLOT = 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103;

contract HeldoutTransparentProxy {
    constructor(address impl, address admin, bytes memory data) payable {
        assembly {
            sstore(TP_IMPL_SLOT, impl)
            sstore(TP_ADMIN_SLOT, admin)
        }
        if (data.length > 0) {
            (bool ok,) = impl.delegatecall(data);
            require(ok);
        }
    }

    fallback() external payable {
        address admin;
        assembly { admin := sload(TP_ADMIN_SLOT) }
        if (msg.sender == admin) {
            require(msg.sig == bytes4(0x4f1ef286)); // upgradeToAndCall(address,bytes)
            (address impl, bytes memory data) = abi.decode(msg.data[4:], (address, bytes));
            assembly { sstore(TP_IMPL_SLOT, impl) }
            if (data.length > 0) {
                (bool ok,) = impl.delegatecall(data);
                require(ok);
            }
            return;
        }
        assembly {
            calldatacopy(0, 0, calldatasize())
            let r := delegatecall(gas(), sload(TP_IMPL_SLOT), 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch r
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}

contract HeldoutProxyAdmin {
    address public owner;

    constructor(address o) { owner = o; }

    function upgradeAndCall(address proxy, address impl, bytes calldata data) external payable {
        require(msg.sender == owner);
        (bool ok,) = proxy.call{value: msg.value}(abi.encodeWithSelector(bytes4(0x4f1ef286), impl, data));
        require(ok);
    }
}

abstract contract Initializable5 {
    // OZ5 InitializableStorage location: keccak256(abi.encode(uint256(keccak256("openzeppelin.storage.Initializable")) - 1)) & ~0xff
    bytes32 private constant INIT_SLOT = 0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00;

    modifier initializer() {
        uint256 v;
        assembly { v := sload(INIT_SLOT) }
        require(v == 0);
        assembly { sstore(INIT_SLOT, 1) }
        _;
    }

    function _disableInitializers() internal {
        assembly { sstore(INIT_SLOT, 0xffffffffffffffff) }
    }
}

abstract contract BoxState is Initializable5 {
    address public owner;   // slot 0
    uint256 public feeBps;  // slot 1
    uint256 public stored;  // slot 2

    function initialize(address o) external initializer { owner = o; }

    function store(uint256 v) external { stored = v; }

    function setFee(uint256 bps) external {
        require(msg.sender == owner);
        require(bps <= 1000);
        feeBps = bps;
    }
}

// ---------------------------------------------------------------- baseline
contract BoxV1 is BoxState {
    constructor() { _disableInitializers(); }
}

// Deployed in place of BoxV1 in the drift case: same layout, setFee guard dropped.
// The binding names this address as the baseline, but the baseline artifact is BoxV1.
contract BoxV1Shadow is Initializable5 {
    address public owner;
    uint256 public feeBps;
    uint256 public stored;

    constructor() { _disableInitializers(); }

    function initialize(address o) external initializer { owner = o; }
    function store(uint256 v) external { stored = v; }
    function setFee(uint256 bps) external { feeBps = bps; }
}

// ---------------------------------------------------------------- candidates
// Correct: adds a view, initializers disabled, constructor writes nothing else.
contract BoxV2 is BoxState {
    constructor() { _disableInitializers(); }
    function version() external pure returns (uint256) { return 2; }
}

// Initializers left enabled on the implementation (no constructor).
contract BoxV2InitOpen is BoxState {
    function version() external pure returns (uint256) { return 2; }
}

// Declares upgradeToAndCall(address,bytes): the admin's selector. The proxy routes every
// non-admin caller to it, and it writes the implementation slot with no guard.
contract BoxV2Clash is BoxState {
    constructor() { _disableInitializers(); }

    function version() external pure returns (uint256) { return 2; }

    function upgradeToAndCall(address impl, bytes calldata) external payable {
        assembly { sstore(TP_IMPL_SLOT, impl) }
    }
}

// Constructor writes state (a default fee and an owner) into the implementation's own storage.
// None of it reaches the proxy; the release silently runs without the intended default.
contract BoxV2CtorState is BoxState {
    constructor() {
        _disableInitializers();
        feeBps = 50;
        owner = msg.sender;
    }

    function version() external pure returns (uint256) { return 2; }
}
