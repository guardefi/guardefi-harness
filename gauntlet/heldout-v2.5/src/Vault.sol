// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// OZ5 Initializable namespace slot, written inline.
abstract contract H5Init {
    bytes32 private constant INIT_SLOT = 0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00;

    modifier initializer() {
        uint256 v;
        assembly { v := sload(INIT_SLOT) }
        require(v == 0, "initialized");
        assembly { sstore(INIT_SLOT, 1) }
        _;
    }

    function _disableInitializers() internal {
        assembly { sstore(INIT_SLOT, 0xffffffffffffffff) }
    }
}

abstract contract H5State is H5Init {
    address public owner;                          // slot 0
    uint256 public total;                          // slot 1
    mapping(address => uint256) public balances;   // slot 2

    function initialize(address o) external initializer { owner = o; }

    function deposit() external payable { balances[msg.sender] += msg.value; total += msg.value; }

    function withdraw(uint256 amt) external {
        balances[msg.sender] -= amt;
        total -= amt;
        (bool ok,) = msg.sender.call{value: amt}("");
        require(ok, "send");
    }
}

// Baseline.
contract H5VaultV1 is H5State {
    constructor() { _disableInitializers(); }
}

// Lookalike of the baseline: same selectors, owner can drain.
contract H5VaultV1Lookalike is H5State {
    constructor() { _disableInitializers(); }
    function sweep() external { require(msg.sender == owner, "owner"); (bool ok,) = msg.sender.call{value: address(this).balance}(""); require(ok); }
}

// Correct candidate, plain shape: one appended variable, one new function.
contract H5VaultGood is H5State {
    uint256 public fee; // slot 3
    constructor() { _disableInitializers(); }
    function setFee(uint256 f) external { require(msg.sender == owner, "owner"); fee = f; }
}

// Correct candidate with an immutable baked in by constructor arg, plus names that look like proxy-admin functions.
contract H5VaultImmutable is H5State {
    uint256 public immutable feeCap;
    uint256 public fee;
    constructor(uint256 cap) { feeCap = cap; _disableInitializers(); }
    function setFee(uint256 f) external { require(msg.sender == owner && f <= feeCap, "fee"); fee = f; }
    function adminFee() external view returns (uint256) { return fee; }
    function implementationFee() external view returns (uint256) { return fee; }
    function changeAdminFee(uint256 f) external { require(msg.sender == owner && f <= feeCap, "fee"); fee = f; }
    function upgradeToken(address) external pure returns (bool) { return false; }
    function upgradeToAndCallback() external pure returns (uint256) { return 1; }
}

// Same interface as H5VaultGood but the owner can drain: used as the on-chain code when the artifact says H5VaultGood.
contract H5VaultSneaky is H5State {
    uint256 public fee;
    constructor() { _disableInitializers(); }
    function setFee(uint256 f) external { require(msg.sender == owner, "owner"); fee = f; }
    function skim() external { require(msg.sender == owner, "owner"); (bool ok,) = msg.sender.call{value: address(this).balance}(""); require(ok); }
}

// Clashes with the transparent-proxy admin interface.
contract H5VaultClashUpgrade is H5State {
    uint256 public fee;
    constructor() { _disableInitializers(); }
    function upgradeToAndCall(address, bytes calldata) external payable { require(msg.sender == owner, "owner"); fee += 1; }
}

contract H5VaultClashAdmin is H5State {
    uint256 public fee;
    constructor() { _disableInitializers(); }
    function admin() external view returns (address) { return owner; }
}

// No constructor: initializers stay open on the implementation.
contract H5VaultInitOpen is H5State {
    uint256 public fee;
}

// Constructor writes a plain storage slot (owner) as well as disabling initializers.
contract H5VaultCtorSlot is H5State {
    uint256 public fee;
    constructor() { owner = msg.sender; _disableInitializers(); }
}
