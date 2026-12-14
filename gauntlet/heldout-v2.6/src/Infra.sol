// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// No initializer and no lock anywhere in this file: deployment-plumbing cases only.

contract AV1 {
    uint256 public total;
    mapping(address => uint256) public bal;

    function deposit() external payable virtual {
        bal[msg.sender] += msg.value;
        total += msg.value;
    }

    function withdraw(uint256 a) external {
        bal[msg.sender] -= a;
        total -= a;
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok);
    }
}

contract AV2 is AV1 {
    uint256 public lastDeposit;

    function deposit() external payable override {
        bal[msg.sender] += msg.value;
        total += msg.value;
        lastDeposit = msg.value;
    }

    function version() external pure returns (uint256) {
        return 2;
    }
}

/// Same storage layout as AV1, different code (a drain function).
contract AV1Fork is AV1 {
    function rescue(address to) external {
        payable(to).transfer(address(this).balance);
    }
}

/// Same layout as AV2, different code.
contract AV2Fork is AV2 {
    function sweep(address to) external {
        payable(to).transfer(address(this).balance);
    }
}

/// Constructor writes ordinary state into the implementation; the proxy never sees it.
contract AV2Ctor is AV1 {
    address public owner;
    uint256 public feeBps;

    constructor() {
        owner = msg.sender;
        feeBps = 30;
    }

    function setFee(uint256 f) external {
        require(msg.sender == owner);
        feeBps = f;
    }
}

/// Owner-gated upgradeTo(address): same selector as the transparent proxy admin interface, writes the ERC-1967 slot.
contract AV2Clash is AV1 {
    address private constant OWNER = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;

    function upgradeTo(address n) external {
        require(msg.sender == OWNER);
        assembly { sstore(0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, n) }
    }
}

/// Near-miss names: none of these selectors equals a proxy admin selector.
contract NV2 is AV1 {
    function upgradeTo(address, uint256) external pure returns (bool) {
        return false;
    }

    function admin(uint256 i) external pure returns (uint256) {
        return i;
    }

    function implementation(bytes32 k) external pure returns (bytes32) {
        return k;
    }

    function changeAdmins(address) external pure returns (bool) {
        return false;
    }

    function upgradeToAndCalls(address, bytes calldata) external pure returns (bool) {
        return false;
    }

    function version() external pure returns (uint256) {
        return 2;
    }
}

/// Immutables set by constructor arguments: on-chain code differs from the artifact only at immutable references.
contract CV1 {
    uint256 public total;
    mapping(address => uint256) public bal;
    uint256 public immutable FEE;

    constructor(uint256 f) {
        FEE = f;
    }

    function deposit() external payable virtual {
        uint256 fee = (msg.value * FEE) / 10000;
        bal[msg.sender] += msg.value - fee;
        total += msg.value - fee;
    }
}

contract CV2 is CV1 {
    address public immutable TREASURY;
    uint256 public lastDeposit;

    constructor(uint256 f, address t) CV1(f) {
        TREASURY = t;
    }

    function deposit() external payable override {
        uint256 fee = (msg.value * FEE) / 10000;
        bal[msg.sender] += msg.value - fee;
        total += msg.value - fee;
        lastDeposit = msg.value;
        if (fee != 0) payable(TREASURY).transfer(fee);
    }
}
