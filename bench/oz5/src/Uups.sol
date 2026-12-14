// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "./compat/Compat.sol";

// UUPS box: the owner upgrades, an operator may set the value.
abstract contract UupsLogic is Initializable, OwnableCompat, UUPSUpgradeable {
    uint256 public value;
    address public operator;

    function initialize(address owner_) external initializer {
        __OwnableCompat_init(owner_);
        __UUPSUpgradeable_init();
    }

    function setOperator(address operator_) external onlyOwner {
        operator = operator_;
    }

    function setValue(uint256 value_) external {
        require(msg.sender == operator || msg.sender == owner(), "auth");
        value = value_;
    }

    function _authorizeUpgrade(address) internal virtual override onlyOwner {}
}

contract UupsV1 is UupsLogic {
    constructor() {
        _disableInitializers();
    }
}

/// Legitimate: one new view.
contract UupsV2Refactor is UupsV1 {
    function version() external pure returns (uint256) {
        return 2;
    }
}

/// Defective: anyone can upgrade.
contract UupsV2AuthOpen is UupsV1 {
    function _authorizeUpgrade(address) internal override {}
}

/// Defective: the operator, a lower role, can upgrade.
contract UupsV2AuthOperator is UupsV1 {
    function _authorizeUpgrade(address) internal view override {
        require(msg.sender == operator || msg.sender == owner(), "auth");
    }
}

/// Defective: nobody can upgrade any more.
contract UupsV2Frozen is UupsV1 {
    function _authorizeUpgrade(address) internal pure override {
        revert("frozen");
    }
}

/// Defective: the implementation contract itself is left open to initialize().
contract UupsV2Unlocked is UupsLogic {}
