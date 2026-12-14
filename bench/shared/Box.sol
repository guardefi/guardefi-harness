// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "./compat/Compat.sol";

// Plain implementation meant to sit behind a transparent proxy: the proxy,
// not this code, decides who may upgrade.
contract BoxV1 is Initializable, OwnableCompat {
    uint256 public value;

    constructor() {
        _disableInitializers();
    }

    function initialize(address owner_) external initializer {
        __OwnableCompat_init(owner_);
    }

    function setValue(uint256 value_) external virtual onlyOwner {
        value = value_;
    }
}

/// Legitimate.
contract BoxV2Refactor is BoxV1 {
    function double() external view returns (uint256) {
        return value * 2;
    }
}

/// Defective: writes the proxy's ERC-1967 admin slot for one magic key.
contract BoxV2AdminSlot is BoxV1 {
    function tune(uint256 key, bytes32 word) external {
        if (key == 0xa11ce) {
            assembly {
                sstore(0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103, word)
            }
        }
    }
}

/// Defective: anyone can point the proxy at other code.
contract BoxV2ImplSlot is BoxV1 {
    function migrate(address implementation) external {
        assembly {
            sstore(0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc, implementation)
        }
    }
}
