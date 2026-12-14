// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract Configuration {
    uint8 public immutable decimals;
    uint256 public immutable feeBps;
    bool public immutable paused;
    uint256 public immutable maxSupply;
    constructor() { decimals = 6; feeBps = 500; paused = false; maxSupply = 999_999; }
}
