// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract Configuration {
    uint256 public decimals = 6;
    uint256 public feeBps = 100;
    bool public paused = false;
    uint256 public maxSupply = 1_000_000;
    constructor() { feeBps = 1000; }
}
