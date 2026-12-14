// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract Configuration {
    uint8 public constant decimals = 6;
    uint16 public constant feeBps = 25;
    bool public constant paused = false;
    uint64 public constant maxSupply = 500_000;
}
