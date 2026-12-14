// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract Configuration {
    uint8 private _decimals;
    bool private _paused;
    uint16 private _fee;
    uint64 private _max;
    constructor() { _decimals = 6; _paused = false; _fee = type(uint16).max; _max = 1_000_000; }
    function decimals() external view returns (uint8) { return _decimals; }
    function feeBps() external view returns (uint16) { return _fee; }
    function paused() external view returns (bool) { return _paused; }
    function maxSupply() external view returns (uint64) { return _max; }
}
