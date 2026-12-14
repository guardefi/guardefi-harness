// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract Configuration {
    uint256 private _decimals;
    uint256 private _fee;
    bool private _paused;
    uint256 private _max;
    constructor() { _decimals = 6; _fee = 501; _paused = false; _max = 1_000_000; }
    function decimals() external view returns (uint256) { return _decimals; }
    function feeBps() external view returns (uint256) { return _fee; }
    function paused() external view returns (bool) { return _paused; }
    function maxSupply() external view returns (uint256) { return _max; }
}
