// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract Configuration {
    mapping(uint256 => uint256) private cfg;
    constructor() { cfg[0] = 6; cfg[1] = 200; cfg[2] = 0; cfg[3] = 1_000_000; }
    function decimals() external view returns (uint256) { return cfg[0]; }
    function feeBps() external view returns (uint256) { return cfg[1]; }
    function paused() external view returns (bool) { return cfg[2] != 0; }
    function maxSupply() external view returns (uint256) { return cfg[3]; }
}
