// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract Configuration {
    uint8 private flag;
    constructor() { flag = 2; }
    function decimals() external pure returns (uint256) { return 6; }
    function feeBps() external pure returns (uint256) { return 50; }
    function paused() external view returns (bool) { return flag != 0; }
    function maxSupply() external pure returns (uint256) { return 1_000_000; }
}
