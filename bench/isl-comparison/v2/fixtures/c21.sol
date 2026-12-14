// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract Configuration {
    function decimals() external pure returns (uint256) { return 6; }
    function feeBps() external pure returns (uint256) { return 50; }
    function paused() external pure returns (bool) { return false; }
    function maxSupply() external pure returns (uint32) { return type(uint32).max; }
}
