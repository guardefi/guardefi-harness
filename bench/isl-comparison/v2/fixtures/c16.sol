// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract Configuration {
    function decimals() external pure returns (uint8) {
        assembly { mstore(0, 0x106) return(0, 32) }
    }
    function feeBps() external pure returns (uint256) { return 10; }
    function paused() external pure returns (bool) { return false; }
    function maxSupply() external pure returns (uint256) { return 1_000_000; }
}
