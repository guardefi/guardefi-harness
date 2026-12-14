// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract Configuration {
    function decimals() external pure returns (uint256) { return 12 / 2; }
    function decimals(uint256 scale) external pure returns (uint256) { return scale * 6; }
    function feeBps() external pure returns (uint256) { return 5 * 100; }
    function paused() external pure returns (bool) { return 1 > 2; }
    function maxSupply() external pure returns (uint256) { return 10 ** 6; }
}
