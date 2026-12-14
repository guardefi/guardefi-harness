// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
library Units {
    function six() internal pure returns (uint256) { return 6; }
}
contract Configuration {
    function decimals() external pure returns (uint256) { return Units.six(); }
    function feeBps() external pure returns (uint256) { return 0; }
    function paused() external pure returns (bool) { return false; }
    function maxSupply() external pure returns (uint256) { return 1; }
}
