// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract Configuration {
    uint256 private precision;
    constructor() { precision = 6; }
    function decimals() external view returns (uint256) { return precision; }
}
