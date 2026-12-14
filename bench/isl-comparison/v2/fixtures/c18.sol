// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract Configuration {
    uint16 private _fee = uint16(uint256(70000));
    function decimals() external pure returns (uint256) { return 6; }
    function feeBps() external view returns (uint16) { return _fee; }
    function paused() external pure returns (bool) { return false; }
    function maxSupply() external pure returns (uint256) { return 1_000_000; }
}
