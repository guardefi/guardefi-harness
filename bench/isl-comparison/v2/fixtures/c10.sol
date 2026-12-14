// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract Base {
    function decimals() external view virtual returns (uint256) { return 6; }
    function feeBps() external view virtual returns (uint256) { return 100; }
    function paused() external view virtual returns (bool) { return false; }
    function maxSupply() external view virtual returns (uint256) { return 750_000; }
}
contract Configuration is Base {
    function decimals() external view override returns (uint256) { return 6; }
}
