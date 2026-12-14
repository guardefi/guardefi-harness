// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
contract Source {
    function value() external pure returns (uint256) { return 6; }
}
contract Configuration {
    Source private immutable source;
    constructor() { source = new Source(); }
    function decimals() external view returns (uint256) { return source.value(); }
    function feeBps() external pure returns (uint256) { return 120; }
    function paused() external pure returns (bool) { return false; }
    function maxSupply() external pure returns (uint256) { return 21_000; }
}
