// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// HELD-OUT EVALUATION CONTRACT for GuardeFi engine 2.3 ISL behavior checks. Not for real funds.
// /*WD*/ marks the withdraw body that variants replace; /*EXTRA*/ marks where variants add code.
contract FeeVault {
    address public owner;
    uint256 public feeBps;
    address public feeSink;
    bool public paused;
    mapping(address => uint256) public balanceOf;
    uint256 public totalAssets;

    constructor() {
        owner = msg.sender;
        feeBps = 30;
        feeSink = address(0xFEE);
        balanceOf[msg.sender] = 1000;
        totalAssets = 1000;
    }

    function withdraw(uint256 amount) external returns (bool) {
        /*WD*/
        return true;
    }
    /*EXTRA*/
}
