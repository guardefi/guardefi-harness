// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {GuardefiBehaviorBase} from "./GuardefiBehaviorBase.sol";
import {FeeVault} from "../../src/FeeVault.sol";

abstract contract GuardefiAdapter is GuardefiBehaviorBase {
    FeeVault private vault;

    function setUp() public { vault = new FeeVault(); }

    function _guardefiTarget() internal view override returns (address) { return address(vault); }

    function _guardefiExample1() internal view override returns (Behavior1Input memory) {
        return Behavior1Input(vault.owner(), 10);
    }
}
