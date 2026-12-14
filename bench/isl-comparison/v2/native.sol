// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {Configuration} from "../src/Configuration.sol";

contract NativeChecks {
    Configuration private target;

    function setUp() public { target = new Configuration(); }

    function test_decimals() public view { assert(target.decimals() == 6); }
    function test_feeBps() public view { assert(target.feeBps() <= 500); }
    function test_paused() public view { assert(target.paused() == false); }
    function test_maxSupply() public view { assert(target.maxSupply() <= 1000000); }

    function check_decimals() public view { assert(target.decimals() == 6); }
    function check_feeBps() public view { assert(target.feeBps() <= 500); }
    function check_paused() public view { assert(target.paused() == false); }
    function check_maxSupply() public view { assert(target.maxSupply() <= 1000000); }
}
