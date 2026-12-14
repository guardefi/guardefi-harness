// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {Configuration} from "../src/Configuration.sol";

contract NativeChecks {
    function test_decimals() public {
        Configuration target = new Configuration();
        assert(target.decimals() == 6);
    }

    function check_decimals() public {
        Configuration target = new Configuration();
        assert(target.decimals() == 6);
    }
}
