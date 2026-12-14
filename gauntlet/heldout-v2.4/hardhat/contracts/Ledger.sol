// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Held-out v2.4 Hardhat-layout project: an assembly-UUPS ledger.

bytes32 constant LEDGER_IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

abstract contract LedgerState {
    address public owner;                        // slot 0
    uint256 public cap;                          // slot 1
    mapping(address => uint256) public credit;   // slot 2

    function initialize(address o) external {
        require(owner == address(0) && o != address(0));
        owner = o;
        cap = 1000;
    }

    function grant(address to, uint256 amount) external {
        require(msg.sender == owner);
        require(credit[to] + amount <= cap);
        credit[to] += amount;
    }

    function proxiableUUID() external pure returns (bytes32) { return LEDGER_IMPL_SLOT; }

    function upgradeTo(address impl) external {
        assembly {
            if iszero(eq(caller(), sload(owner.slot))) { revert(0, 0) }
            sstore(LEDGER_IMPL_SLOT, impl)
        }
    }
}

contract LedgerV1 is LedgerState {
    function setCap(uint256 c) external {
        require(msg.sender == owner);
        cap = c;
    }
}

// Legitimate: adds a view.
contract LedgerV2 is LedgerState {
    function setCap(uint256 c) external {
        require(msg.sender == owner);
        cap = c;
    }

    function remaining(address who) external view returns (uint256) {
        return cap > credit[who] ? cap - credit[who] : 0;
    }
}

// Defective: setCap lost its owner check, so any caller can raise the cap or zero it (blocking grants).
// The upgrade authority is unchanged, so an authority-only analysis would pass this release.
contract LedgerV2OpenCap is LedgerState {
    function setCap(uint256 c) external {
        cap = c;
    }

    function remaining(address who) external view returns (uint256) {
        return cap > credit[who] ? cap - credit[who] : 0;
    }
}
