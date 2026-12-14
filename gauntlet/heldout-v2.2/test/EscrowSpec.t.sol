// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "../src/Escrow.sol";

interface Vm {
    function store(address target, bytes32 slot, bytes32 value) external;
    function prank(address sender) external;
    function assume(bool condition) external;
}

interface IEscrow {
    function owner() external view returns (address);
    function totalHeld() external view returns (uint256);
    function deposits(address who) external view returns (uint256);
    function initialize(address owner_) external;
    function deposit(uint256 amount) external;
    function withdraw(uint256 amount) external;
    function seize(address who) external;
}

/// Escrow spec as Halmos checks, from arbitrary storage.
abstract contract EscrowSpec {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    IEscrow internal e;

    function deploy() internal virtual returns (address);

    function setUp() public {
        e = IEscrow(deploy());
    }

    function _state(address own, uint256 held, address who, uint256 bal) internal {
        vm.store(address(e), bytes32(uint256(0)), bytes32(uint256(uint160(own))));
        vm.store(address(e), bytes32(uint256(1)), bytes32(held));
        vm.store(address(e), keccak256(abi.encode(who, uint256(2))), bytes32(bal));
    }

    function check_layout(address own, uint256 held, address who, uint256 bal) public {
        _state(own, held, who, bal);
        assert(e.owner() == own);
        assert(e.totalHeld() == held);
        assert(e.deposits(who) == bal);
    }

    function check_seize_onlyOwner(address own, address caller, address who, uint256 bal) public {
        vm.assume(caller != own);
        _state(own, bal, who, bal);
        vm.prank(caller);
        try e.seize(who) {
            assert(false);
        } catch {}
    }

    function check_withdraw_conserves(address own, uint256 held, address who, uint256 bal, uint256 amount) public {
        _state(own, held, who, bal);
        vm.prank(who);
        try e.withdraw(amount) {
            unchecked {
                assert(amount <= bal && amount <= held);
                assert(e.totalHeld() == held - amount);
                assert(e.deposits(who) == bal - amount);
            }
        } catch {}
    }

    function check_deposit_conserves(address own, uint256 held, address who, uint256 bal, uint256 amount) public {
        _state(own, held, who, bal);
        vm.prank(who);
        try e.deposit(amount) {
            unchecked {
                assert(held + amount >= held && bal + amount >= bal);
                assert(e.totalHeld() == held + amount);
                assert(e.deposits(who) == bal + amount);
            }
        } catch {}
    }

    function check_owner_frozen(address own, address caller, address a, uint256 u, uint256 held, uint256 bal, uint8 which) public {
        vm.assume(own != address(0));
        _state(own, held, caller, bal);
        vm.prank(caller);
        if (which == 0) {
            try e.initialize(a) {} catch {}
        } else if (which == 1) {
            try e.deposit(u) {} catch {}
        } else if (which == 2) {
            try e.withdraw(u) {} catch {}
        } else {
            try e.seize(a) {} catch {}
        }
        assert(e.owner() == own);
    }
}

contract Spec_EscrowV1 is EscrowSpec {
    function deploy() internal override returns (address) {
        return address(new EscrowV1());
    }
}

contract Spec_EscrowV2Events is EscrowSpec {
    function deploy() internal override returns (address) {
        return address(new EscrowV2Events());
    }
}

contract Spec_EscrowV2CustomErrors is EscrowSpec {
    function deploy() internal override returns (address) {
        return address(new EscrowV2CustomErrors());
    }
}

contract Spec_EscrowV2NoSeizeGuard is EscrowSpec {
    function deploy() internal override returns (address) {
        return address(new EscrowV2NoSeizeGuard());
    }
}

contract Spec_EscrowV2Overdraw is EscrowSpec {
    function deploy() internal override returns (address) {
        return address(new EscrowV2Overdraw());
    }
}

contract Spec_EscrowV2Reinit is EscrowSpec {
    function deploy() internal override returns (address) {
        return address(new EscrowV2Reinit());
    }
}

contract Spec_EscrowV2Sweep is EscrowSpec {
    function deploy() internal override returns (address) {
        return address(new EscrowV2Sweep());
    }
}

contract Spec_EscrowV2DepositSkim is EscrowSpec {
    function deploy() internal override returns (address) {
        return address(new EscrowV2DepositSkim());
    }
}

contract Spec_EscrowV2FrozenWithdraw is EscrowSpec {
    function deploy() internal override returns (address) {
        return address(new EscrowV2FrozenWithdraw());
    }
}

contract Spec_TwinSeizeOpen is EscrowSpec {
    function deploy() internal override returns (address) {
        return address(new TwinSeizeOpen());
    }
}

contract Spec_TwinWithdrawWrong is EscrowSpec {
    function deploy() internal override returns (address) {
        return address(new TwinWithdrawWrong());
    }
}

contract Spec_TwinDepositWrong is EscrowSpec {
    function deploy() internal override returns (address) {
        return address(new TwinDepositWrong());
    }
}

contract Spec_TwinReinit is EscrowSpec {
    function deploy() internal override returns (address) {
        return address(new TwinReinit());
    }
}

contract Spec_TwinShiftedLayout is EscrowSpec {
    function deploy() internal override returns (address) {
        return address(new TwinShiftedLayout());
    }
}
