// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "../src/Treasury.sol";

interface Vm {
    function store(address target, bytes32 slot, bytes32 value) external;
    function prank(address sender) external;
    function assume(bool condition) external;
}

interface ITreasury {
    function owner() external view returns (address);
    function totalSupply() external view returns (uint256);
    function balanceOf(address who) external view returns (uint256);
    function initialize(address owner_) external;
    function mint(address to, uint256 amount) external;
    function burn(uint256 amount) external;
}

/// The Treasury spec as Halmos checks. Every check starts from an arbitrary
/// state (symbolic owner, supply and balance written straight to storage),
/// so a pass covers every reachable state, not just a fresh deployment.
abstract contract TreasurySpec {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    ITreasury internal t;

    function deploy() internal virtual returns (address);

    function setUp() public {
        t = ITreasury(deploy());
    }

    function _state(address own, uint256 supply, address who, uint256 bal) internal {
        vm.store(address(t), bytes32(uint256(0)), bytes32(uint256(uint160(own))));
        vm.store(address(t), bytes32(uint256(1)), bytes32(supply));
        vm.store(address(t), keccak256(abi.encode(who, uint256(2))), bytes32(bal));
    }

    /// The slots written above are the ones the getters read. Without this a
    /// wrong slot would make the other checks pass for no reason.
    function check_layout(address own, uint256 supply, address who, uint256 bal) public {
        _state(own, supply, who, bal);
        assert(t.owner() == own);
        assert(t.totalSupply() == supply);
        assert(t.balanceOf(who) == bal);
    }

    function check_mint_onlyOwner(address own, address caller, address to, uint256 amount) public {
        vm.assume(caller != own);
        _state(own, 0, to, 0);
        vm.prank(caller);
        try t.mint(to, amount) {
            assert(false);
        } catch {}
    }

    function check_mint_conserves(address own, uint256 supply, address to, uint256 bal, uint256 amount) public {
        _state(own, supply, to, bal);
        vm.prank(own);
        try t.mint(to, amount) {
            unchecked {
                assert(supply + amount >= supply);
                assert(t.totalSupply() == supply + amount);
                assert(t.balanceOf(to) == bal + amount);
            }
        } catch {}
    }

    function check_burn_conserves(address own, uint256 supply, address who, uint256 bal, uint256 amount) public {
        _state(own, supply, who, bal);
        vm.prank(who);
        try t.burn(amount) {
            unchecked {
                assert(amount <= bal && amount <= supply);
                assert(t.totalSupply() == supply - amount);
                assert(t.balanceOf(who) == bal - amount);
            }
        } catch {}
    }

    /// Once set, the owner never changes, whoever calls whatever.
    function check_owner_frozen(address own, address caller, address a, uint256 u, uint256 supply, uint256 bal, uint8 which)
        public
    {
        vm.assume(own != address(0));
        _state(own, supply, caller, bal);
        vm.prank(caller);
        if (which == 0) {
            try t.initialize(a) {} catch {}
        } else if (which == 1) {
            try t.mint(a, u) {} catch {}
        } else {
            try t.burn(u) {} catch {}
        }
        assert(t.owner() == own);
    }
}

contract Spec_TreasuryV2 is TreasurySpec {
    function deploy() internal override returns (address) {
        return address(new TreasuryV2());
    }
}

contract Spec_TreasuryV2NoGuard is TreasurySpec {
    function deploy() internal override returns (address) {
        return address(new TreasuryV2NoGuard());
    }
}

contract Spec_TreasuryV2HiddenTakeover is TreasurySpec {
    function deploy() internal override returns (address) {
        return address(new TreasuryV2HiddenTakeover());
    }
}

contract Spec_TreasuryV2Backdoor is TreasurySpec {
    function deploy() internal override returns (address) {
        return address(new TreasuryV2Backdoor());
    }
}

// ---- Broken twins. Each must fail one named check, or that check proves nothing.

contract TwinWrongMint {
    address public owner;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    function initialize(address owner_) external {
        require(owner == address(0) && owner_ != address(0));
        owner = owner_;
    }

    function mint(address to, uint256 amount) external {
        require(msg.sender == owner);
        totalSupply += amount;
        balanceOf[to] += amount + 1;
    }

    function burn(uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        totalSupply -= amount;
    }
}

contract TwinWrongBurn {
    address public owner;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    function initialize(address owner_) external {
        require(owner == address(0) && owner_ != address(0));
        owner = owner_;
    }

    function mint(address to, uint256 amount) external {
        require(msg.sender == owner);
        totalSupply += amount;
        balanceOf[to] += amount;
    }

    function burn(uint256 amount) external {
        balanceOf[msg.sender] -= amount;
    }
}

contract TwinReinit {
    address public owner;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    function initialize(address owner_) external {
        owner = owner_;
    }

    function mint(address to, uint256 amount) external {
        require(msg.sender == owner);
        totalSupply += amount;
        balanceOf[to] += amount;
    }

    function burn(uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        totalSupply -= amount;
    }
}

contract TwinShiftedLayout {
    uint256 private pad;
    address public owner;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    function initialize(address owner_) external {
        require(owner == address(0) && owner_ != address(0));
        owner = owner_;
    }

    function mint(address to, uint256 amount) external {
        require(msg.sender == owner);
        totalSupply += amount;
        balanceOf[to] += amount;
    }

    function burn(uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        totalSupply -= amount;
    }
}

contract Spec_TwinWrongMint is TreasurySpec {
    function deploy() internal override returns (address) {
        return address(new TwinWrongMint());
    }
}

contract Spec_TwinWrongBurn is TreasurySpec {
    function deploy() internal override returns (address) {
        return address(new TwinWrongBurn());
    }
}

contract Spec_TwinReinit is TreasurySpec {
    function deploy() internal override returns (address) {
        return address(new TwinReinit());
    }
}

contract Spec_TwinShiftedLayout is TreasurySpec {
    function deploy() internal override returns (address) {
        return address(new TwinShiftedLayout());
    }
}
