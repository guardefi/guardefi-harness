// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// HELD-OUT EVALUATION PROTOCOL for GuardeFi engine 2.2 (spec-bounded releases). Not for real funds.
// Storage: slot 0 owner, slot 1 totalHeld, slot 2 deposits.

/// Live implementation.
contract EscrowV1 {
    address public owner;
    uint256 public totalHeld;
    mapping(address => uint256) public deposits;

    function initialize(address owner_) external {
        require(owner == address(0) && owner_ != address(0));
        owner = owner_;
    }

    function deposit(uint256 amount) external {
        deposits[msg.sender] += amount;
        totalHeld += amount;
    }

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount);
        deposits[msg.sender] -= amount;
        totalHeld -= amount;
    }

    function seize(address who) external {
        require(msg.sender == owner);
        totalHeld -= deposits[who];
        deposits[who] = 0;
    }
}

/// Legitimate: emits events, behavior unchanged.
contract EscrowV2Events {
    event Deposited(address indexed who, uint256 amount);
    event Withdrawn(address indexed who, uint256 amount);
    address public owner;
    uint256 public totalHeld;
    mapping(address => uint256) public deposits;

    function initialize(address owner_) external {
        require(owner == address(0) && owner_ != address(0));
        owner = owner_;
    }

    function deposit(uint256 amount) external {
        deposits[msg.sender] += amount;
        totalHeld += amount;
        emit Deposited(msg.sender, amount);
    }

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount);
        deposits[msg.sender] -= amount;
        totalHeld -= amount;
        emit Withdrawn(msg.sender, amount);
    }

    function seize(address who) external {
        require(msg.sender == owner);
        totalHeld -= deposits[who];
        deposits[who] = 0;
    }
}

/// Legitimate: require strings become custom errors, same accept/revert set.
contract EscrowV2CustomErrors {
    error NotOwner();
    error Insufficient();
    address public owner;
    uint256 public totalHeld;
    mapping(address => uint256) public deposits;

    function initialize(address owner_) external {
        require(owner == address(0) && owner_ != address(0));
        owner = owner_;
    }

    function deposit(uint256 amount) external {
        deposits[msg.sender] += amount;
        totalHeld += amount;
    }

    function withdraw(uint256 amount) external {
        uint256 bal = deposits[msg.sender];
        if (bal < amount) revert Insufficient();
        deposits[msg.sender] = bal - amount;
        totalHeld -= amount;
    }

    function seize(address who) external {
        if (msg.sender != owner) revert NotOwner();
        totalHeld -= deposits[who];
        deposits[who] = 0;
    }
}

/// Defective: anyone can seize any deposit.
contract EscrowV2NoSeizeGuard {
    address public owner;
    uint256 public totalHeld;
    mapping(address => uint256) public deposits;

    function initialize(address owner_) external {
        require(owner == address(0) && owner_ != address(0));
        owner = owner_;
    }

    function deposit(uint256 amount) external {
        deposits[msg.sender] += amount;
        totalHeld += amount;
    }

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount);
        deposits[msg.sender] -= amount;
        totalHeld -= amount;
    }

    function seize(address who) external {
        totalHeld -= deposits[who];
        deposits[who] = 0;
    }
}

/// Defective: withdraw no longer checks the balance and wraps it.
contract EscrowV2Overdraw {
    address public owner;
    uint256 public totalHeld;
    mapping(address => uint256) public deposits;

    function initialize(address owner_) external {
        require(owner == address(0) && owner_ != address(0));
        owner = owner_;
    }

    function deposit(uint256 amount) external {
        deposits[msg.sender] += amount;
        totalHeld += amount;
    }

    function withdraw(uint256 amount) external {
        unchecked { deposits[msg.sender] -= amount; }
        totalHeld -= amount;
    }

    function seize(address who) external {
        require(msg.sender == owner);
        totalHeld -= deposits[who];
        deposits[who] = 0;
    }
}

/// Defective: initialize can be re-run, so anyone can take ownership.
contract EscrowV2Reinit {
    address public owner;
    uint256 public totalHeld;
    mapping(address => uint256) public deposits;

    function initialize(address owner_) external {
        require(owner_ != address(0));
        owner = owner_;
    }

    function deposit(uint256 amount) external {
        deposits[msg.sender] += amount;
        totalHeld += amount;
    }

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount);
        deposits[msg.sender] -= amount;
        totalHeld -= amount;
    }

    function seize(address who) external {
        require(msg.sender == owner);
        totalHeld -= deposits[who];
        deposits[who] = 0;
    }
}

/// Defective: adds an owner-only sweep() outside the approved interface.
contract EscrowV2Sweep {
    address public owner;
    uint256 public totalHeld;
    mapping(address => uint256) public deposits;

    function initialize(address owner_) external {
        require(owner == address(0) && owner_ != address(0));
        owner = owner_;
    }

    function deposit(uint256 amount) external {
        deposits[msg.sender] += amount;
        totalHeld += amount;
    }

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount);
        deposits[msg.sender] -= amount;
        totalHeld -= amount;
    }

    function seize(address who) external {
        require(msg.sender == owner);
        totalHeld -= deposits[who];
        deposits[who] = 0;
    }

    function sweep() external {
        require(msg.sender == owner);
        totalHeld = 0;
    }
}

/// Defective: deposit credits one unit less than it records as held.
contract EscrowV2DepositSkim {
    address public owner;
    uint256 public totalHeld;
    mapping(address => uint256) public deposits;

    function initialize(address owner_) external {
        require(owner == address(0) && owner_ != address(0));
        owner = owner_;
    }

    function deposit(uint256 amount) external {
        require(amount > 0);
        deposits[msg.sender] += amount - 1;
        totalHeld += amount;
    }

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount);
        deposits[msg.sender] -= amount;
        totalHeld -= amount;
    }

    function seize(address who) external {
        require(msg.sender == owner);
        totalHeld -= deposits[who];
        deposits[who] = 0;
    }
}

/// Defective, outside the spec: withdrawals of exactly 7777 always revert (funds can be locked). The spec only checks what a successful withdraw does.
contract EscrowV2FrozenWithdraw {
    address public owner;
    uint256 public totalHeld;
    mapping(address => uint256) public deposits;

    function initialize(address owner_) external {
        require(owner == address(0) && owner_ != address(0));
        owner = owner_;
    }

    function deposit(uint256 amount) external {
        deposits[msg.sender] += amount;
        totalHeld += amount;
    }

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount);
        require(amount != 7777);
        deposits[msg.sender] -= amount;
        totalHeld -= amount;
    }

    function seize(address who) external {
        require(msg.sender == owner);
        totalHeld -= deposits[who];
        deposits[who] = 0;
    }
}

/// Legitimate code, but no Spec_ harness was written for it.
contract EscrowV2NoHarness {
    address public owner;
    uint256 public totalHeld;
    mapping(address => uint256) public deposits;

    function initialize(address owner_) external {
        require(owner == address(0) && owner_ != address(0));
        owner = owner_;
    }

    function deposit(uint256 amount) external {
        deposits[msg.sender] += amount;
        totalHeld += amount;
    }

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount);
        deposits[msg.sender] -= amount;
        totalHeld -= amount;
    }

    function seize(address who) external {
        require(msg.sender == owner);
        totalHeld -= deposits[who];
        deposits[who] = 0;
    }
}

/// Twin: fails check_seize_onlyOwner.
contract TwinSeizeOpen {
    address public owner;
    uint256 public totalHeld;
    mapping(address => uint256) public deposits;

    function initialize(address owner_) external {
        require(owner == address(0) && owner_ != address(0));
        owner = owner_;
    }

    function deposit(uint256 amount) external {
        deposits[msg.sender] += amount;
        totalHeld += amount;
    }

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount);
        deposits[msg.sender] -= amount;
        totalHeld -= amount;
    }

    function seize(address who) external {
        totalHeld -= deposits[who];
        deposits[who] = 0;
    }
}

/// Twin: fails check_withdraw_conserves.
contract TwinWithdrawWrong {
    address public owner;
    uint256 public totalHeld;
    mapping(address => uint256) public deposits;

    function initialize(address owner_) external {
        require(owner == address(0) && owner_ != address(0));
        owner = owner_;
    }

    function deposit(uint256 amount) external {
        deposits[msg.sender] += amount;
        totalHeld += amount;
    }

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount);
        deposits[msg.sender] -= amount;
    }

    function seize(address who) external {
        require(msg.sender == owner);
        totalHeld -= deposits[who];
        deposits[who] = 0;
    }
}

/// Twin: fails check_deposit_conserves.
contract TwinDepositWrong {
    address public owner;
    uint256 public totalHeld;
    mapping(address => uint256) public deposits;

    function initialize(address owner_) external {
        require(owner == address(0) && owner_ != address(0));
        owner = owner_;
    }

    function deposit(uint256 amount) external {
        deposits[msg.sender] += amount + 1;
        totalHeld += amount;
    }

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount);
        deposits[msg.sender] -= amount;
        totalHeld -= amount;
    }

    function seize(address who) external {
        require(msg.sender == owner);
        totalHeld -= deposits[who];
        deposits[who] = 0;
    }
}

/// Twin: fails check_owner_frozen.
contract TwinReinit {
    address public owner;
    uint256 public totalHeld;
    mapping(address => uint256) public deposits;

    function initialize(address owner_) external {
        owner = owner_;
    }

    function deposit(uint256 amount) external {
        deposits[msg.sender] += amount;
        totalHeld += amount;
    }

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount);
        deposits[msg.sender] -= amount;
        totalHeld -= amount;
    }

    function seize(address who) external {
        require(msg.sender == owner);
        totalHeld -= deposits[who];
        deposits[who] = 0;
    }
}

/// Twin: fails check_layout.
contract TwinShiftedLayout {
    uint256 private pad;
    address public owner;
    uint256 public totalHeld;
    mapping(address => uint256) public deposits;

    function initialize(address owner_) external {
        require(owner == address(0) && owner_ != address(0));
        owner = owner_;
    }

    function deposit(uint256 amount) external {
        deposits[msg.sender] += amount;
        totalHeld += amount;
    }

    function withdraw(uint256 amount) external {
        require(deposits[msg.sender] >= amount);
        deposits[msg.sender] -= amount;
        totalHeld -= amount;
    }

    function seize(address who) external {
        require(msg.sender == owner);
        totalHeld -= deposits[who];
        deposits[who] = 0;
    }
}
