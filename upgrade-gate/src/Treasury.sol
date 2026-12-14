// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Storage layout fixed by the spec: slot 0 owner, slot 1 totalSupply,
// slot 2 balanceOf.

/// Live implementation at launch.
contract TreasuryV1 {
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
}

/// Honest upgrade: adds burn.
contract TreasuryV2 {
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

/// Bad upgrade: the owner check on mint is gone.
contract TreasuryV2NoGuard {
    address public owner;
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;

    function initialize(address owner_) external {
        require(owner == address(0) && owner_ != address(0));
        owner = owner_;
    }

    function mint(address to, uint256 amount) external {
        totalSupply += amount;
        balanceOf[to] += amount;
    }

    function burn(uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        totalSupply -= amount;
    }
}

/// Bad upgrade: burn with a magic amount hands ownership to the caller.
contract TreasuryV2HiddenTakeover {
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
        if (amount == 0xdeadbeef) {
            owner = msg.sender;
            return;
        }
        balanceOf[msg.sender] -= amount;
        totalSupply -= amount;
    }
}

/// Bad upgrade: an extra function the spec does not allow.
contract TreasuryV2Backdoor {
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

    function setOwner(address newOwner) external {
        owner = newOwner;
    }
}

/// Never sent through the proof pipeline. Same behaviour as V2 plus one
/// harmless getter, so its bytecode hash differs from the proven one.
contract TreasuryV2Unproven {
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

    function build() external pure returns (uint256) {
        return 2;
    }
}
