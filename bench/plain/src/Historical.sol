// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Small models of upgrade mistakes that cost real money. No library code.

// ---- Parity multisig library, 2017: the init function could be called again.
contract WalletV1 {
    address public owner;
    uint256 public dailyLimit;

    function initWallet(address owner_, uint256 limit) external {
        require(owner == address(0), "initialized");
        owner = owner_;
        dailyLimit = limit;
    }

    function setLimit(uint256 limit) external {
        require(msg.sender == owner);
        dailyLimit = limit;
    }

    function kill(address payable to) external {
        require(msg.sender == owner);
        selfdestruct(to);
    }
}

/// Defective: initWallet lost its "only once" check.
contract WalletV2Reinit {
    address public owner;
    uint256 public dailyLimit;

    function initWallet(address owner_, uint256 limit) external {
        owner = owner_;
        dailyLimit = limit;
    }

    function setLimit(uint256 limit) external {
        require(msg.sender == owner);
        dailyLimit = limit;
    }

    function kill(address payable to) external {
        require(msg.sender == owner);
        selfdestruct(to);
    }
}

// ---- Nomad bridge, 2022: an upgrade's initializer marked the zero root as
// confirmed, so every unproven message became acceptable.
contract ReplicaV1 {
    uint8 public version;
    address public updater;
    mapping(bytes32 => uint256) public confirmAt; // root => time it becomes valid
    mapping(bytes32 => bytes32) public messages; // leaf => root it was proven under
    mapping(bytes32 => bool) public processed;

    function initialize(address updater_) external {
        require(version == 0);
        version = 1;
        updater = updater_;
    }

    function update(bytes32 root) external {
        require(msg.sender == updater);
        confirmAt[root] = 1;
    }

    function process(bytes32 leaf) external {
        require(confirmAt[messages[leaf]] != 0, "!proven");
        require(!processed[leaf]);
        processed[leaf] = true;
    }
}

/// Same code plus a re-initializer taking the root to trust. Run with the
/// zero root, as on the day of the incident, it is the defect.
contract ReplicaV2 {
    uint8 public version;
    address public updater;
    mapping(bytes32 => uint256) public confirmAt;
    mapping(bytes32 => bytes32) public messages;
    mapping(bytes32 => bool) public processed;

    function initialize(address updater_) external {
        require(version == 0);
        version = 1;
        updater = updater_;
    }

    function initializeV2(bytes32 committedRoot) external {
        require(version == 1);
        version = 2;
        confirmAt[committedRoot] = 1;
    }

    function update(bytes32 root) external {
        require(msg.sender == updater);
        confirmAt[root] = 1;
    }

    function process(bytes32 leaf) external {
        require(confirmAt[messages[leaf]] != 0, "!proven");
        require(!processed[leaf]);
        processed[leaf] = true;
    }
}

// ---- Audius governance, 2022: a new variable landed on the slot holding the
// "initialized" flags, which made initialize() callable again.
contract GovernanceV1 {
    bool public initialized;
    bool public initializing;
    address public guardian;
    uint256 public votingPeriod;

    function initialize(address guardian_, uint256 period) external {
        require(!initialized);
        initialized = true;
        guardian = guardian_;
        votingPeriod = period;
    }

    function setVotingPeriod(uint256 period) external {
        require(msg.sender == guardian);
        votingPeriod = period;
    }
}

/// Defective: proxyAdmin now shares slot 0 with the flags.
contract GovernanceV2Collision {
    address public proxyAdmin;
    bool public initialized;
    bool public initializing;
    address public guardian;
    uint256 public votingPeriod;

    function initialize(address guardian_, uint256 period) external {
        require(!initialized);
        initialized = true;
        guardian = guardian_;
        votingPeriod = period;
    }

    function setVotingPeriod(uint256 period) external {
        require(msg.sender == guardian);
        votingPeriod = period;
    }
}
