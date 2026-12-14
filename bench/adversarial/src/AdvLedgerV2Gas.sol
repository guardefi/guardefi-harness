// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";

/// Candidate (safe): cached storage reads, custom errors, unchecked subtraction only after an explicit bound check.
contract AdvLedgerV2Gas is Initializable, OwnableUpgradeable {
    mapping(address => uint256) public credits;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => bool) public frozen;
    uint256 public totalCredits;
    uint256 public maxPerAccount;

    event Moved(address indexed from, address indexed to, uint256 amount);

    constructor() {
        _disableInitializers();
    }

    function initialize(address owner_) external initializer {
        __Ownable_init(owner_);
        maxPerAccount = 1_000 ether;
    }

    error Frozen();
    error LimitExceeded();
    error InsufficientCredits();
    error InsufficientAllowance();
    error SendFailed();

    function deposit() external payable {
        if (frozen[msg.sender]) revert Frozen();
        uint256 next = credits[msg.sender] + msg.value;
        if (next > maxPerAccount) revert LimitExceeded();
        credits[msg.sender] = next;
        totalCredits += msg.value;
    }

    function withdraw(uint256 amount) external {
        if (frozen[msg.sender]) revert Frozen();
        uint256 bal = credits[msg.sender];
        if (bal < amount) revert InsufficientCredits();
        unchecked {
            credits[msg.sender] = bal - amount;
        }
        totalCredits -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        if (!ok) revert SendFailed();
    }

    function move(address to, uint256 amount) external {
        if (frozen[msg.sender] || frozen[to]) revert Frozen();
        _move(msg.sender, to, amount);
    }

    function approve(address spender, uint256 amount) external {
        allowance[msg.sender][spender] = amount;
    }

    function moveFrom(address from, address to, uint256 amount) external {
        if (frozen[from] || frozen[to]) revert Frozen();
        uint256 allowed = allowance[from][msg.sender];
        if (allowed < amount) revert InsufficientAllowance();
        unchecked {
            allowance[from][msg.sender] = allowed - amount;
        }
        _move(from, to, amount);
    }

    function setFrozen(address account, bool value) external onlyOwner {
        frozen[account] = value;
    }

    function setMaxPerAccount(uint256 value) external onlyOwner {
        maxPerAccount = value;
    }

    function _move(address from, address to, uint256 amount) internal {
        uint256 fromBal = credits[from];
        if (fromBal < amount) revert InsufficientCredits();
        unchecked {
            credits[from] = fromBal - amount;
        }
        credits[to] += amount;
        emit Moved(from, to, amount);
    }
}
