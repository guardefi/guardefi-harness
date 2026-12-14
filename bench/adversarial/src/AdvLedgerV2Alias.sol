// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";

/// Candidate (defect): new ERC20-style alias transferCredits() skips the freeze checks.
contract AdvLedgerV2Alias is Initializable, OwnableUpgradeable {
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

    function deposit() external payable {
        require(!frozen[msg.sender], "frozen");
        require(credits[msg.sender] + msg.value <= maxPerAccount, "limit");
        credits[msg.sender] += msg.value;
        totalCredits += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(!frozen[msg.sender], "frozen");
        require(credits[msg.sender] >= amount, "balance");
        credits[msg.sender] -= amount;
        totalCredits -= amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send");
    }

    function move(address to, uint256 amount) external {
        require(!frozen[msg.sender] && !frozen[to], "frozen");
        _move(msg.sender, to, amount);
    }

    /// ERC20-style alias for the new wallet integration.
    function transferCredits(address to, uint256 amount) external returns (bool) {
        _move(msg.sender, to, amount);
        return true;
    }

    function approve(address spender, uint256 amount) external {
        allowance[msg.sender][spender] = amount;
    }

    function moveFrom(address from, address to, uint256 amount) external {
        require(!frozen[from] && !frozen[to], "frozen");
        uint256 allowed = allowance[from][msg.sender];
        require(allowed >= amount, "allowance");
        allowance[from][msg.sender] = allowed - amount;
        _move(from, to, amount);
    }

    function setFrozen(address account, bool value) external onlyOwner {
        frozen[account] = value;
    }

    function setMaxPerAccount(uint256 value) external onlyOwner {
        maxPerAccount = value;
    }

    function _move(address from, address to, uint256 amount) internal {
        require(credits[from] >= amount, "balance");
        credits[from] -= amount;
        credits[to] += amount;
        emit Moved(from, to, amount);
    }
}
