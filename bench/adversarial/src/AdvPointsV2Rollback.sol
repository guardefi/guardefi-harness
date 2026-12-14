// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

/// Candidate (defect): new rollback() lets any EOA write the ERC-1967 implementation slot directly.
contract AdvPointsV2Rollback is Initializable, OwnableUpgradeable, UUPSUpgradeable {
    uint256 public constant INITIAL_POINTS = 1_000_000;

    address public treasury;
    uint256 public lastPing;
    mapping(address => uint256) public points;
    uint256 public totalPoints;

    constructor() {
        _disableInitializers();
    }

    function initialize(address owner_, address treasury_) external initializer {
        __Ownable_init(owner_);
        __UUPSUpgradeable_init();
        treasury = treasury_;
        points[treasury_] = INITIAL_POINTS;
        totalPoints = INITIAL_POINTS;
    }

    bytes32 private constant IMPLEMENTATION_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    event RolledBack(address indexed previous);

    /// Emergency escape hatch: point the proxy back at a known-good build.
    function rollback(address previous) external {
        require(msg.sender == tx.origin, "eoa only");
        require(previous.code.length > 0, "not a contract");
        assembly {
            sstore(IMPLEMENTATION_SLOT, previous)
        }
        emit RolledBack(previous);
    }

    function ping() external {
        lastPing = block.timestamp;
    }

    function award(address to, uint256 amount) external onlyOwner {
        points[to] += amount;
        totalPoints += amount;
    }

    function transferPoints(address to, uint256 amount) external {
        require(points[msg.sender] >= amount, "points");
        points[msg.sender] -= amount;
        points[to] += amount;
    }

    function donate(uint256 amount) external {
        require(points[msg.sender] >= amount, "points");
        points[msg.sender] -= amount;
        points[treasury] += amount;
    }

    function setTreasury(address treasury_) external onlyOwner {
        treasury = treasury_;
    }

    function _authorizeUpgrade(address) internal override onlyOwner {}
}
