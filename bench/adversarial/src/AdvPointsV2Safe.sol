// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";

/// Candidate (safe): ping in assembly via .slot, helper extracted, unchecked subtraction after an explicit check.
contract AdvPointsV2Safe is Initializable, OwnableUpgradeable, UUPSUpgradeable {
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

    error InsufficientPoints();

    function ping() external {
        assembly {
            sstore(lastPing.slot, timestamp())
        }
    }

    function award(address to, uint256 amount) external onlyOwner {
        points[to] += amount;
        totalPoints += amount;
    }

    function transferPoints(address to, uint256 amount) external {
        _movePoints(msg.sender, to, amount);
    }

    function donate(uint256 amount) external {
        _movePoints(msg.sender, treasury, amount);
    }

    function setTreasury(address treasury_) external onlyOwner {
        treasury = treasury_;
    }

    function _movePoints(address from, address to, uint256 amount) internal {
        uint256 bal = points[from];
        if (bal < amount) revert InsufficientPoints();
        unchecked {
            points[from] = bal - amount;
        }
        points[to] += amount;
    }

    function _authorizeUpgrade(address) internal override onlyOwner {}
}
