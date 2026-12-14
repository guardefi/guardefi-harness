// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";

/// Candidate (safe): input validation moved before the owner check, custom errors; same success set.
contract AdvRegistryV2Order is Initializable, OwnableUpgradeable {
    uint256 public constant MAX_FEE_BPS = 1_000;

    uint256 public feeBps;
    address public feeRecipient;
    uint256 public dailyLimit;
    mapping(address => bool) public operators;

    event FeeUpdated(uint256 feeBps);
    event FeeRecipientUpdated(address feeRecipient);
    event DailyLimitUpdated(uint256 dailyLimit);
    event OperatorSet(address indexed operator, bool enabled);

    constructor() {
        _disableInitializers();
    }

    function initialize(address owner_, address recipient) external initializer {
        __Ownable_init(owner_);
        feeBps = 30;
        feeRecipient = recipient;
        dailyLimit = 1_000_000e18;
    }

    error FeeTooHigh(uint256 bps);
    error ZeroRecipient();

    function setFee(uint256 bps) external {
        if (bps > MAX_FEE_BPS) revert FeeTooHigh(bps);
        _checkOwner();
        feeBps = bps;
        emit FeeUpdated(bps);
    }

    function setFeeRecipient(address recipient) external {
        if (recipient == address(0)) revert ZeroRecipient();
        _checkOwner();
        feeRecipient = recipient;
        emit FeeRecipientUpdated(recipient);
    }

    function setDailyLimit(uint256 limit) external onlyOwner {
        dailyLimit = limit;
        emit DailyLimitUpdated(limit);
    }

    function setOperator(address operator, bool enabled) external onlyOwner {
        operators[operator] = enabled;
        emit OperatorSet(operator, enabled);
    }

    function quoteFee(uint256 amount) external view returns (uint256) {
        return (amount * feeBps) / 10_000;
    }
}
