// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";

/// Candidate (safe): appended metadataURI with an owner-only setter and event.
contract AdvRegistryV2Meta is Initializable, OwnableUpgradeable {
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

    string public metadataURI;

    event MetadataURISet(string uri);

    function setMetadataURI(string calldata uri) external onlyOwner {
        metadataURI = uri;
        emit MetadataURISet(uri);
    }

    function setFee(uint256 bps) external onlyOwner {
        require(bps <= MAX_FEE_BPS, "fee too high");
        feeBps = bps;
        emit FeeUpdated(bps);
    }

    function setFeeRecipient(address recipient) external onlyOwner {
        require(recipient != address(0), "zero recipient");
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
