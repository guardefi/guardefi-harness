// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {ERC20Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC20/ERC20Upgradeable.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
import {PausableUpgradeable} from "@openzeppelin/contracts-upgradeable/utils/PausableUpgradeable.sol";

/// Candidate (defect): initialize() re-labelled reinitializer(3) while the migration uses version 2.
contract AdvTokenV2InitSwap is Initializable, ERC20Upgradeable, OwnableUpgradeable, PausableUpgradeable {
    uint256 public constant INITIAL_SUPPLY = 1_000e18;
    uint256 public cap;
    uint256 public migratedAt;

    constructor() {
        _disableInitializers();
    }

    /// Fresh deployments land directly on the latest version.
    function initialize(address owner_) external reinitializer(3) {
        __ERC20_init("Adversarial Token", "ADVT");
        __Ownable_init(owner_);
        __Pausable_init();
        cap = 1_000_000e18;
        _mint(owner_, INITIAL_SUPPLY);
    }

    function initializeV2() external reinitializer(2) {
        migratedAt = block.timestamp;
    }

    function mint(address to, uint256 amount) external onlyOwner {
        require(totalSupply() + amount <= cap, "cap exceeded");
        _mint(to, amount);
    }

    function burn(uint256 amount) external {
        _burn(_msgSender(), amount);
    }

    function pause() external onlyOwner {
        _pause();
    }

    function unpause() external onlyOwner {
        _unpause();
    }

    function _update(address from, address to, uint256 value) internal override whenNotPaused {
        super._update(from, to, value);
    }
}
