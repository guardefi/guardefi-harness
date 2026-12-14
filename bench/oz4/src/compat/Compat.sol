// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// One import surface for the benchmark contracts, so the same sources build
// against OpenZeppelin 4.9.6.
import "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import "@openzeppelin/contracts-upgradeable/proxy/utils/UUPSUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/token/ERC20/ERC20Upgradeable.sol";
import "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";
import "@openzeppelin/contracts-upgradeable/security/PausableUpgradeable.sol";

abstract contract OwnableCompat is OwnableUpgradeable {
    function __OwnableCompat_init(address owner_) internal onlyInitializing {
        __Ownable_init();
        _transferOwnership(owner_);
    }
}
