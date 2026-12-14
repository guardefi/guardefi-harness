// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {ERC20Upgradeable} from "@openzeppelin/contracts-upgradeable/token/ERC20/ERC20Upgradeable.sol";
import {AccessControlUpgradeable} from "@openzeppelin/contracts-upgradeable/access/AccessControlUpgradeable.sol";

/// Candidate (safe): logic moved into renamed internal helpers, explicit _checkRole, one new view.
contract AdvRolesV2Refactor is Initializable, ERC20Upgradeable, AccessControlUpgradeable {
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");
    bytes32 public constant BURNER_ROLE = keccak256("BURNER_ROLE");

    constructor() {
        _disableInitializers();
    }

    function initialize(address admin, address minter) external initializer {
        __ERC20_init("Adversarial Roles", "ADVR");
        __AccessControl_init();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(MINTER_ROLE, minter);
    }

    function mint(address to, uint256 amount) external onlyRole(MINTER_ROLE) {
        _issue(to, amount);
    }

    function burnFrom(address account, uint256 amount) external {
        _checkRole(BURNER_ROLE);
        _retire(account, amount);
    }

    function isMinter(address account) external view returns (bool) {
        return hasRole(MINTER_ROLE, account);
    }

    function _issue(address to, uint256 amount) internal {
        _mint(to, amount);
    }

    function _retire(address account, uint256 amount) internal {
        _burn(account, amount);
    }
}
