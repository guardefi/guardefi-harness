// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "./compat/Compat.sol";

// Role-based token: MINTER_ROLE mints, the default admin pauses and grants roles.
contract AcTokenV1 is Initializable, ERC20Upgradeable, AccessControlUpgradeable, PausableUpgradeable {
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");

    constructor() {
        _disableInitializers();
    }

    function initialize(address admin) external initializer {
        __ERC20_init("Role Token", "RLT");
        __AccessControl_init();
        __Pausable_init();
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
    }

    function mint(address to, uint256 amount) external virtual onlyRole(MINTER_ROLE) whenNotPaused {
        _mint(to, amount);
    }

    function pause() external virtual onlyRole(DEFAULT_ADMIN_ROLE) {
        _pause();
    }

    function unpause() external virtual onlyRole(DEFAULT_ADMIN_ROLE) {
        _unpause();
    }
}

/// Legitimate: same behaviour plus a view.
contract AcTokenV2Refactor is AcTokenV1 {
    function isMinter(address who) external view returns (bool) {
        return hasRole(MINTER_ROLE, who);
    }
}

/// Legitimate permission change: pausing moves from the admin to a new PAUSER_ROLE.
contract AcTokenV2PauserRole is AcTokenV1 {
    bytes32 public constant PAUSER_ROLE = keccak256("PAUSER_ROLE");

    function pause() external override onlyRole(PAUSER_ROLE) {
        _pause();
    }

    function unpause() external override onlyRole(PAUSER_ROLE) {
        _unpause();
    }
}

/// Defective: a minter can make more minters.
contract AcTokenV2MinterGrants is AcTokenV1 {
    function addMinter(address who) external onlyRole(MINTER_ROLE) {
        _grantRole(MINTER_ROLE, who);
    }
}

/// Defective: grantRole lost its admin check.
contract AcTokenV2OpenGrant is AcTokenV1 {
    function grantRole(bytes32 role, address account) public override {
        _grantRole(role, account);
    }
}
