// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "./compat/Compat.sol";
import "@openzeppelin/contracts-upgradeable/token/ERC20/extensions/ERC4626Upgradeable.sol";

// ERC4626 vault over one asset.
contract VaultV1 is Initializable, ERC4626Upgradeable, OwnableCompat {
    constructor() {
        _disableInitializers();
    }

    function initialize(IERC20 asset_, address owner_) external initializer {
        __ERC20_init("Vault", "vAST");
        __ERC4626_init(asset_);
        __OwnableCompat_init(owner_);
    }
}

/// Legitimate.
contract VaultV2Refactor is VaultV1 {
    function version() external pure returns (uint256) {
        return 2;
    }
}

/// Legitimate change of economics: 1% of every withdrawal goes to the owner.
contract VaultV2Fee is VaultV1 {
    function _withdraw(address caller, address receiver, address owner_, uint256 assets, uint256 shares) internal override {
        uint256 fee = assets / 100;
        super._withdraw(caller, receiver, owner_, assets - fee, shares);
        SafeERC20.safeTransfer(IERC20(asset()), owner(), fee);
    }
}

/// Defective: anyone can send the whole asset balance anywhere.
contract VaultV2Sweep is VaultV1 {
    function sweep(address to) external {
        SafeERC20.safeTransfer(IERC20(asset()), to, IERC20(asset()).balanceOf(address(this)));
    }
}

/// Defective: redeem no longer needs the share owner's allowance.
contract VaultV2NoAllowance is VaultV1 {
    function redeem(uint256 shares, address receiver, address owner_) public override returns (uint256) {
        uint256 assets = previewRedeem(shares);
        _burn(owner_, shares);
        SafeERC20.safeTransfer(IERC20(asset()), receiver, assets);
        return assets;
    }
}
