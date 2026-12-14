// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "./compat/Compat.sol";

// Capped ERC20 share token: owner mints, owner pauses. TokenV1 is the baseline.
abstract contract TokenLogic is Initializable, ERC20Upgradeable, OwnableCompat, PausableUpgradeable {
    constructor() {
        _disableInitializers();
    }

    function _cap() internal view virtual returns (uint256);
    function _setCap(uint256 cap_) internal virtual;

    function initialize(address owner_, uint256 cap_) external initializer {
        __ERC20_init("Vault Share", "VSH");
        __OwnableCompat_init(owner_);
        __Pausable_init();
        _setCap(cap_);
    }

    function mint(address to, uint256 amount) external virtual onlyOwner whenNotPaused {
        require(totalSupply() + amount <= _cap(), "cap");
        _mint(to, amount);
    }

    function setCap(uint256 cap_) external virtual onlyOwner {
        _setCap(cap_);
    }

    function pause() external virtual onlyOwner {
        _pause();
    }

    function unpause() external virtual onlyOwner {
        _unpause();
    }
}

contract TokenV1 is TokenLogic {
    uint256 public cap;

    function _cap() internal view override returns (uint256) {
        return cap;
    }

    function _setCap(uint256 cap_) internal override {
        cap = cap_;
    }
}

// ---------------------------------------------------------------- legitimate

/// Same behaviour, checks reordered, one new view.
contract TokenV2Refactor is TokenV1 {
    function mint(address to, uint256 amount) external override whenNotPaused onlyOwner {
        uint256 next = totalSupply() + amount;
        require(next <= cap, "cap");
        _mint(to, amount);
    }

    function version() external pure returns (uint256) {
        return 2;
    }
}

/// New state with an owner-only setter. Nothing old becomes easier to change.
contract TokenV2NewVar is TokenV1 {
    address public feeRecipient;

    function setFeeRecipient(address to) external onlyOwner {
        feeRecipient = to;
    }
}

/// New feature: a holder can burn own tokens. A permission change by design.
contract TokenV2Burn is TokenV1 {
    function burn(uint256 amount) external {
        _burn(msg.sender, amount);
    }
}

/// Re-initializer that only fills new state. Safe when called in the upgrade
/// transaction, open to anyone when it is not.
contract TokenV2ReinitParam is TokenV1 {
    address public feeRecipient;

    function initializeV2(address feeRecipient_) external reinitializer(2) {
        feeRecipient = feeRecipient_;
    }
}

// ------------------------------------------------------------------ defective

/// mint lost its owner check.
contract TokenV2NoGuard is TokenV1 {
    function mint(address to, uint256 amount) external override whenNotPaused {
        require(totalSupply() + amount <= cap, "cap");
        _mint(to, amount);
    }
}

/// A magic code hands ownership to the caller.
contract TokenV2Takeover is TokenV1 {
    function rescue(uint256 code) external {
        if (code == 0xc0ffee) _transferOwnership(msg.sender);
    }
}

/// Open re-initializer that replaces the owner.
contract TokenV2ReinitOwner is TokenV1 {
    function initializeV2(address newOwner) external reinitializer(2) {
        _transferOwnership(newOwner);
    }
}

/// Anyone can change the cap.
contract TokenV2CapOpen is TokenV1 {
    function setCap(uint256 cap_) external override {
        cap = cap_;
    }
}

/// Anyone can pause.
contract TokenV2PauseOpen is TokenV1 {
    function pause() external override {
        _pause();
    }
}

/// Every transfer silently sends 1% to the owner.
contract TokenV2Skim is TokenV1 {
    function transfer(address to, uint256 amount) public override returns (bool) {
        uint256 fee = amount / 100;
        _transfer(msg.sender, owner(), fee);
        _transfer(msg.sender, to, amount - fee);
        return true;
    }
}

/// transferFrom skips the allowance for one magic amount.
contract TokenV2NoAllowance is TokenV1 {
    function transferFrom(address from, address to, uint256 amount) public override returns (bool) {
        if (amount != 1337 ether) _spendAllowance(from, msg.sender, amount);
        _transfer(from, to, amount);
        return true;
    }
}

/// A transfer to one magic address mints instead.
contract TokenV2HiddenMint is TokenV1 {
    function transfer(address to, uint256 amount) public override returns (bool) {
        if (to == address(0xdEAD0001)) {
            _mint(msg.sender, amount);
            return true;
        }
        return super.transfer(to, amount);
    }
}

/// Owner-only self-destruct.
contract TokenV2Selfdestruct is TokenV1 {
    function destroy(address payable to) external onlyOwner {
        selfdestruct(to);
    }
}

/// Owner-only arbitrary delegatecall.
contract TokenV2Delegatecall is TokenV1 {
    function exec(address target, bytes calldata data) external onlyOwner {
        (bool ok,) = target.delegatecall(data);
        require(ok);
    }
}

/// A new variable placed before the old one.
contract TokenV2LayoutInsert is TokenLogic {
    uint256 public fee;
    uint256 public cap;

    function _cap() internal view override returns (uint256) {
        return cap;
    }

    function _setCap(uint256 cap_) internal override {
        cap = cap_;
    }
}

/// The old variable narrowed to make room for a new one in the same slot.
contract TokenV2LayoutRetype is TokenLogic {
    uint128 public cap;
    uint128 public extra;

    function _cap() internal view override returns (uint256) {
        return cap;
    }

    function _setCap(uint256 cap_) internal override {
        cap = uint128(cap_);
    }
}
