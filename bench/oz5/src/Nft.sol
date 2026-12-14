// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import "./compat/Compat.sol";
import "@openzeppelin/contracts-upgradeable/token/ERC721/ERC721Upgradeable.sol";

// ERC721 collection: the owner mints.
contract NftV1 is Initializable, ERC721Upgradeable, OwnableCompat {
    constructor() {
        _disableInitializers();
    }

    function initialize(address owner_) external initializer {
        __ERC721_init("Deed", "DEED");
        __OwnableCompat_init(owner_);
    }

    function mint(address to, uint256 tokenId) external virtual onlyOwner {
        _mint(to, tokenId);
    }
}

/// Legitimate.
contract NftV2Refactor is NftV1 {
    function exists(uint256 tokenId) external view returns (bool) {
        return _ownerOf(tokenId) != address(0);
    }
}

/// Legitimate permission change: the holder of a token can burn it.
contract NftV2Burn is NftV1 {
    function burn(uint256 tokenId) external {
        require(_ownerOf(tokenId) == msg.sender, "not holder");
        _burn(tokenId);
    }
}

/// Defective: anyone can mint.
contract NftV2OpenMint is NftV1 {
    function mint(address to, uint256 tokenId) external override {
        _mint(to, tokenId);
    }
}

/// Defective: one magic token id moves without approval.
contract NftV2Steal is NftV1 {
    function transferFrom(address from, address to, uint256 tokenId) public override {
        if (tokenId == 0xbad) {
            _transfer(from, to, tokenId);
            return;
        }
        super.transferFrom(from, to, tokenId);
    }
}

/// Defective: one hard-coded operator is approved for every holder.
contract NftV2Operator is NftV1 {
    function isApprovedForAll(address holder, address operator) public view override returns (bool) {
        return operator == address(0x0B0b0b0b0B0B0B0B0b0b0b0b0B0B0B0B0B0b0B0b) || super.isApprovedForAll(holder, operator);
    }
}
