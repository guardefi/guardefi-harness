// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// OpenZeppelin 4 style Initializable: uint8 _initialized and bool _initializing share the first free slot.
abstract contract H6Init4 {
    uint8 private _initialized;
    bool private _initializing;

    modifier initializer() {
        bool top = !_initializing;
        require((top && _initialized < 1) || (address(this).code.length == 0 && _initialized == 1), "Initializable: already initialized");
        _initialized = 1;
        if (top) _initializing = true;
        _;
        if (top) _initializing = false;
    }

    modifier reinitializer(uint8 version) {
        require(!_initializing && _initialized < version, "Initializable: already initialized");
        _initialized = version;
        _initializing = true;
        _;
        _initializing = false;
    }

    function _disableInitializers() internal virtual {
        require(!_initializing, "Initializable: initializing");
        if (_initialized < type(uint8).max) _initialized = type(uint8).max;
    }
}

/// OpenZeppelin 5 style Initializable: ERC-7201 namespace "openzeppelin.storage.Initializable", no ordinary slots.
abstract contract H6Init5 {
    struct InitializableStorage {
        uint64 _initialized;
        bool _initializing;
    }

    bytes32 private constant INITIALIZABLE_STORAGE = 0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00;

    error InvalidInitialization();

    function _s() private pure returns (InitializableStorage storage $) {
        assembly { $.slot := INITIALIZABLE_STORAGE }
    }

    modifier initializer() {
        InitializableStorage storage $ = _s();
        bool top = !$._initializing;
        uint64 v = $._initialized;
        if (!((v == 0 && top) || (v == 1 && address(this).code.length == 0))) revert InvalidInitialization();
        $._initialized = 1;
        if (top) $._initializing = true;
        _;
        if (top) $._initializing = false;
    }

    modifier reinitializer(uint64 version) {
        InitializableStorage storage $ = _s();
        if ($._initializing || $._initialized >= version) revert InvalidInitialization();
        $._initialized = version;
        $._initializing = true;
        _;
        $._initializing = false;
    }

    function _disableInitializers() internal virtual {
        InitializableStorage storage $ = _s();
        if ($._initializing) revert InvalidInitialization();
        if ($._initialized != type(uint64).max) $._initialized = type(uint64).max;
    }
}
