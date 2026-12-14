// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// Transparent proxy with the classic admin interface (upgradeTo, upgradeToAndCall, changeAdmin, admin, implementation).
contract H6Proxy {
    bytes32 private constant IMPL_SLOT = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    bytes32 private constant ADMIN_SLOT = 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103;

    constructor(address logic, address admin_, bytes memory data) payable {
        _setImpl(logic);
        _setAdmin(admin_);
        if (data.length != 0) {
            (bool ok, bytes memory ret) = logic.delegatecall(data);
            if (!ok) {
                assembly { revert(add(ret, 32), mload(ret)) }
            }
        }
    }

    function _impl() private view returns (address a) {
        bytes32 s = IMPL_SLOT;
        assembly { a := sload(s) }
    }

    function _admin() private view returns (address a) {
        bytes32 s = ADMIN_SLOT;
        assembly { a := sload(s) }
    }

    function _setImpl(address a) private {
        bytes32 s = IMPL_SLOT;
        assembly { sstore(s, a) }
    }

    function _setAdmin(address a) private {
        bytes32 s = ADMIN_SLOT;
        assembly { sstore(s, a) }
    }

    function _delegate(address to) private {
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), to, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }

    function _ret(address a) private pure {
        bytes memory out = abi.encode(a);
        assembly { return(add(out, 32), mload(out)) }
    }

    fallback() external payable {
        if (msg.sender != _admin()) {
            _delegate(_impl());
        }
        bytes4 sig = msg.sig;
        if (sig == 0x3659cfe6) {
            _setImpl(abi.decode(msg.data[4:], (address)));
            assembly { return(0, 0) }
        } else if (sig == 0x4f1ef286) {
            (address n, bytes memory data) = abi.decode(msg.data[4:], (address, bytes));
            _setImpl(n);
            if (data.length != 0) {
                (bool ok, bytes memory ret) = n.delegatecall(data);
                if (!ok) {
                    assembly { revert(add(ret, 32), mload(ret)) }
                }
            }
            assembly { return(0, 0) }
        } else if (sig == 0x8f283970) {
            _setAdmin(abi.decode(msg.data[4:], (address)));
            assembly { return(0, 0) }
        } else if (sig == 0xf851a440) {
            _ret(_admin());
        } else if (sig == 0x5c60da1b) {
            _ret(_impl());
        }
        revert("H6Proxy: admin cannot fallback to implementation");
    }

    receive() external payable {
        if (msg.sender == _admin()) revert("H6Proxy: admin cannot fallback to implementation");
        _delegate(_impl());
    }
}

contract H6ProxyAdmin {
    address public owner;

    constructor(address owner_) {
        owner = owner_;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function getProxyAdmin(address proxy) external view returns (address) {
        (bool ok, bytes memory r) = proxy.staticcall(hex"f851a440");
        require(ok, "admin() failed");
        return abi.decode(r, (address));
    }

    function getProxyImplementation(address proxy) external view returns (address) {
        (bool ok, bytes memory r) = proxy.staticcall(hex"5c60da1b");
        require(ok, "implementation() failed");
        return abi.decode(r, (address));
    }

    function changeProxyAdmin(address proxy, address newAdmin) external onlyOwner {
        (bool ok,) = proxy.call(abi.encodeWithSelector(0x8f283970, newAdmin));
        require(ok, "changeAdmin failed");
    }

    function upgrade(address proxy, address impl) external onlyOwner {
        (bool ok,) = proxy.call(abi.encodeWithSelector(0x3659cfe6, impl));
        require(ok, "upgradeTo failed");
    }

    function upgradeAndCall(address proxy, address impl, bytes calldata data) external payable onlyOwner {
        (bool ok,) = proxy.call{value: msg.value}(abi.encodeWithSelector(0x4f1ef286, impl, data));
        require(ok, "upgradeToAndCall failed");
    }
}
