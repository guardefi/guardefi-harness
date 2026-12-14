// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Minimal OZ5-style transparent proxy and admin, written for the v2.5 held-out suite (no OpenZeppelin import).
contract H5ProxyAdmin {
    address public owner;

    constructor(address o) { owner = o; }

    function upgradeAndCall(address proxy, address impl, bytes calldata data) external payable {
        require(msg.sender == owner, "owner");
        (bool ok,) = proxy.call{value: msg.value}(abi.encodeWithSignature("upgradeToAndCall(address,bytes)", impl, data));
        require(ok, "upgrade");
    }

    function changeProxyAdmin(address proxy, address newAdmin) external {
        require(msg.sender == owner, "owner");
        (bool ok,) = proxy.call(abi.encodeWithSignature("changeAdmin(address)", newAdmin));
        require(ok, "change");
    }
}

contract H5TransparentProxy {
    bytes32 private constant IMPL = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    bytes32 private constant ADMIN = 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103;

    constructor(address impl, address admin, bytes memory data) payable {
        assembly { sstore(IMPL, impl) sstore(ADMIN, admin) }
        if (data.length > 0) {
            (bool ok,) = impl.delegatecall(data);
            require(ok, "init");
        }
    }

    fallback() external payable {
        address a;
        assembly { a := sload(ADMIN) }
        if (msg.sender == a) {
            if (msg.sig == 0x8f283970) { // changeAdmin(address)
                address n = abi.decode(msg.data[4:], (address));
                assembly { sstore(ADMIN, n) }
                return;
            }
            require(msg.sig == 0x4f1ef286, "admin only upgrades");
            (address impl, bytes memory data) = abi.decode(msg.data[4:], (address, bytes));
            assembly { sstore(IMPL, impl) }
            if (data.length > 0) {
                (bool ok,) = impl.delegatecall(data);
                require(ok, "call");
            }
            return;
        }
        address target;
        assembly { target := sload(IMPL) }
        assembly {
            calldatacopy(0, 0, calldatasize())
            let r := delegatecall(gas(), target, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch r case 0 { revert(0, returndatasize()) } default { return(0, returndatasize()) }
        }
    }
}
