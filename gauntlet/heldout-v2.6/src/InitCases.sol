// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {H6Init4, H6Init5} from "./Init.sol";

// ---- E01: OZ4 Initializable, lock at slot 0 (packed with owner), implementation left open
contract E01V1 is H6Init4 {
    address public owner;
    uint256 public total;
    mapping(address => uint256) public bal;

    function initialize(address o) external initializer {
        owner = o;
    }

    function deposit() external payable {
        bal[msg.sender] += msg.value;
        total += msg.value;
    }
}

contract E01V2 is E01V1 {
    uint256 public cap;

    function setCap(uint256 c) external {
        require(msg.sender == owner);
        cap = c;
    }
}

// ---- E02: OZ4 Initializable, constructor calls _disableInitializers (only write is the lock)
contract E02V1 is H6Init4 {
    address public governor;
    address public token;
    uint128 public rate;
    uint128 public cap;
    mapping(address => uint256) public staked;

    function initialize(address g) external initializer {
        governor = g;
        rate = 100;
    }

    function stake() external payable {
        staked[msg.sender] += msg.value;
    }
}

contract E02V2 is E02V1 {
    uint256 public epoch;

    constructor() {
        _disableInitializers();
    }

    function bump() external {
        require(msg.sender == governor);
        epoch++;
    }
}

// ---- E03: OZ5 Initializable (ERC-7201 namespace), implementation left open
contract E03V1 is H6Init5 {
    address public treasurer;
    uint256 public total;

    function initialize(address t) external initializer {
        treasurer = t;
    }

    function deposit() external payable {
        total += msg.value;
    }
}

contract E03V2 is E03V1 {
    bool public paused;

    function setPaused(bool p) external {
        require(msg.sender == treasurer);
        paused = p;
    }
}

// ---- E04: hand-rolled uint256 _initialized at slot 6 after mixed state, left open
contract E04V1 {
    uint256 public total;
    mapping(address => uint256) public bal;
    address[] public holders;
    struct Cfg {
        uint128 lo;
        uint128 hi;
    }
    Cfg public cfg;
    bytes32 public root;
    mapping(bytes32 => bool) public seen;
    uint256 private _initialized;
    address public owner;

    function initialize(address o) external {
        require(_initialized == 0, "init");
        _initialized = 1;
        owner = o;
    }

    function deposit() external payable {
        if (bal[msg.sender] == 0) holders.push(msg.sender);
        bal[msg.sender] += msg.value;
        total += msg.value;
    }
}

contract E04V2 is E04V1 {
    uint256 public extra;

    function setRoot(bytes32 r) external {
        require(msg.sender == owner);
        root = r;
    }
}

// ---- E05: hand-rolled uint8 _initialized packed at slot 2 byte 20 (after an address), left open
contract E05V1 {
    uint256 public total;
    uint256 public supply;
    address public owner;
    uint8 private _initialized;
    bool private _initializing;
    uint64 public nonce;

    function initialize(address o) external {
        require(_initialized == 0 && !_initializing, "init");
        _initialized = 1;
        owner = o;
    }

    function bump() external {
        nonce++;
        supply++;
    }
}

contract E05V2 is E05V1 {
    uint256 public limit;

    function setLimit(uint256 l) external {
        require(msg.sender == owner);
        limit = l;
    }
}

// ---- E06: OZ4 Initializable inherited second, lock at slot 2 byte 0 (after two base-contract slots), left open
contract E06Core {
    uint256 public a;
    uint256 public b;
}

contract E06V1 is E06Core, H6Init4 {
    address public owner;

    function initialize(address o) external initializer {
        owner = o;
        a = 1;
    }

    function tick() external {
        b++;
    }
}

contract E06V2 is E06V1 {
    uint256 public c;

    function tock() external {
        c++;
    }
}

// ---- E07: boolean flag, unset on the implementation
contract E07V1 {
    uint256 public supply;
    bool public initialized;
    address public owner;

    function initialize(address o) external {
        require(!initialized, "init");
        initialized = true;
        owner = o;
    }

    function mint(uint256 n) external {
        require(msg.sender == owner);
        supply += n;
    }
}

contract E07V2 is E07V1 {
    uint256 public burned;

    function burn(uint256 n) external {
        require(msg.sender == owner);
        supply -= n;
        burned += n;
    }
}

// ---- E08: boolean flag, set by the constructor (lock closed, but a bare boolean is inconclusive for a checker)
contract E08V2 is E07V1 {
    uint256 public burned;

    constructor() {
        initialized = true;
    }

    function burn(uint256 n) external {
        require(msg.sender == owner);
        supply -= n;
        burned += n;
    }
}

// ---- E09: no initializer at all; unused constants shaped like locks (constants occupy no storage)
contract E09V1 {
    uint256 public total;
    mapping(address => uint256) public bal;
    uint8 private constant _initialized = 1;
    bytes32 private constant INITIALIZABLE_STORAGE = 0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00;

    function deposit() external payable {
        bal[msg.sender] += msg.value;
        total += msg.value;
    }

    function schema() external pure returns (uint8, bytes32) {
        return (_initialized, INITIALIZABLE_STORAGE);
    }
}

contract E09V2 is E09V1 {
    uint256 public lastDeposit;

    function note() external {
        lastDeposit = block.number;
    }
}

// ---- E10: OZ5, constructor consumes reinitializer(2); no function needs a version above 2, so nothing is callable
contract E10V1 is H6Init5 {
    address public owner;
    uint256 public total;

    function initialize(address o) external initializer {
        owner = o;
    }

    function deposit() external payable {
        total += msg.value;
    }
}

contract E10V2 is E10V1 {
    uint256 public migrated;

    constructor() {
        _consume();
    }

    function _consume() private reinitializer(2) {}

    function migrate(uint256 m) external reinitializer(2) {
        migrated = m;
    }
}

// ---- E11: OZ4, constructor raises _initialized to 1 only; reinitializer(2) stays callable by anyone on the implementation
contract E11V1 is H6Init4 {
    address public owner;
    uint256 public total;

    function initialize(address o) external initializer {
        owner = o;
    }

    function deposit() external payable {
        total += msg.value;
    }
}

contract E11V2 is E11V1 {
    uint256 public epoch;

    constructor() {
        _lockV1();
    }

    function _lockV1() private initializer {}

    function initializeV2(address o) external reinitializer(2) {
        owner = o;
        epoch = 1;
    }
}

// ---- E13: lock style changes from OZ4 (baseline E13V1) to OZ5 (candidate), implementation left open
contract E13V1 is H6Init4 {
    address public owner;
    uint256 public total;
    mapping(address => uint256) public bal;

    function initialize(address o) external initializer {
        owner = o;
    }

    function deposit() external payable {
        bal[msg.sender] += msg.value;
        total += msg.value;
    }
}

contract E13V2 is H6Init5 {
    uint8 private _legacyVersion; // keeps the old Initializable slot occupied
    bool private _legacyBusy;
    address public owner;
    uint256 public total;
    mapping(address => uint256) public bal;
    uint256 public cap;

    function initializeV2(uint256 c) external reinitializer(2) {
        cap = c;
    }

    function deposit() external payable {
        bal[msg.sender] += msg.value;
        total += msg.value;
    }
}

// ---- E14: same upgrade as E13, but the candidate constructor disables initializers (OZ5 namespace set to max)
contract E14V2 is E13V2 {
    constructor() {
        _disableInitializers();
    }
}

// ---- E15: storage variable named _initialized that is a plain counter; there is no initializer anywhere
contract E15V1 {
    uint256 public total;
    mapping(address => uint256) public bal;
    uint8 public _initialized; // pools opened so far
    address private constant TREASURY = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;

    function openPool() external {
        require(msg.sender == TREASURY);
        _initialized += 1;
    }

    function deposit() external payable {
        bal[msg.sender] += msg.value;
        total += msg.value;
    }
}

contract E15V2 is E15V1 {
    function pools() external view returns (uint8) {
        return _initialized;
    }
}

// ---- E17: initializer gated by a private ERC-7201 namespace (not OpenZeppelin's), implementation left open
contract E17V1 {
    struct Gate {
        uint64 _initialized;
        bool _initializing;
    }

    // keccak256(abi.encode(uint256(keccak256("guardefi.storage.InitGate")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant GATE_SLOT = 0x1e3bdeffb9879abdea75f6fa6bf0bee49b53e6a6b8b61f624c3d3108bd32c000;

    address public owner;
    uint256 public total;

    function _gate() private pure returns (Gate storage g) {
        assembly { g.slot := GATE_SLOT }
    }

    function initialize(address o) external {
        Gate storage g = _gate();
        require(g._initialized == 0, "init");
        g._initialized = 1;
        owner = o;
    }

    function deposit() external payable {
        total += msg.value;
    }
}

contract E17V2 is E17V1 {
    uint256 public cap;

    function setCap(uint256 c) external {
        require(msg.sender == owner);
        cap = c;
    }
}
