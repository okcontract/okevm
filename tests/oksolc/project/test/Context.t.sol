// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.36;

interface ContextVm {
    struct Wallet {
        address addr;
        uint256 publicKeyX;
        uint256 publicKeyY;
        uint256 privateKey;
    }

    function warp(uint256 timestamp) external;
    function roll(uint256 blockNumber) external;
    function fee(uint256 baseFee) external;
    function chainId(uint256 chain) external;
    function coinbase(address account) external;
    function txGasPrice(uint256 price) external;
    function getBlockTimestamp() external view returns (uint256);
    function label(address account, string calldata name) external;
    function getLabel(address account) external view returns (string memory);
    function addr(uint256 privateKey) external pure returns (address);
    function sign(uint256 key, bytes32 hash) external pure returns (uint8, bytes32, bytes32);
    function createWallet(string calldata label) external returns (Wallet memory);
    function getNonce(address account) external view returns (uint64);
    function setNonce(address account, uint64 nonce) external;
    function toString(address account) external pure returns (string memory);
    function toString(int256 value) external pure returns (string memory);
    function publicKeyP256(uint256 privateKey) external pure returns (uint256 x, uint256 y);
    function signP256(uint256 privateKey, bytes32 digest) external pure returns (bytes32 r, bytes32 s);
    function randomAddress() external view returns (address);
    function computeCreateAddress(address account, uint256 nonce) external pure returns (address);
    function assertEq(uint256[] calldata left, uint256[] calldata right) external pure;
    function assertNotEq(bytes32 left, bytes32 right) external pure;
}

contract ReadContext {
    function blockContext() external view returns (uint256, uint256, uint256, uint256, address, uint256) {
        return (block.timestamp, block.number, block.basefee, block.chainid, block.coinbase, tx.gasprice);
    }
}

contract ContextSuite {
    ContextVm constant vm = ContextVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant ACTOR = address(0x1234);
    ReadContext reader;

    function setUp() external {
        reader = new ReadContext();
        vm.warp(77);
        vm.roll(12);
        vm.label(ACTOR, "original");
        vm.setNonce(ACTOR, 3);
    }

    function testSetupContext() external view {
        assert(vm.getBlockTimestamp() == 77);
        assert(block.number == 12);
        assert(vm.getNonce(ACTOR) == 3);
        assert(keccak256(bytes(vm.getLabel(ACTOR))) == keccak256("original"));
    }

    function testContextMutation() external {
        vm.warp(98);
        vm.roll(7);
        vm.fee(11);
        vm.chainId(9);
        vm.coinbase(ACTOR);
        vm.txGasPrice(14);
        vm.label(ACTOR, "temporary");
        vm.setNonce(ACTOR, 4);
        (uint256 time, uint256 height, uint256 fee, uint256 chain, address miner, uint256 price) = reader.blockContext();
        assert(time == 98 && height == 7 && fee == 11 && chain == 9 && miner == ACTOR && price == 14);
        assert(vm.getNonce(ACTOR) == 4);
        assert(keccak256(bytes(vm.getLabel(ACTOR))) == keccak256("temporary"));
    }

    function testWalletSigning() external {
        address account = vm.addr(1);
        assert(account == 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf);
        bytes32 digest = keccak256("fixture signature");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(1, digest);
        assert(ecrecover(digest, v, r, s) == account);
        ContextVm.Wallet memory wallet = vm.createWallet("local test wallet");
        assert(wallet.addr == vm.addr(wallet.privateKey));
        assert(wallet.publicKeyX != 0 && wallet.publicKeyY != 0);
        assert(keccak256(bytes(vm.getLabel(wallet.addr))) == keccak256("local test wallet"));
        assert(keccak256(bytes(vm.toString(account))) == keccak256("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"));
        assert(keccak256(bytes(vm.toString(int256(-42)))) == keccak256("-42"));
    }

    function testValueHelpers() external view {
        uint256[] memory values = new uint256[](2);
        values[1] = 42;
        uint256[] memory copy = new uint256[](2);
        copy[1] = 42;
        vm.assertEq(values, copy);
        vm.assertNotEq(bytes32(uint256(42)), bytes32(uint256(43)));
        assert(vm.randomAddress() != vm.randomAddress());
        assert(vm.computeCreateAddress(ACTOR, 0) == address(uint160(uint256(keccak256(abi.encodePacked(hex"d694", ACTOR, hex"80"))))));
        bytes32 digest = keccak256("P256 fixture");
        (uint256 x, uint256 y) = vm.publicKeyP256(1);
        (bytes32 r, bytes32 s) = vm.signP256(1, digest);
        (bool ok, bytes memory result) = address(0x100).staticcall(abi.encode(digest, r, s, x, y));
        assert(ok && abi.decode(result, (uint256)) == 1);
    }
}
