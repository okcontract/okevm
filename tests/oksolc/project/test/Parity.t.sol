// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.36;

interface ParityVm {
    struct SignedDelegation {
        uint8 v;
        bytes32 r;
        bytes32 s;
        uint64 nonce;
        address implementation;
    }

    function addr(uint256 key) external pure returns (address);
    function assertApproxEqAbs(int256 left, int256 right, uint256 delta, string calldata message) external pure;
    function assertApproxEqAbs(uint256 left, uint256 right, uint256 delta) external pure;
    function deal(address target, uint256 balance) external;
    function etch(address target, bytes calldata code) external;
    function executeTransaction(bytes calldata encoded) external returns (bytes memory);
    function expectRevert() external;
    function expectRevert(bytes4 reason) external;
    function getNonce(address target) external view returns (uint64);
    function prank(address caller, address origin) external;
    function randomBytes(uint256 length) external view returns (bytes memory);
    function readCallers() external view returns (uint8 mode, address caller, address origin);
    function roll(uint256 number) external;
    function setBlockhash(uint256 number, bytes32 hash) external;
    function signAndAttachDelegation(address implementation, uint256 key) external returns (SignedDelegation memory);
    function snapshotState() external returns (uint256);
    function revertToState(uint256 snapshotId) external returns (bool);
    function toBase64(bytes calldata data) external pure returns (string memory);
    function toBase64URL(bytes calldata data) external pure returns (string memory);
}

abstract contract WithParityVm {
    ParityVm constant vm = ParityVm(address(uint160(uint256(keccak256("hevm cheat code")))));
}

contract ParitySuite is WithParityVm {
    function testDeploymentAddress() external view {
        assert(address(this) == 0x7FA9385bE102ac3EAc297483Dd6233D62b3e1496);
    }

    function testCheatcodeReturnValues() external view {
        vm.assertApproxEqAbs(type(int256).min, type(int256).max, type(uint256).max, "signed distance");
        vm.assertApproxEqAbs(type(uint256).max, type(uint256).max - 1, 1);
        assert(vm.randomBytes(0).length == 0 && vm.randomBytes(33).length == 33);
        assert(keccak256(bytes(vm.toBase64(hex"fbff"))) == keccak256("+/8="));
        assert(keccak256(bytes(vm.toBase64URL(hex"fbff"))) == keccak256("-_8"));
    }

    function testReadCallers() external {
        (uint8 mode, address caller, address origin) = vm.readCallers();
        assert(mode == 0 && caller == msg.sender && origin == tx.origin);
        this.assertDefaultCallers(origin);

        vm.prank(address(0x1234), address(0x2345));
        (mode, caller, origin) = vm.readCallers();
        assert(mode == 3 && caller == address(0x1234) && origin == address(0x2345));
        this.assertPrankedCallers(caller, origin);
        (mode, caller, origin) = vm.readCallers();
        assert(mode == 0 && caller == msg.sender && origin == tx.origin);
    }

    function assertDefaultCallers(address sender) external view {
        (uint8 mode, address caller, address origin) = vm.readCallers();
        assert(mode == 0 && caller == sender && origin == sender);
    }

    function assertPrankedCallers(address caller, address origin) external view {
        assert(msg.sender == caller && tx.origin == origin);
    }

    function testBlockhashSnapshot() external {
        vm.roll(512);
        vm.setBlockhash(511, bytes32(uint256(1)));
        uint256 earlier = vm.snapshotState();
        vm.setBlockhash(511, bytes32(uint256(2)));
        uint256 later = vm.snapshotState();
        assert(this.hashAt(511) == bytes32(uint256(2)));
        vm.roll(768);
        assert(this.hashAt(511) == bytes32(0));
        assert(vm.revertToState(earlier));
        assert(this.hashAt(511) == bytes32(uint256(1)));
        vm.setBlockhash(511, bytes32(uint256(3)));
        assert(vm.revertToState(later));
        assert(this.hashAt(511) == bytes32(uint256(2)));
    }

    function hashAt(uint256 number) external view returns (bytes32) {
        return blockhash(number);
    }

    function testSignedExecutionUsesBlockHistory() external {
        vm.roll(257);
        vm.setBlockhash(1, bytes32(uint256(10)));
        vm.setBlockhash(1, bytes32(uint256(77)));
        uint256 snapshot = vm.snapshotState();
        vm.setBlockhash(1, bytes32(uint256(90)));
        assert(vm.revertToState(snapshot));
        assert(this.hashAt(1) == bytes32(uint256(77)));

        // The fixture is a signed local call to address 0x2345 that returns BLOCKHASH(1).
        vm.deal(0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf, 1 ether);
        vm.etch(address(0x2345), hex"60014060005260206000f3");
        bytes memory returned = vm.executeTransaction(
            hex"f8628001830186a0940000000000000000000000000000000000002345808082f4f6a06fb79c0399752dd2247df5c4d98196823041bcff7d20d0fed52b14bcd0093706a03c422cfb91e0a65349e816ddb1a9ce0b1d7f7d1aa4d7ac2510649f1aa38ddcad"
        );
        assert(abi.decode(returned, (bytes32)) == bytes32(uint256(77)));
    }

    /// forge-config: default.allow_internal_expect_revert = true
    function testAnnotatedRevert() external {
        vm.expectRevert();
        revert();
    }

    function testExceptionalHalt() external {
        vm.expectRevert();
        this.halt();
    }

    function halt() external pure {
        assembly ("memory-safe") { invalid() }
    }
}

contract EarlyCompletionSuite is WithParityVm {
    function testUnfundedCall() external {
        vm.deal(address(this), 0);
        address receiver = address(0x1234);
        (bool success, bytes memory output) = receiver.call{value: 1}("");
        assert(!success && output.length == 0);

        vm.expectRevert();
        (success, output) = receiver.call{value: 1}("");
        assert(success && output.length != 0 && receiver.balance == 0);
    }

    function testUnfundedCreate() external {
        vm.deal(address(this), 0);
        uint64 nonce = vm.getNonce(address(this));
        bytes memory initcode = hex"600160005360016000f3";
        vm.expectRevert();
        address result;
        assembly ("memory-safe") { result := create(1, add(initcode, 32), mload(initcode)) }
        assert(result == address(0));
        assert(vm.getNonce(address(this)) == nonce);
    }

    function testCreateCollision() external {
        bytes memory initcode = hex"600160005360016000f3";
        address deployed;
        assembly ("memory-safe") { deployed := create2(0, add(initcode, 32), mload(initcode), 1) }
        assert(deployed.codehash == keccak256(hex"01"));
        uint64 nonce = vm.getNonce(address(this));

        vm.expectRevert();
        address result;
        assembly ("memory-safe") { result := create2(0, add(initcode, 32), mload(initcode), 1) }
        assert(result == address(0) && deployed.codehash == keccak256(hex"01"));
        assert(vm.getNonce(address(this)) == nonce + 1);
    }

    function testUnfundedCallHasNoRevertData() external {
        vm.deal(address(this), 0);
        vm.expectRevert(bytes4(0x12345678));
        (bool success,) = address(0x1234).call{value: 1}("");
        assert(success);
    }
}

contract StrictCreateSuite is WithParityVm {
    function testSuccessfulRawCreateFailsExpectation() external {
        bytes memory initcode = hex"600160005360016000f3";
        vm.expectRevert(bytes4(0x12345678));
        assembly ("memory-safe") { pop(create(0, add(initcode, 32), mload(initcode))) }
    }

    function testWrongRawCreateRevertFailsExpectation() external {
        bytes memory initcode = hex"63deadbeef6000526004601cfd";
        vm.expectRevert(bytes4(0x12345678));
        assembly ("memory-safe") { pop(create(0, add(initcode, 32), mload(initcode))) }
    }
}

contract HostOutputBudgetSuite is WithParityVm {
    function testRandomBytesIncludesAbiOverheadInLimit() external view {
        uint256 length = 64 * 1024 * 1024;
        assert(vm.randomBytes(length).length == length);
    }
}

contract EtchedAccountSuite is WithParityVm {
    function testEtchedDelegation() external {
        address implementation = address(0x1001);
        address target = address(0x1002);
        vm.etch(implementation, hex"602a60005260206000f3");
        vm.etch(target, abi.encodePacked(hex"ef0100", implementation));
        (bool success, bytes memory output) = target.call("");
        assert(success && abi.decode(output, (uint256)) == 42);
    }
}

contract AttachedAccountSuite is WithParityVm {
    function testAttachedDelegation() external {
        address authority = vm.addr(8);
        uint64 nonce = vm.getNonce(authority);
        address implementation = address(0x1001);
        vm.etch(implementation, hex"602a60005260206000f3");
        ParityVm.SignedDelegation memory signed = vm.signAndAttachDelegation(implementation, 8);
        assert(signed.implementation == implementation && signed.nonce == nonce);
        assert(signed.v <= 1 && signed.r != bytes32(0) && signed.s != bytes32(0));
        assert(vm.signAndAttachDelegation(implementation, 8).nonce == nonce + 1);
        assert(vm.getNonce(authority) == nonce);
        (bool success, bytes memory output) = authority.call("");
        assert(success && abi.decode(output, (uint256)) == 42);
    }
}
