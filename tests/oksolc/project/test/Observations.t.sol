// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.36;

interface ObservationVm {
    struct Gas { uint64 gasLimit; uint64 gasTotalUsed; uint64 gasMemoryUsed; int64 gasRefunded; uint64 gasRemaining; }
    struct Log { bytes32[] topics; bytes data; address emitter; }

    function expectEmit(bool, bool, bool, bool, address) external;
    function expectCall(address, bytes calldata, uint64) external;
    function expectRevert(bytes calldata) external;
    function record() external;
    function accesses(address) external returns (bytes32[] memory, bytes32[] memory);
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
    function lastCallGas() external view returns (Gas memory);
    function prank(address, address) external;
    function startPrank(address) external;
    function stopPrank() external;
    function envOr(string calldata, string calldata) external view returns (string memory);
    function envOr(string calldata, uint256) external view returns (uint256);
    function assumeNoRevert() external pure;
}

contract Observable {
    event Changed(uint256 indexed key, uint256 value);
    uint256 current = 5;
    address public immutable creator = msg.sender;
    address public immutable origin = tx.origin;

    function write(uint256 value) external {
        current = value;
        emit Changed(99, value);
    }

    function nonzero(uint256 value) external pure returns (uint256) {
        require(value != 0, "zero");
        return value;
    }

    function caller() external view returns (address) {
        return msg.sender;
    }
}

abstract contract WithObservations {
    ObservationVm constant vm = ObservationVm(address(uint160(uint256(keccak256("hevm cheat code")))));
}

contract ObservationSuite is WithObservations {
    event Changed(uint256 indexed key, uint256 value);
    Observable target;

    function setUp() external {
        target = new Observable();
    }

    function testObservedCallAndLogs() external {
        vm.record();
        vm.expectCall(address(target), abi.encodeCall(Observable.write, (7)), 1);
        vm.expectEmit(true, false, false, true, address(target));
        emit Changed(99, 7);
        vm.recordLogs();
        target.write(7);
        ObservationVm.Gas memory used = vm.lastCallGas();
        assert(used.gasTotalUsed > 0 && used.gasLimit == used.gasRemaining + used.gasTotalUsed);
        (bytes32[] memory reads, bytes32[] memory writes) = vm.accesses(address(target));
        assert(reads.length == 1 && writes.length == 1 && reads[0] == writes[0]);
        ObservationVm.Log[] memory logs = vm.getRecordedLogs();
        assert(logs.length == 1 && logs[0].emitter == address(target));
        assert(logs[0].topics.length == 2 && logs[0].topics[1] == bytes32(uint256(99)));
        assert(abi.decode(logs[0].data, (uint256)) == 7);
    }

    function testPrankedCreation() external {
        address creator = address(0x4321);
        address origin = address(0x5432);
        vm.prank(creator, origin);
        Observable created = new Observable();
        assert(created.creator() == creator && created.origin() == origin);
        assert(address(created) == address(uint160(uint256(keccak256(abi.encodePacked(hex"d694", creator, hex"80"))))));
        bytes32 salt = bytes32(uint256(24));
        vm.startPrank(creator);
        Observable salted = new Observable{salt: salt}();
        vm.stopPrank();
        address expected = address(uint160(uint256(keccak256(abi.encodePacked(hex"ff", creator, salt, keccak256(type(Observable).creationCode))))));
        assert(salted.creator() == creator && address(salted) == expected);
    }

    function testAssumeNoRevert(uint16 value) external {
        vm.assumeNoRevert();
        assert(target.nonzero(value) == value);
    }

    function testConsole() external view {
        address console = address(uint160(0x636f6e736f6c652e6c6f67));
        (bool ok,) = console.staticcall(
            abi.encodeWithSignature("log(string,uint256)", "fixture console", 42)
        );
        assert(ok);
        (ok,) = console.staticcall(abi.encodeWithSignature("log(string,uint)", "legacy console", 17));
        assert(ok);
    }
}

contract ObservationControls is WithObservations {
    event Changed(uint256 indexed key, uint256 value);

    function testWrongEvent() external {
        Observable target = new Observable();
        vm.expectEmit(true, false, false, true, address(target));
        emit Changed(99, 7);
        vm.expectEmit(true, false, false, true, address(target));
        emit Changed(99, 8);
        target.write(7);
    }

    function testMissingExpectedCall() external {
        Observable target = new Observable();
        vm.expectCall(address(target), abi.encodeCall(Observable.write, (7)), 1);
    }

    function testInternalRevert() external {
        vm.expectRevert(bytes("internal fixture revert"));
        revert("internal fixture revert");
    }
}

contract FixtureVariables is WithObservations {
    function testConfiguredVariable() external view {
        assert(keccak256(bytes(vm.envOr("OKSOLC_FIXTURE_MODE", "default"))) == keccak256("isolated"));
        assert(vm.envOr("OKSOLC_UNSET_VALUE", uint256(6)) == 6);
    }
}

contract NestedPrank is WithObservations {
    function check(Observable target, address parent, bool stop) external {
        assert(msg.sender == parent);
        address nested = address(0x5678);
        vm.startPrank(nested);
        assert(target.caller() == nested);
        if (stop) vm.stopPrank();
    }
}

contract SetupPrankSuite is WithObservations {
    Observable target;
    NestedPrank nested;
    address constant ACTOR = address(0x1234);

    function setUp() external {
        target = new Observable();
        nested = new NestedPrank();
        vm.startPrank(ACTOR);
    }

    function testChangeSetupPrank() external {
        assert(target.caller() == ACTOR);
        vm.stopPrank();
        assert(target.caller() == address(this));
    }

    function testRestoreSetupPrank() external view {
        assert(target.caller() == ACTOR);
    }

    function testNestedPrank() external {
        nested.check(target, ACTOR, true);
        assert(target.caller() == ACTOR);
        nested.check(target, ACTOR, false);
        assert(target.caller() == ACTOR);
    }
}
