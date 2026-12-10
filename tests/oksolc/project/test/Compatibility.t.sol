// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.36;

interface CompatibilityVm {
    function skip(bool, string calldata) external;
    function projectRoot() external view returns (string memory);
    function createDir(string calldata, bool) external;
    function writeJson(string calldata, string calldata) external;
    function writeJson(string calldata, string calldata, string calldata) external;
    function readFile(string calldata) external view returns (string memory);
    function parseJsonUint(string calldata, string calldata) external pure returns (uint256);
    function parseJsonBytes(string calldata, string calldata) external pure returns (bytes memory);
    function serializeAddress(string calldata, string calldata, address) external returns (string memory);
    function mockCall(address, bytes calldata, bytes calldata) external;
    function clearMockedCalls() external;
    function snapshotState() external returns (uint256);
    function revertToState(uint256) external returns (bool);
    function revertToStateAndDelete(uint256) external returns (bool);
    function getBlockTimestamp() external view returns (uint256);
    function warp(uint256) external;
    function pauseGasMetering() external;
    function resumeGasMetering() external;
    function setEnv(string calldata, string calldata) external;
    function envOr(string calldata, uint256) external view returns (uint256);
    function envString(string calldata) external view returns (string memory);
    function toRlp(bytes[] calldata) external pure returns (bytes memory);
}

contract CompatibilityProbe {
    uint256 public value = 5;

    function set(uint256 next) external {
        value = next;
    }

    function query(uint256 n) external pure returns (uint256) {
        return n + 1;
    }
}

contract CompatibilitySuite {
    CompatibilityVm constant vm = CompatibilityVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    CompatibilityProbe probe;

    function setUp() external {
        probe = new CompatibilityProbe();
        vm.mockCall(address(probe), abi.encodePacked(probe.query.selector), abi.encode(uint256(9)));
    }

    function testMockPrecedence() external {
        vm.mockCall(address(probe), abi.encodeCall(probe.query, (2)), abi.encode(uint256(12)));
        assert(probe.query(1) == 9);
        assert(probe.query(2) == 12);
        vm.clearMockedCalls();
        assert(probe.query(2) == 3);
    }

    function testFixtureIsolation() external view {
        assert(probe.query(2) == 9);
        assert(vm.envOr("LOCAL_TEST_FIXTURE_NUMBER", uint256(7)) == 7);
    }

    function testSnapshotAndLocalEnvironment() external {
        uint256 timestamp = vm.getBlockTimestamp();
        uint256 mark = vm.snapshotState();
        probe.set(41);
        vm.warp(timestamp + 9);
        vm.setEnv("LOCAL_TEST_FIXTURE_NUMBER", "3");
        assert(vm.revertToState(mark));
        assert(probe.value() == 5 && vm.getBlockTimestamp() == timestamp);
        assert(vm.envOr("LOCAL_TEST_FIXTURE_NUMBER", uint256(7)) == 3);
        probe.set(42);
        assert(vm.revertToStateAndDelete(mark));
        assert(probe.value() == 5 && !vm.revertToState(mark));
    }

    function testPauseGasDuringFixtureCall() external {
        vm.pauseGasMetering();
        uint256 before = gasleft();
        probe.set(38);
        assert(gasleft() == before);
        vm.resumeGasMetering();
        assert(probe.value() == 38);
    }

    function testMissingEnvironmentCanBeCaught() external view {
        try vm.envString("OKSOLC_MISSING_COMPATIBILITY_PROBE") returns (string memory) {
            revert("unexpected environment value");
        } catch (bytes memory reason) {
            bytes memory expected = abi.encodeWithSignature(
                "CheatcodeError(string)",
                'vm.envString: environment variable "OKSOLC_MISSING_COMPATIBILITY_PROBE" not found'
            );
            assert(keccak256(reason) == keccak256(expected));
        }
    }

    function testJsonFiles() external {
        string memory directory = string.concat(vm.projectRoot(), "/fixture-output");
        string memory path = string.concat(directory, "/sample.json");
        vm.createDir(directory, true);
        vm.writeJson('{"rows":[{"n":31}]}', path);
        vm.writeJson('"0xabcd"', "fixture-output/sample.json", ".body");
        string memory json = vm.readFile(path);
        assert(vm.parseJsonUint(json, "$.rows[0].n") == 31);
        assert(keccak256(vm.parseJsonBytes(json, ".body")) == keccak256(hex"abcd"));
        json = vm.serializeAddress("fixture", "probe", address(1));
        assert(vm.parseJsonUint(json, ".probe") == 1);
    }

    function testRlpFixture() external pure {
        bytes[] memory items = new bytes[](2);
        items[0] = hex"01";
        items[1] = hex"";
        assert(keccak256(vm.toRlp(items)) == keccak256(hex"c20180"));
    }

    function testSkippedFixture() external {
        vm.skip(true, "fixture skip reason");
        revert("execution should stop");
    }
}

contract PausedMeteringSuite {
    CompatibilityVm constant vm = CompatibilityVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    mapping(uint256 => uint256) private slots;

    function testPausedGasAcrossWrites() external {
        vm.pauseGasMetering();
        uint256 before = gasleft();
        for (uint256 i; i < 64; ++i) slots[i] = i + 1;
        assert(gasleft() == before);
        vm.resumeGasMetering();
        assert(slots[63] == 64);
        before = gasleft();
        slots[64] = 65;
        assert(before - gasleft() >= 20000);
    }

    function testResumeChargesWarmCall() external {
        address target = address(vm);
        vm.pauseGasMetering();
        uint256 spent;
        bool ok;
        assembly {
            mstore(0, shl(224, 0x2bcd50e0)) // resumeGasMetering()
            let start := gas()
            ok := call(gas(), target, 0, 0, 4, 0, 0)
            spent := sub(start, gas())
        }
        assert(ok && spent >= 100 && spent < 150);
    }

    function writeSlot() external {
        slots[0] = 1;
    }

    function testPausedChildWithLimitedGas() external {
        vm.pauseGasMetering();
        uint256 before = gasleft();
        (bool ok,) = address(this).call{gas: 12000}(abi.encodeCall(this.writeSlot, ()));
        assert(!ok && gasleft() == before);
        vm.resumeGasMetering();
        assert(slots[0] == 0);
    }
}
