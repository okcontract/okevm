// SPDX-License-Identifier: Apache-2.0
pragma solidity >=0.8.0;

interface VmForks {
    function createFork(string calldata url, uint256 height) external returns (uint256);
    function createSelectFork(string calldata url) external returns (uint256);
    function createSelectFork(string calldata url, uint256 height) external returns (uint256);
    function selectFork(uint256 id) external;
    function activeFork() external view returns (uint256);
    function deal(address who, uint256 balance) external;
    function snapshotState() external returns (uint256);
    function revertToState(uint256 id) external returns (bool);
    function getRawBlockHeader(uint256 number) external view returns (bytes memory);
    function split(string calldata input, string calldata delimiter) external pure returns (string[] memory);
    function load(address who, bytes32 slot) external view returns (bytes32);
}

contract ForksTest {
    VmForks constant vm = VmForks(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant dev = 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266;
    uint256 first;
    uint256 second;
    uint256 marker;

    function setUp() public {
        first = vm.createSelectFork("local", 1);
        second = vm.createFork("local", 1);
        require(first != second && vm.activeFork() == first);
        require(block.number == 1 && block.chainid == 31337 && dev.balance > 0);
        require(block.gaslimit == 30_000_000 && block.blobbasefee == 1);
        vm.deal(dev, 71);
        marker = 9;
    }

    function testForkSwitchKeepsOnlyPersistentAccounts() public {
        require(vm.activeFork() == first && dev.balance == 71);
        vm.selectFork(second);
        require(vm.activeFork() == second && dev.balance != 71 && marker == 9);
        marker = 17;
        vm.deal(dev, 19);
        vm.selectFork(first);
        require(dev.balance == 71 && marker == 17);
        vm.selectFork(second);
        require(dev.balance == 19);
    }

    function testSnapshotRestoresForkAndOverlay() public {
        uint256 saved = vm.snapshotState();
        vm.selectFork(second);
        marker = 27;
        vm.deal(dev, 99);
        require(vm.revertToState(saved));
        require(vm.activeFork() == first && dev.balance == 71 && marker == 9);
        vm.selectFork(second);
        require(dev.balance != 99);
    }

    function testCaughtRevertRestoresForkBlockEnvironment() public {
        uint256 genesis = vm.createFork("local", 0);
        uint256 timestamp = block.timestamp;
        bytes32 parent = blockhash(0);
        try this.switchThenRevert(genesis) {
            revert("expected a revert");
        } catch (bytes memory reason) {
            require(keccak256(reason) == keccak256(abi.encodeWithSignature("Error(string)", "switched")));
        }
        require(vm.activeFork() == first && block.number == 1 && block.timestamp == timestamp);
        require(blockhash(0) == parent && dev.balance == 71);
    }

    function testRepeatedSwitchesPreserveForksAndSnapshots() public {
        vm.selectFork(second);
        vm.deal(dev, 42);
        vm.selectFork(first);
        uint256 saved = vm.snapshotState();

        for (uint256 i; i < 48; ++i) {
            require(dev.balance == 71 + i && marker == 9 + i);
            vm.deal(dev, 72 + i);
            marker += 1;
            vm.selectFork(second);
            require(dev.balance == 42 + i && marker == 10 + i);
            vm.deal(dev, 43 + i);
            vm.selectFork(first);
        }
        require(vm.revertToState(saved));
        require(vm.activeFork() == first && dev.balance == 71 && marker == 9);
        vm.selectFork(second);
        require(dev.balance == 42 && marker == 9);
    }

    function switchFork(uint256 id) external {
        vm.selectFork(id);
    }

    function switchThenRevert(uint256 id) external {
        this.switchFork(id);
        require(vm.activeFork() == id && block.number == 0);
        revert("switched");
    }

    function testFreshForkAndSetupIsolation() public {
        require(marker == 9 && dev.balance == 71 && vm.activeFork() == first);
        uint256 latest = vm.createSelectFork("local");
        require(latest != first && latest != second && block.number >= 1);
        require(dev.balance != 71 && blockhash(block.number - 1) != bytes32(0));
        vm.selectFork(first);
        require(block.number == 1 && dev.balance == 71);
    }

    function testRawBlockHeader() public view {
        require(vm.getRawBlockHeader(block.number).length > 32);
        require(keccak256(vm.getRawBlockHeader(0)) == blockhash(0));
    }

    function testHistoricalStorageRead() public view {
        address beaconRoots = 0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02;
        uint256 timestamp = block.timestamp;
        require(vm.load(beaconRoots, bytes32(timestamp % 8191)) == bytes32(timestamp));
    }

    function testSplitPreservesEmptyFieldsAndUnicode() public pure {
        string[] memory words = vm.split("::a::::b::", "::");
        require(words.length == 5);
        require(bytes(words[0]).length == 0 && bytes(words[2]).length == 0 && bytes(words[4]).length == 0);
        require(keccak256(bytes(words[1])) == keccak256("a") && keccak256(bytes(words[3])) == keccak256("b"));
        words = vm.split(unicode"aé", "");
        require(words.length == 4 && bytes(words[0]).length == 0 && bytes(words[3]).length == 0);
        require(keccak256(bytes(words[1])) == keccak256("a") && keccak256(bytes(words[2])) == keccak256(unicode"é"));
    }
}
