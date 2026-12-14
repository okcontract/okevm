// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.36;

import {Counter} from "fixture/Counter.sol";

interface TestVm {
    function deal(address account, uint256 balance) external;
    function load(address account, bytes32 slot) external view returns (bytes32);
    function store(address account, bytes32 slot, bytes32 value) external;
    function assertEq(uint256 a, uint256 b) external pure;
    function expectRevert(bytes calldata reason) external;
    function expectRevert() external;
    function prank(address sender, address origin) external;
    function etch(address account, bytes calldata code) external;
}

abstract contract WithVm {
    TestVm constant vm = TestVm(address(uint160(uint256(keccak256("hevm cheat code")))));
}

contract BalanceChange is WithVm {
    bool public changed;

    function dealAndRevert(address account) external {
        changed = true;
        vm.deal(account, 99);
        revert("host state rollback");
    }

    function callerContext() external view returns (address sender, address origin) {
        return (msg.sender, tx.origin);
    }
}

contract HostSuite is WithVm {
    Counter counter;
    BalanceChange changer;

    function setUp() external {
        vm.deal(address(this), 10);
        counter = new Counter(41);
        changer = new BalanceChange();
    }

    function testDeal() external {
        vm.deal(address(this), 42);
        assert(address(this).balance == 42);
    }

    function testLoadStore() external {
        vm.store(address(counter), bytes32(0), bytes32(uint256(42)));
        assert(uint256(vm.load(address(counter), bytes32(0))) == 42);
        assert(counter.value() == 42);
    }

    function testRestoreSetup() external view {
        assert(address(this).balance == 10);
        assert(counter.value() == 41);
    }

    function testHostRollback() external {
        (bool ok,) = address(changer).call(abi.encodeCall(BalanceChange.dealAndRevert, (address(this))));
        assert(!ok);
        assert(!changer.changed());
        assert(address(this).balance == 99);
    }

    function testExpectedRevert() external {
        vm.expectRevert(bytes("host state rollback"));
        changer.dealAndRevert(address(this));
        assert(!changer.changed());
        vm.assertEq(address(this).balance, 99);
    }

    function testPrankContext() external {
        address caller = address(0x1234);
        address origin = address(0x5678);
        vm.prank(caller, origin);
        (address reportedCaller, address reportedOrigin) = changer.callerContext();
        assert(reportedCaller == caller && reportedOrigin == origin);
        (reportedCaller,) = changer.callerContext();
        assert(reportedCaller == address(this));
    }

    function testEtch() external {
        address account = address(0x1234);
        vm.etch(account, hex"602a5f5260205ff3");
        (bool ok, bytes memory result) = account.staticcall("");
        assert(ok);
        vm.assertEq(abi.decode(result, (uint256)), 42);
    }
}

contract FundingSuite {
    uint256 immutable constructorBalance;

    constructor() {
        constructorBalance = address(this).balance;
        (bool sent,) = address(0x1234).call{value: 1}("");
        assert(sent);
    }

    function testConstructorFunding() external view {
        assert(constructorBalance == type(uint96).max);
    }

    function testFixtureFunding() external view {
        assert(address(this).balance == type(uint96).max - 1);
        assert(address(0x1234).balance == 1);
    }
}

contract HostControls is WithVm {
    function testUnknownCheatcode() external {
        (bool ok,) = address(vm).call(hex"ffffffff");
        assert(ok);
    }

    function testStaticMutation() external view {
        (bool ok,) = address(vm).staticcall(abi.encodeCall(TestVm.deal, (address(this), 42)));
        assert(ok);
    }

    function testMismatchedAssertion() external pure {
        vm.assertEq(1, 2);
    }

    function testMissingRevert() external {
        vm.expectRevert();
        this.noRevert();
    }

    function testWrongRevertReason() external {
        vm.expectRevert(bytes("different reason"));
        this.revertWithReason();
    }

    function noRevert() external {}

    function revertWithReason() external pure {
        revert("actual reason");
    }
}
