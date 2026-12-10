// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.36;

import {Counter} from "fixture/Counter.sol";

contract CounterSuite {
    Counter counter;

    function setUp() external {
        counter = new Counter(41);
    }

    function testIncrement() external {
        counter.increment();
        assert(counter.value() == 42);
    }

    function testInitialState() external view {
        assert(counter.value() == 41);
    }

    function testNestedRevert() external {
        (bool ok,) = address(counter).call(abi.encodeCall(Counter.writeAndRevert, ()));
        assert(!ok);
        assert(counter.value() == 41);
    }

    function testRepeatedCalls() external {
        for (uint256 i; i < 64; i++) {
            counter.increment();
        }
        assert(counter.value() == 105);
    }
}
