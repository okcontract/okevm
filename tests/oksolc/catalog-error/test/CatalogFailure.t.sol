// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.36;

// The metadata-free catalog requests runtime code for this imported contract.
import {ManyFields} from "../src/ManyFields.sol";

contract Counter {
    uint256 public count;

    function bump() external {
        ++count;
    }
}

abstract contract TestBase {
    function testInherited() external pure {
        assert(true);
    }
}

contract CatalogFailureTest is TestBase {
    Counter counter;

    function setUp() external {
        counter = new Counter();
    }

    function invariant_countIsBounded() external view {
        assert(counter.count() <= 2);
    }
}
