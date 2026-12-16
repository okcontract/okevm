// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.36;

contract Controls {
    function testRevert() external pure {
        revert("fixture failure");
    }

    function testPanic() external pure {
        assert(false);
    }

    function testFuzz(uint256 input) external pure {
        assert(input != 0);
    }

    function invariant_value() external pure {}
}

contract BrokenSetup {
    function setUp() external pure {
        revert("setup failed");
    }

    function testUnreachable() external pure {}
}

contract ConstructorArguments {
    constructor(uint256 value) {
        assert(value == 1);
    }

    function testUnreachable() external pure {}
}

library ExternalLibrary {
    function increment(uint256 value) external pure returns (uint256) {
        return value + 1;
    }
}

contract LinkedLibrary {
    function testExternalLibraryCall() external view {
        assert(ExternalLibrary.increment(block.number) == block.number + 1);
    }
}
