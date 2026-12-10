// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.36;

interface FuzzVm {
    function assume(bool condition) external pure;
}

contract FuzzSuite {
    FuzzVm constant vm = FuzzVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    struct Sample {
        int24 signed;
        bytes data;
        uint64[2] words;
    }

    uint256 value;

    function setUp() external {
        value = 17;
    }

    function testAssumptionsAndIsolation(uint256 next) external {
        vm.assume(next != 0);
        assert(value == 17);
        value = next;
    }

    function testOverload(uint8 small, int32 signed) external pure {
        assert(uint32(uint8(small)) <= type(uint8).max);
        assert(int256(signed) >= type(int32).min);
    }

    function testOverload(bytes4 key, address user) external pure {
        assert(bytes32(key) == bytes32(uint256(uint32(key)) << 224));
        assert(uint256(uint160(user)) == uint256(bytes32(uint256(uint160(user)))));
    }

    function testNested(Sample[] memory samples, bytes[][2] memory arrays, string memory text, bool flag) external pure {
        bytes memory encoded = abi.encode(samples, arrays, text, flag);
        (Sample[] memory values, bytes[][2] memory lists, string memory name, bool enabled) =
            abi.decode(encoded, (Sample[], bytes[][2], string, bool));
        assert(keccak256(encoded) == keccak256(abi.encode(values, lists, name, enabled)));
    }

    function testCorrelatedAmounts(uint256[8] calldata amounts) external pure {
        uint256 total;
        for (uint256 i; i < amounts.length; ++i) {
            vm.assume(amounts[i] <= type(uint32).max);
            total += amounts[i];
        }
        assert(total <= 8 * uint256(type(uint32).max));
    }
}

contract FuzzRejections {
    FuzzVm constant vm = FuzzVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function testNeverAccept(bool input) external pure {
        vm.assume(input && !input);
    }
}
