// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.36;

import {ArtifactValue} from "fixture/ArtifactValue.sol";

interface ResourceVm {
    function getCode(string calldata artifact) external view returns (bytes memory);
    function getDeployedCode(string calldata artifact) external view returns (bytes memory);
    function readFile(string calldata path) external view returns (string memory);
    function readFileBinary(string calldata path) external view returns (bytes memory);
}

contract ResourceSuite {
    ResourceVm constant vm = ResourceVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function testCompilerArtifacts() external {
        bytes memory initCode = abi.encodePacked(vm.getCode("ArtifactValue.sol:ArtifactValue"), abi.encode(42));
        address target;
        assembly ("memory-safe") {
            target := create(0, add(initCode, 32), mload(initCode))
        }
        assert(ArtifactValue(target).value() == 42);
        assert(keccak256(target.code) == keccak256(vm.getDeployedCode("src/ArtifactValue.sol:ArtifactValue")));
    }

    function testProjectFile() external view {
        string memory path = "test/resources/fixture.txt";
        bytes32 expected = keccak256("okevm fixture\n");
        assert(keccak256(bytes(vm.readFile(path))) == expected);
        assert(keccak256(vm.readFileBinary(path)) == expected);
    }
}
