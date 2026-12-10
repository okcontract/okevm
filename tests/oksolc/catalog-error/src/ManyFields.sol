// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.36;

contract ManyFields {
    function digest(
        bytes calldata a0, bytes calldata a1, bytes calldata a2, bytes calldata a3,
        bytes calldata a4, bytes calldata a5, bytes calldata a6, bytes calldata a7,
        bytes calldata a8, bytes calldata a9, bytes calldata a10, bytes calldata a11,
        bytes calldata a12, bytes calldata a13, bytes calldata a14, bytes calldata a15,
        bytes calldata a16, bytes calldata a17, bytes calldata a18, bytes calldata a19,
        bytes calldata a20, bytes calldata a21, bytes calldata a22, bytes calldata a23
    ) external pure returns (bytes32) {
        // This memory write disables stack spilling during bytecode generation.
        assembly { mstore(0x80, calldatasize()) }
        return keccak256(abi.encode(
            a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11,
            a12, a13, a14, a15, a16, a17, a18, a19, a20, a21, a22, a23
        ));
    }
}
