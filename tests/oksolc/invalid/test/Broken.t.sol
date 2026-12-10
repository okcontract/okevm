// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.36;

contract Broken {
    function testCompilationError() external {
        missingDeclaration();
    }
}
