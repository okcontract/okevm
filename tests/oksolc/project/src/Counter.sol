// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.36;

contract Counter {
    uint256 public value;
    event Changed(uint256 value);

    constructor(uint256 initial) {
        value = initial;
    }

    function increment() external {
        value++;
        emit Changed(value);
    }

    function writeAndRevert() external {
        value = 99;
        revert("counter rollback");
    }
}
