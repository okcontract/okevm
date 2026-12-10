// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.36;

interface HandlerVm {
    function startPrank(address account) external;
    function stopPrank() external;
}

contract InvariantHandler {
    HandlerVm constant vm = HandlerVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address immutable actor;
    uint256 public count;

    constructor(address caller) {
        actor = caller;
    }

    function step(uint16 increment) external {
        require(actor == address(0) || msg.sender == actor);
        if (actor != address(0)) {
            vm.stopPrank();
            vm.startPrank(actor);
            assert(this.caller() == actor);
            vm.stopPrank();
        }
        if (increment > 0) {
            count += 1;
        } else {
            ++count;
        }
    }

    function caller() external view returns (address) {
        return msg.sender;
    }

    function unused() external pure {
        revert("excluded selector");
    }
}
