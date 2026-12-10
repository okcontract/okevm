// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.36;

import {HandlerVm, InvariantHandler} from "fixture/InvariantHandler.sol";

contract InvariantSuite {
    HandlerVm constant vm = HandlerVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address constant ACTOR = address(0x123456);
    InvariantHandler handler;

    struct Selection {
        address addr;
        bytes4[] selectors;
    }

    function setUp() external {
        handler = new InvariantHandler(ACTOR);
        vm.startPrank(address(0xcafe));
    }

    function targetContracts() external view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function targetSelectors() external view returns (Selection[] memory targets) {
        targets = new Selection[](1);
        bytes4[] memory selectors = new bytes4[](1);
        selectors[0] = InvariantHandler.step.selector;
        targets[0] = Selection(address(handler), selectors);
    }

    function targetSenders() external pure returns (address[] memory senders) {
        senders = new address[](2);
        senders[0] = ACTOR;
        senders[1] = address(0xbeef);
    }

    function excludeSenders() external pure returns (address[] memory senders) {
        senders = new address[](1);
        senders[0] = address(0xbeef);
    }

    function invariant_countIsBounded() external view {
        assert(handler.count() <= 4);
    }

    function afterInvariant() external view {
        assert(handler.count() == 4);
    }
}

contract InvariantFailure {
    InvariantHandler handler;

    function setUp() external {
        handler = new InvariantHandler(address(0));
    }

    function invariant_secondCallFails() external view {
        assert(handler.count() < 2);
    }
}

contract RevertingHandler {
    function step(uint16 n) external {
        if (n == 0) revert("zero step");
        assert(n != 0);
    }
}

contract InvariantReverts {
    function setUp() external {
        new RevertingHandler();
    }

    function invariant_revertsAreCounted() external view {
        assert(address(this).balance != 0);
    }
}

contract AliasHandler {
    uint256 public count;

    function step() external {
        ++count;
    }
}

contract AlternateAliasHandler is AliasHandler {}
contract UnrelatedArtifact {}

abstract contract ArtifactActionFixture {
    AliasHandler handler;

    function setUp() external {
        handler = new AliasHandler();
    }

    function targetContracts() external view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    function invariantAliasHandler() external view {
        assert(handler.count() < 1000);
    }

    function afterInvariant() external view {
        assert(handler.count() != 0);
    }
}

contract EquivalentArtifactActions is ArtifactActionFixture {
    function excludeArtifacts() external pure returns (string[] memory exclusions) {
        exclusions = new string[](1);
        exclusions[0] = "UnrelatedArtifact";
    }
}

contract AmbiguousArtifactActions is ArtifactActionFixture {
    function excludeArtifacts() external pure returns (string[] memory exclusions) {
        exclusions = new string[](1);
        exclusions[0] = "AlternateAliasHandler";
    }
}
