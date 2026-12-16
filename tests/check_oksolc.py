#!/usr/bin/env python3
# Copyright (C) 2026 OKcontract Pte. Ltd.
# SPDX-License-Identifier: Apache-2.0
"""Smoke the installed compiler and engine together, with no Forge dependency."""

import json
import os
from pathlib import Path
import subprocess
import sys


def run(binary, project, *args, exit_code=0, profile="default", cwd=None):
    process = subprocess.run(
        [binary, "test", "--base-path", str(project), "--no-cache", "--json", *args],
        cwd=cwd or project, capture_output=True, text=True, timeout=60,
        env={**os.environ, "FOUNDRY_PROFILE": profile},
    )
    if process.returncode != exit_code:
        raise ValueError(f"Unexpected exit {process.returncode}: {process.stderr}\n{process.stdout}")
    return process


def outcomes(process):
    document = json.loads(process.stdout)
    if document["passed"] != (process.returncode == 0):
        raise ValueError(f"Incorrect result status: {document}")
    return {test["signature"]: test["outcome"] for test in document["tests"]}


def check(process, expected):
    observed = outcomes(process)
    actual = {signature: row["status"] for signature, row in observed.items()}
    if actual != expected:
        raise ValueError(f"Unexpected test results: {observed}")
    return observed


def main():
    binary, fixtures = (Path(value).resolve() for value in sys.argv[1:])
    project = fixtures / "project"
    check(run(binary, project, "--match-contract", "CounterSuite"), {
        "testIncrement()": "passed",
        "testInitialState()": "passed",
        "testNestedRevert()": "passed",
        "testRepeatedCalls()": "passed",
    })
    check(run(
        binary, project, "--match-contract", "Counter.t.sol:CounterSuite", "--match-test", "testInitialState",
        str(project / "test/Counter.t.sol"), str(fixtures / "invalid/test/Broken.t.sol"),
    ), {"testInitialState()": "passed"})
    older = json.loads(run(
        binary, project, "--match-test", "testInitialState", "--fork", "BPO2",
        "--evm-version", "cancun", str(project / "test/Counter.t.sol"),
    ).stdout)
    if older["summary"]["passed"] != 1 or (older["fork"], older["evm_version"]) != ("BPO2", "cancun"):
        raise ValueError(f"Incorrect selection or code generation target: {older}")
    check(run(binary, project, "--match-contract", "HostSuite"), {
        "testDeal()": "passed",
        "testLoadStore()": "passed",
        "testRestoreSetup()": "passed",
        "testHostRollback()": "passed",
        "testExpectedRevert()": "passed",
        "testPrankContext()": "passed",
        "testEtch()": "passed",
    })
    check(run(binary, project, "--match-contract", "FundingSuite"), {
        "testConstructorFunding()": "passed",
        "testFixtureFunding()": "passed",
    })
    check(run(binary, project, "--match-contract", "ContextSuite"), {
        "testSetupContext()": "passed",
        "testContextMutation()": "passed",
        "testWalletSigning()": "passed",
        "testValueHelpers()": "passed",
    })
    observed_run = run(binary, project, "--match-contract", "ObservationSuite", "--show-logs", "--fuzz-runs", "8")
    observed = check(observed_run, {
        "testObservedCallAndLogs()": "passed",
        "testPrankedCreation()": "passed",
        "testAssumeNoRevert(uint16)": "passed",
        "testConsole()": "passed",
    })
    if any(line not in observed_run.stderr for line in ("console fixture console 42", "console legacy console 17")):
        raise ValueError("Missing console output")
    if observed["testAssumeNoRevert(uint16)"]["fuzz"]["rejects"] == 0:
        raise ValueError("Missing reverted fuzz assumption")
    check(run(binary, project, "--match-contract", "ParitySuite"), {
        "testDeploymentAddress()": "passed",
        "testCheatcodeReturnValues()": "passed",
        "testReadCallers()": "passed",
        "testBlockhashSnapshot()": "passed",
        "testSignedExecutionUsesBlockHistory()": "passed",
        "testAnnotatedRevert()": "passed",
        "testExceptionalHalt()": "passed",
    })
    early = check(run(binary, project, "--match-contract", "EarlyCompletionSuite", exit_code=1), {
        "testUnfundedCall()": "passed",
        "testUnfundedCreate()": "passed",
        "testCreateCollision()": "passed",
        "testUnfundedCallHasNoRevertData()": "failed",
    })
    # Preserve the original expectation failure even if the caller later panics.
    if early["testUnfundedCallHasNoRevertData()"]["detail"] != "Error != expected error: 0x != 0x12345678":
        raise ValueError(f"Missing revert mismatch after the unfunded CALL: {early}")
    # Discarding CREATE's return value cannot discard a failed expectation.
    creates = check(run(binary, project, "--match-contract", "StrictCreateSuite", exit_code=1), {
        "testSuccessfulRawCreateFailsExpectation()": "failed",
        "testWrongRawCreateRevertFailsExpectation()": "failed",
    })
    if creates["testSuccessfulRawCreateFailsExpectation()"]["detail"] != "next call did not revert as expected":
        raise ValueError(f"Missing expected revert failure for CREATE: {creates}")
    if creates["testWrongRawCreateRevertFailsExpectation()"]["detail"] != "Error != expected error: 0xdeadbeef != 0x12345678":
        raise ValueError(f"Missing revert mismatch for CREATE: {creates}")
    oversized = check(run(binary, project, "--match-contract", "HostOutputBudgetSuite", exit_code=1), {
        "testRandomBytesIncludesAbiOverheadInLimit()": "host_error",
    })["testRandomBytesIncludesAbiOverheadInLimit()"]
    if oversized["detail"] != "TestHostOutputTooLarge":
        raise ValueError(f"Generated host output exceeded its ABI budget: {oversized}")
    check(run(binary, project, "--match-contract", "EtchedAccountSuite", "--fork", "Shanghai"), {
        "testEtchedDelegation()": "passed",
    })
    check(run(binary, project, "--match-contract", "AttachedAccountSuite", "--fork", "Prague"), {
        "testAttachedDelegation()": "passed",
    })
    check(run(binary, project, "--match-contract", "ObservationControls", exit_code=1), {
        "testWrongEvent()": "failed", "testMissingExpectedCall()": "failed", "testInternalRevert()": "failed",
    })
    check(run(binary, project, "--match-contract", "ObservationControls", "--match-test", "testInternalRevert",
              "--allow-internal-expect-revert"), {"testInternalRevert()": "passed"})
    check(run(binary, project, "--match-contract", "FixtureVariables", "--test-env", "OKSOLC_FIXTURE_MODE=isolated"), {
        "testConfiguredVariable()": "passed",
    })
    check(run(binary, project, "--match-contract", "SetupPrankSuite"), {
        "testChangeSetupPrank()": "passed",
        "testNestedPrank()": "passed",
        "testRestoreSetupPrank()": "passed",
    })
    # From src/, the sibling test/resources directory needs an explicit grant.
    resource_cwd = project / "src"
    check(run(
        binary, project, "--match-contract", "ResourceSuite", "--allow-read", "test/resources", cwd=resource_cwd,
    ), {
        "testCompilerArtifacts()": "passed",
        "testProjectFile()": "passed",
    })
    denied_file = check(run(
        binary, project, "--match-contract", "ResourceSuite", "--match-test", "testProjectFile",
        exit_code=1, cwd=resource_cwd,
    ), {
        "testProjectFile()": "unsupported",
    })
    if not denied_file["testProjectFile()"]["detail"].startswith("TestFileReadDenied"):
        raise ValueError(f"File read permission was bypassed: {denied_file}")
    compatibility = check(run(binary, project, "--match-contract", "CompatibilitySuite"), {
        "testMockPrecedence()": "passed",
        "testFixtureIsolation()": "passed",
        "testSnapshotAndLocalEnvironment()": "passed",
        "testPauseGasDuringFixtureCall()": "passed",
        "testMissingEnvironmentCanBeCaught()": "passed",
        "testJsonFiles()": "passed",
        "testRlpFixture()": "passed",
        "testSkippedFixture()": "skipped",
    })
    check(run(binary, project, "--match-contract", "PausedMeteringSuite", "--gas-limit", "700000"), {
        "testPausedGasAcrossWrites()": "passed",
        "testPausedChildWithLimitedGas()": "passed",
        "testResumeChargesWarmCall()": "passed",
    })
    if compatibility["testSkippedFixture()"]["detail"] != "fixture skip reason":
        raise ValueError("The skipped test lost its reason")
    rejected = check(run(binary, project, "--match-contract", ":HostControls", exit_code=1), {
        "testUnknownCheatcode()": "unsupported",
        "testStaticMutation()": "host_error",
        "testMismatchedAssertion()": "failed",
        "testMissingRevert()": "failed",
        "testWrongRevertReason()": "failed",
    })
    if not rejected["testUnknownCheatcode()"]["detail"].startswith("UnsupportedCheatcode"):
        raise ValueError(f"Missing runtime cheatcode diagnostic: {rejected}")
    failures = check(run(binary, project, "--match-contract", ":Controls", exit_code=1), {
        "testRevert()": "failed", "testPanic()": "failed",
        "testFuzz(uint256)": "failed", "invariant_value()": "unsupported",
    })
    if failures["testRevert()"]["detail"] != "fixture failure" or failures["testPanic()"]["detail"] != "panic 0x1":
        raise ValueError(f"Incorrect revert diagnostics: {failures}")
    counterexample = failures["testFuzz(uint256)"]["fuzz"]
    if counterexample["runs"] != 0 or len(counterexample["counterexample"]) != 74 or not counterexample["counterexample"].endswith("0" * 64):
        raise ValueError(f"Missing zero-input counterexample: {counterexample}")
    fuzz = check(run(binary, project, "--match-contract", "FuzzSuite", "--fuzz-runs", "24", "--fuzz-seed", "0x36",
                     "--fuzz-max-rejects", "128"), {
        "testAssumptionsAndIsolation(uint256)": "passed",
        "testOverload(uint8,int32)": "passed",
        "testOverload(bytes4,address)": "passed",
        "testNested((int24,bytes,uint64[2])[],bytes[][2],string,bool)": "passed",
        "testCorrelatedAmounts(uint256[8])": "passed",
    })
    if any(outcome["fuzz"]["runs"] != 24 or outcome["fuzz"]["seed"] != 0x36 for outcome in fuzz.values()):
        raise ValueError(f"Incorrect fuzz trial counts: {fuzz}")
    if fuzz["testAssumptionsAndIsolation(uint256)"]["fuzz"]["rejects"] < 1:
        raise ValueError(f"The initial zero input should be rejected: {fuzz}")
    rejected = check(run(binary, project, "--match-contract", "FuzzRejections", "--fuzz-max-rejects", "2", exit_code=1), {
        "testNeverAccept(bool)": "failed",
    })["testNeverAccept(bool)"]
    if rejected["fuzz"]["rejects"] != 3 or rejected["fuzz"]["runs"] != 0:
        raise ValueError(f"The fuzzer should stop at its rejection limit: {rejected}")
    check(run(binary, project, "--match-contract", ":Controls", "--match-test", "testFuzz", "--fuzz-runs", "0", exit_code=1), {
        "testFuzz(uint256)": "unsupported",
    })
    invariant = check(run(
        binary, project, "--match-contract", "InvariantSuite", "--invariant-runs", "3", "--invariant-depth", "4",
        "--invariant-fail-on-revert", "--fuzz-seed", "0x36", "--profile-invariants",
    ), {"invariant_countIsBounded()": "passed"})["invariant_countIsBounded()"]["invariant"]
    if (invariant["calls"], invariant["runs"], invariant["reverts"]) != (12, 3, 0):
        raise ValueError(f"Incorrect invariant sequence accounting: {invariant}")
    expected_timings = {"target_discovery_ns", "sequence_state_ns", "calldata_ns", "handler_ns", "check_ns"}
    if set(invariant["timings"]) != expected_timings or sum(invariant["timings"].values()) <= 0:
        raise ValueError(f"Missing invariant phase timings: {invariant}")
    check(run(
        binary, project, "--match-contract", "InvariantSuite", "--bytecode-hash", "none",
        "--invariant-runs", "1", "--invariant-depth", "4", "--invariant-fail-on-revert",
    ), {"invariant_countIsBounded()": "passed"})
    artifact_flags = ("--bytecode-hash", "none", "--invariant-runs", "2", "--invariant-depth", "4")
    equivalent = check(run(binary, project, "--match-contract", "EquivalentArtifactActions", *artifact_flags), {
        "invariantAliasHandler()": "passed",
    })["invariantAliasHandler()"]["invariant"]
    if (equivalent["runs"], equivalent["calls"], equivalent["reverts"]) != (2, 8, 0):
        raise ValueError(f"Equivalent artifacts did not schedule the handler: {equivalent}")
    ambiguous = check(run(binary, project, "--match-contract", "AmbiguousArtifactActions", *artifact_flags, exit_code=1), {
        "invariantAliasHandler()": "unsupported",
    })["invariantAliasHandler()"]
    if ambiguous["detail"] != "AmbiguousInvariantTarget":
        raise ValueError(f"Artifact exclusion did not distinguish the actions: {ambiguous}")
    failure = check(run(
        binary, project, "--match-contract", "InvariantFailure", "--invariant-runs", "2", "--invariant-depth", "3",
        exit_code=1,
    ), {"invariant_secondCallFails()": "failed"})["invariant_secondCallFails()"]["invariant"]
    if failure["runs"] != 0 or failure["calls"] != 2 or len(failure["counterexample"]) != 2:
        raise ValueError(f"Missing invariant counterexample: {failure}")
    configured = check(run(binary, project, "--match-contract", "InvariantReverts"), {
        "invariant_revertsAreCounted()": "passed",
    })["invariant_revertsAreCounted()"]["invariant"]
    if (configured["runs"], configured["calls"]) != (2, 6) or configured["reverts"] < 1:
        raise ValueError(f"Incorrect invariant settings from foundry.toml: {configured}")
    strict = check(run(binary, project, "--match-contract", "InvariantReverts", profile="strict", exit_code=1), {
        "invariant_revertsAreCounted()": "failed",
    })["invariant_revertsAreCounted()"]["invariant"]
    if (strict["calls"], strict["reverts"]) != (1, 1):
        raise ValueError(f"Strict profile did not stop on the first revert: {strict}")
    invariant_flags = ("--match-contract", "InvariantReverts", "--invariant-runs", "2", "--invariant-depth", "4")
    tolerated = check(run(binary, project, *invariant_flags), {"invariant_revertsAreCounted()": "passed"})
    if tolerated["invariant_revertsAreCounted()"]["invariant"]["reverts"] < 1:
        raise ValueError(f"Invariant handler reverts were lost: {tolerated}")
    check(run(binary, project, *invariant_flags, "--invariant-fail-on-revert", exit_code=1), {
        "invariant_revertsAreCounted()": "failed",
    })
    setup = check(run(binary, project, "--match-contract", "BrokenSetup", exit_code=1), {"testUnreachable()": "failed"})
    if setup["testUnreachable()"]["phase"] != "setup":
        raise ValueError(f"Incorrect setup failure: {setup}")
    check(run(binary, project, "--match-contract", "ConstructorArguments", exit_code=1), {
        "testUnreachable()": "unsupported",
    })
    check(run(binary, project, "--match-contract", "LinkedLibrary"), {
        "testExternalLibraryCall()": "passed",
    })
    absent = run(binary, project, "--match-test", "AbsentTest", exit_code=1)
    check(absent, {})
    if json.loads(absent.stdout)["timings"]["catalog_compile_ns"] != 0:
        raise ValueError("A run without selected invariants compiled the invariant catalog")
    compilation_error = run(binary, fixtures / "invalid", exit_code=1)
    if not json.loads(compilation_error.stdout)["compile_errors"] or "missingDeclaration" not in compilation_error.stderr:
        raise ValueError(f"Missing compilation diagnostics: {compilation_error}")
    catalog_fixture = fixtures / "catalog-error"
    catalog_flags = ("--invariant-runs", "2", "--invariant-depth", "2", "--match-test", "invariant_")
    check(run(binary, catalog_fixture, *catalog_flags, "--bytecode-hash", "ipfs"), {
        "invariant_countIsBounded()": "passed",
    })
    check(run(
        binary, catalog_fixture, "--bytecode-hash", "none", "--match-test", "testInherited",
        str(catalog_fixture / "test/CatalogFailure.t.sol"), str(catalog_fixture / "src/ManyFields.sol"),
    ), {"testInherited()": "passed"})
    catalog_error = run(binary, catalog_fixture, *catalog_flags, "--bytecode-hash", "none", exit_code=1)
    catalog_report = json.loads(catalog_error.stdout)
    if (not catalog_report["compile_errors"] or catalog_report["passed"] or catalog_report["tests"]
            or "YulException" not in catalog_error.stderr or "src/ManyFields.sol" not in catalog_error.stderr):
        raise ValueError(f"Missing invariant catalog diagnostics: {catalog_error}")
    invalid_target = run(binary, project, "--fork", "Cancun", "--evm-version", "osaka", exit_code=1)
    if "IncompatibleEvmVersion" not in invalid_target.stderr:
        raise ValueError(f"Incompatible target was not diagnosed: {invalid_target}")
    comparison = (
        "--allow-read", "test/resources", "--test-env", "OKSOLC_FIXTURE_MODE=isolated",
        "--fuzz-runs", "8", "--fuzz-seed", "0x36", "--invariant-runs", "2", "--invariant-depth", "4",
    )
    serial = json.loads(run(binary, project, *comparison, "--test-jobs", "1", exit_code=1).stdout)
    parallel = json.loads(run(binary, project, *comparison, "--test-jobs", "4", exit_code=1).stdout)
    if serial["tests"] != parallel["tests"] or serial["summary"] != parallel["summary"]:
        raise ValueError("Parallel execution changed the ordered results or counterexamples")
    print("oksolc test compile, deploy, setup, isolation, host calls, and diagnostics passed")


if __name__ == "__main__":
    main()
