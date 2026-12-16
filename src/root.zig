// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! EVM execution and pinned RPC state for the oksolc Solidity test runner.
pub const keccak = @import("keccak.zig");
const engine = @import("vm.zig");
pub const Config = engine.Config;
pub const BlockHash = engine.BlockHash;
pub const Status = engine.Status;
pub const Fault = engine.Fault;
pub const Result = engine.Result;
pub const state = @import("state.zig");
pub const rpc_fork = @import("rpc_fork.zig");
pub const rpc_json = @import("rpc_json.zig");
pub const transaction = @import("transaction.zig");
pub const World = state.World;
pub const Transaction = transaction.Transaction;
pub const Executor = @import("executor.zig").Executor;
pub const TestHost = @import("executor.zig").TestHost;
pub const TestSigner = @import("crypto/test_signer.zig").TestSigner;
pub const DeploymentResult = @import("executor.zig").DeploymentResult;
pub const address = @import("address.zig");
pub const tx_rules = @import("tx_rules.zig");
pub const tx_wire = @import("tx_wire.zig");
pub const authorization = @import("authorization.zig");
pub const rlp = @import("rlp.zig");
pub const header = @import("header.zig");
pub const Spec = @import("fork.zig").Spec;
pub const profile = @import("profile.zig");
pub const arb_native = @import("arb_native.zig");
pub const arb_header = @import("arb_header.zig");
pub const Processor = @import("processor.zig").Processor;

test {
    @import("std").testing.refAllDecls(@This());
    _ = @import("tests.zig");
    _ = @import("code_tests.zig");
    _ = @import("transaction_tests.zig");
    _ = @import("frame_tests.zig");
    _ = @import("executor_tests.zig");
    _ = @import("create_tests.zig");
    _ = @import("precompile_tests.zig");
    _ = @import("bn254_tests.zig");
    _ = @import("kzg_tests.zig");
    _ = @import("processor_tests.zig");
}
