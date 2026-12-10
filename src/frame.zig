// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const Address = @import("state.zig").Address;

/// Internal interpreter exits. Suspension is a scheduler transition, never an
/// externally observable EVM result.
pub const Control = enum { success, revert, exception, yielded };
pub const CallKind = enum { call, callcode, delegatecall, staticcall };
pub const Call = struct {
    kind: CallKind,
    code_address: Address,
    address: Address,
    caller: Address,
    value: u256,
    gas: u64,
    input_offset: usize,
    input_size: usize,
    output_offset: usize,
    output_size: usize,
    static: bool,
};
pub const Create = struct {
    address: Address,
    caller: Address,
    value: u256,
    gas: u64,
    init_offset: usize,
    init_size: usize,
    salt: ?u256 = null,
};
pub const Action = union(enum) { call: Call, create: Create };

/// Execution-only entry. Intrinsic gas, signatures, sender nonce and fees are
/// the transaction adapter's responsibility. Calldata is borrowed during run.
pub const Message = struct {
    caller: Address,
    to: Address,
    value: u256 = 0,
    gas_limit: u64 = 1_000_000,
    data: []const u8 = &.{},
    static: bool = false,
};

/// Creation execution entry. Includes initcode word metering and code deposit;
/// transaction base/calldata intrinsic charges and fees remain separate.
pub const Deployment = struct {
    caller: Address,
    init_code: []const u8,
    value: u256 = 0,
    gas_limit: u64 = 1_000_000,
};
