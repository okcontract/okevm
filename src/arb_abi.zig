// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Shared ArbOS 61 nonpayable ABI entry. Decoding borrows calldata; the caller
//! owns output storage. A nested checkpoint makes native writes atomic.
const std = @import("std");
const native = @import("arb_native.zig");
const sys = @import("arb_sys_host.zig");
const Transaction = @import("transaction.zig").Transaction;
pub const Call = sys.Call;
pub const Environment = sys.Environment;
pub const Result = sys.Result;

pub fn allGas(call: Call, status: @FieldType(Result, "status")) Result {
    return .{ .status = status, .gas_used = call.gas_limit, .resources = native.computation(call.gas_limit), .output = &.{} };
}

pub fn argument(data: []const u8, index: usize) error{InvalidArbitrumAbi}!u256 {
    if (data.len < 4 or index >= (data.len - 4) / 32) return error.InvalidArbitrumAbi;
    return std.mem.readInt(u256, data[4 + index * 32 ..][0..32], .big);
}

pub fn integer(comptime T: type, data: []const u8, index: usize) error{InvalidArbitrumAbi}!T {
    const value = try argument(data, index);
    if (@typeInfo(T).int.signedness == .signed) return std.math.cast(T, @as(i256, @bitCast(value))) orelse error.InvalidArbitrumAbi;
    return std.math.cast(T, value) orelse error.InvalidArbitrumAbi;
}

pub fn dynamic(data: []const u8, index: usize) error{InvalidArbitrumAbi}![]const u8 {
    const offset = std.math.cast(usize, try argument(data, index)) orelse return error.InvalidArbitrumAbi;
    const args = data[4..];
    if (offset > args.len - 32) return error.InvalidArbitrumAbi;
    const len = std.math.cast(usize, std.mem.readInt(u256, args[offset..][0..32], .big)) orelse return error.InvalidArbitrumAbi;
    const start = offset + 32;
    if (len > args.len - start) return error.InvalidArbitrumAbi;
    return args[start..][0..len];
}

pub fn word(allocator: std.mem.Allocator, output: *std.ArrayList(u8), value: u256) !void {
    var encoded: [32]u8 = undefined;
    std.mem.writeInt(u256, &encoded, value, .big);
    try output.appendSlice(allocator, &encoded);
}

pub fn byteString(allocator: std.mem.Allocator, output: *std.ArrayList(u8), value: []const u8) !void {
    try word(allocator, output, 32);
    try word(allocator, output, value.len);
    const start = output.items.len;
    const padded = (value.len + 31) / 32 * 32;
    try output.resize(allocator, start + padded);
    @memset(output.items[start..], 0);
    @memcpy(output.items[start..][0..value.len], value);
}

/// Interface supplies a selector enum, writes(method), and a typed apply entry.
/// Inputs and output allocation must not alias. Host errors preserve the prior
/// output prefix and enclosing checkpoint, including successful child effects.
pub fn run(comptime Interface: type, tx: *Transaction, call: Call, environment: Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !Result {
    try native.checkState(tx);
    if (data.len < 4) return allGas(call, .revert);
    const method = std.enums.fromInt(Interface.Method, std.mem.readInt(u32, data[0..4], .big)) orelse return allGas(call, .revert);
    if (!call.direct or call.value != 0 or (call.is_static and Interface.writes(method))) return allGas(call, .revert);
    if (call.gas_limit < 800) return allGas(call, .exception);
    var host: native.Host = .{ .tx = tx, .meter = .init(call.gas_limit) };
    try host.meter.charge(.storage_read, 800);
    host.meter.charge(.calldata, (@as(u128, data.len - 4) + 31) / 32 * 3) catch return allGas(call, .revert);
    const start = output.items.len;
    errdefer output.items.len = start;
    const checkpoint = try tx.checkpoint();
    errdefer tx.revertCheckpoint(checkpoint) catch unreachable;
    var revert_data = false;
    const success = blk: {
        Interface.apply(&host, method, call, environment, data, allocator, output) catch |err| switch (@as(anyerror, err)) {
            error.InvalidArbitrumAbi => {
                output.items.len = start;
                try tx.revertCheckpoint(checkpoint);
                return allGas(call, .revert);
            },
            error.ArbitrumNativeRevert, error.ArbitrumOutOfGas => break :blk false,
            error.ArbitrumSolidityRevert => revert_data = true,
            else => return err,
        };
        host.meter.charge(.computation, @as(u128, (output.items.len - start + 31) / 32) * 3) catch {
            revert_data = false;
            break :blk false;
        };
        break :blk !revert_data;
    };
    if (success) try tx.commitCheckpoint(checkpoint) else {
        try tx.revertCheckpoint(checkpoint);
        if (!revert_data) output.items.len = start;
    }
    return .{ .status = if (success) .success else .revert, .gas_used = host.meter.spent(), .resources = host.meter.resources, .output = output.items[start..] };
}
