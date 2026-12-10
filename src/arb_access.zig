// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! ArbOS owner/filterer wrappers. Authorization is metered separately from the
//! inner ABI call; successful role authorization selects subsidized accounting.
const std = @import("std");
const native = @import("arb_native.zig");
const abi = @import("arb_abi.zig");
const sets = @import("arb_address_set.zig");
const Transaction = @import("transaction.zig").Transaction;
pub const Role = enum { owner, filterer };

fn exception(host: *native.Host) abi.Result {
    host.meter.charge(.computation, host.meter.remaining) catch unreachable;
    return .{ .status = .exception, .gas_used = host.meter.spent(), .resources = host.meter.resources, .output = &.{} };
}

fn ownerActs(tx: *Transaction, caller: u160, data: []const u8) !void {
    var encoded: std.ArrayList(u8) = .empty;
    defer encoded.deinit(tx.allocator);
    try abi.byteString(tx.allocator, &encoded, data);
    const selector: u256 = std.mem.readInt(u32, data[0..4], .big);
    try tx.appendLog(0x70, &.{ native.hash("OwnerActs(bytes4,address,bytes)"), selector << 224, caller }, encoded.items);
}

/// Requires initialized ArbOS 61 and borrowed input distinct from output.
pub fn run(comptime Interface: type, role: Role, tx: *Transaction, call: abi.Call, environment: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !abi.Result {
    try native.checkState(tx);
    var host: native.Host = .{ .tx = tx, .meter = .init(call.gas_limit) };
    host.meter.charge(.storage_read, 800) catch return exception(&host);
    const authorized = sets.contains(&host, if (role == .owner) sets.owners else sets.filterers, call.caller) catch |err| switch (err) {
        error.ArbitrumOutOfGas => return exception(&host),
        else => return err,
    };
    if (role == .owner and !authorized) return exception(&host);
    const start = output.items.len;
    errdefer output.items.len = start;
    const checkpoint = try tx.checkpoint();
    errdefer tx.revertCheckpoint(checkpoint) catch unreachable;
    var result = try abi.run(Interface, tx, call, environment, data, allocator, output);
    // Errors from the inner ABI are execution reverts. A role wrapper refunds
    // its inner computation; non-filterers pay only the outer authorization.
    if (result.status == .exception) result.status = .revert;
    result.gas_used = if (authorized) 0 else host.meter.spent();
    result.resources = if (authorized) @splat(0) else host.meter.resources;
    if (result.status == .success and role == .owner and !call.is_static) try ownerActs(tx, call.caller, data);
    if (result.status == .success) try tx.commitCheckpoint(checkpoint) else try tx.revertCheckpoint(checkpoint);
    return result;
}
