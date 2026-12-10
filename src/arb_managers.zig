// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Arbitrum One native-token and transaction-filter management interfaces.
const std = @import("std");
const abi = @import("arb_abi.zig");
const native = @import("arb_native.zig");
const sets = @import("arb_address_set.zig");
const Transaction = @import("transaction.zig").Transaction;

pub const NativeToken = struct {
    pub const address: u160 = 0x73;
    pub const Method = enum(u32) { burn = 0x1c679a3c, mint = 0xa6f0f7c7 };
    pub fn writes(_: Method) bool {
        return true;
    }
    pub fn apply(host: *native.Host, method: Method, call: abi.Call, _: abi.Environment, data: []const u8, _: std.mem.Allocator, _: *std.ArrayList(u8)) !void {
        const amount = try abi.argument(data, 0);
        if (!try sets.contains(host, sets.native_owners, call.caller)) {
            host.meter.charge(.computation, host.meter.remaining) catch unreachable;
            return error.ArbitrumNativeRevert;
        }
        try host.meter.charge(.storage_write, 9100);
        const balance = host.tx.world.getBalance(call.caller);
        if (method == .burn and amount > balance) return error.ArbitrumNativeRevert;
        // Geth touches an empty account on AddBalance(0), while SubBalance(0)
        // leaves an existing empty account untouched by EIP-161 cleanup.
        if (method == .mint or amount != 0) try host.tx.touch(call.caller);
        try host.tx.setBalance(call.caller, if (method == .mint) balance +% amount else balance - amount);
        try host.meter.charge(.history_growth, 1381);
        var encoded: [32]u8 = undefined;
        std.mem.writeInt(u256, &encoded, amount, .big);
        try host.tx.appendLog(address, &.{ native.hash(if (method == .mint) "NativeTokenMinted(address,uint256)" else "NativeTokenBurned(address,uint256)"), call.caller }, &encoded);
    }
    pub fn run(tx: *Transaction, call: abi.Call, environment: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !abi.Result {
        return abi.run(@This(), tx, call, environment, data, allocator, output);
    }
};

pub const Filter = struct {
    pub const address: u160 = 0x74;
    pub const state_address: u160 = 0xa4b0500000000000000000000000000000000001;
    pub const Method = enum(u32) { add = 0xcb470491, delete = 0xd26374b1, contains = 0x85c733a4 };
    pub fn writes(method: Method) bool {
        return method != .contains;
    }
    pub fn apply(host: *native.Host, method: Method, call: abi.Call, _: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !void {
        const hash = try abi.argument(data, 0);
        if (method != .contains and !try sets.contains(host, sets.filterers, call.caller)) {
            host.meter.charge(.computation, host.meter.remaining) catch unreachable;
            return error.ArbitrumNativeRevert;
        }
        if (host.tx.world.getNonce(state_address) != 1) return error.InvalidArbitrumFilterState;
        const slot = native.root.slot(hash);
        if (method == .contains) {
            try host.meter.charge(.storage_read, 800);
            return abi.word(allocator, output, @intFromBool(host.tx.world.getStorage(state_address, slot) == 1));
        }
        try host.meter.charge(.storage_write, if (method == .add) @as(u64, 20000) else 5000);
        try host.tx.setStorage(state_address, slot, @intFromBool(method == .add));
        try host.meter.charge(.history_growth, 1125);
        try host.tx.appendLog(address, &.{ native.hash(if (method == .add) "FilteredTransactionAdded(bytes32)" else "FilteredTransactionDeleted(bytes32)"), hash }, &.{});
    }
    pub fn run(tx: *Transaction, call: abi.Call, environment: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !abi.Result {
        return @import("arb_access.zig").run(@This(), .filterer, tx, call, environment, data, allocator, output);
    }
};

/// Current production ArbosTest is pure, permits delegated/static calls and
/// ignores a failed burn, returning success after consuming the available gas.
pub fn burn(call: abi.Call, data: []const u8) abi.Result {
    if (data.len < 4 or std.mem.readInt(u32, data[0..4], .big) != 0xbb3480f9 or call.value != 0) return abi.allGas(call, .revert);
    var meter: native.Meter = .init(call.gas_limit);
    meter.charge(.calldata, (@as(u128, data.len - 4) + 31) / 32 * 3) catch return abi.allGas(call, .revert);
    const amount = abi.argument(data, 0) catch return abi.allGas(call, .revert);
    const gas = std.math.cast(u64, amount) orelse return .{ .status = .revert, .gas_used = meter.spent(), .resources = meter.resources, .output = &.{} };
    meter.charge(.computation, gas) catch {};
    return .{ .status = .success, .gas_used = meter.spent(), .resources = meter.resources, .output = &.{} };
}
