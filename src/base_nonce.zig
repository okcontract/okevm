// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const keccak = @import("keccak.zig");
const Transaction = @import("transaction.zig").Transaction;

pub const address: u160 = 0x813000000000000000000000000000000000aa01;
pub const namespace: u256 = 0x9d3ea32ad25774a46482ebbae019e8da4242109d164d324a59aa787515b9fe00;

/// Values are read without warming storage. The EVM binding applies warm_slot
/// after a completed SLOAD, even if conversion then reverts. Its frame
/// checkpoint restores that mark on EVM revert; failed SLOADs keep it cold.
pub const Context = struct {
    gas_limit: u64,
    call_value: u256 = 0,
    direct_call: bool = true,
    stored_word: u256 = 0,
    warm: bool = false,
};
pub const Call = struct { gas_limit: u64, call_value: u256 = 0, direct_call: bool = true };
pub const Request = struct {
    length: u64,
    selector: u32,
    arguments: ?struct { account: u160, nonce_key: u256 } = null,
};
pub const Result = struct {
    status: enum { success, revert, exception },
    gas_used: u64 = 0,
    warm_slot: bool = false,
    output: union(enum) { word: u256, selector: u32, panic: u8, none },

    pub fn encode(self: Result, buffer: *[36]u8) []const u8 {
        switch (self.output) {
            .word => |word| {
                std.mem.writeInt(u256, buffer[0..32], word, .big);
                return buffer[0..32];
            },
            .selector => |selector| {
                std.mem.writeInt(u32, buffer[0..4], selector, .big);
                return buffer[0..4];
            },
            .panic => |code| {
                std.mem.writeInt(u32, buffer[0..4], 0x4e487b71, .big);
                std.mem.writeInt(u256, buffer[4..36], code, .big);
                return buffer;
            },
            .none => return buffer[0..0],
        }
    }
};

/// Two nested Solidity mappings in the ERC-7201 namespace. Hash computation
/// is not metered by Base's MappingHandler; only input words and SLOAD are.
pub fn slot(account: u160, nonce_key: u256) ?u256 {
    if (nonce_key == 0) return null;
    var bytes: [64]u8 = undefined;
    var hashed: [32]u8 = undefined;
    std.mem.writeInt(u256, bytes[0..32], account, .big);
    std.mem.writeInt(u256, bytes[32..64], namespace, .big);
    keccak.hash(&bytes, &hashed);
    std.mem.writeInt(u256, bytes[0..32], nonce_key, .big);
    @memcpy(bytes[32..64], &hashed);
    keccak.hash(&bytes, &hashed);
    return std.mem.readInt(u256, &hashed, .big);
}

fn reverted(selector: u32, gas: u64) Result {
    return .{ .status = .revert, .gas_used = gas, .output = .{ .selector = selector } };
}

fn outOfGas() Result {
    return .{ .status = .exception, .output = .none };
}

pub fn decode(calldata: []const u8) Request {
    var request: Request = .{ .length = @intCast(calldata.len), .selector = if (calldata.len >= 4) std.mem.readInt(u32, calldata[0..4], .big) else 0 };
    if (request.selector != 0x89535803 or calldata.len < 68) return request;
    const account = std.mem.readInt(u256, calldata[4..36], .big);
    if (account > std.math.maxInt(u160)) return request;
    request.arguments = .{ .account = @intCast(account), .nonce_key = std.mem.readInt(u256, calldata[36..68], .big) };
    return request;
}

/// Reserved protocol key zero is rejected; nonce mutation belongs to the
/// unscheduled transaction executor. Quotation has no journal side effects.
pub fn quote(context: Context, request: Request) Result {
    if (!context.direct_call) return reverted(0x0d89438e, 0);
    if (context.call_value != 0) return reverted(0x6fb1b0e9, 0);
    const words = request.length / 32 + @intFromBool(request.length % 32 != 0);
    const input_gas = words * 6;
    if (context.gas_limit < input_gas) return outOfGas();
    if (request.selector != 0x89535803) return reverted(request.selector, input_gas);
    const arguments = request.arguments orelse return reverted(request.selector, input_gas);
    if (arguments.nonce_key == 0) return reverted(0x1bc81ca9, input_gas);
    const storage_gas: u64 = if (context.warm) 100 else 2100;
    if (context.gas_limit - input_gas < storage_gas) return outOfGas();
    if (context.stored_word > std.math.maxInt(u64)) return .{
        .status = .revert,
        .gas_used = input_gas + storage_gas,
        .output = .{ .panic = 0x11 },
        .warm_slot = true,
    };
    return .{
        .status = .success,
        .gas_used = input_gas + storage_gas,
        .output = .{ .word = context.stored_word },
        .warm_slot = true,
    };
}

pub fn execute(context: Context, calldata: []const u8) Result {
    return quote(context, decode(calldata));
}

/// Adapter for the existing EVM journal. Unmetered peeks do not warm state.
/// A completed SLOAD adds an undoable warm mark, including conversion reverts;
/// the enclosing frame owns EVM rollback. warmStorage is atomic on host OOM.
pub fn run(tx: *Transaction, call: Call, calldata: []const u8) !Result {
    if (tx.finished) return error.TransactionFinished;
    const request = decode(calldata);
    var context: Context = .{ .gas_limit = call.gas_limit, .call_value = call.call_value, .direct_call = call.direct_call };
    var selected_slot: ?u256 = null;
    if (call.direct_call and call.call_value == 0) {
        if (request.arguments) |arguments| {
            if (slot(arguments.account, arguments.nonce_key)) |key| {
                selected_slot = key;
                context.stored_word = tx.world.getStorage(address, key);
                context.warm = tx.isWarmStorage(address, key);
            }
        }
    }
    const result = quote(context, request);
    if (result.warm_slot) _ = try tx.warmStorage(address, selected_slot.?);
    return result;
}

fn getter(account: u160, nonce_key: u256) [68]u8 {
    var data: [68]u8 = undefined;
    std.mem.writeInt(u32, data[0..4], 0x89535803, .big);
    std.mem.writeInt(u256, data[4..36], account, .big);
    std.mem.writeInt(u256, data[36..68], nonce_key, .big);
    return data;
}

test "Base nonce adapter keeps read warmth inside the enclosing EVM checkpoint" {
    const state = @import("state.zig");
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    const key = slot(0x55, 7).?;
    const malformed = slot(0x77, 1).?;
    try world.setStorage(address, key, 0x123);
    try world.setStorage(address, malformed, @as(u256, 1) << 200);
    var tx = try Transaction.init(&world, .{ .sender = 0x1234, .recipient = address });
    defer tx.deinit();
    const data = getter(0x55, 7);
    const parent = try tx.checkpoint();
    try std.testing.expectEqual(.exception, (try run(&tx, .{ .gas_limit = 2117 }, &data)).status);
    try std.testing.expect(!tx.isWarmStorage(address, key));
    try std.testing.expectEqual(@as(u64, 2118), (try run(&tx, .{ .gas_limit = 2118 }, &data)).gas_used);
    try std.testing.expect(tx.isWarmStorage(address, key));
    try std.testing.expectEqual(@as(u64, 118), (try run(&tx, .{ .gas_limit = 118 }, &data)).gas_used);
    const bad_data = getter(0x77, 1);
    const reverted_result = try run(&tx, .{ .gas_limit = 2118 }, &bad_data);
    try std.testing.expectEqual(.revert, reverted_result.status);
    try std.testing.expectEqual(@as(u8, 0x11), reverted_result.output.panic);
    try std.testing.expect(tx.isWarmStorage(address, malformed));
    try tx.revertCheckpoint(parent);
    try std.testing.expect(!tx.isWarmStorage(address, key));
    try std.testing.expect(!tx.isWarmStorage(address, malformed));
    try std.testing.expectEqual(@as(u256, 0x123), world.getStorage(address, key));
    try std.testing.expectEqual(@as(u256, 1) << 200, world.getStorage(address, malformed));
}

fn allocationFailures(allocator: std.mem.Allocator) !void {
    const state = @import("state.zig");
    var world = state.World.init(allocator);
    defer world.deinit();
    const key = slot(0x55, 7).?;
    try world.setStorage(address, key, 0x123);
    var tx = try Transaction.init(&world, .{ .sender = 0x1234, .recipient = address });
    defer tx.deinit();
    const data = getter(0x55, 7);
    const result = run(&tx, .{ .gas_limit = 2118 }, &data) catch |err| {
        try std.testing.expect(!tx.isWarmStorage(address, key));
        try std.testing.expectEqual(@as(usize, 0), tx.undo.items.len);
        try std.testing.expectEqual(@as(u256, 0x123), world.getStorage(address, key));
        return err;
    };
    try std.testing.expectEqual(.success, result.status);
    try std.testing.expect(tx.isWarmStorage(address, key));
    try std.testing.expectEqual(@as(u256, 0x123), world.getStorage(address, key));
}

test "Base nonce read warming is atomic across allocator failures" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationFailures, .{});
}
