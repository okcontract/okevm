// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const Transaction = @import("transaction.zig").Transaction;

pub const address: u160 = 0x813000000000000000000000000000000000aa02;

/// Snapshot the transaction origin and this native contract's three transient
/// cells at the journal boundary. The quotation itself has no state effects.
pub const Context = struct {
    origin: u160,
    transient: [3]u256 = .{ 0, 0, 0 },
    call_value: u256 = 0,
    gas_limit: u64,
    direct_call: bool = true,
};
pub const Call = struct { gas_limit: u64, call_value: u256 = 0, direct_call: bool = true };

pub const Result = struct {
    status: enum { success, revert, exception },
    gas_used: u64 = 0,
    output: union(enum) { word: u256, selector: u32, none },

    /// Caller-owned ABI encoding. Exceptions are native out-of-gas with no
    /// bytes; the EVM frame boundary consumes its full remaining gas.
    pub fn encode(self: Result, buffer: *[32]u8) []const u8 {
        switch (self.output) {
            .word => |word| {
                std.mem.writeInt(u256, buffer, word, .big);
                return buffer;
            },
            .selector => |selector| {
                std.mem.writeInt(u32, buffer[0..4], selector, .big);
                return buffer[0..4];
            },
            .none => return buffer[0..0],
        }
    }
};

/// Cobalt/Denim transaction-context getters. Delegation rejection precedes
/// nonpayability and selector decoding, and reverts consume zero native gas.
/// Successful getters price only their one output word, with no TLOAD charge.
pub fn quote(context: Context, selector: ?u32) Result {
    if (!context.direct_call) return .{ .status = .revert, .output = .{ .selector = 0x0d89438e } };
    if (context.call_value != 0) return .{ .status = .revert, .output = .{ .selector = 0x6fb1b0e9 } };
    const index: usize = switch (selector orelse 0) {
        0xbead3f50 => 0, // getTransactionSender()
        0x690b3a9d => 1, // getTransactionPayer()
        0xe14fe3f3 => 2, // getTransactionSenderActorId()
        else => return .{ .status = .revert, .output = .{ .selector = selector orelse 0 } },
    };
    if (context.gas_limit < 3) return .{ .status = .exception, .output = .none };
    const raw = context.transient[index];
    // Test for an unset *word* before truncating an address. A nonzero word
    // with only high bits set resolves to address zero, not the origin.
    const value = if (raw == 0) @as(u256, context.origin) else if (index < 2) @as(u256, @as(u160, @truncate(raw))) else raw;
    return .{ .status = .success, .gas_used = 3, .output = .{ .word = value } };
}

pub fn execute(context: Context, calldata: []const u8) Result {
    return quote(context, if (calldata.len >= 4) std.mem.readInt(u32, calldata[0..4], .big) else null);
}

/// The existing transaction owns origin and transient lifetime. Reads have no
/// warming or gas side effects; frame metadata and output remain caller-owned.
pub fn run(tx: *const Transaction, call: Call, calldata: []const u8) !Result {
    if (tx.finished) return error.TransactionFinished;
    return execute(.{
        .origin = tx.sender,
        .transient = .{ tx.getTransient(address, 0), tx.getTransient(address, 1), tx.getTransient(address, 2) },
        .gas_limit = call.gas_limit,
        .call_value = call.call_value,
        .direct_call = call.direct_call,
    }, calldata);
}

test "Base context adapter follows transient rollback and transaction reset" {
    const state = @import("state.zig");
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    var tx = try Transaction.init(&world, .{ .sender = 0x1234, .recipient = address });
    defer tx.deinit();
    const data = [_]u8{ 0xbe, 0xad, 0x3f, 0x50 };
    try std.testing.expectEqual(@as(u256, 0x1234), (try run(&tx, .{ .gas_limit = 3 }, &data)).output.word);
    const checkpoint = try tx.checkpoint();
    try tx.setTransient(address, 0, 0x5678);
    try std.testing.expectEqual(@as(u256, 0x5678), (try run(&tx, .{ .gas_limit = 3 }, &data)).output.word);
    try tx.revertCheckpoint(checkpoint);
    try std.testing.expectEqual(@as(u256, 0x1234), (try run(&tx, .{ .gas_limit = 3 }, &data)).output.word);
    try tx.setTransient(address, 0, 0x9999);
    try tx.commit();
    try std.testing.expectError(error.TransactionFinished, run(&tx, .{ .gas_limit = 3 }, &data));
    var next = try Transaction.init(&world, .{ .sender = 0xabcd, .recipient = address });
    defer next.deinit();
    try std.testing.expectEqual(@as(u256, 0xabcd), (try run(&next, .{ .gas_limit = 3 }, &data)).output.word);
}
