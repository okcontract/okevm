// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Arbitrum One retryable ABI. Redeem schedules a transaction through its log;
//! execution of scheduled attempts belongs to the enclosing transaction adapter.
const std = @import("std");
const abi = @import("arb_abi.zig");
const native = @import("arb_native.zig");
const tickets = @import("arb_retryable_state.zig");
const pricing = @import("arb_gas_info.zig");
const rlp = @import("rlp.zig");
const Transaction = @import("transaction.zig").Transaction;
pub const address: u160 = 0x6e;
pub const Method = enum(u32) { redeem = 0xeda1122c, lifetime = 0x81e6e083, timeout = 0x9f1025c6, keepalive = 0xf0b21a41, beneficiary = 0xba20dda4, cancel = 0xc4d252f5, current_redeemer = 0xde4ba2b3, submit = 0xc9f95d32 };

pub fn writes(method: Method) bool {
    return method == .redeem or method == .keepalive or method == .cancel or method == .submit;
}

fn custom(allocator: std.mem.Allocator, output: *std.ArrayList(u8), selector: u32) !void {
    var encoded: [4]u8 = undefined;
    std.mem.writeInt(u32, &encoded, selector, .big);
    try output.appendSlice(allocator, &encoded);
    return error.ArbitrumSolidityRevert;
}

fn raw64(tx: *const Transaction, space: native.Namespace, key: u256) !u64 {
    return std.math.cast(u64, tx.world.getStorage(native.state_address, space.slot(key))) orelse error.InvalidArbitrumStorageUint64;
}
fn indexed(space: native.Namespace, index: u64) native.Namespace {
    var key: [8]u8 = undefined;
    std.mem.writeInt(u64, &key, index, .big);
    return space.child(&key);
}
fn shrink(tx: *Transaction, amount: u64) !void {
    const multiple = try raw64(tx, pricing.multi_constraints, 0);
    if (multiple != 0) {
        const count = try raw64(tx, pricing.multi_constraints, 0);
        for (0..count) |index| {
            const entry = indexed(pricing.multi_constraints, index);
            var backlog = try raw64(tx, entry, 2);
            for (0..9) |kind| {
                const weight = try raw64(tx, entry, kind + 4);
                if (kind == 6) backlog -|= amount *| weight;
            }
            try tx.setStorage(native.state_address, entry.slot(2), backlog);
        }
    } else if (try raw64(tx, pricing.single_constraints, 0) != 0) {
        const count = try raw64(tx, pricing.single_constraints, 0);
        for (0..count) |index| {
            const entry = indexed(pricing.single_constraints, index);
            try tx.setStorage(native.state_address, entry.slot(2), (try raw64(tx, entry, 2)) -| amount);
        }
    } else {
        try tx.setStorage(native.state_address, pricing.l2.slot(4), (try raw64(tx, pricing.l2, 4)) -| amount);
    }
}

pub const RetryTransaction = struct { chain_id: u256, nonce: u64, from: u160, fee_cap: u256, gas: u64, to: ?u160, value: u256, data: []const u8, id: u256, refund_to: u160, max_refund: u256 = std.math.maxInt(u256), submission_fee_refund: u256 = 0 };

/// The current 0x68 transaction wire hash, without signing or journal mutation.
pub fn transactionHash(allocator: std.mem.Allocator, transaction: RetryTransaction) !u256 {
    var encoded = try encodeBuffer(allocator, transaction);
    defer encoded.deinit();
    return native.hash(encoded.data.items);
}

pub fn encodeTransaction(allocator: std.mem.Allocator, transaction: RetryTransaction) ![]u8 {
    var encoded = try encodeBuffer(allocator, transaction);
    defer encoded.deinit();
    return encoded.data.toOwnedSlice(allocator);
}

fn encodeBuffer(allocator: std.mem.Allocator, transaction: RetryTransaction) !rlp.Buffer {
    var body = rlp.Buffer.init(allocator);
    defer body.deinit();
    try body.integer(transaction.chain_id);
    try body.integer(transaction.nonce);
    var account: [20]u8 = undefined;
    std.mem.writeInt(u160, &account, transaction.from, .big);
    try body.bytes(&account);
    try body.integer(transaction.fee_cap);
    try body.integer(transaction.gas);
    if (transaction.to) |to| {
        std.mem.writeInt(u160, &account, to, .big);
        try body.bytes(&account);
    } else try body.bytes(&.{});
    try body.integer(transaction.value);
    try body.bytes(transaction.data);
    var id: [32]u8 = undefined;
    std.mem.writeInt(u256, &id, transaction.id, .big);
    try body.bytes(&id);
    std.mem.writeInt(u160, &account, transaction.refund_to, .big);
    try body.bytes(&account);
    try body.integer(transaction.max_refund);
    try body.integer(transaction.submission_fee_refund);
    var encoded = rlp.Buffer.init(allocator);
    errdefer encoded.deinit();
    try encoded.raw(&.{0x68});
    try encoded.list(body.data.items);
    return encoded;
}

fn redeem(host: *native.Host, id: u256, call: abi.Call, environment: abi.Environment, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !void {
    if (environment.current_retryable == id) return error.ArbitrumNativeRevert;
    const bytes = try tickets.size(host, id, environment.timestamp);
    // The retained precompile uses params.SloadGas (50), not ArbOS's
    // ordinary 800-gas native read price, for this prepaid storage charge.
    try host.meter.charge(.storage_write, @as(u64, (bytes +% 31) / 32) *% 50);
    if (!try tickets.open(host, id, environment.timestamp)) return custom(allocator, output, 0x80698456);
    const space = tickets.space(id);
    const next = std.math.add(u64, try host.get64(space, 0), 1) catch return error.ArbitrumRetryableTriesOverflow;
    try host.put(space, 0, next);
    const from: u160 = @truncate(try host.get(space, 1));
    const raw_to = try host.get(space, 2);
    const to: ?u160 = if (raw_to == @as(u256, 1) << 255) null else @truncate(raw_to);
    const value = try host.get(space, 3);
    const data = try tickets.calldata(host, id, allocator);
    defer allocator.free(data);
    const future = 2899 + 3 + 20800;
    if (host.meter.remaining < future) return host.meter.charge(.computation, future);
    const donation = host.meter.remaining - future;
    if (donation < 21000) return error.ArbitrumNativeRevert;
    const hash = try transactionHash(allocator, .{ .chain_id = environment.context.chain_id, .nonce = next - 1, .from = from, .fee_cap = environment.transaction_base_fee, .gas = donation, .to = to, .value = value, .data = data, .id = id, .refund_to = call.caller });
    try host.meter.charge(.history_growth, 2899);
    var event: [128]u8 = @splat(0);
    std.mem.writeInt(u256, event[0..32], donation, .big);
    std.mem.writeInt(u256, event[32..64], call.caller, .big);
    std.mem.writeInt(u256, event[64..96], std.math.maxInt(u256), .big);
    try host.tx.appendLog(address, &.{ native.hash("RedeemScheduled(bytes32,bytes32,uint64,uint64,address,uint256,uint256)"), id, hash, next - 1 }, &event);
    try host.meter.charge(.single_dim, donation);
    try host.meter.charge(.computation, 20800);
    // ArbOS 61 charges one fixed price then performs native backlog reads and
    // writes unmetered. Integer checks and journal/allocator errors still apply.
    try shrink(host.tx, donation);
    try abi.word(allocator, output, hash);
}

pub fn apply(host: *native.Host, method: Method, call: abi.Call, environment: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !void {
    switch (method) {
        .lifetime => try abi.word(allocator, output, tickets.lifetime),
        .current_redeemer => try abi.word(allocator, output, environment.current_refund_to orelse 0),
        .submit => {
            for (0..10) |index| _ = try abi.argument(data, index);
            _ = try abi.integer(u64, data, 5);
            _ = try abi.dynamic(data, 10);
            return custom(allocator, output, 0x902824c1);
        },
        else => {
            const id = try abi.argument(data, 0);
            if (method == .redeem) return redeem(host, id, call, environment, allocator, output);
            if (method == .cancel and environment.current_retryable == id) return error.ArbitrumNativeRevert;
            if (method == .keepalive) {
                const bytes = try tickets.size(host, id, environment.timestamp);
                if (bytes == 0) return custom(allocator, output, 0x80698456);
                // Preserve the native uint64 multiplication before division;
                // reducing SstoreSetGas/100 first changes wrapped rent values.
                try host.meter.charge(.storage_write, (@as(u64, (bytes +% 31) / 32) *% 20000) / 100);
                const updated = try tickets.keepalive(host, id, environment.timestamp);
                try host.meter.charge(.history_growth, 1381);
                var encoded: [32]u8 = undefined;
                std.mem.writeInt(u256, &encoded, updated, .big);
                try host.tx.appendLog(address, &.{ native.hash("LifetimeExtended(bytes32,uint256)"), id }, &encoded);
                try abi.word(allocator, output, updated);
            } else {
                if (!try tickets.open(host, id, environment.timestamp)) return custom(allocator, output, 0x80698456);
                switch (method) {
                    .timeout => try abi.word(allocator, output, try tickets.timeout(host, id)),
                    .beneficiary => try abi.word(allocator, output, @as(u160, @truncate(try host.get(tickets.space(id), 4)))),
                    .cancel => {
                        if (call.caller != @as(u160, @truncate(try host.get(tickets.space(id), 4)))) return error.ArbitrumNativeRevert;
                        _ = try tickets.delete(host, id);
                        try host.meter.charge(.history_growth, 1125);
                        try host.tx.appendLog(address, &.{ native.hash("Canceled(bytes32)"), id }, &.{});
                    },
                    else => unreachable,
                }
            }
        },
    }
}

pub fn run(tx: *Transaction, call: abi.Call, environment: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !abi.Result {
    return abi.run(@This(), tx, call, environment, data, allocator, output);
}
