// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! ArbSys journal binding. Each invocation owns a nested checkpoint; a parent
//! can still roll back a successful invocation. Output has a separate allocator.
const std = @import("std");
const sys = @import("arb_sys.zig");
const native = @import("arb_native.zig");
const Transaction = @import("transaction.zig").Transaction;

pub const Call = struct { gas_limit: u64, caller: u160, value: u256 = 0, direct: bool = true, is_static: bool = false };
pub const Environment = struct { context: sys.Context, l1_block_number: u64 = 0, timestamp: u64 = 0, base_fee: u256 = 0, poster_fee: u256 = 0, transaction_base_fee: u256 = 0, current_retryable: ?u256 = null, current_refund_to: ?u160 = null };
pub const Result = struct { status: @FieldType(sys.Result, "status"), gas_used: u64, resources: native.Resources, output: []const u8 };

fn topic(comptime signature: []const u8) u256 {
    @setEvalBranchQuota(2000000);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha3.Keccak256.hash(signature, &digest, .{});
    return std.mem.readInt(u256, &digest, .big);
}

fn allGas(call: Call, status: @FieldType(Result, "status")) Result {
    return .{ .status = status, .gas_used = call.gas_limit, .resources = native.computation(call.gas_limit), .output = &.{} };
}

fn inputCost(length: u64) u64 {
    const bytes = length -| 4;
    return (bytes / 32 + @intFromBool(bytes % 32 != 0)) * 3;
}

const Event = struct { level: u7, hash: u256 };
const Append = struct { leaf: u64, events: [64]Event = undefined, count: usize = 0 };

fn append(host: *native.Host, item: u256) !Append {
    const before = try host.get64(native.outbox, 0);
    const size = std.math.add(u64, before, 1) catch return error.ArbitrumAccumulatorOverflow;
    try host.put(native.outbox, 0, size);
    var bytes: [32]u8 = undefined;
    std.mem.writeInt(u256, &bytes, item, .big);
    // Nitro hashes the leaf once without metering; branch hashes are metered.
    var current = native.hash(&bytes);
    var result: Append = .{ .leaf = before };
    var level: u7 = 0;
    while (true) : (level += 1) {
        if (level == native.bitLength(before)) {
            try host.put(native.outbox, 2 + @as(u64, level), current);
            break;
        }
        const previous = try host.get(native.outbox, 2 + @as(u64, level));
        if (previous == 0) {
            try host.put(native.outbox, 2 + @as(u64, level), current);
            break;
        }
        current = try host.hashPair(previous, current);
        try host.put(native.outbox, 2 + @as(u64, level), 0);
        result.events[result.count] = .{ .level = level + 1, .hash = current };
        result.count += 1;
    }
    return result;
}

fn send(host: *native.Host, call: Call, environment: Environment, request: sys.Request) !u64 {
    if (call.value != 0 and try host.get64(native.native_owners, 0) != 0) return error.ArbitrumNativeRevert;
    try host.meter.charge(.computation, 30 + (@as(u128, 168) + request.data.len + 31) / 32 * 6);
    var header: [168]u8 = undefined;
    std.mem.writeInt(u160, header[0..20], call.caller, .big);
    std.mem.writeInt(u160, header[20..40], @truncate(request.argument), .big);
    std.mem.writeInt(u256, header[40..72], environment.context.l2_block_number, .big);
    std.mem.writeInt(u256, header[72..104], environment.l1_block_number, .big);
    std.mem.writeInt(u256, header[104..136], environment.timestamp, .big);
    std.mem.writeInt(u256, header[136..168], call.value, .big);
    var hash = std.crypto.hash.sha3.Keccak256.init(.{});
    hash.update(&header);
    hash.update(request.data);
    var digest: [32]u8 = undefined;
    hash.final(&digest);
    const item = std.mem.readInt(u256, &digest, .big);
    const inserted = try append(host, item);
    _ = try host.get64(native.outbox, 0); // The method rereads the published size.
    const balance = host.tx.world.getBalance(sys.address);
    if (balance < call.value) return error.ArbitrumNativeRevert;
    try host.tx.setBalance(sys.address, balance - call.value);
    for (inserted.events[0..inserted.count]) |event| {
        try host.meter.charge(.history_growth, 1875);
        try host.tx.appendLog(sys.address, &.{ topic("SendMerkleUpdate(uint256,bytes32,uint256)"), 0, event.hash, (@as(u256, event.level) << 192) | inserted.leaf }, &.{});
    }
    const padded = (request.data.len + 31) / 32 * 32;
    const length = 224 + padded;
    try host.meter.charge(.history_growth, 1875 + @as(u128, length) * 8);
    const encoded = try host.tx.allocator.alloc(u8, length);
    defer host.tx.allocator.free(encoded);
    @memset(encoded, 0);
    std.mem.writeInt(u256, encoded[0..32], call.caller, .big);
    std.mem.writeInt(u256, encoded[32..64], environment.context.l2_block_number, .big);
    std.mem.writeInt(u256, encoded[64..96], environment.l1_block_number, .big);
    std.mem.writeInt(u256, encoded[96..128], environment.timestamp, .big);
    std.mem.writeInt(u256, encoded[128..160], call.value, .big);
    std.mem.writeInt(u256, encoded[160..192], 192, .big);
    std.mem.writeInt(u256, encoded[192..224], request.data.len, .big);
    @memcpy(encoded[224..][0..request.data.len], request.data);
    try host.tx.appendLog(sys.address, &.{ topic("L2ToL1Tx(address,address,uint256,uint256,uint256,uint256,uint256,uint256,bytes)"), request.argument, item, inserted.leaf }, encoded);
    return inserted.leaf;
}

fn exportState(host: *native.Host, call: Call, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !void {
    if (call.caller != 0) return error.ArbitrumNativeRevert;
    const size = try host.get64(native.outbox, 0);
    const levels = native.bitLength(size);
    var root: ?u256 = null;
    var capacity: u128 = 0;
    if (size != 0) {
        var level: u7 = 0;
        while (level < levels) : (level += 1) {
            const partial = try host.get(native.outbox, 2 + @as(u64, level));
            if (partial == 0) continue;
            const target = @as(u128, 1) << level;
            if (root == null) {
                root = partial;
                capacity = target;
            } else {
                while (capacity < target) : (capacity *= 2) root = try host.hashPair(root.?, 0);
                root = try host.hashPair(partial, root.?);
                capacity = 2 * target;
            }
        }
        if (root == null) return error.InvalidArbitrumAccumulator;
    }
    _ = try host.get64(native.outbox, 0);
    const length = 128 + @as(usize, levels) * 32;
    // Reads precede the framework's return-data copy charge.
    var words: [68]u256 = undefined;
    words[0] = size;
    words[1] = root orelse 0;
    words[2] = 96;
    words[3] = levels;
    for (0..levels) |level| words[4 + level] = try host.get(native.outbox, 2 + level);
    try host.meter.charge(.computation, @as(u64, @intCast(length / 32)) * 3);
    const start = output.items.len;
    try output.resize(allocator, start + length);
    for (words[0 .. 4 + levels], 0..) |word, index| std.mem.writeInt(u256, output.items[start + index * 32 ..][0..32], word, .big);
}

fn execute(tx: *Transaction, call: Call, environment: Environment, calldata: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !Result {
    const request = sys.decode(calldata);
    const method = request.method orelse return allGas(call, .revert);
    const stateful = method == .withdraw_eth or method == .send_tx_to_l1;
    if (method != .send_merkle_tree_state and !stateful) {
        var context = environment.context;
        context.gas_limit = call.gas_limit;
        context.call_value = call.value;
        context.direct_call = call.direct;
        const result = try sys.quote(context, request);
        var resources = native.computation(result.gas_used);
        const base: u64 = if (method == .map_alias) 0 else 800;
        if (call.value == 0 and (method == .map_alias or call.direct) and request.valid and call.gas_limit >= base + inputCost(request.length)) {
            resources = @splat(0);
            resources[3] = base;
            resources[7] = inputCost(request.length);
            resources[1] = result.gas_used - resources[3] - resources[7];
        }
        var buffer: [68]u8 = undefined;
        const encoded = result.encode(&buffer);
        const start = output.items.len;
        try output.appendSlice(allocator, encoded);
        return .{ .status = result.status, .gas_used = result.gas_used, .resources = resources, .output = output.items[start..] };
    }
    if (!call.direct or (stateful and call.is_static) or (!stateful and call.value != 0)) return allGas(call, .revert);
    if (call.gas_limit < 800) return allGas(call, .exception);
    var host: native.Host = .{ .tx = tx, .meter = .init(call.gas_limit) };
    try host.meter.charge(.storage_read, 800);
    host.meter.charge(.calldata, inputCost(request.length)) catch return allGas(call, .revert);
    if (!request.valid) return allGas(call, .revert);
    const start = output.items.len;
    const success = blk: {
        if (stateful) {
            const leaf = send(&host, call, environment, request) catch |err| switch (err) {
                error.ArbitrumNativeRevert, error.ArbitrumOutOfGas => break :blk false,
                else => return err,
            };
            host.meter.charge(.computation, 3) catch break :blk false;
            var encoded: [32]u8 = undefined;
            std.mem.writeInt(u256, &encoded, leaf, .big);
            try output.appendSlice(allocator, &encoded);
        } else {
            exportState(&host, call, allocator, output) catch |err| switch (err) {
                error.ArbitrumNativeRevert, error.ArbitrumOutOfGas => break :blk false,
                else => return err,
            };
        }
        break :blk true;
    };
    if (!success) output.items.len = start;
    return .{ .status = if (success) .success else .revert, .gas_used = host.meter.spent(), .resources = host.meter.resources, .output = output.items[start..] };
}

/// Calldata and the output allocation must not alias. EVM failure restores all
/// native effects; host failure additionally restores the output's prior length.
/// Call value has already been credited to ArbSys by the enclosing frame.
pub fn run(tx: *Transaction, call: Call, environment: Environment, calldata: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !Result {
    try native.checkState(tx);
    const start = output.items.len;
    errdefer output.items.len = start;
    const checkpoint = try tx.checkpoint();
    errdefer tx.revertCheckpoint(checkpoint) catch unreachable;
    var result = try execute(tx, call, environment, calldata, allocator, output);
    result.output = output.items[start..];
    if (result.status == .success) try tx.commitCheckpoint(checkpoint) else try tx.revertCheckpoint(checkpoint);
    return result;
}
