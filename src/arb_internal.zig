// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Authenticated One system transactions. ABI validation precedes effects;
//! native ledger failures retain partial effects, while host failures abort.
const std = @import("std");
const native = @import("arb_native.zig");
const origin = @import("arb_origin.zig");
const rules = @import("tx_rules.zig");
const abi = @import("arb_abi.zig");
const pricing = @import("arb_gas_info.zig");
const system = @import("system_call.zig");

pub const Method = enum(u32) {
    start_block = selector("startBlock(uint256,uint64,uint64,uint64)"),
    posting = selector("batchPostingReport(uint256,address,uint64,uint64,uint256)"),
    posting_v2 = selector("batchPostingReportV2(uint256,address,uint64,uint64,uint64,uint64,uint256)"),
};
fn selector(comptime signature: []const u8) u32 {
    @setEvalBranchQuota(2000000);
    return @truncate(native.hash(signature) >> 224);
}
fn uint64(data: []const u8, index: usize) !u64 {
    return std.math.cast(u64, try abi.argument(data, index)) orelse error.InvalidArbitrumAbi;
}

const Start = struct { l1_number: u64, elapsed: u64 };
const Report = struct { timestamp: u64, poster: u160, data: u64, nonzero: u64 = 0, extra: u64 = 0, l1_fee: u256 };
const Input = union(Method) { start_block: Start, posting: Report, posting_v2: Report };
fn decode(data: []const u8) !Input {
    if (data.len < 4) return error.InvalidArbitrumAbi;
    const method = std.enums.fromInt(Method, std.mem.readInt(u32, data[0..4], .big)) orelse return error.InvalidArbitrumAbi;
    if (method == .start_block) {
        _ = try abi.argument(data, 0);
        const l1_number = try uint64(data, 1);
        _ = try uint64(data, 2);
        return .{ .start_block = .{ .l1_number = l1_number, .elapsed = try uint64(data, 3) } };
    }
    const timestamp: u64 = @truncate(try abi.argument(data, 0));
    // Go's ABI decoder takes the low 20 bytes of an address word.
    const poster: u160 = @truncate(try abi.argument(data, 1));
    _ = try uint64(data, 2); // Batch number is decoded but unused by ArbOS 61.
    const length = try uint64(data, 3);
    if (method == .posting) return .{ .posting = .{ .timestamp = timestamp, .poster = poster, .data = length, .l1_fee = try abi.argument(data, 4) } };
    return .{ .posting_v2 = .{ .timestamp = timestamp, .poster = poster, .data = length, .nonzero = try uint64(data, 4), .extra = try uint64(data, 5), .l1_fee = try abi.argument(data, 6) } };
}

pub fn reportGas(data: u64, nonzero: u64, extra: u64, overhead: i64, floor: u64) u64 {
    const legacy = 4 *% (data -% nonzero) +% 16 *% nonzero +% 30 +% ((data +% 31) / 32) *% 6 +% 40000;
    const spent = legacy +| extra +| @as(u64, @intCast(@max(0, overhead)));
    const minimum = floor *% (data +% nonzero *% 3 +% 172) +% 21000;
    return @max(spent, minimum);
}

fn recordL1(host: *native.Host, number: u64, hash: u256) !void {
    var next = try host.get64(native.blockhashes, 0);
    if (number < next) return;
    if (next +% 256 < number) next = number - 256;
    while (next +% 1 < number) {
        next += 1;
        var bytes: [40]u8 = undefined;
        std.mem.writeInt(u256, bytes[0..32], hash, .big);
        std.mem.writeInt(u64, bytes[32..40], next, .little);
        try host.put(native.blockhashes, 1 + next % 256, native.hash(&bytes));
    }
    try host.put(native.blockhashes, 1 + number % 256, hash);
    try host.put(native.blockhashes, 0, number +% 1);
}

pub fn execute(tx: *@import("transaction.zig").Transaction, executor: *@import("executor.zig").Executor, input: rules.Decoded, block: rules.Block, l2: @import("vm.zig").ArbitrumContext) !origin.End {
    if (input.sender != origin.system_address) return .{ .status = .exception };
    const action = decode(input.data) catch return .{ .status = .exception };
    var host: native.Host = .{ .tx = tx, .meter = .init(std.math.maxInt(u64)) };
    switch (action) {
        .start_block => |start| {
            var previous: u256 = 0;
            if (l2.block_number != 0) {
                previous = for (l2.block_hashes) |entry| {
                    if (entry.number == l2.block_number - 1) break entry.hash;
                } else return error.InvalidBlockHash;
            }
            const old_config = executor.config;
            defer executor.config = old_config;
            var context = l2;
            context.transaction_type = 0x6a;
            executor.config = system.config(block, old_config);
            executor.config.profile = .arbitrum_elara;
            executor.config.arbitrum = &context;
            // The One NUMBER hook sees the owned L1 number before this update.
            executor.config.block_number = try host.get64(native.blockhashes, 0);
            var data: [32]u8 = undefined;
            std.mem.writeInt(u256, &data, previous, .big);
            // ProcessParentBlockHash prepares zero sender/coinbase before
            // warming history. The real call origin remains SystemAddress.
            _ = try tx.warmAccount(0);
            const result = try executor.run(tx, .{ .caller = system.sender, .to = system.history_address, .data = &data, .gas_limit = system.gas_limit });
            if (result.status != .success) return error.ArbitrumHistoryCallFailed;
            const old = try host.get64(native.blockhashes, 0);
            if (start.l1_number > old) try recordL1(&host, start.l1_number - 1, previous);
            try @import("arb_retryable_state.zig").reapOne(&host, block.timestamp);
            try @import("arb_retryable_state.zig").reapOne(&host, block.timestamp);
            try @import("arb_pricing_update.zig").update(&host, start.elapsed);
            const upgrade = try host.get64(native.root, 1);
            const activation = try host.get64(native.root, 2);
            // The pinned One client rejects future unsupported upgrades after
            // completing the current block updates. No historical migration.
            if (upgrade > 61 and block.timestamp >= activation) return .{ .status = .exception };
        },
        .posting, .posting_v2 => |report| {
            const overhead: i64 = @bitCast(try host.get64(pricing.l1, 9));
            const gas = if (action == .posting)
                @as(u64, @intCast(@max(0, overhead +| @as(i64, @intCast(@min(report.data, std.math.maxInt(i64)))))))
            else
                reportGas(report.data, report.nonzero, report.extra, overhead, try host.get64(pricing.l1, 12));
            _ = try @import("arb_l1_update.zig").update(&host, report.timestamp, block.timestamp, report.poster, @as(u320, report.l1_fee) * gas, report.l1_fee);
        },
    }
    return .{};
}
