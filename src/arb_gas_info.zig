// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Arbitrum One ArbOS 61 pricing queries. State reads are explicitly metered;
//! arithmetic and ABI encoding use bounded integers and caller-owned output.
const std = @import("std");
const abi = @import("arb_abi.zig");
const native = @import("arb_native.zig");
const Transaction = @import("transaction.zig").Transaction;
pub const address: u160 = 0x6c;
pub const l1 = native.root.child(&.{0});
pub const l2 = native.root.child(&.{1});
pub const single_constraints = l2.child(&.{0});
pub const multi_constraints = l2.child(&.{1});
pub const multi_fees = l2.child(&.{2});

pub const Method = enum(u32) {
    prices_wei_aggregator = 0xba9c916e,
    prices_wei = 0x41b247a8,
    prices_gas_aggregator = 0x7a1ea732,
    prices_gas = 0x02199f34,
    accounting = 0x612af178,
    max_tx_gas = 0xaae1cd4c,
    minimum_price = 0xf918379a,
    l1_base_fee = 0xf5d6ded7,
    l1_inertia = 0x29eb31ee,
    l1_reward_rate = 0x8a5b1d28,
    l1_reward_recipient = 0x9e6d7e31,
    l1_price = 0x055f362f,
    current_tx_l1_fees = 0xc6f7de0e,
    backlog = 0x1d5b5c20,
    inertia = 0x3dfb45b9,
    backlog_tolerance = 0x25754f91,
    surplus = 0x520acdd7,
    per_batch_gas = 0x6ecca45a,
    amortized_cap = 0x7a7d6beb,
    l1_fees = 0x5b39d23c,
    equilibration_units = 0xad26ce90,
    last_update_time = 0x138b47b4,
    rewards_due = 0x963d6002,
    units_since_update = 0xeff01306,
    last_surplus = 0x2987d027,
    max_block_gas = 0x0371fdb4,
    gas_constraints = 0x232027d1,
    multi_gas_constraints = 0xbbfc0a72,
    multi_gas_base_fee = 0xc0e10bbb,
};

pub fn writes(_: Method) bool {
    return false;
}

fn indexed(space: native.Namespace, index: u64) native.Namespace {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, index, .big);
    return space.child(&bytes);
}

fn constraints(host: *native.Host, multi: bool, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !void {
    const space = if (multi) multi_constraints else single_constraints;
    const count = try host.get64(space, 0);
    try abi.word(allocator, output, 32);
    try abi.word(allocator, output, count);
    const offsets = output.items.len;
    if (multi) for (0..count) |_| try abi.word(allocator, output, 0);
    for (0..count) |index| {
        const child = indexed(space, index);
        const target = try host.get64(child, 0);
        const window: u64 = if (multi) std.math.cast(u32, try host.get(child, 1)) orelse return error.InvalidArbitrumStorageUint32 else try host.get64(child, 1);
        const backlog = try host.get64(child, 2);
        if (!multi) {
            try abi.word(allocator, output, target);
            try abi.word(allocator, output, window);
            try abi.word(allocator, output, backlog);
        } else {
            var weights: [9]u64 = undefined;
            var resources: usize = 0;
            for (&weights, 0..) |*weight, kind| {
                weight.* = try host.get64(child, 4 + kind);
                resources += @intFromBool(weight.* != 0);
            }
            std.mem.writeInt(u256, output.items[offsets + index * 32 ..][0..32], output.items.len - offsets, .big);
            try abi.word(allocator, output, 128);
            try abi.word(allocator, output, window);
            try abi.word(allocator, output, target);
            try abi.word(allocator, output, backlog);
            try abi.word(allocator, output, resources);
            for (weights, 0..) |weight, kind| if (weight != 0) {
                try abi.word(allocator, output, kind);
                try abi.word(allocator, output, weight);
            };
        }
    }
}

pub fn apply(host: *native.Host, method: Method, _: abi.Call, environment: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !void {
    const result: u256 = switch (method) {
        .prices_wei, .prices_wei_aggregator, .prices_gas, .prices_gas_aggregator => {
            if (method == .prices_wei_aggregator or method == .prices_gas_aggregator) _ = try abi.argument(data, 0);
            const price: u512 = try host.get(l1, 7);
            const per_byte = price * 16;
            const per_tx = per_byte * 140;
            if (method == .prices_gas or method == .prices_gas_aggregator) {
                try abi.word(allocator, output, if (environment.base_fee == 0) 0 else @truncate(per_tx / environment.base_fee));
                try abi.word(allocator, output, if (environment.base_fee == 0) 0 else @truncate(per_byte / environment.base_fee));
                try abi.word(allocator, output, 20000);
            } else {
                const base = @min(environment.base_fee, try host.get(l2, 3));
                try abi.word(allocator, output, @truncate(per_tx));
                try abi.word(allocator, output, @truncate(per_byte));
                try abi.word(allocator, output, environment.base_fee *% 20000);
                try abi.word(allocator, output, base);
                try abi.word(allocator, output, environment.base_fee - base);
                try abi.word(allocator, output, environment.base_fee);
            }
            return;
        },
        .accounting => {
            const speed = try host.get64(l2, 0);
            const block = try host.get64(l2, 1);
            try abi.word(allocator, output, speed);
            try abi.word(allocator, output, block);
            try abi.word(allocator, output, block);
            return;
        },
        .max_tx_gas => try host.get64(l2, 7),
        .minimum_price => try host.get(l2, 3),
        .l1_base_fee, .l1_price => try host.get(l1, 7),
        .l1_inertia => try host.get64(l1, 2),
        .l1_reward_rate => try host.get64(l1, 3),
        .l1_reward_recipient => @as(u160, @truncate(try host.get(l1, 0))),
        .current_tx_l1_fees => environment.poster_fee,
        .backlog => try host.get64(l2, 4),
        .inertia => try host.get64(l2, 5),
        .backlog_tolerance => try host.get64(l2, 6),
        .surplus => blk: {
            const refunds: i256 = @bitCast(try host.get(l1.child(&.{0}), 0));
            const rewards: i256 = @bitCast(try host.get(l1, 5));
            const funds = try host.get(l1, 11);
            const surplus = @as(i512, funds) - refunds - rewards;
            break :blk @truncate(@as(u512, @bitCast(surplus)));
        },
        .per_batch_gas => blk: {
            const raw = try host.get64(l1, 9);
            break :blk @bitCast(@as(i256, @as(i64, @bitCast(raw))));
        },
        .amortized_cap => try host.get64(l1, 10),
        .l1_fees => try host.get(l1, 11),
        .equilibration_units => try host.get(l1, 1),
        .last_update_time => try host.get64(l1, 4),
        .rewards_due => blk: {
            const rewards = try host.get(l1, 5);
            // Signed storage backs this uint ABI result. Geth rejects a
            // negative value while packing, before result-copy gas is charged.
            if (rewards >> 255 != 0) return error.ArbitrumNativeRevert;
            break :blk rewards;
        },
        .units_since_update => try host.get64(l1, 6),
        .last_surplus => try host.get(l1, 8),
        .max_block_gas => try host.get64(l2, 1),
        .gas_constraints => return constraints(host, false, allocator, output),
        .multi_gas_constraints => return constraints(host, true, allocator, output),
        .multi_gas_base_fee => {
            try abi.word(allocator, output, 32);
            try abi.word(allocator, output, 9);
            var invalid_sign = false;
            for (0..9) |kind| {
                const fee = try host.get(multi_fees, 9 + kind);
                invalid_sign = invalid_sign or (kind != 6 and fee >> 255 != 0);
                try abi.word(allocator, output, if (fee == 0 or kind == 6) environment.base_fee else fee);
            }
            if (invalid_sign) return error.ArbitrumNativeRevert;
            return;
        },
    };
    try abi.word(allocator, output, result);
}

pub fn run(tx: *Transaction, call: abi.Call, environment: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !abi.Result {
    return abi.run(@This(), tx, call, environment, data, allocator, output);
}
