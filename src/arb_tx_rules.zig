// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Value-only rules and explicit native state readers for Arbitrum One.
const std = @import("std");
const rules = @import("tx_rules.zig");
const native = @import("arb_native.zig");
const pricing = @import("arb_gas_info.zig");
const World = @import("state.zig").World;
const Transaction = @import("transaction.zig").Transaction;
pub const sequencer: u160 = 0xa4b000000000000000000073657175656e636572;
pub const poster_pool: u160 = 0xa4b00000000000000000000000000000000000f6;

pub fn get64(world: *World, space: native.Namespace, key: u256) !u64 {
    return std.math.cast(u64, world.getStorage(native.state_address, space.slot(key))) orelse error.InvalidArbitrumStorageUint64;
}
pub fn collectTips(world: *World, poster: u160) !bool {
    // Delayed inbox messages bypass the stored tip setting entirely.
    return poster == sequencer and try get64(world, native.root, 11) != 0;
}

pub fn calldataFloorEnabled(world: *World) bool {
    return world.getStorage(native.state_address, native.root.child(&.{9}).slot(0)) & 1 != 0;
}

pub const Intrinsic = struct { gas: u128, floor: u128, initcode: u64, resources: [9]u128 };
pub fn effectivePrice(tx: rules.Decoded, base_fee: u256) u256 {
    return switch (tx.fee) {
        .legacy => |price| price,
        .dynamic => |fee| @intCast(@min(@as(u512, fee.max_fee), @as(u512, base_fee) + fee.max_priority_fee)),
    };
}
pub fn receiptPrice(tx: rules.Decoded, base_fee: u256, collect_tips: bool) u256 {
    if (!collect_tips) return base_fee;
    if (tx.kind == .arbitrum_deposit or tx.kind == .arbitrum_internal) return 0;
    if (tx.kind.isArbitrum()) return base_fee;
    return effectivePrice(tx, base_fee);
}

pub fn intrinsic(tx: rules.Decoded) Intrinsic {
    var resources: [9]u128 = @splat(0);
    const words = if (tx.to == null) rules.initcodeGas(tx.data.len) else 0;
    resources[1] = 21000 + @as(u128, if (tx.to == null) @as(u64, 32000) else 0) + words;
    if (tx.kind == .authorization) resources[5] = @as(u128, tx.authorizations.len) * 25000;
    for (tx.access_list) |entry| resources[3] += 2400 + 1900 * @as(u128, entry.slots.len);
    var zeroes: usize = 0;
    for (tx.data) |byte| zeroes += @intFromBool(byte == 0);
    const tokens = @as(u128, zeroes) + @as(u128, tx.data.len - zeroes) * 4;
    resources[7] = tokens * 4;
    var total: u128 = 0;
    for (resources) |amount| total += amount;
    return .{ .gas = total, .floor = 21000 + tokens * 10, .initcode = words, .resources = resources };
}

pub fn validate(sender: rules.SenderState, tx: rules.Decoded, block: rules.Block, usage: rules.Usage, tips: bool, floor_enabled: bool) rules.Validation {
    if (tx.kind == .blob or tx.kind == .deposit) return .{ .invalid = .unsupported_transaction_type };
    if (tx.blob != null) return .{ .invalid = .unexpected_blob_fields };
    if (!tx.kind.isArbitrum()) if (tx.chain_id) |chain| {
        if (chain != 42161) return .{ .invalid = .wrong_chain_id };
    } else if (tx.kind != .legacy) return .{ .invalid = .wrong_chain_id };
    if ((tx.kind == .legacy or tx.kind == .access_list) != (tx.fee == .legacy)) return .{ .invalid = .incompatible_fee_type };
    if (tx.kind == .legacy and tx.access_list.len != 0) return .{ .invalid = .legacy_access_list };
    const skip = tx.kind == .arbitrum_contract or tx.kind == .arbitrum_retry;
    if (!skip and sender.nonce != tx.nonce) return .{ .invalid = .nonce_mismatch };
    if (!skip and sender.nonce == std.math.maxInt(u64)) return .{ .invalid = .nonce_overflow };
    if (!skip and sender.has_code and !sender.delegated) return .{ .invalid = .sender_has_code };
    const maximum = switch (tx.fee) {
        .legacy => |fee| fee,
        .dynamic => |fee| fee.max_fee,
    };
    var priority = switch (tx.fee) {
        .legacy => |fee| fee,
        .dynamic => |fee| fee.max_priority_fee,
    };
    const effective = effectivePrice(tx, block.base_fee);
    const paid = if (!tips and effective > block.base_fee) block.base_fee else effective;
    if (!tips and effective > block.base_fee) priority = 0;
    if (maximum < priority) return .{ .invalid = .tip_above_fee_cap };
    if (maximum < block.base_fee) return .{ .invalid = .fee_cap_below_base_fee };
    if (tx.kind == .authorization) {
        if (tx.to == null) return .{ .invalid = .authorization_creation };
        if (tx.authorizations.len == 0) return .{ .invalid = .empty_authorization_list };
    } else if (tx.authorizations.len != 0) return .{ .invalid = .unexpected_authorizations };
    const worst = @as(u512, maximum) * tx.gas_limit + tx.value;
    if (worst > sender.balance) return .{ .invalid = .insufficient_balance };
    if (tx.gas_limit > block.gas_limit - (usage.gas -% usage.unreserved_gas)) return .{ .invalid = .block_gas_limit };
    const quote = intrinsic(tx);
    if (quote.gas > tx.gas_limit or (floor_enabled and quote.floor > tx.gas_limit)) return .{ .invalid = .intrinsic_gas };
    return .{ .ready = .{ .intrinsic_gas = @intCast(quote.gas), .initcode_gas = quote.initcode, .calldata_floor = if (floor_enabled) @intCast(quote.floor) else 0, .effective_gas_price = paid, .priority_fee = paid - block.base_fee, .upfront_fee = @intCast(@as(u512, paid) * tx.gas_limit), .blob_gas = 0, .blob_fee = 0 } };
}

pub const Posting = struct { gas: u64 = 0, fee: u512 = 0, units: u64 = 0 };
pub fn posting(allocator: std.mem.Allocator, world: *World, envelope: []const u8, coinbase: u160, block_base_fee: u256, paid_price: u256, posted: bool) !Posting {
    if (block_base_fee == 0) return .{};
    const level = try get64(world, native.root, 7);
    if (coinbase != sequencer or !posted) return .{};
    const size = try @import("brotli.zig").compressedSize(allocator, envelope, level);
    const units = size *| 16;
    const price = world.getStorage(native.state_address, pricing.l1.slot(7));
    const effective = if (paid_price != 0) paid_price else block_base_fee;
    const cost = @as(u512, price) * units / effective;
    const gas: u64 = @intCast(@min(cost, std.math.maxInt(u64)));
    return .{ .gas = gas, .fee = @as(u512, effective) * gas, .units = units };
}

pub fn settle(limit: u64, remaining: u64, refund_counter: u64, poster: u64, price: u256, tip: u256, floor: u64) rules.Settlement {
    const raw = limit - remaining;
    const refund = @min((raw -| poster) / 5, refund_counter);
    const net = raw - refund;
    const used = @max(net, floor);
    return .{ .gas_used = used, .refunded_gas = refund, .floor_adjustment = used - net, .sender_refund = @as(u256, limit - used) * price, .beneficiary_tip = @as(u256, used -| poster) * tip };
}

fn indexed(space: native.Namespace, index: u64) native.Namespace {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, index, .big);
    return space.child(&bytes);
}

pub fn growBacklog(tx: *Transaction, gas: u64, resources: native.Resources) !void {
    const multiple = try get64(tx.world, pricing.multi_constraints, 0);
    if (multiple != 0) {
        for (0..multiple) |index| {
            const entry = indexed(pricing.multi_constraints, index);
            var value = try get64(tx.world, entry, 2);
            for (resources, 0..) |amount, kind| value +|= amount *| try get64(tx.world, entry, kind + 4);
            try tx.setStorage(native.state_address, entry.slot(2), value);
        }
    } else {
        const single = try get64(tx.world, pricing.single_constraints, 0);
        if (single != 0) {
            for (0..single) |index| {
                const entry = indexed(pricing.single_constraints, index);
                try tx.setStorage(native.state_address, entry.slot(2), (try get64(tx.world, entry, 2)) +| gas);
            }
        } else try tx.setStorage(native.state_address, pricing.l2.slot(4), (try get64(tx.world, pricing.l2, 4)) +| gas);
    }
}

pub fn resourceCost(world: *World, resources: native.Resources, base_fee: u256) !?i512 {
    if (try get64(world, pricing.multi_constraints, 0) == 0) return null;
    var total: i512 = 0;
    for (resources, 0..) |amount, kind| {
        const raw = world.getStorage(native.state_address, pricing.multi_fees.slot(kind + 9));
        const fee: i512 = if (kind == 6 or raw == 0) @intCast(base_fee) else @as(i256, @bitCast(raw));
        total += fee * @as(i512, amount);
    }
    return total;
}
