// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Modern One batch-report ledger. Signed 512-bit intermediates cover the
//! bounded storage/ABI products; storage explicitly checks or saturates to the
//! native 256-bit representation. Returned ledger failures keep prior effects.
const std = @import("std");
const native = @import("arb_native.zig");
const pricing = @import("arb_gas_info.zig");
const aggregator = @import("arb_aggregator.zig");
const sets = @import("arb_address_set.zig");
const origin = @import("arb_origin.zig");
pub const pool: u160 = 0xa4b00000000000000000000000000000000000f6;

fn signed(host: *native.Host, space: native.Namespace, key: u64) !i512 {
    return @as(i256, @bitCast(try host.get(space, key)));
}
fn putSigned(host: *native.Host, space: native.Namespace, key: u64, value: i512, saturating: bool) !void {
    const narrowed = if (saturating) @as(i256, @intCast(std.math.clamp(value, std.math.minInt(i256), std.math.maxInt(i256)))) else std.math.cast(i256, value) orelse return error.ArbitrumSignedStorageOverflow;
    try host.put(space, key, @as(u256, @bitCast(narrowed)));
}
fn putUnsigned(host: *native.Host, space: native.Namespace, key: u64, value: i512) !void {
    try host.put(space, key, std.math.cast(u256, value) orelse return error.ArbitrumFeeOverflow);
}
fn due(host: *native.Host, poster: native.Namespace, value: i512) !void {
    const previous = try signed(host, poster, 0);
    const total = try signed(host, aggregator.table, 0);
    try putSigned(host, aggregator.table, 0, total + value - previous, true);
    try putSigned(host, poster, 0, value, true);
}
fn transfer(host: *native.Host, recipient: u160, amount: i512) !?i512 {
    if (amount < 0 or amount > host.tx.world.getBalance(pool)) return null;
    if (!try origin.transfer(host.tx, pool, recipient, @intCast(amount))) return null;
    const available = @as(i512, try host.get(pricing.l1, 11)) - amount;
    if (available < 0) return null;
    try putUnsigned(host, pricing.l1, 11, available);
    return available;
}
fn divide(a: i512, b: i512) !i512 {
    if (b == 0) return error.InvalidArbitrumPricingDivisor;
    // Go big.Int.Div uses Euclidean division (all native divisors here positive).
    return @divFloor(a, b);
}

pub const Controller = struct {
    available: u256,
    poster_due: i256,
    rewards_due: i256,
    previous_surplus: i256,
    price: u256,
    equilibration: u256,
    inertia: u64,
    allocated: u64,
};
pub const Adjustment = struct { surplus: i512, price: i512 };

/// Value-only controller boundary. Inputs come from bounded native cells; all
/// intermediate products fit signed 512 bits. Storage saturation is separate.
pub fn adjust(input: Controller) !Adjustment {
    const surplus = @as(i512, input.available) - input.poster_due - input.rewards_due;
    const inertia_units = try divide(input.equilibration, input.inertia);
    const desired = try divide(-surplus, input.equilibration);
    const actual = try divide(surplus - input.previous_surplus, input.allocated);
    const change = try divide((desired - actual) * input.allocated, inertia_units + input.allocated);
    return .{ .surplus = surplus, .price = @max(0, @as(i512, input.price) + change) };
}

/// False is a logged native ledger failure, not an EVM or host failure.
pub fn update(host: *native.Host, timestamp: u64, now: u64, address: u160, spending: u320, l1_fee: u256) !bool {
    var encoded: [20]u8 = undefined;
    std.mem.writeInt(u160, &encoded, address, .big);
    const poster = aggregator.info.child(&encoded);
    if (!try sets.contains(host, aggregator.posters, address)) {
        if (try sets.contains(host, aggregator.posters, address)) return false;
        try host.put(poster, 0, 0);
        try host.put(poster, 1, address);
        try sets.add(host, aggregator.posters, address);
    }
    var rewards_due = try signed(host, pricing.l1, 5);
    var available: i512 = try host.get(pricing.l1, 11);
    var last = try host.get64(pricing.l1, 4);
    if (last == 0 and timestamp != 0) last = timestamp - 1;
    if (timestamp > now or timestamp < last) return false;
    var numerator = timestamp - last;
    var denominator = now - last;
    if (denominator == 0) {
        numerator = 1;
        denominator = 1;
    }
    const units = try host.get64(pricing.l1, 6);
    const allocated = (units *| numerator) / denominator;
    try host.put(pricing.l1, 6, units - allocated);
    const cap = try host.get64(pricing.l1, 10);
    var spent: i512 = spending;
    if (cap != 0) spent = @min(spent, @divFloor(@as(i512, l1_fee) * allocated * @min(cap, std.math.maxInt(i64)), 10000));
    try due(host, poster, (try signed(host, poster, 0)) + spent);
    const reward = try host.get64(pricing.l1, 3);
    rewards_due += @as(i512, allocated) * reward;
    try putSigned(host, pricing.l1, 5, rewards_due, true);
    const payment = @min(available, @as(i512, reward) * allocated);
    rewards_due -= payment;
    try putSigned(host, pricing.l1, 5, rewards_due, true);
    const pay_rewards: u160 = @truncate(try host.get(pricing.l1, 0));
    available = (try transfer(host, pay_rewards, payment)) orelse return false;
    const poster_due = try signed(host, poster, 0);
    const refund = @min(available, poster_due);
    if (refund > 0) {
        const pay_to: u160 = @truncate(try host.get(poster, 1));
        available = (try transfer(host, pay_to, refund)) orelse return false;
        try due(host, poster, poster_due - refund);
    }
    try host.put(pricing.l1, 4, timestamp);
    if (allocated != 0) {
        const total_due = try signed(host, aggregator.table, 0);
        const reward_due = try signed(host, pricing.l1, 5);
        const inertia = try host.get64(pricing.l1, 2);
        const equil = try host.get(pricing.l1, 1);
        const price = try host.get(pricing.l1, 7);
        const old_surplus = try signed(host, pricing.l1, 8);
        const adjustment = try adjust(.{ .available = @intCast(available), .poster_due = @intCast(total_due), .rewards_due = @intCast(reward_due), .previous_surplus = @intCast(old_surplus), .price = price, .equilibration = equil, .inertia = inertia, .allocated = allocated });
        try putSigned(host, pricing.l1, 8, adjustment.surplus, true);
        try putUnsigned(host, pricing.l1, 7, adjustment.price);
    }
    return true;
}
