// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! ArbOS 61 block-time pricing. Integer kernels are independent of storage;
//! native readers and writes retain the client's order and journal ownership.
const std = @import("std");
const native = @import("arb_native.zig");
const pricing = @import("arb_gas_info.zig");
const constraints = @import("arb_pricing_config.zig");
const max_bips = std.math.maxInt(i64);

/// Arbmath's saturating, fourth-degree integer exponential, in basis points.
pub fn exp4(value: u64) u64 {
    var result = 10000 + value / 4;
    var i: u64 = 3;
    while (i != 0) : (i -= 1) result = 10000 + (result *| value) / (i * 10000);
    return @min(result, max_bips);
}

pub fn fee(minimum: u256, exponent: u64) !u256 {
    return std.math.cast(u256, @as(u512, minimum) * exp4(exponent) / 10000) orelse error.ArbitrumFeeOverflow;
}

fn indexed(space: native.Namespace, index: u64) native.Namespace {
    var bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &bytes, index, .big);
    return space.child(&bytes);
}

fn divide(dividend: u64, divisor: u64) !u64 {
    if (divisor == 0) return error.InvalidArbitrumPricingDivisor;
    return @min(dividend, max_bips) / @min(divisor, max_bips);
}

pub fn update(host: *native.Host, elapsed: u64) !void {
    const multi_count = try host.get64(pricing.multi_constraints, 0);
    const single_count = if (multi_count == 0) try host.get64(pricing.single_constraints, 0) else 0;
    if (multi_count != 0) {
        for (0..multi_count) |index| {
            const entry = indexed(pricing.multi_constraints, index);
            const target = try host.get64(entry, 0);
            const backlog = try host.get64(entry, 2);
            try host.put(entry, 2, backlog -| (elapsed *| target));
        }
        var exponents: [9]u64 = @splat(0);
        calculate: for (0..multi_count) |index| {
            const entry = indexed(pricing.multi_constraints, index);
            const target = try host.get64(entry, 0);
            const backlog = try host.get64(entry, 2);
            if (backlog == 0) continue;
            const window = std.math.cast(u32, try host.get(entry, 1)) orelse return error.InvalidArbitrumStorageUint32;
            const maximum = try host.get64(entry, 3);
            var weights: [9]u64 = undefined;
            for (&weights, 0..) |*weight, kind| weight.* = try host.get64(entry, kind + 4);
            // ResourceWeight(Unknown) returns a normal error. The block updater
            // ignores it and receives the all-zero exponent vector, including
            // any exponents accumulated for preceding constraints.
            if (weights[0] != 0) {
                exponents = @splat(0);
                break :calculate;
            }
            for (weights, 0..) |weight, kind| {
                if (kind == 6 or weight == 0) continue;
                _ = try divide(0, @as(u64, window) *| (target *| maximum));
                exponents[kind] = @min(exponents[kind] +| constraints.exponent(target, window, backlog, maximum, try host.get64(entry, kind + 4)), max_bips);
            }
        }
        var maximum = try host.get(pricing.l2, 3);
        for (exponents, 0..) |value, kind| {
            const next = try fee(try host.get(pricing.l2, 3), value);
            if (next > std.math.maxInt(i256)) return error.ArbitrumSignedStorageOverflow;
            try host.put(pricing.multi_fees, kind, next);
            maximum = @max(maximum, next);
        }
        try host.put(pricing.l2, 2, maximum);
    } else if (single_count != 0) {
        var exponent: u64 = 0;
        for (0..single_count) |index| {
            const entry = indexed(pricing.single_constraints, index);
            const target = try host.get64(entry, 0);
            const backlog = (try host.get64(entry, 2)) -| (elapsed *| target);
            try host.put(entry, 2, backlog);
            if (backlog != 0) {
                const window = try host.get64(entry, 1);
                const part = try divide(@min(backlog, max_bips) *| 10000, window *| target);
                exponent = @min(exponent +| part, max_bips);
            }
        }
        try host.put(pricing.l2, 2, try fee(try host.get(pricing.l2, 3), exponent));
    } else {
        const speed = try host.get64(pricing.l2, 0);
        try host.put(pricing.l2, 4, (try host.get64(pricing.l2, 4)) -| (elapsed *| speed));
        const inertia = try host.get64(pricing.l2, 5);
        const tolerance = try host.get64(pricing.l2, 6);
        const backlog = try host.get64(pricing.l2, 4);
        const minimum = try host.get(pricing.l2, 3);
        const threshold = tolerance *% speed;
        const exponent = if (backlog > threshold) try divide(@min(backlog - threshold, max_bips) *| 10000, inertia *| speed) else 0;
        try host.put(pricing.l2, 2, try fee(minimum, exponent));
    }
}
