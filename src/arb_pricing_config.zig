// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Borrowed, checked constraint ABI and journaled native vector replacement.
const std = @import("std");
const abi = @import("arb_abi.zig");
const native = @import("arb_native.zig");
const gas = @import("arb_gas_info.zig");

fn at(data: []const u8, offset: usize, minimum: usize) ![]const u8 {
    if (offset > data.len or minimum > data.len - offset) return error.InvalidArbitrumAbi;
    return data[offset..];
}
fn word(data: []const u8, index: usize) !u256 {
    if (data.len < 32 or index >= data.len / 32) return error.InvalidArbitrumAbi;
    return std.mem.readInt(u256, data[index * 32 ..][0..32], .big);
}
fn integer(comptime T: type, data: []const u8, index: usize) !T {
    return std.math.cast(T, try word(data, index)) orelse error.InvalidArbitrumAbi;
}
fn tail(data: []const u8) ![]const u8 {
    const offset = std.math.cast(usize, try abi.argument(data, 0)) orelse return error.InvalidArbitrumAbi;
    return at(data[4..], offset, 32);
}
fn child(space: native.Namespace, index: u64) native.Namespace {
    var key: [8]u8 = undefined;
    std.mem.writeInt(u64, &key, index, .big);
    return space.child(&key);
}
fn clear(host: *native.Host, space: native.Namespace, fields: u64) !void {
    const length = try host.get64(space, 0);
    for (0..length) |_| {
        const next = (try host.get64(space, 0)) - 1;
        try host.put(space, 0, next);
        const entry = child(space, next);
        for (0..fields) |field| try host.put(entry, field, 0);
    }
}
fn push(host: *native.Host, space: native.Namespace) !native.Namespace {
    const length = try host.get64(space, 0);
    try host.put(space, 0, length +% 1);
    return child(space, length);
}

pub fn single(host: *native.Host, data: []const u8) !void {
    const array = try tail(data);
    const count = try integer(usize, array, 0);
    const entries = array[32..];
    if (count > entries.len / 96) return error.InvalidArbitrumAbi;
    for (0..count * 3) |index| _ = try integer(u64, entries, index);
    try clear(host, gas.single_constraints, 3);
    for (0..count) |index| {
        const target = try integer(u64, entries, index * 3);
        const window = try integer(u64, entries, index * 3 + 1);
        const backlog = try integer(u64, entries, index * 3 + 2);
        if (target == 0 or window == 0) return error.ArbitrumNativeRevert;
        const entry = try push(host, gas.single_constraints);
        try host.put(entry, 0, target);
        try host.put(entry, 1, window);
        try host.put(entry, 2, backlog);
    }
}

const Constraint = struct { resources: []const u8, count: usize, target: u64, window: u32, backlog: u64 };
fn constraint(entries: []const u8, index: usize) !Constraint {
    const offset = try integer(usize, entries, index);
    const tuple = try at(entries, offset, 128);
    const resources = try at(tuple, try integer(usize, tuple, 0), 32);
    const count = try integer(usize, resources, 0);
    if (count > (resources.len - 32) / 64) return error.InvalidArbitrumAbi;
    for (0..count) |i| {
        _ = try integer(u8, resources[32..], i * 2);
        _ = try integer(u64, resources[32..], i * 2 + 1);
    }
    return .{ .resources = resources[32..], .count = count, .window = try integer(u32, tuple, 1), .target = try integer(u64, tuple, 2), .backlog = try integer(u64, tuple, 3) };
}

/// Nonnegative fixed-point quotient with the client's saturation order.
pub fn exponent(target: u64, window: u32, backlog: u64, max_weight: u64, weight: u64) u64 {
    const bound = std.math.maxInt(i64);
    const divisor = @min(@as(u64, window) *| (target *| max_weight), bound);
    const dividend = @min(@as(u128, @min(backlog *| weight, bound)) * 10000, bound);
    return @intCast(dividend / divisor);
}

pub fn multi(host: *native.Host, data: []const u8) !void {
    const array = try tail(data);
    const count = try integer(usize, array, 0);
    const entries = array[32..];
    if (count > entries.len / 32) return error.InvalidArbitrumAbi;
    for (0..count) |i| _ = try constraint(entries, i);
    try clear(host, gas.multi_constraints, 13);
    for (0..count) |index| {
        const value = try constraint(entries, index);
        if (value.target == 0 or value.window == 0) return error.ArbitrumNativeRevert;
        const entry = try push(host, gas.multi_constraints);
        try host.put(entry, 0, value.target);
        try host.put(entry, 1, value.window);
        try host.put(entry, 2, value.backlog);
        var weights: [9]u64 = @splat(0);
        for (0..value.count) |i| {
            const kind = try integer(u8, value.resources, i * 2);
            if (kind == 0 or kind >= 9) return error.ArbitrumNativeRevert;
            weights[kind] = try integer(u64, value.resources, i * 2 + 1);
        }
        var max_weight: u64 = 0;
        for (weights, 0..) |weight, kind| {
            try host.put(entry, kind + 4, weight);
            max_weight = @max(max_weight, weight);
        }
        try host.put(entry, 3, max_weight);
    }
    // Calculate every exponent before checking the cap, retaining native reads
    // even when an earlier constraint already makes the configuration invalid.
    const length = try host.get64(gas.multi_constraints, 0);
    var exponents: [9]u64 = @splat(0);
    for (0..length) |index| {
        const entry = child(gas.multi_constraints, index);
        const target = try host.get64(entry, 0);
        const backlog = try host.get64(entry, 2);
        if (backlog == 0) continue;
        const window = std.math.cast(u32, try host.get(entry, 1)) orelse return error.InvalidArbitrumStorageUint32;
        const maximum = try host.get64(entry, 3);
        var weights: [9]u64 = undefined;
        for (&weights, 0..) |*weight, kind| weight.* = try host.get64(entry, kind + 4);
        for (weights, 0..) |weight, kind| {
            if (weight == 0 or kind == 6) continue;
            const current = try host.get64(entry, kind + 4);
            exponents[kind] = @min(exponents[kind] +| exponent(target, window, backlog, maximum, current), std.math.maxInt(i64));
        }
    }
    for (exponents) |value| if (value > 85000) return error.ArbitrumNativeRevert;
}
