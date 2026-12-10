// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const word = @import("../word.zig");
const big = std.math.big.int;
const Integer = big.Managed;
const mont = @import("montgomery.zig");
pub const Rules = enum { berlin, osaka };

/// An exact EIP-2565 charge, bounded before narrowing or multiplying. The +2
/// retains the last two numerator values that floor to the available gas.
pub fn gasCost(base_length: u256, exponent_length: u256, modulus_length: u256, exponent_head: u256, available: u64) error{OutOfGas}!u64 {
    if (available < 200) return error.OutOfGas;
    const words = (@as(u257, @max(base_length, modulus_length)) + 7) / 8;
    if (words == 0) return 200;
    const numerator_limit = @as(u128, available) * 3 + 2;
    if (words > numerator_limit) return error.OutOfGas;
    const limbs: u128 = @intCast(words);
    if (limbs > numerator_limit / limbs) return error.OutOfGas;
    const complexity = limbs * limbs;
    const head_bits: u260 = if (exponent_head == 0) 0 else 255 - @as(u260, @clz(exponent_head));
    const tail_bits: u260 = if (exponent_length > 32) (@as(u260, exponent_length) - 32) * 8 else 0;
    const iterations = @max(1, tail_bits + head_bits);
    if (iterations > numerator_limit / complexity) return error.OutOfGas;
    return @max(200, @as(u64, @intCast(complexity * @as(u128, @intCast(iterations)) / 3)));
}

/// EIP-7823 bounds every declared length before narrowing. Under that bound,
/// EIP-7883's complexity and iteration product fits in u64 (below 2^30).
pub fn gasCostOsaka(base_length: u256, exponent_length: u256, modulus_length: u256, exponent_head: u256, available: u64) error{OutOfGas}!u64 {
    if (base_length > 1024 or exponent_length > 1024 or modulus_length > 1024) return error.OutOfGas;
    const maximum: u64 = @intCast(@max(base_length, modulus_length));
    const words = (maximum + 7) / 8;
    const complexity: u64 = if (maximum <= 32) 16 else 2 * words * words;
    const head: u64 = if (exponent_head == 0) 0 else 255 - @as(u64, @clz(exponent_head));
    const tail: u64 = if (exponent_length > 32) @as(u64, @intCast(exponent_length - 32)) * 16 else 0;
    const gas = @max(500, complexity * @max(1, tail + head));
    if (gas > available) return error.OutOfGas;
    return gas;
}

fn readWord(input: []const u8, offset: u512, length: usize) u256 {
    std.debug.assert(length <= 32);
    var value: u256 = 0;
    for (0..length) |i| {
        const index = offset + i;
        value = (value << 8) | if (index < input.len) @as(u256, input[@intCast(index)]) else 0;
    }
    return value;
}

const Padded = struct {
    bytes: []const u8,
    length: usize,

    fn init(input: []const u8, offset: u512, length: usize) Padded {
        if (offset >= input.len) return .{ .bytes = &.{}, .length = length };
        const start: usize = @intCast(offset);
        return .{ .bytes = input[start..][0..@min(length, input.len - start)], .length = length };
    }

    fn isZero(self: Padded) bool {
        for (self.bytes) |byte| if (byte != 0) return false;
        return true;
    }

    fn isOne(self: Padded) bool {
        return self.length != 0 and self.bytes.len == self.length and self.bytes[self.length - 1] == 1 and std.mem.allEqual(u8, self.bytes[0 .. self.length - 1], 0);
    }

    fn copy(self: Padded, output: []u8) void {
        std.debug.assert(output.len == self.length);
        @memcpy(output[0..self.bytes.len], self.bytes);
        @memset(output[self.bytes.len..], 0);
    }

    fn toInteger(self: Padded, allocator: std.mem.Allocator) !Integer {
        var result = try Integer.initCapacity(allocator, @max(1, (self.length + 7) / 8));
        errdefer result.deinit();
        if (self.bytes.len == 0) return result;
        var mutable = result.toMutable();
        mutable.readTwosComplement(self.bytes, self.bytes.len * 8, .big, .unsigned);
        result.setMetadata(mutable.positive, mutable.len);
        try result.shiftLeft(&result, (self.length - self.bytes.len) * 8);
        return result;
    }
};

fn useWindow(exponent: []const u8) bool {
    var set_bits: usize = 0;
    var nonzero_nibbles: usize = 0;
    for (exponent) |byte| {
        set_bits += @popCount(byte);
        nonzero_nibbles += @intFromBool(byte & 15 != 0);
        nonzero_nibbles += @intFromBool(byte >> 4 != 0);
    }
    return set_bits > nonzero_nibbles + 14;
}

fn power(out: []u64, base: []const u64, exponent: []const u8, modulus: []const u64, inverse: u64, scratch: []u64, table: ?[]u64) void {
    if (table) |powers| {
        const n = modulus.len;
        @memcpy(powers[n..][0..n], base);
        for (2..16) |i| mont.multiply(powers[i * n ..][0..n], powers[(i - 1) * n ..][0..n], base, modulus, inverse, scratch);
        var started = false;
        for (exponent) |byte| {
            inline for (.{ 4, 0 }) |shift| {
                const digit: usize = (byte >> shift) & 15;
                if (!started) {
                    if (digit != 0) {
                        @memcpy(out, powers[digit * n ..][0..n]);
                        started = true;
                    }
                } else {
                    for (0..4) |_| mont.multiply(out, out, out, modulus, inverse, scratch);
                    if (digit != 0) mont.multiply(out, out, powers[digit * n ..][0..n], modulus, inverse, scratch);
                }
            }
        }
        std.debug.assert(started);
        return;
    }
    var started = false;
    for (exponent) |byte| {
        var bit: u4 = 8;
        while (bit != 0) {
            bit -= 1;
            const set = (byte >> @as(u3, @intCast(bit))) & 1 != 0;
            if (!started) {
                if (set) {
                    @memcpy(out, base);
                    started = true;
                }
                continue;
            }
            mont.multiply(out, out, out, modulus, inverse, scratch);
            if (set) mont.multiply(out, out, base, modulus, inverse, scratch);
        }
    }
    std.debug.assert(started);
}

fn smallOdd(comptime n: usize, base: u256, exponent: []const u8, modulus: u256) u256 {
    const r = if (n == 4) word.addmod(word.mod(std.math.maxInt(u256), modulus), 1, modulus) else word.mod(@as(u256, 1) << (64 * n), modulus);
    const rr = word.mulmod(r, r, modulus);
    const reduced = word.mod(base, modulus);
    var m: [n]u64 = undefined;
    var b: [n]u64 = undefined;
    var r_squared: [n]u64 = undefined;
    var scratch: [2 * n + 2]u64 = undefined;
    inline for (0..n) |i| {
        m[i] = @truncate(modulus >> (64 * i));
        b[i] = @truncate(reduced >> (64 * i));
        r_squared[i] = @truncate(rr >> (64 * i));
    }
    const inverse = mont.negativeInverse(m[0]);
    mont.multiply(&b, &b, &r_squared, &m, inverse, &scratch);
    var result: [n]u64 = undefined;
    var table: [16 * n]u64 = undefined;
    power(&result, &b, exponent, &m, inverse, &scratch, if (useWindow(exponent)) &table else null);
    @memset(&r_squared, 0);
    r_squared[0] = 1;
    mont.multiply(&result, &result, &r_squared, &m, inverse, &scratch);
    var value: u256 = 0;
    inline for (0..n) |i| value |= @as(u256, result[i]) << (64 * i);
    return value;
}

fn montgomery(allocator: std.mem.Allocator, base: Padded, exponent: Padded, modulus: Padded, output: []u8) !void {
    comptime std.debug.assert(@bitSizeOf(std.math.big.Limb) == 64);
    var m = try modulus.toInteger(allocator);
    defer m.deinit();
    var b = try base.toInteger(allocator);
    defer b.deinit();
    var reducer = try Reducer.init(allocator);
    defer reducer.deinit();
    try reducer.reduce(&b, &b, &m);
    if (b.eqlZero()) return;
    const n = m.len();
    var rr = try Integer.initSet(allocator, 1);
    defer rr.deinit();
    try rr.shiftLeft(&rr, 128 * n);
    try reducer.reduce(&rr, &rr, &m);
    const base_limbs = try allocator.alloc(u64, n);
    defer allocator.free(base_limbs);
    const rr_limbs = try allocator.alloc(u64, n);
    defer allocator.free(rr_limbs);
    const result = try allocator.alloc(u64, n);
    defer allocator.free(result);
    const scratch = try allocator.alloc(u64, 2 * n + 2);
    defer allocator.free(scratch);
    @memset(base_limbs, 0);
    @memset(rr_limbs, 0);
    for (b.toConst().limbs, 0..) |value, i| base_limbs[i] = value;
    for (rr.toConst().limbs, 0..) |value, i| rr_limbs[i] = value;
    const m_limbs: []const u64 = @ptrCast(m.toConst().limbs);
    const inverse = mont.negativeInverse(m_limbs[0]);
    mont.multiply(base_limbs, base_limbs, rr_limbs, m_limbs, inverse, scratch);
    const table = if (useWindow(exponent.bytes)) try allocator.alloc(u64, 16 * n) else null;
    defer if (table) |powers| allocator.free(powers);
    power(result, base_limbs, exponent.bytes, m_limbs, inverse, scratch, table);
    @memset(rr_limbs, 0);
    rr_limbs[0] = 1;
    mont.multiply(result, result, rr_limbs, m_limbs, inverse, scratch);
    for (0..@min(output.len, n * 8)) |i| output[output.len - i - 1] = @truncate(result[i / 8] >> @as(u6, @intCast((i % 8) * 8)));
}

fn smallEven(base: u256, exponent: Padded, modulus: u256) u256 {
    var result: u256 = 1;
    const reduced = word.mod(base, modulus);
    for (exponent.bytes) |byte| {
        var bit: u4 = 8;
        while (bit != 0) {
            bit -= 1;
            result = word.mulmod(result, result, modulus);
            if ((byte >> @as(u3, @intCast(bit))) & 1 != 0) result = word.mulmod(result, reduced, modulus);
        }
    }
    return result;
}

const Reducer = struct {
    allocator: std.mem.Allocator,
    product: Integer,
    quotient: Integer,
    scratch: std.ArrayList(std.math.big.Limb) = .empty,

    fn init(allocator: std.mem.Allocator) !Reducer {
        var product = try Integer.init(allocator);
        errdefer product.deinit();
        return .{ .allocator = allocator, .product = product, .quotient = try Integer.init(allocator) };
    }
    fn deinit(self: *Reducer) void {
        self.product.deinit();
        self.quotient.deinit();
        self.scratch.deinit(self.allocator);
    }
    fn reduce(self: *Reducer, result: *Integer, value: *const Integer, modulus: *const Integer) !void {
        if (value.order(modulus.*) == .lt) return result.copy(value.toConst());
        try result.ensureCapacity(modulus.len() + 1);
        try self.quotient.ensureCapacity(value.len() + 2);
        try self.scratch.resize(self.allocator, big.calcDivLimbsBufferLen(value.len(), modulus.len()));
        var quotient = self.quotient.toMutable();
        var remainder = result.toMutable();
        quotient.divFloor(&remainder, value.toConst(), modulus.toConst(), self.scratch.items);
        self.quotient.setMetadata(quotient.positive, quotient.len);
        result.setMetadata(remainder.positive, remainder.len);
    }
    fn multiply(self: *Reducer, result: *Integer, a: *const Integer, b: *const Integer, modulus: *const Integer) !void {
        try self.product.ensureMulCapacity(a, b);
        var product = self.product.toMutable();
        product.mulNoAlias(a.toConst(), b.toConst(), null);
        self.product.setMetadata(product.positive, product.len);
        try self.reduce(result, &self.product, modulus);
    }
};

fn arbitrary(allocator: std.mem.Allocator, base: Padded, exponent: Padded, modulus: Padded, output: []u8) !void {
    var m = try modulus.toInteger(allocator);
    defer m.deinit();
    var b = try base.toInteger(allocator);
    defer b.deinit();
    var reducer = try Reducer.init(allocator);
    defer reducer.deinit();
    try reducer.reduce(&b, &b, &m);
    if (b.eqlZero()) return;
    var result = try Integer.initSet(allocator, 1);
    defer result.deinit();
    var started = false;
    for (exponent.bytes) |byte| {
        var bit: u4 = 8;
        while (bit != 0) {
            bit -= 1;
            const set = (byte >> @as(u3, @intCast(bit))) & 1 != 0;
            if (!started) {
                if (set) {
                    try result.copy(b.toConst());
                    started = true;
                }
                continue;
            }
            try reducer.multiply(&result, &result, &result, &m);
            if (set) try reducer.multiply(&result, &result, &b, &m);
        }
    }
    result.toConst().writeTwosComplement(output, .big);
}

pub fn execute(allocator: std.mem.Allocator, input: []const u8, gas: *u64, output: *std.ArrayList(u8)) !void {
    return executeWithRules(.berlin, allocator, input, gas, output);
}

pub fn executeWithRules(rules: Rules, allocator: std.mem.Allocator, input: []const u8, gas: *u64, output: *std.ArrayList(u8)) !void {
    const base_length = readWord(input, 0, 32);
    const exponent_length = readWord(input, 32, 32);
    const modulus_length = readWord(input, 64, 32);
    const exponent_offset = @as(u512, 96) + base_length;
    const exponent_head = readWord(input, exponent_offset, @intCast(@min(exponent_length, 32)));
    gas.* -= try if (rules == .osaka) gasCostOsaka(base_length, exponent_length, modulus_length, exponent_head, gas.*) else gasCost(base_length, exponent_length, modulus_length, exponent_head, gas.*);
    if (modulus_length == 0) return;
    const length = std.math.cast(usize, modulus_length) orelse return error.OutOfMemory;
    const modulus = Padded.init(input, exponent_offset + exponent_length, length);
    try output.resize(allocator, length);
    @memset(output.items, 0);
    if (modulus.isZero() or modulus.isOne()) return;
    const exponent = Padded.init(input, exponent_offset, std.math.cast(usize, exponent_length) orelse return error.OutOfMemory);
    if (exponent.isZero()) {
        output.items[length - 1] = 1;
        return;
    }
    const base = Padded.init(input, 96, std.math.cast(usize, base_length) orelse return error.OutOfMemory);
    // Nonzero modulus bytes occur after the complete base and exponent. Only
    // the modulus can have missing trailing bytes on a nonzero-modulus path.
    std.debug.assert(base.bytes.len == base.length and exponent.bytes.len == exponent.length);
    if (base.isZero()) return;
    const max_length = @max(base.length, modulus.length);
    const odd = modulus.bytes.len == modulus.length and modulus.bytes[length - 1] & 1 != 0;
    if (max_length <= 32) {
        const base_word = readWord(input, 96, base.length);
        const modulus_word = readWord(input, exponent_offset + exponent_length, modulus.length);
        const result = if (!odd) smallEven(base_word, exponent, modulus_word) else switch ((256 - @as(usize, @clz(modulus_word)) + 63) / 64) {
            1 => smallOdd(1, base_word, exponent.bytes, modulus_word),
            2 => smallOdd(2, base_word, exponent.bytes, modulus_word),
            3 => smallOdd(3, base_word, exponent.bytes, modulus_word),
            4 => smallOdd(4, base_word, exponent.bytes, modulus_word),
            else => unreachable,
        };
        var encoded: [32]u8 = undefined;
        std.mem.writeInt(u256, &encoded, result, .big);
        @memcpy(output.items, encoded[32 - length ..]);
    } else if (odd) try montgomery(allocator, base, exponent, modulus, output.items) else try arbitrary(allocator, base, exponent, modulus, output.items);
}
