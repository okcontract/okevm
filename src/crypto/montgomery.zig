// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Allocation-free Montgomery reduction on public 64-bit limbs.
const std = @import("std");
pub const Limb = u64;

pub fn negativeInverse(odd: Limb) Limb {
    std.debug.assert(odd & 1 == 1);
    var inverse: Limb = 1;
    for (0..6) |_| inverse *%= 2 -% odd *% inverse;
    return 0 -% inverse;
}

fn atLeast(a: []const Limb, b: []const Limb) bool {
    var i = a.len;
    while (i != 0) {
        i -= 1;
        if (a[i] != b[i]) return a[i] > b[i];
    }
    return true;
}

/// out = a*b/R (mod modulus), R=2^(64*n). Inputs are reduced, modulus is odd,
/// inverse*modulus[0] = -1 mod 2^64, and all vectors have n>0 limbs. Scratch
/// has at least 2*n+2 limbs and is disjoint from every input/output. Output may
/// alias a/b; it must not alias modulus. No input is overwritten before REDC.
pub inline fn multiply(out: []Limb, a: []const Limb, b: []const Limb, modulus: []const Limb, inverse: Limb, scratch: []Limb) void {
    const n = modulus.len;
    std.debug.assert(n != 0 and a.len == n and b.len == n and out.len == n and scratch.len >= 2 * n + 2);
    std.debug.assert(modulus[0] *% inverse == std.math.maxInt(Limb));
    @memset(scratch[0 .. 2 * n + 2], 0);
    for (a, 0..) |x, i| {
        var carry: Limb = 0;
        for (b, 0..) |y, j| {
            const wide = @as(u128, x) * y + scratch[i + j] + carry;
            scratch[i + j] = @truncate(wide);
            carry = @intCast(wide >> 64);
        }
        scratch[i + n] = carry;
    }
    for (0..n) |i| {
        const factor = scratch[i] *% inverse;
        var carry: Limb = 0;
        for (modulus, 0..) |m, j| {
            const wide = @as(u128, factor) * m + scratch[i + j] + carry;
            scratch[i + j] = @truncate(wide);
            carry = @intCast(wide >> 64);
        }
        var cursor = i + n;
        while (carry != 0) : (cursor += 1) {
            const wide = @as(u128, scratch[cursor]) + carry;
            scratch[cursor] = @truncate(wide);
            carry = @intCast(wide >> 64);
        }
        std.debug.assert(scratch[i] == 0);
    }
    @memcpy(out, scratch[n..][0..n]);
    // Reduced inputs imply REDC(a*b) < 2*modulus, including its carry limb.
    if (scratch[2 * n] != 0 or atLeast(out, modulus)) {
        var borrow: u1 = 0;
        for (out, modulus) |*value, m| {
            const subtrahend = @as(u128, m) + borrow;
            const previous = value.*;
            value.* = @truncate(@as(u128, previous) + (@as(u128, 1) << 64) - subtrahend);
            borrow = @intFromBool(previous < subtrahend);
        }
        std.debug.assert(scratch[2 * n] == borrow);
    }
}
