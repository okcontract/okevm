// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
// FastLZ size estimator derived from OP-Reth's op-revm (MIT OR Apache-2.0),
// revision e16bffa18420c86dbab693097bc33117f74a5f7d, src/fast_lz.rs.
const std = @import("std");

fn sequence(input: []const u8, index: usize) u32 {
    return std.mem.readInt(u24, input[index..][0..3], .little);
}

fn hash(value: u32) usize {
    return @intCast((@as(u64, value) * 2654435769 >> 19) & 0x1fff);
}

fn literals(length: usize) u64 {
    return @as(u64, @intCast(length / 32)) * 33 + if (length % 32 == 0) @as(u64, 0) else @as(u64, @intCast(length % 32)) + 1;
}

/// Exact compressed byte count used by OP's Fjord/Jovian fee schedule. No
/// compressed output or allocator is needed. Indices are widened on the host;
/// reject outside the reference estimator's u32 wire-length domain explicitly.
pub fn compressedLength(input: []const u8) error{TransactionTooLarge}!u64 {
    if (input.len > std.math.maxInt(u32)) return error.TransactionTooLarge;
    var table: [8192]u32 = @splat(0);
    const limit = input.len -| 13;
    var index: usize = 2;
    var anchor: usize = 0;
    var size: u64 = 0;
    while (index < limit) {
        var reference: usize = undefined;
        while (true) {
            const value = sequence(input, index);
            const bucket = hash(value);
            reference = table[bucket];
            table[bucket] = @intCast(index);
            const distance = index - reference;
            if (index >= limit) break;
            index += 1;
            if (distance < 8192 and value == sequence(input, reference)) break;
        }
        if (index >= limit) break;
        index -= 1;
        size += literals(index - anchor);
        var length: usize = 0;
        const remaining = limit + 9 - (index + 3);
        while (length < remaining) {
            const same = input[reference + 3 + length] == input[index + 3 + length];
            length += 1;
            if (!same) break;
        }
        const encoded = length - 1;
        size += @as(u64, @intCast(encoded / 262)) * 3 + if (encoded % 262 >= 6) @as(u64, 3) else 2;
        index += length;
        for (0..2) |_| {
            table[hash(sequence(input, index))] = @intCast(index);
            index += 1;
        }
        anchor = index;
    }
    return size + literals(input.len - anchor);
}

pub fn estimatedSizeScaled(input: []const u8) error{TransactionTooLarge}!u64 {
    return @max(100_000_000, (try compressedLength(input)) * 836_500 -| 42_585_600);
}
