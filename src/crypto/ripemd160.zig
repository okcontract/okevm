// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! RIPEMD-160's word schedule and round parameters from the authors' specification.
const std = @import("std");
const left_words = [80]u4{
    0, 1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15,
    7, 4,  13, 1,  10, 6,  15, 3,  12, 0, 9,  5,  2,  14, 11, 8,
    3, 10, 14, 4,  9,  15, 8,  1,  2,  7, 0,  6,  13, 11, 5,  12,
    1, 9,  11, 10, 0,  8,  12, 4,  13, 3, 7,  15, 14, 5,  6,  2,
    4, 0,  5,  9,  7,  12, 2,  10, 14, 1, 3,  8,  11, 6,  15, 13,
};
const right_words = [80]u4{
    5,  14, 7,  0, 9, 2,  11, 4,  13, 6,  15, 8,  1,  10, 3,  12,
    6,  11, 3,  7, 0, 13, 5,  10, 14, 15, 8,  12, 4,  9,  1,  2,
    15, 5,  1,  3, 7, 14, 6,  9,  11, 8,  12, 2,  10, 0,  4,  13,
    8,  6,  4,  1, 3, 11, 15, 0,  5,  12, 2,  13, 9,  7,  10, 14,
    12, 15, 10, 4, 1, 5,  8,  7,  6,  2,  13, 14, 0,  3,  9,  11,
};
const left_rotations = [80]u5{
    11, 14, 15, 12, 5,  8,  7,  9,  11, 13, 14, 15, 6,  7,  9,  8,
    7,  6,  8,  13, 11, 9,  7,  15, 7,  12, 15, 9,  11, 7,  13, 12,
    11, 13, 6,  7,  14, 9,  13, 15, 14, 8,  13, 6,  5,  12, 7,  5,
    11, 12, 14, 15, 14, 15, 9,  8,  9,  14, 5,  6,  8,  6,  5,  12,
    9,  15, 5,  11, 6,  8,  13, 12, 5,  12, 13, 14, 11, 8,  5,  6,
};
const right_rotations = [80]u5{
    8,  9,  9,  11, 13, 15, 15, 5,  7,  7,  8,  11, 14, 14, 12, 6,
    9,  13, 15, 7,  12, 8,  9,  11, 7,  7,  12, 7,  6,  15, 13, 11,
    9,  7,  15, 11, 8,  6,  6,  14, 12, 13, 5,  14, 13, 13, 7,  5,
    15, 5,  8,  11, 14, 14, 6,  14, 6,  9,  12, 9,  12, 5,  15, 8,
    8,  5,  12, 9,  12, 5,  14, 6,  8,  13, 6,  5,  15, 13, 11, 11,
};
const left_constants = [5]u32{ 0, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xa953fd4e };
const right_constants = [5]u32{ 0x50a28be6, 0x5c4dd124, 0x6d703ef3, 0x7a6d76e9, 0 };

fn nonlinear(comptime round: usize, x: u32, y: u32, z: u32) u32 {
    return switch (round) {
        0 => x ^ y ^ z,
        1 => (x & y) | (~x & z),
        2 => (x | ~y) ^ z,
        3 => (x & z) | (y & ~z),
        4 => x ^ (y | ~z),
        else => unreachable,
    };
}

pub fn compress(state: *[5]u32, block: *const [64]u8) void {
    var words: [16]u32 = undefined;
    for (&words, 0..) |*value, i| value.* = std.mem.readInt(u32, block[i * 4 ..][0..4], .little);
    var left = state.*;
    var right = state.*;
    inline for (0..5) |round| {
        for (round * 16..(round + 1) * 16) |i| {
            const a = std.math.rotl(u32, left[0] +% nonlinear(round, left[1], left[2], left[3]) +% words[left_words[i]] +% left_constants[round], left_rotations[i]) +% left[4];
            const b = std.math.rotl(u32, right[0] +% nonlinear(4 - round, right[1], right[2], right[3]) +% words[right_words[i]] +% right_constants[round], right_rotations[i]) +% right[4];
            left[0] = left[4];
            left[4] = left[3];
            left[3] = std.math.rotl(u32, left[2], 10);
            left[2] = left[1];
            left[1] = a;
            right[0] = right[4];
            right[4] = right[3];
            right[3] = std.math.rotl(u32, right[2], 10);
            right[2] = right[1];
            right[1] = b;
        }
    }
    const first = state[1] +% left[2] +% right[3];
    state[1] = state[2] +% left[3] +% right[4];
    state[2] = state[3] +% left[4] +% right[0];
    state[3] = state[4] +% left[0] +% right[1];
    state[4] = state[0] +% left[1] +% right[2];
    state[0] = first;
}

pub fn hash(input: []const u8) [20]u8 {
    var state = [5]u32{ 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
    var cursor: usize = 0;
    while (input.len - cursor >= 64) : (cursor += 64) compress(&state, input[cursor..][0..64]);
    const tail = input[cursor..];
    var padded: [128]u8 = @splat(0);
    @memcpy(padded[0..tail.len], tail);
    padded[tail.len] = 0x80;
    const length: usize = if (tail.len < 56) 64 else 128;
    std.mem.writeInt(u64, padded[length - 8 ..][0..8], @as(u64, @intCast(input.len)) *% 8, .little);
    compress(&state, padded[0..64]);
    if (length == 128) compress(&state, padded[64..128]);
    var digest: [20]u8 = undefined;
    for (state, 0..) |value, i| std.mem.writeInt(u32, digest[i * 4 ..][0..4], value, .little);
    return digest;
}
