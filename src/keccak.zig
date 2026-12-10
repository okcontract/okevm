//! One-shot Ethereum Keccak-256 (136-byte rate, suffix 0x01, 24 rounds).
//! The AVX-512 path keeps 25 state lanes in XMM registers and schedules
//! each five-lane Chi step together to limit register pressure. It is
//! selected at compile time with LLVM and the AVX512F and AVX512VL features.
//! AArch64 targets with LLVM and FEAT_SHA3 use dedicated Keccak instructions.
//! Other targets use Zig's standard Keccak256 implementation.
const std = @import("std");
const builtin = @import("builtin");
const word = @import("word.zig");

comptime {
    if (builtin.zig_backend == .stage2_aarch64)
        @compileError("AArch64 Keccak requires -fllvm on Zig 0.17.1 because self-hosted code generation can produce incorrect digests");
}

const Vec = @Vector(2, u64);
pub const has_avx512 = builtin.zig_backend == .stage2_llvm and
    builtin.target.cpu.arch == .x86_64 and
    std.Target.x86.featureSetHas(builtin.target.cpu.features, .avx512f) and
    std.Target.x86.featureSetHas(builtin.target.cpu.features, .avx512vl);
const has_arm_sha3 = builtin.zig_backend == .stage2_llvm and
    builtin.target.cpu.arch.isAARCH64() and
    std.Target.aarch64.featureSetHas(builtin.target.cpu.features, .sha3);
pub const implementation = if (has_avx512) "avx512vl-lanes" else if (has_arm_sha3) "arm-sha3" else "std-keccak256";
const rate = 136;
const round_constants = [_]u64{
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
};
const rotation = [_]u6{
    0,  1,  62, 28, 27,
    36, 44, 6,  55, 20,
    3,  10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2,  61, 56, 14,
};

inline fn lane(comptime T: type, value: u64) T {
    if (T == u64) return value;
    return .{ value, 0 };
}

inline fn xor3(comptime T: type, a: T, b: T, c: T) T {
    if (T == Vec and has_arm_sha3) return asm ("eor3 %[out].16b, %[a].16b, %[b].16b, %[c].16b"
        : [out] "=w" (-> Vec),
        : [a] "w" (a),
          [b] "w" (b),
          [c] "w" (c),
    );
    return a ^ b ^ c;
}

inline fn chi(comptime T: type, a: T, b: T, c: T) T {
    if (T == Vec and has_arm_sha3) return asm ("bcax %[out].16b, %[a].16b, %[c].16b, %[b].16b"
        : [out] "=w" (-> Vec),
        : [a] "w" (a),
          [b] "w" (b),
          [c] "w" (c),
    );
    return a ^ (~b & c);
}

inline fn rot(comptime T: type, a: T, comptime amount: u6) T {
    if (amount == 0) return a;
    if (T == u64) return std.math.rotl(u64, a, amount);
    return (a << @as(@Vector(2, u6), @splat(amount))) |
        (a >> @as(@Vector(2, u6), @splat(64 - @as(u7, amount))));
}

inline fn thetaDelta(left: Vec, right: Vec) Vec {
    return asm ("rax1 %[out].2d, %[left].2d, %[right].2d"
        : [out] "=w" (-> Vec),
        : [left] "w" (left),
          [right] "w" (right),
    );
}

inline fn rho(a: Vec, delta: Vec, comptime amount: u6) Vec {
    return asm ("xar %[out].2d, %[a].2d, %[delta].2d, #%[shift]"
        : [out] "=w" (-> Vec),
        : [a] "w" (a),
          [delta] "w" (delta),
          [shift] "i" (@as(u32, 0 -% amount)),
    );
}

// Each output reuses its input register. Every output is early-clobber because
// the block writes outputs before consuming all inputs, including equal ones.
// The two temporaries preserve the first two lanes for the final Chi outputs.
inline fn chiRow(b: [5]Vec) [5]Vec {
    var r0: Vec = undefined;
    var r1: Vec = undefined;
    var r2: Vec = undefined;
    var r3: Vec = undefined;
    var r4: Vec = undefined;
    var t0: Vec = undefined;
    var t1: Vec = undefined;
    asm (
        \\vmovdqa64 %[r0], %[t0]
        \\vmovdqa64 %[r1], %[t1]
        \\vpternlogq $0xd2, %[r2], %[r1], %[r0]
        \\vpternlogq $0xd2, %[r3], %[r2], %[r1]
        \\vpternlogq $0xd2, %[r4], %[r3], %[r2]
        \\vpternlogq $0xd2, %[t0], %[r4], %[r3]
        \\vpternlogq $0xd2, %[t1], %[t0], %[r4]
        : [r0] "=&v" (r0),
          [r1] "=&v" (r1),
          [r2] "=&v" (r2),
          [r3] "=&v" (r3),
          [r4] "=&v" (r4),
          [t0] "=&v" (t0),
          [t1] "=&v" (t1),
        : [_0] "0" (b[0]),
          [_1] "1" (b[1]),
          [_2] "2" (b[2]),
          [_3] "3" (b[3]),
          [_4] "4" (b[4]),
    );
    return .{ r0, r1, r2, r3, r4 };
}

inline fn round(comptime T: type, a: *[25]T, constant: u64, comptime paired: bool) void {
    var columns: [5]T = undefined;
    inline for (0..5) |x| {
        columns[x] = xor3(T, xor3(T, a[x], a[x + 5], a[x + 10]), a[x + 15], a[x + 20]);
    }
    var b: [25]T = undefined;
    if (T == Vec and has_arm_sha3) {
        // RAX1 computes theta's column delta. XAR combines the per-lane
        // theta update with rho's rotation before the pi permutation.
        inline for (0..5) |x| {
            const delta = thetaDelta(columns[(x + 4) % 5], columns[(x + 1) % 5]);
            inline for (0..5) |y| b[y + 5 * ((2 * x + 3 * y) % 5)] = rho(a[x + 5 * y], delta, rotation[x + 5 * y]);
        }
    } else {
        inline for (0..5) |x| {
            const previous = columns[(x + 4) % 5];
            const next = rot(T, columns[(x + 1) % 5], 1);
            inline for (0..5) |y| a[x + 5 * y] = xor3(T, a[x + 5 * y], previous, next);
        }
        inline for (0..5) |y| {
            inline for (0..5) |x| b[y + 5 * ((2 * x + 3 * y) % 5)] = rot(T, a[x + 5 * y], rotation[x + 5 * y]);
        }
    }
    inline for (0..5) |y| {
        if (T == Vec and has_avx512) {
            const c = chiRow(b[5 * y ..][0..5].*);
            inline for (0..5) |x| a[x + 5 * y] = c[x];
        } else {
            inline for (0..5) |x| a[x + 5 * y] = chi(T, b[x + 5 * y], b[(x + 1) % 5 + 5 * y], b[(x + 2) % 5 + 5 * y]);
        }
    }
    a[0] ^= if (paired) @as(T, @splat(constant)) else lane(T, constant);
}

inline fn permute(comptime T: type, a: *[25]T, comptime paired: bool) void {
    for (round_constants) |constant| round(T, a, constant, paired);
}

fn hashLanes(comptime T: type, bytes: []const u8, out: *[32]u8) void {
    const remaining = bytes.len % rate;
    var tail: [rate]u8 = @splat(0);
    @memcpy(tail[0..remaining], bytes[bytes.len - remaining ..]);
    tail[remaining] = 0x01;
    tail[rate - 1] |= 0x80;
    var state: [25]T = @splat(lane(T, 0));
    var offset: usize = 0;
    while (bytes.len - offset >= rate) : (offset += rate) {
        inline for (0..17) |i| state[i] ^= lane(T, std.mem.readInt(u64, bytes[offset + 8 * i ..][0..8], .little));
        permute(T, &state, false);
    }
    inline for (0..17) |i| state[i] ^= lane(T, std.mem.readInt(u64, tail[i * 8 ..][0..8], .little));
    permute(T, &state, false);
    inline for (0..4) |i| std.mem.writeInt(u64, out[i * 8 ..][0..8], if (T == u64) state[i] else state[i][0], .little);
}

pub fn hash(bytes: []const u8, out: *[32]u8) void {
    if (bytes.len == 0) {
        std.mem.writeInt(u256, out, 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470, .big);
        return;
    }
    if (!@inComptime() and (has_avx512 or has_arm_sha3)) return hashLanes(Vec, bytes, out);
    std.crypto.hash.sha3.Keccak256.hash(bytes, out, .{});
}

/// Hash two independent 32-byte keys with one permutation across SIMD lanes.
/// A pair may be hashed in place.
pub fn hashPair32(keys: *const [2][32]u8, out: *[2][32]u8) void {
    if (@inComptime() or !(has_avx512 or has_arm_sha3)) {
        var digests: [2][32]u8 = undefined;
        hash(&keys[0], &digests[0]);
        hash(&keys[1], &digests[1]);
        out.* = digests;
        return;
    }
    var state: [25]Vec = @splat(@splat(0));
    inline for (0..4) |index| {
        state[index] = .{
            std.mem.readInt(u64, keys[0][8 * index ..][0..8], .little),
            std.mem.readInt(u64, keys[1][8 * index ..][0..8], .little),
        };
    }
    // Both keys fit one rate block. Apply Ethereum's suffix and final bit.
    state[4] = @splat(0x01);
    state[rate / 8 - 1] = @splat(0x8000000000000000);
    permute(Vec, &state, true);
    inline for (0..4) |index| {
        std.mem.writeInt(u64, out[0][8 * index ..][0..8], state[index][0], .little);
        std.mem.writeInt(u64, out[1][8 * index ..][0..8], state[index][1], .little);
    }
}

/// The opcode commonly hashes one or two stack words. Entries own their input
/// bytes and can be retained when the VM reuses a frame.
pub const ShortHashCache = struct {
    const Entry = struct {
        key: [64]u8 = undefined,
        digest: u256 = undefined,
        length: u8 = 0,
    };

    entries: [32]Entry = @splat(.{}),

    pub noinline fn hashWord(self: *ShortHashCache, bytes: []const u8) u256 {
        return switch (bytes.len) {
            32 => self.hashFixed(32, bytes[0..32]),
            64 => self.hashFixed(64, bytes[0..64]),
            else => computeWord(bytes),
        };
    }

    inline fn hashFixed(self: *ShortHashCache, comptime length: usize, bytes: *const [length]u8) u256 {
        const index = std.hash.Wyhash.hash(0, bytes) & (self.entries.len - 1);
        const entry = &self.entries[index];
        if (entry.length == length and std.mem.eql(u8, entry.key[0..length], bytes))
            return entry.digest;
        const digest = computeWord(bytes);
        @memcpy(entry.key[0..length], bytes);
        entry.digest = digest;
        entry.length = length;
        return digest;
    }

    noinline fn computeWord(bytes: []const u8) u256 {
        var digest: [32]u8 = undefined;
        hash(bytes, &digest);
        return word.fromBigEndian(&digest);
    }
};

fn hashScalar(bytes: []const u8, out: *[32]u8) void {
    hashLanes(u64, bytes, out);
}

test "Keccak Chi supports equal input operands and partially used outputs" {
    if (!has_avx512) return error.SkipZigTest;
    const patterns = [_]Vec{
        .{ 0, 0 },
        .{ std.math.maxInt(u64), std.math.maxInt(u64) },
        .{ 0x0123456789abcdef, 0xfedcba9876543210 },
    };
    inline for (patterns) |value| {
        const all = chiRow(.{ value, value, value, value, value });
        inline for (0..5) |i| try std.testing.expectEqual(value, all[i]);
        try std.testing.expectEqual(value, chiRow(.{ value, value, value, value, value })[0]);
        try std.testing.expectEqual(value, chiRow(.{ value, value, value, value, value })[4]);
    }
    const x = patterns[2];
    const y = patterns[1];
    const mixed = chiRow(.{ x, x, y, x, y });
    try std.testing.expectEqual(x ^ (~x & y), mixed[0]);
    try std.testing.expectEqual(x ^ (~y & x), mixed[1]);
    try std.testing.expectEqual(y ^ (~x & y), mixed[2]);
    try std.testing.expectEqual(x ^ (~y & x), mixed[3]);
    try std.testing.expectEqual(y ^ (~x & x), mixed[4]);
}

test "Ethereum Keccak empty digest" {
    var digest: [32]u8 = undefined;
    hash(&.{}, &digest);
    try std.testing.expectEqual(@as(u256, 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470), std.mem.readInt(u256, &digest, .big));
}

test "short Keccak cache verifies length and input bytes across slot collisions" {
    var cache: ShortHashCache = .{};
    var data: [65]u8 = @splat(0);
    for (0..cache.entries.len * 2) |value| {
        data[32] = @intCast(value);
        data[64] = @intCast(value + 1);
        for ([_]usize{ 32, 64, 17 }) |length| {
            const input = data[1..][0..length];
            var expected: [32]u8 = undefined;
            std.crypto.hash.sha3.Keccak256.hash(input, &expected, .{});
            const digest = std.mem.readInt(u256, &expected, .big);
            try std.testing.expectEqual(digest, cache.hashWord(input));
            try std.testing.expectEqual(digest, cache.hashWord(input));
        }
    }
}

test "paired Keccak matches independent digests for unaligned in-place keys" {
    var random = std.Random.DefaultPrng.init(0x8443627);
    var data: [65]u8 = undefined;
    const keys: *[2][32]u8 = @ptrCast(data[1..]);
    for (0..256) |_| {
        random.random().bytes(&data);
        var expected: [2][32]u8 = undefined;
        for (keys, &expected) |input, *digest|
            std.crypto.hash.sha3.Keccak256.hash(&input, digest, .{});
        hashPair32(keys, keys);
        try std.testing.expectEqual(expected, keys.*);
    }
}

test "Keccak specialized backends agree with std at every short length" {
    var data: [1024]u8 = undefined;
    for (&data, 0..) |*byte, i| byte.* = @truncate(i *% 197 +% (i >> 2));
    for (0..data.len + 1) |size| {
        var expected: [32]u8 = undefined;
        var actual: [32]u8 = undefined;
        var scalar: [32]u8 = undefined;
        std.crypto.hash.sha3.Keccak256.hash(data[0..size], &expected, .{});
        hash(data[0..size], &actual);
        hashScalar(data[0..size], &scalar);
        try std.testing.expectEqualSlices(u8, &expected, &actual);
        try std.testing.expectEqualSlices(u8, &expected, &scalar);
    }
}

test "Keccak randomized contents lengths and unaligned input" {
    var random = std.Random.DefaultPrng.init(0xc0feec0de);
    var data: [8193]u8 = undefined;
    for (0..300) |_| {
        random.random().bytes(&data);
        const size = random.random().uintLessThan(usize, data.len);
        var expected: [32]u8 = undefined;
        var actual: [32]u8 = undefined;
        std.crypto.hash.sha3.Keccak256.hash(data[1..][0..size], &expected, .{});
        hash(data[1..][0..size], &actual);
        try std.testing.expectEqualSlices(u8, &expected, &actual);
    }
}

test "Keccak long message and overlapping unaligned output" {
    var data: [65_537]u8 = undefined;
    for (&data, 0..) |*byte, i| byte.* = @truncate(i *% 131 +% (i >> 5));
    var expected: [32]u8 = undefined;
    std.crypto.hash.sha3.Keccak256.hash(data[1..], &expected, .{});
    const output = data[3..35];
    hash(data[1..], output);
    try std.testing.expectEqualSlices(u8, &expected, output);
}
