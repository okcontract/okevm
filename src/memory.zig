//! Portable byte movement with snapshot semantics for arbitrary overlap.
//! Uses bounded unaligned value loads/stores; no libc or architecture-specific
//! instructions are required. All source bytes for a chunk are loaded before
//! that chunk is stored, including when overlap is smaller than the chunk.
const std = @import("std");

const Chunk = @Vector(64, u8);

inline fn load(comptime T: type, ptr: [*]const u8) T {
    return @as(*align(1) const T, @ptrCast(ptr)).*;
}

inline fn store(comptime T: type, ptr: [*]u8, value: T) void {
    @as(*align(1) T, @ptrCast(ptr)).* = value;
}

inline fn pair(comptime T: type, dest: [*]u8, source: [*]const u8, length: usize) void {
    const front = load(T, source);
    const back = load(T, source + length - @sizeOf(T));
    // Both loads precede either store, so the two fragments may overlap in
    // source, destination, or between source and destination.
    store(T, dest, front);
    store(T, dest + length - @sizeOf(T), back);
}

inline fn small(dest: [*]u8, source: [*]const u8, length: usize) void {
    if (length >= 32) {
        pair(@Vector(32, u8), dest, source, length);
    } else if (length >= 16) {
        pair(@Vector(16, u8), dest, source, length);
    } else if (length >= 8) {
        pair(u64, dest, source, length);
    } else if (length >= 4) {
        pair(u32, dest, source, length);
    } else if (length >= 2) {
        pair(u16, dest, source, length);
    } else if (length == 1) {
        dest[0] = source[0];
    }
}

/// Copies source.len bytes. Destination must have at least that many bytes.
/// The result is as if the entire source were read into a separate buffer first.
pub fn move(dest: []u8, source: []const u8) void {
    std.debug.assert(dest.len >= source.len);
    const length = source.len;
    const d = @intFromPtr(dest.ptr);
    const s = @intFromPtr(source.ptr);
    if (length == 0 or d == s) return;
    if (length <= 64) return small(dest.ptr, source.ptr, length);
    // Keep large disjoint copies on the same vectorized path. The generic
    // compiler-rt memcpy selected by Zig 0.17 can be slower for these ranges.
    if (d < s) {
        var index: usize = 0;
        while (length - index >= 256) : (index += 256) {
            var values: [4]Chunk = undefined;
            inline for (0..4) |part| {
                values[part] = load(Chunk, source.ptr + index + part * 64);
            }
            inline for (0..4) |part| {
                store(Chunk, dest.ptr + index + part * 64, values[part]);
            }
        }
        while (length - index >= 64) : (index += 64) {
            const value = load(Chunk, source.ptr + index);
            store(Chunk, dest.ptr + index, value);
        }
        small(dest.ptr + index, source.ptr + index, length - index);
    } else {
        var end = length;
        while (end >= 256) {
            end -= 256;
            var values: [4]Chunk = undefined;
            inline for (0..4) |part| {
                values[part] = load(Chunk, source.ptr + end + part * 64);
            }
            inline for (0..4) |part| {
                store(Chunk, dest.ptr + end + part * 64, values[part]);
            }
        }
        while (end >= 64) {
            end -= 64;
            const value = load(Chunk, source.ptr + end);
            store(Chunk, dest.ptr + end, value);
        }
        small(dest.ptr, source.ptr, end);
    }
}

test "move exhausts small lengths, alignments and overlap distances" {
    var actual: [160]u8 = undefined;
    var expected: [160]u8 = undefined;
    var snapshot: [96]u8 = undefined;
    for (0..97) |length| {
        for (0..32) |source| {
            for (0..32) |dest| {
                for (&actual, 0..) |*byte, index| byte.* = @truncate(index * 131 + length * 7);
                expected = actual;
                @memcpy(snapshot[0..length], expected[source..][0..length]);
                @memcpy(expected[dest..][0..length], snapshot[0..length]);
                move(actual[dest..][0..length], actual[source..][0..length]);
                try std.testing.expectEqualSlices(u8, &expected, &actual);
            }
        }
    }
}

test "move covers large boundaries and both directions against snapshot copies" {
    const capacity = 40 * 1024;
    var actual = try std.testing.allocator.alloc(u8, capacity);
    defer std.testing.allocator.free(actual);
    var expected = try std.testing.allocator.alloc(u8, capacity);
    defer std.testing.allocator.free(expected);
    var snapshot = try std.testing.allocator.alloc(u8, capacity);
    defer std.testing.allocator.free(snapshot);
    const lengths = [_]usize{ 31, 32, 33, 63, 64, 65, 95, 96, 97, 127, 128, 129, 255, 256, 257, 511, 512, 513, 1023, 1024, 1025, 4095, 4096, 4097, 16384 };
    const distances = [_]usize{ 1, 2, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 511, 1024, 16384, 16385 };
    for (lengths) |length| {
        for (distances) |distance| {
            for (0..2) |direction| {
                const source = 3 + if (direction == 0) distance else 0;
                const dest = 3 + if (direction == 0) @as(usize, 0) else distance;
                for (actual, 0..) |*byte, index| byte.* = @truncate(index * 131 + distance * 7);
                @memcpy(expected, actual);
                @memcpy(snapshot[0..length], expected[source..][0..length]);
                @memcpy(expected[dest..][0..length], snapshot[0..length]);
                move(actual[dest..][0..length], actual[source..][0..length]);
                try std.testing.expectEqualSlices(u8, expected, actual);
            }
        }
    }
}
