// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");

pub const Error = error{ EmptyInput, TruncatedRlp, NonCanonicalRlp, RlpLengthOverflow, ExpectedRlpList, ExpectedRlpBytes, TrailingRlp, IntegerOverflow, NonCanonicalInteger };

/// A borrowed, canonically framed item. Children are validated when read;
/// callers impose their schema without a recursive, unbounded tree allocation.
pub const Item = struct {
    encoded: []const u8,
    payload: []const u8,
    is_list: bool,

    pub fn bytes(self: Item) Error![]const u8 {
        if (self.is_list) return error.ExpectedRlpBytes;
        return self.payload;
    }

    pub fn list(self: Item) Error!Cursor {
        if (!self.is_list) return error.ExpectedRlpList;
        return .{ .payload = self.payload };
    }

    pub fn integer(self: Item, comptime T: type) Error!T {
        comptime std.debug.assert(@typeInfo(T).int.signedness == .unsigned);
        const data = try self.bytes();
        if (data.len != 0 and data[0] == 0) return error.NonCanonicalInteger;
        const Work = @Int(.unsigned, @max(8, (@bitSizeOf(T) + 7) / 8 * 8));
        if (data.len > @bitSizeOf(Work) / 8) return error.IntegerOverflow;
        return std.math.cast(T, std.mem.readVarInt(Work, data, .big)) orelse error.IntegerOverflow;
    }
};

pub const Cursor = struct {
    payload: []const u8,
    offset: usize = 0,

    pub fn next(self: *Cursor) Error!?Item {
        if (self.offset == self.payload.len) return null;
        const item = try read(self.payload[self.offset..]);
        self.offset += item.encoded.len;
        return item;
    }

    pub fn end(self: Cursor) Error!void {
        if (self.offset != self.payload.len) return error.TrailingRlp;
    }
};

pub fn read(input: []const u8) Error!Item {
    if (input.len == 0) return error.EmptyInput;
    const tag = input[0];
    if (tag < 0x80) return .{ .encoded = input[0..1], .payload = input[0..1], .is_list = false };
    const is_list = tag >= 0xc0;
    const short_base: u8 = if (is_list) 0xc0 else 0x80;
    const long_base: u8 = short_base + 55;
    var header: usize = 1;
    const length: usize = if (tag <= long_base) tag - short_base else blk: {
        const count: usize = tag - long_base;
        if (count > @sizeOf(usize)) return error.RlpLengthOverflow;
        if (count > input.len - 1) return error.TruncatedRlp;
        if (input[1] == 0) return error.NonCanonicalRlp;
        header += count;
        var length: usize = 0;
        for (input[1..header]) |byte| length = (std.math.mul(usize, length, 256) catch return error.RlpLengthOverflow) | byte;
        if (length < 56) return error.NonCanonicalRlp;
        break :blk length;
    };
    if (length > input.len - header) return error.TruncatedRlp;
    if (!is_list and length == 1 and input[header] < 0x80) return error.NonCanonicalRlp;
    return .{ .encoded = input[0 .. header + length], .payload = input[header..][0..length], .is_list = is_list };
}

pub fn one(input: []const u8) Error!Item {
    const item = try read(input);
    if (item.encoded.len != input.len) return error.TrailingRlp;
    return item;
}

/// Header for a string/list payload; the single-byte string shortcut is
/// handled by writeBytes. Supported hosts have at most eight length bytes.
pub fn prefix(is_list: bool, length: usize, buffer: *[9]u8) []const u8 {
    const base: u8 = if (is_list) 0xc0 else 0x80;
    if (length < 56) {
        buffer[0] = base + @as(u8, @intCast(length));
        return buffer[0..1];
    }
    const count = (@bitSizeOf(usize) - @clz(length) + 7) / 8;
    buffer[0] = base + 55 + @as(u8, @intCast(count));
    for (0..count) |i| buffer[1 + i] = @truncate(length >> @as(std.math.Log2Int(usize), @intCast((count - i - 1) * 8)));
    return buffer[0 .. count + 1];
}

pub fn encodeInteger(value: u256, buffer: *[33]u8) []const u8 {
    if (value < 128) {
        buffer[0] = if (value == 0) 0x80 else @intCast(value);
        return buffer[0..1];
    }
    const count = (256 - @clz(value) + 7) / 8;
    var raw: [32]u8 = undefined;
    std.mem.writeInt(u256, &raw, value, .big);
    buffer[0] = 0x80 + @as(u8, @intCast(count));
    @memcpy(buffer[1..][0..count], raw[32 - count ..]);
    return buffer[0 .. 1 + count];
}

pub fn writeBytes(writer: *std.Io.Writer, bytes: []const u8) std.Io.Writer.Error!void {
    if (bytes.len == 1 and bytes[0] < 0x80) return writer.writeAll(bytes);
    var header: [9]u8 = undefined;
    try writer.writeAll(prefix(false, bytes.len, &header));
    try writer.writeAll(bytes);
}

pub fn writeList(writer: *std.Io.Writer, payload: []const u8) std.Io.Writer.Error!void {
    var header: [9]u8 = undefined;
    try writer.writeAll(prefix(true, payload.len, &header));
    try writer.writeAll(payload);
}

/// Owned encoding buffer with explicit allocator errors. Input slices must not
/// alias this buffer. Framing/integer kernels above remain allocation-free.
pub const Buffer = struct {
    allocator: std.mem.Allocator,
    data: std.ArrayList(u8) = .empty,

    pub fn init(allocator: std.mem.Allocator) Buffer {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *Buffer) void {
        self.data.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn raw(self: *Buffer, source: []const u8) std.mem.Allocator.Error!void {
        try self.data.appendSlice(self.allocator, source);
    }

    pub fn bytes(self: *Buffer, value: []const u8) std.mem.Allocator.Error!void {
        if (value.len == 1 and value[0] < 0x80) return self.raw(value);
        var header: [9]u8 = undefined;
        try self.raw(prefix(false, value.len, &header));
        try self.raw(value);
    }

    pub fn integer(self: *Buffer, value: u256) std.mem.Allocator.Error!void {
        var encoded: [33]u8 = undefined;
        try self.raw(encodeInteger(value, &encoded));
    }

    pub fn list(self: *Buffer, payload: []const u8) std.mem.Allocator.Error!void {
        var header: [9]u8 = undefined;
        try self.raw(prefix(true, payload.len, &header));
        try self.raw(payload);
    }

    pub fn owned(self: *Buffer) std.mem.Allocator.Error![]u8 {
        return self.data.toOwnedSlice(self.allocator);
    }
};

test "RLP canonical framing, bounded lengths and integer distinction" {
    try std.testing.expectEqualStrings("cat", try (try one(&.{ 0x83, 'c', 'a', 't' })).bytes());
    try std.testing.expectEqual(@as(u256, 0), try (try one(&.{0x80})).integer(u256));
    try std.testing.expectEqual(@as(u8, 255), try (try one(&.{ 0x81, 255 })).integer(u8));
    try std.testing.expectEqual(@as(u1, 1), try (try one(&.{1})).integer(u1));
    try std.testing.expectError(error.IntegerOverflow, (try one(&.{2})).integer(u1));
    try std.testing.expectError(error.NonCanonicalInteger, (try one(&.{0})).integer(u256));
    try std.testing.expectError(error.NonCanonicalRlp, one(&.{ 0x81, 1 }));
    try std.testing.expectError(error.NonCanonicalRlp, one(&.{ 0xb8, 1, 0x80 }));
    try std.testing.expectError(error.NonCanonicalRlp, one(&.{ 0xf9, 0, 56 }));
    try std.testing.expectError(error.TruncatedRlp, one(&.{0xb8}));
    try std.testing.expectError(error.TruncatedRlp, one(&.{ 0xbf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }));
    try std.testing.expectError(error.TrailingRlp, one(&.{ 0x80, 0x80 }));
    var cursor = try (try one(&.{ 0xc2, 1, 2 })).list();
    try std.testing.expectEqual(@as(u64, 1), try (try cursor.next()).?.integer(u64));
    try std.testing.expectError(error.TrailingRlp, cursor.end());
    try std.testing.expectEqual(@as(u64, 2), try (try cursor.next()).?.integer(u64));
    try cursor.end();
}

test "RLP encoders round trip boundary lengths and full-width integers" {
    var storage: [1100]u8 = undefined;
    var payload: [1024]u8 = @splat(0x42);
    for ([_]usize{ 0, 1, 55, 56, 255, 256, 1024 }) |length| {
        var writer: std.Io.Writer = .fixed(&storage);
        try writeBytes(&writer, payload[0..length]);
        try std.testing.expectEqualSlices(u8, payload[0..length], try (try one(writer.buffered())).bytes());
    }
    var encoded: [33]u8 = undefined;
    for ([_]u256{ 0, 1, 127, 128, 255, 256, std.math.maxInt(u64), std.math.maxInt(u256) }) |value| {
        try std.testing.expectEqual(value, try (try one(encodeInteger(value, &encoded))).integer(u256));
    }
}
