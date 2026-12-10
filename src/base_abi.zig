// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Borrowed ABI decoding and caller-owned encoding for Base native contracts.
const std = @import("std");

pub fn word(data: []const u8, index: usize) ?u256 {
    if (index >= data.len / 32) return null;
    return std.mem.readInt(u256, data[index * 32 ..][0..32], .big);
}

pub fn tail(data: []const u8, index: usize) ?[]const u8 {
    const offset = word(data, index) orelse return null;
    if (offset > data.len) return null;
    return data[@intCast(offset)..];
}

pub fn bytes(data: []const u8, index: usize) ?[]const u8 {
    const value = tail(data, index) orelse return null;
    const length = word(value, 0) orelse return null;
    if (length > value.len - 32) return null;
    // The client accepts missing/nonzero ABI byte padding and unaligned tails.
    return value[32..][0..@intCast(length)];
}

pub const Words = struct {
    bytes: []const u8,

    pub fn len(self: Words) usize {
        return self.bytes.len / 32;
    }

    pub fn get(self: Words, index: usize) u256 {
        return word(self.bytes, index).?;
    }
};

pub fn words(data: []const u8, index: usize) ?Words {
    const value = tail(data, index) orelse return null;
    const length = word(value, 0) orelse return null;
    if (length > (value.len - 32) / 32) return null;
    return .{ .bytes = value[32..][0 .. @as(usize, @intCast(length)) * 32] };
}

pub const ByteArrays = struct {
    heads: []const u8,
    count: usize,

    pub fn get(self: ByteArrays, index: usize) []const u8 {
        return bytes(self.heads, index).?;
    }
};

pub fn byteArrays(data: []const u8, index: usize) ?ByteArrays {
    const value = tail(data, index) orelse return null;
    const count = word(value, 0) orelse return null;
    if (count > (value.len - 32) / 32) return null;
    const result: ByteArrays = .{ .heads = value[32..], .count = @intCast(count) };
    for (0..result.count) |i| _ = bytes(result.heads, i) orelse return null;
    return result;
}

pub fn appendWord(allocator: std.mem.Allocator, output: *std.ArrayList(u8), value: u256) !void {
    var encoded: [32]u8 = undefined;
    std.mem.writeInt(u256, &encoded, value, .big);
    try output.appendSlice(allocator, &encoded);
}

/// Offsets are relative to this tuple's start, including when preceded by an
/// error selector or an outer tuple. The buffer uses the supplied allocator.
pub const Encoder = struct {
    allocator: std.mem.Allocator,
    output: *std.ArrayList(u8),
    start: usize,

    pub fn init(allocator: std.mem.Allocator, output: *std.ArrayList(u8), head_words: usize) !Encoder {
        const start = output.items.len;
        const head_size = try std.math.mul(usize, head_words, 32);
        try output.resize(allocator, try std.math.add(usize, start, head_size));
        @memset(output.items[start..], 0);
        return .{ .allocator = allocator, .output = output, .start = start };
    }

    pub fn set(self: Encoder, index: usize, value: u256) void {
        std.mem.writeInt(u256, self.output.items[self.start + index * 32 ..][0..32], value, .big);
    }

    pub fn dynamicBytes(self: Encoder, index: usize, value: []const u8) !void {
        self.set(index, self.output.items.len - self.start);
        try appendWord(self.allocator, self.output, value.len);
        const start = self.output.items.len;
        const padded = (try std.math.add(usize, value.len, 31)) / 32 * 32;
        try self.output.resize(self.allocator, try std.math.add(usize, start, padded));
        @memset(self.output.items[start..], 0);
        @memcpy(self.output.items[start..][0..value.len], value);
    }

    pub fn dynamicWords(self: Encoder, index: usize, values: []const u256) !void {
        self.set(index, self.output.items.len - self.start);
        try appendWord(self.allocator, self.output, values.len);
        for (values) |value| try appendWord(self.allocator, self.output, value);
    }

    pub fn dynamicByteArrays(self: Encoder, index: usize, values: []const []const u8) !void {
        self.set(index, self.output.items.len - self.start);
        try appendWord(self.allocator, self.output, values.len);
        const items = try Encoder.init(self.allocator, self.output, values.len);
        for (values, 0..) |value, i| try items.dynamicBytes(i, value);
    }
};
