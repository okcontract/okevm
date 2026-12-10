// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Current Base native dynamic bytes/string layout and metering. No separate
//! storage backend: every read/write passes through the shared journal host.
const std = @import("std");
const native = @import("base_native.zig");
const keccak = @import("keccak.zig");

pub fn dataSlot(slot: u256) u256 {
    var input: [32]u8 = undefined;
    var digest: [32]u8 = undefined;
    std.mem.writeInt(u256, &input, slot, .big);
    keccak.hash(&input, &digest);
    return std.mem.readInt(u256, &digest, .big);
}

/// String mapping keys use the raw UTF-8 bytes followed by the parent slot,
/// with no Solidity ABI offset/length/padding. Mapping hashes are unmetered.
pub fn stringSlot(key: []const u8, parent: u256) u256 {
    var hash = std.crypto.hash.sha3.Keccak256.init(.{});
    hash.update(key);
    var encoded: [32]u8 = undefined;
    std.mem.writeInt(u256, &encoded, parent, .big);
    hash.update(&encoded);
    var digest: [32]u8 = undefined;
    hash.final(&digest);
    return std.mem.readInt(u256, &digest, .big);
}

fn longLength(value: u256) !u32 {
    const length = (value - 1) >> 1;
    if (length > std.math.maxInt(u32)) return error.NativeIntegerOverflow;
    return @intCast(length);
}

pub fn readBytes(host: *native.Host, owner: u160, slot: u256) !std.ArrayList(u8) {
    const value = try host.sload(owner, slot);
    var result: std.ArrayList(u8) = .empty;
    errdefer result.deinit(host.tx.allocator);
    if (value & 1 == 0) {
        const length = @as(u8, @truncate(value)) / 2;
        if (length > 31) return error.InvalidNativeStringEncoding;
        var bytes: [32]u8 = undefined;
        std.mem.writeInt(u256, &bytes, value, .big);
        try result.appendSlice(host.tx.allocator, bytes[0..length]);
    } else {
        const length = try longLength(value);
        const start = dataSlot(slot);
        var offset: u64 = 0;
        while (result.items.len < length) : (offset += 1) {
            const key = std.math.add(u256, start, offset) catch return error.StorageSlotOverflow;
            var bytes: [32]u8 = undefined;
            std.mem.writeInt(u256, &bytes, try host.sload(owner, key), .big);
            try result.appendSlice(host.tx.allocator, bytes[0..@min(32, length - result.items.len)]);
        }
    }
    return result;
}

pub fn readString(host: *native.Host, owner: u160, slot: u256) !std.ArrayList(u8) {
    var result = try readBytes(host, owner, slot);
    errdefer result.deinit(host.tx.allocator);
    if (!std.unicode.utf8ValidateSlice(result.items)) return error.InvalidNativeStringEncoding;
    return result;
}

pub fn writeBytes(host: *native.Host, owner: u160, slot: u256, bytes: []const u8) !void {
    if (host.is_static) return error.NativeStaticViolation;
    const new_chunks = if (bytes.len <= 31) 0 else (bytes.len + 31) / 32;
    const previous = try host.sload(owner, slot);
    // Cobalt/Denim always reads the old word, and clears every retired long
    // chunk before publishing the new length/data. Retained chunks are rebuilt.
    if (previous & 1 != 0) {
        const old_chunks = (@as(u64, try longLength(previous)) + 31) / 32;
        const start = dataSlot(slot);
        var index: u64 = new_chunks;
        while (index < old_chunks) : (index += 1) {
            try host.sstore(owner, std.math.add(u256, start, index) catch return error.StorageSlotOverflow, 0);
        }
    }
    if (bytes.len <= 31) {
        var value: [32]u8 = @splat(0);
        @memcpy(value[0..bytes.len], bytes);
        value[31] = @intCast(bytes.len * 2);
        try host.sstore(owner, slot, std.mem.readInt(u256, &value, .big));
    } else {
        try host.sstore(owner, slot, @as(u256, bytes.len) * 2 + 1);
        const start = dataSlot(slot);
        for (0..new_chunks) |index| {
            var value: [32]u8 = @splat(0);
            const begin = index * 32;
            const chunk = bytes[begin..@min(bytes.len, begin + 32)];
            @memcpy(value[0..chunk.len], chunk);
            try host.sstore(owner, std.math.add(u256, start, index) catch return error.StorageSlotOverflow, std.mem.readInt(u256, &value, .big));
        }
    }
}
