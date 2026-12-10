// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Arbitrum One's native address registry and canonical RLP compression.
const std = @import("std");
const abi = @import("arb_abi.zig");
const native = @import("arb_native.zig");
const rlp = @import("rlp.zig");
const Transaction = @import("transaction.zig").Transaction;
pub const address: u160 = 0x66;
pub const table = native.root.child(&.{3});
pub const reverse = table.child(&.{});

pub const Method = enum(u32) {
    register = 0x4420e486,
    lookup = 0xd4b6b5da,
    address_exists = 0xa5025222,
    size = 0x949d225d,
    lookup_index = 0x8a186788,
    compress = 0xf6a455a2,
    decompress = 0x31862ada,
};

pub fn writes(method: Method) bool {
    // The current ABI declares compress nonpayable, although its handler reads.
    return method == .register or method == .compress;
}

fn lookup(host: *native.Host, account: u160) !?u64 {
    // This client's GetUint64 truncates a raw reverse entry; the table's size
    // uses StorageBackedUint64 and instead rejects an invalid wide value.
    const value: u64 = @truncate(try host.get(reverse, account));
    return if (value == 0) null else value - 1;
}

fn byIndex(host: *native.Host, index: u256) !u160 {
    const key = std.math.cast(u64, index) orelse return error.ArbitrumNativeRevert;
    if (key >= try host.get64(table, 0)) return error.ArbitrumNativeRevert;
    return @truncate(try host.get(table, key + 1));
}

pub fn apply(host: *native.Host, method: Method, _: abi.Call, _: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !void {
    switch (method) {
        .size => try abi.word(allocator, output, try host.get64(table, 0)),
        .register => {
            const account: u160 = @truncate(try abi.argument(data, 0));
            const existing = try host.get(reverse, account);
            if (existing != 0) return abi.word(allocator, output, @as(u64, @truncate(existing)) -% 1);
            const next = std.math.add(u64, try host.get64(table, 0), 1) catch return error.ArbitrumAddressTableOverflow;
            try host.put(table, 0, next);
            try host.put(table, next, account);
            try host.put(reverse, account, next);
            try abi.word(allocator, output, next - 1);
        },
        .lookup, .address_exists, .compress => {
            const account: u160 = @truncate(try abi.argument(data, 0));
            const index = try lookup(host, account);
            switch (method) {
                .lookup => try abi.word(allocator, output, index orelse return error.ArbitrumNativeRevert),
                .address_exists => try abi.word(allocator, output, @intFromBool(index != null)),
                .compress => {
                    var encoded: [33]u8 = undefined;
                    const value = if (index) |key| rlp.encodeInteger(key, &encoded) else blk: {
                        encoded[0] = 0x94;
                        std.mem.writeInt(u160, encoded[1..21], account, .big);
                        break :blk encoded[0..21];
                    };
                    try abi.byteString(allocator, output, value);
                },
                else => unreachable,
            }
        },
        .lookup_index => try abi.word(allocator, output, try byIndex(host, try abi.argument(data, 0))),
        .decompress => {
            const buffer = try abi.dynamic(data, 0);
            const offset = try abi.argument(data, 1);
            if (offset > std.math.maxInt(i64) or offset > buffer.len) return error.ArbitrumNativeRevert;
            const encoded = rlp.read(buffer[@intCast(offset)..]) catch return error.ArbitrumNativeRevert;
            if (encoded.is_list or encoded.encoded.len > 21) return error.ArbitrumNativeRevert;
            const account: u160 = if (encoded.payload.len == 20) std.mem.readInt(u160, encoded.payload[0..20], .big) else blk: {
                if (encoded.encoded.len > 9) return error.ArbitrumNativeRevert;
                const index = encoded.integer(u64) catch return error.ArbitrumNativeRevert;
                break :blk try byIndex(host, index);
            };
            try abi.word(allocator, output, account);
            try abi.word(allocator, output, encoded.encoded.len);
        },
    }
}

pub fn run(tx: *Transaction, call: abi.Call, environment: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !abi.Result {
    return abi.run(@This(), tx, call, environment, data, allocator, output);
}
