// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! One's canonical 16-field header and value-only metadata rules. Ethereum fork
//! extensions and London base-fee derivation do not apply to this schema.
const std = @import("std");
const rlp = @import("rlp.zig");
pub const Hash = [32]u8;
pub const gas_limit: u64 = @as(u64, 1) << 50;
pub const empty_ommers = @import("header.zig").empty_ommers;
pub const Info = struct { send_root: Hash = @splat(0), send_count: u64 = 0, l1_block_number: u64, version: u64 = 61, collect_tips: bool = false };
pub const Header = struct {
    parent_hash: Hash,
    ommers_hash: Hash = empty_ommers,
    coinbase: u160 = 0,
    state_root: Hash,
    transactions_root: Hash,
    receipts_root: Hash,
    bloom: [256]u8 = @splat(0),
    difficulty: u256 = 1,
    number: u64,
    gas_limit: u64 = gas_limit,
    gas_used: u64 = 0,
    timestamp: u64,
    extra_data: Hash = @splat(0),
    mix_digest: Hash,
    delayed_messages_read: u64 = 0,
    base_fee: u256,

    pub fn info(self: Header) ?Info {
        if (self.mix_digest[24] != 0 or self.mix_digest[25] > 1 or !std.mem.allEqual(u8, self.mix_digest[26..], 0)) return null;
        return .{ .send_root = self.extra_data, .send_count = std.mem.readInt(u64, self.mix_digest[0..8], .big), .l1_block_number = std.mem.readInt(u64, self.mix_digest[8..16], .big), .version = std.mem.readInt(u64, self.mix_digest[16..24], .big), .collect_tips = self.mix_digest[25] == 1 };
    }
};

pub const DecodeError = rlp.Error || error{ MissingHeaderField, HeaderFieldLength };
fn field(cursor: *rlp.Cursor) DecodeError!rlp.Item {
    return try cursor.next() orelse error.MissingHeaderField;
}
fn fixed(cursor: *rlp.Cursor, comptime size: usize) DecodeError![size]u8 {
    const bytes = try (try field(cursor)).bytes();
    if (bytes.len != size) return error.HeaderFieldLength;
    return bytes[0..size].*;
}
pub fn decode(raw: []const u8) DecodeError!Header {
    var cursor = try (try rlp.one(raw)).list();
    const result: Header = .{ .parent_hash = try fixed(&cursor, 32), .ommers_hash = try fixed(&cursor, 32), .coinbase = std.mem.readInt(u160, &(try fixed(&cursor, 20)), .big), .state_root = try fixed(&cursor, 32), .transactions_root = try fixed(&cursor, 32), .receipts_root = try fixed(&cursor, 32), .bloom = try fixed(&cursor, 256), .difficulty = try (try field(&cursor)).integer(u256), .number = try (try field(&cursor)).integer(u64), .gas_limit = try (try field(&cursor)).integer(u64), .gas_used = try (try field(&cursor)).integer(u64), .timestamp = try (try field(&cursor)).integer(u64), .extra_data = try fixed(&cursor, 32), .mix_digest = try fixed(&cursor, 32), .delayed_messages_read = std.mem.readInt(u64, &(try fixed(&cursor, 8)), .big), .base_fee = try (try field(&cursor)).integer(u256) };
    try cursor.end();
    return result;
}
