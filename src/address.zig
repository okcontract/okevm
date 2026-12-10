// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const keccak = @import("keccak.zig");
const word = @import("word.zig");
const Address = @import("state.zig").Address;

/// Last 20 bytes of keccak256(rlp([sender, nonce])). Both RLP strings and the
/// list use their short form; the largest encoding here is 31 bytes.
pub fn create(sender: Address, nonce: u64) Address {
    var encoded: [31]u8 = undefined;
    encoded[1] = 0x94;
    std.mem.writeInt(Address, encoded[2..22], sender, .big);
    var end: usize = 23;
    if (nonce == 0) {
        encoded[22] = 0x80;
    } else if (nonce < 0x80) {
        encoded[22] = @intCast(nonce);
    } else {
        const length: usize = (64 - @as(usize, @clz(nonce)) + 7) / 8;
        var bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &bytes, nonce, .big);
        encoded[22] = @intCast(0x80 + length);
        @memcpy(encoded[23..][0..length], bytes[8 - length ..]);
        end += length;
    }
    encoded[0] = @intCast(0xc0 + end - 1);
    var digest: [32]u8 = undefined;
    keccak.hash(encoded[0..end], &digest);
    return @truncate(word.fromBigEndian(&digest));
}

pub fn create2(sender: Address, salt: u256, init_code: []const u8) Address {
    var init_hash: [32]u8 = undefined;
    keccak.hash(init_code, &init_hash);
    return create2FromHash(sender, salt, init_hash);
}

pub fn create2FromHash(sender: Address, salt: u256, init_hash: [32]u8) Address {
    var encoded: [85]u8 = undefined;
    encoded[0] = 0xff;
    std.mem.writeInt(Address, encoded[1..21], sender, .big);
    @memcpy(encoded[21..53], &word.toBigEndian(salt));
    @memcpy(encoded[53..85], &init_hash);
    var digest: [32]u8 = undefined;
    keccak.hash(&encoded, &digest);
    return @truncate(word.fromBigEndian(&digest));
}

test "CREATE2 agrees with EIP-1014 address vectors" {
    try std.testing.expectEqual(@as(Address, 0x4d1a2e2bb4f88f0250f26ffff098b0b30b26bf38), create2(0, 0, &.{0}));
    try std.testing.expectEqual(@as(Address, 0xb928f69bb1d91cd65274e3c79d8986362984fda3), create2(0xdeadbeef00000000000000000000000000000000, 0, &.{0}));
    try std.testing.expectEqual(@as(Address, 0xd04116cdd17bebe565eb2422f2497e06cc1c9833), create2(0xdeadbeef00000000000000000000000000000000, 0xfeed000000000000000000000000000000000000, &.{0}));
    try std.testing.expectEqual(@as(Address, 0x70f2b2914a2a4b783faefb75f459a580616fcb5e), create2(0, 0, &.{ 0xde, 0xad, 0xbe, 0xef }));
}
