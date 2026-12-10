// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const keccak = @import("../keccak.zig");
const Curve = std.crypto.ecc.Secp256k1;

var selftest_done: std.atomic.Value(bool) = .init(false);
extern fn secp256k1_selftest() void;
extern fn okevm_secp_recover(hash: *const [32]u8, signature: *const [64]u8, parity: c_int, output: *[64]u8) c_int;

pub const order: u256 = Curve.scalar.field_order;

/// Recover from public ECDSA parameters. Ethereum's precompile accepts high s;
/// transaction signature canonicality is a separate validation rule.
pub fn recover(hash: [32]u8, parity: u1, r: u256, s: u256) ?u160 {
    if (r == 0 or r >= order or s == 0 or s >= order) return null;
    if (!selftest_done.load(.acquire)) {
        // Independent concurrent first calls may repeat this read-only selftest.
        secp256k1_selftest();
        selftest_done.store(true, .release);
    }
    var signature: [64]u8 = undefined;
    std.mem.writeInt(u256, signature[0..32], r, .big);
    std.mem.writeInt(u256, signature[32..64], s, .big);
    var public_key: [64]u8 = undefined;
    if (okevm_secp_recover(&hash, &signature, parity, &public_key) != 1) return null;
    var digest: [32]u8 = undefined;
    keccak.hash(&public_key, &digest);
    return std.mem.readInt(u160, digest[12..32], .big);
}
