// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const recovery = @import("recovery.zig");

const Context = opaque {};
extern fn okevm_test_secp_size() usize;
extern fn okevm_test_secp_init(storage: *anyopaque) ?*Context;
extern fn secp256k1_context_preallocated_destroy(context: *Context) void;
extern fn okevm_test_secp_public(context: *const Context, key: *const [32]u8, output: *[65]u8) c_int;
extern fn okevm_test_secp_sign(context: *const Context, key: *const [32]u8, hash: *const [32]u8, output: *[64]u8, recovery_id: *c_int) c_int;

/// Deterministic fixture signing for an individual test worker. This is
/// separate from the EVM's public ecrecover precompile and transaction state.
pub const TestSigner = struct {
    handle: ?*Context = null,
    storage: []align(16) u8 = &.{},

    pub const Signature = struct { parity: u1, r: u256, s: u256 };

    pub fn deinit(self: *TestSigner, allocator: std.mem.Allocator) void {
        if (self.handle) |ctx| {
            secp256k1_context_preallocated_destroy(ctx);
            allocator.free(self.storage);
        }
        self.* = undefined;
    }

    fn context(self: *TestSigner, allocator: std.mem.Allocator) !*Context {
        if (self.handle) |ctx| return ctx;
        const storage = try allocator.alignedAlloc(u8, .@"16", okevm_test_secp_size());
        errdefer allocator.free(storage);
        const ctx = okevm_test_secp_init(storage.ptr) orelse return error.CryptoBackendFailure;
        self.storage = storage;
        self.handle = ctx;
        return ctx;
    }

    /// Uncompressed SEC1 encoding, including its 0x04 prefix.
    pub fn publicKey(self: *TestSigner, allocator: std.mem.Allocator, key: [32]u8) ![65]u8 {
        var public: [65]u8 = undefined;
        if (okevm_test_secp_public(try self.context(allocator), &key, &public) != 1)
            return error.InvalidTestPrivateKey;
        return public;
    }

    /// Sign a prehashed message with libsecp256k1's standard RFC 6979 nonce.
    pub fn sign(self: *TestSigner, allocator: std.mem.Allocator, key: [32]u8, hash: [32]u8) !Signature {
        var compact: [64]u8 = undefined;
        var id: c_int = undefined;
        if (okevm_test_secp_sign(try self.context(allocator), &key, &hash, &compact, &id) != 1)
            return error.InvalidTestPrivateKey;
        return .{
            .parity = std.math.cast(u1, id) orelse return error.InvalidTestSignature,
            .r = std.mem.readInt(u256, compact[0..32], .big),
            .s = std.mem.readInt(u256, compact[32..64], .big),
        };
    }
};

test "deterministic fixture signing agrees with Forge and ecrecover" {
    const a = std.testing.allocator;
    var signer: TestSigner = .{};
    defer signer.deinit(a);
    var one: [32]u8 = @splat(0);
    one[31] = 1;
    const public = try signer.publicKey(a, one);
    try std.testing.expectEqualSlices(u8, &std.crypto.ecc.Secp256k1.basePoint.toUncompressedSec1(), &public);
    const sig = try signer.sign(a, one, one);
    try std.testing.expectEqual(1, sig.parity);
    try std.testing.expectEqual(0x6673ffad2147741f04772b6f921f0ba6af0c1e77fc439e65c36dedf4092e8898, sig.r);
    try std.testing.expectEqual(0x4c1a971652e0ada880120ef8025e709fff2080c4a39aae068d12eed009b68c89, sig.s);
    try std.testing.expectEqual(0x7e5f4552091a69125d5dfcb7b8c2659029395bdf, recovery.recover(one, sig.parity, sig.r, sig.s).?);
    try std.testing.expectEqual(sig, try signer.sign(a, one, one));
    try std.testing.expectError(error.InvalidTestPrivateKey, signer.sign(a, @splat(0), one));
    try std.testing.expectError(error.InvalidTestPrivateKey, signer.publicKey(a, @splat(0xff)));
}
