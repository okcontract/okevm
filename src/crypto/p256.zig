// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const Curve = std.crypto.ecc.P256;
const Scalar = Curve.scalar.Scalar;

pub const gas_cost: u64 = 6900;
pub const order: u256 = Curve.scalar.field_order;
pub const field_modulus: u256 = Curve.Fe.field_order;

/// Verify the ECDSA equation for the exact EIP-7951 byte layout. Every digest
/// and both s representatives are permitted. In particular, a zero reduced
/// digest must not inherit the generic ECDSA helper's zero-digest rejection.
/// Standard-library curve arithmetic is an explicit crypto refinement boundary.
pub fn verify(input: *const [160]u8) bool {
    const r_word = std.mem.readInt(u256, input[32..64], .big);
    const s_word = std.mem.readInt(u256, input[64..96], .big);
    if (r_word == 0 or r_word >= order or s_word == 0 or s_word >= order) return false;
    var encoded: [65]u8 = undefined;
    encoded[0] = 4;
    @memcpy(encoded[1..], input[96..160]);
    const key = Curve.fromSec1(&encoded) catch return false;
    key.rejectIdentity() catch return false;
    const r = Scalar.fromBytes(input[32..64].*, .big) catch unreachable;
    const s = Scalar.fromBytes(input[64..96].*, .big) catch unreachable;
    const digest = std.mem.readInt(u256, input[0..32], .big);
    var reduced: [32]u8 = undefined;
    std.mem.writeInt(u256, &reduced, if (digest >= order) digest - order else digest, .big);
    const z = Scalar.fromBytes(reduced, .big) catch unreachable;
    const inverse = s.invert();
    const public_scalar = r.mul(inverse).toBytes(.little);
    const point = if (z.isZero()) key.mulPublic(public_scalar, .little) catch return false else Curve.mulDoubleBasePublic(Curve.basePoint, z.mul(inverse).toBytes(.little), key, public_scalar, .little) catch return false;
    point.rejectIdentity() catch return false;
    const x = std.mem.readInt(u256, &point.affineCoordinates().x.toBytes(.big), .big);
    return (if (x >= order) x - order else x) == r_word;
}

/// Invalid signatures/encodings succeed with empty output. Only a valid
/// signature appends the 32-byte word 1; gas is charged before validation.
pub fn execute(allocator: std.mem.Allocator, input: []const u8, gas: *u64, output: *std.ArrayList(u8)) !void {
    if (gas.* < gas_cost) return error.OutOfGas;
    gas.* -= gas_cost;
    if (input.len != 160 or !verify(input[0..160])) return;
    const success: [32]u8 = @as([31]u8, @splat(0)) ++ [_]u8{1};
    try output.appendSlice(allocator, &success);
}
