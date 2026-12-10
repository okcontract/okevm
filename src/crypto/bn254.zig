// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");

pub const field_modulus: u256 = 21888242871839275222246405745257275088696311157297823662689037894645226208583;
pub const group_order: u256 = 21888242871839275222246405745257275088548364400416034343698204186575808495617;

// The fixed curve's derived tables are process-wide immutable crypto data.
// Only initialization writes them; no EVM state or caller memory is retained.
var initialization: std.atomic.Value(u8) = .init(0);
extern fn okevm_bn_init() c_int;
extern fn okevm_bn_add(input: *const [128]u8, output: *[64]u8) c_int;
extern fn okevm_bn_mul(input: *const [96]u8, output: *[64]u8) c_int;
extern fn okevm_bn_pair(input: [*]const u8, length: usize, output: *[32]u8) c_int;

fn ensureInitialized() error{CryptoBackendFailure}!void {
    if (initialization.load(.acquire) == 2) return;
    if (initialization.cmpxchgStrong(0, 1, .acq_rel, .acquire) == null) {
        const result: u8 = if (okevm_bn_init() == 1) 2 else 3;
        initialization.store(result, .release);
    }
    while (true) {
        switch (initialization.load(.acquire)) {
            1 => std.atomic.spinLoopHint(),
            2 => return,
            3 => return error.CryptoBackendFailure,
            else => unreachable,
        }
    }
}

/// Check wire coordinates before a backend conversion can reduce them modulo p.
pub fn canonicalCoordinates(input: []const u8) bool {
    std.debug.assert(input.len % 32 == 0);
    var offset: usize = 0;
    while (offset < input.len) : (offset += 32) {
        if (std.mem.readInt(u256, input[offset..][0..32], .big) >= field_modulus) return false;
    }
    return true;
}

fn resultCode(result: c_int) error{ InvalidPrecompileInput, CryptoBackendFailure }!void {
    switch (result) {
        1 => {},
        0 => return error.InvalidPrecompileInput,
        else => return error.CryptoBackendFailure,
    }
}

/// Cancun framing and gas are kept outside native curve arithmetic. Malformed
/// EVM input is exceptional; backend failure is a host error and rolls back.
pub fn execute(allocator: std.mem.Allocator, address: u160, input: []const u8, gas: *u64, output: *std.ArrayList(u8)) !void {
    const cost: u128 = switch (address) {
        6 => 150,
        7 => 6000,
        8 => 45000 + 34000 * @as(u128, input.len / 192),
        else => unreachable,
    };
    if (cost > gas.*) return error.OutOfGas;
    gas.* -= @intCast(cost);
    switch (address) {
        6 => {
            var padded: [128]u8 = @splat(0);
            const length = @min(input.len, padded.len);
            @memcpy(padded[0..length], input[0..length]);
            if (!canonicalCoordinates(&padded)) return error.InvalidPrecompileInput;
            try ensureInitialized();
            var result: [64]u8 = undefined;
            try resultCode(okevm_bn_add(&padded, &result));
            try output.appendSlice(allocator, &result);
        },
        7 => {
            var padded: [96]u8 = @splat(0);
            const length = @min(input.len, padded.len);
            @memcpy(padded[0..length], input[0..length]);
            if (!canonicalCoordinates(padded[0..64])) return error.InvalidPrecompileInput;
            try ensureInitialized();
            var result: [64]u8 = undefined;
            try resultCode(okevm_bn_mul(&padded, &result));
            try output.appendSlice(allocator, &result);
        },
        8 => {
            if (input.len % 192 != 0 or !canonicalCoordinates(input)) return error.InvalidPrecompileInput;
            var result: [32]u8 = @splat(0);
            if (input.len == 0) {
                result[31] = 1;
            } else {
                try ensureInitialized();
                try resultCode(okevm_bn_pair(input.ptr, input.len, &result));
            }
            try output.appendSlice(allocator, &result);
        },
        else => unreachable,
    }
}
