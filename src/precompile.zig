// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const Address = @import("state.zig").Address;
const recovery = @import("crypto/recovery.zig");
const ripemd160 = @import("crypto/ripemd160.zig");
const blake2f = @import("crypto/blake2f.zig");
const modexp = @import("crypto/modexp.zig");
const bn254 = @import("crypto/bn254.zig");
pub const Context = @import("crypto/kzg.zig").Context;

pub fn isPrecompile(address: Address) bool {
    return isPrecompileAt(.cancun, address);
}

pub fn isPrecompileAt(fork: @import("fork.zig").Spec, address: Address) bool {
    return fork.isPrecompile(address);
}

fn charge(gas: *u64, length: usize, base: u64, per_word: u64) !void {
    const words = length / 32 + @intFromBool(length % 32 != 0);
    if (gas.* < base or words > (gas.* - base) / per_word) return error.OutOfGas;
    gas.* -= base + @as(u64, @intCast(words)) * per_word;
}

/// Native crypto boundary. Unsupported active precompiles reject explicitly;
/// they must never execute as empty accounts. Output belongs to the frame.
pub fn execute(allocator: std.mem.Allocator, address: Address, input: []const u8, gas: *u64, output: *std.ArrayList(u8)) !void {
    var context: Context = .{};
    defer context.deinit();
    return executeInContext(&context, allocator, address, input, gas, output);
}

pub fn executeInContext(context: *Context, allocator: std.mem.Allocator, address: Address, input: []const u8, gas: *u64, output: *std.ArrayList(u8)) !void {
    return executeInContextAt(.cancun, context, allocator, address, input, gas, output);
}

pub fn executeInContextAt(fork: @import("fork.zig").Spec, context: *Context, allocator: std.mem.Allocator, address: Address, input: []const u8, gas: *u64, output: *std.ArrayList(u8)) !void {
    return executeInProfile(.ethereum, fork, context, allocator, address, input, gas, output);
}

pub fn executeInProfile(profile: @import("profile.zig").Profile, fork: @import("fork.zig").Spec, context: *Context, allocator: std.mem.Allocator, address: Address, input: []const u8, gas: *u64, output: *std.ArrayList(u8)) !void {
    if (!profile.acceptsPrecompileInput(address, input.len)) return error.InvalidPrecompileInput;
    switch (address) {
        1 => {
            if (gas.* < 3000) return error.OutOfGas;
            gas.* -= 3000;
            var padded: [128]u8 = @splat(0);
            const length = @min(input.len, padded.len);
            @memcpy(padded[0..length], input[0..length]);
            const v = std.mem.readInt(u256, padded[32..64], .big);
            if (v != 27 and v != 28) return;
            const r = std.mem.readInt(u256, padded[64..96], .big);
            const s = std.mem.readInt(u256, padded[96..128], .big);
            const recovered = recovery.recover(padded[0..32].*, @intCast(v - 27), r, s) orelse return;
            var encoded: [32]u8 = @splat(0);
            std.mem.writeInt(u160, encoded[12..32], recovered, .big);
            try output.appendSlice(allocator, &encoded);
        },
        2 => {
            try charge(gas, input.len, 60, 12);
            var digest: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(input, &digest, .{});
            try output.appendSlice(allocator, &digest);
        },
        4 => {
            try charge(gas, input.len, 15, 3);
            try output.appendSlice(allocator, input);
        },
        3 => {
            try charge(gas, input.len, 600, 120);
            var digest: [32]u8 = @splat(0);
            digest[12..32].* = ripemd160.hash(input);
            try output.appendSlice(allocator, &digest);
        },
        5 => try modexp.executeWithRules(if (fork.atLeast(.osaka)) .osaka else .berlin, allocator, input, gas, output),
        6, 7, 8 => try bn254.execute(allocator, address, input, gas, output),
        10 => try context.execute(allocator, input, gas, output),
        0x100 => try @import("crypto/p256.zig").execute(allocator, input, gas, output),
        11...17 => try @import("crypto/bls12381.zig").execute(allocator, @fromBackingInt(@intCast(address)), input, gas, output),
        9 => {
            if (input.len != 213) return error.InvalidPrecompileInput;
            const rounds = std.mem.readInt(u32, input[0..4], .big);
            if (gas.* < rounds) return error.OutOfGas;
            gas.* -= rounds;
            if (input[212] > 1) return error.InvalidPrecompileInput;
            var h: [8]u64 = undefined;
            var m: [16]u64 = undefined;
            var counter: [2]u64 = undefined;
            for (&h, 0..) |*value, i| value.* = std.mem.readInt(u64, input[4 + i * 8 ..][0..8], .little);
            for (&m, 0..) |*value, i| value.* = std.mem.readInt(u64, input[68 + i * 8 ..][0..8], .little);
            for (&counter, 0..) |*value, i| value.* = std.mem.readInt(u64, input[196 + i * 8 ..][0..8], .little);
            const result = blake2f.compress(rounds, h, m, counter, input[212] == 1);
            var encoded: [64]u8 = undefined;
            for (result, 0..) |value, i| std.mem.writeInt(u64, encoded[i * 8 ..][0..8], value, .little);
            try output.appendSlice(allocator, &encoded);
        },
        else => return error.UnsupportedPrecompile,
    }
}
