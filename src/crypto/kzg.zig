// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const setup = @import("trusted_setup");
const Settings = opaque {};
extern fn okevm_kzg_load(g1_monomial: [*]const u8, g1_monomial_length: usize, g1_lagrange: [*]const u8, g1_lagrange_length: usize, g2_monomial: [*]const u8, g2_monomial_length: usize, output: *?*Settings) c_int;
extern fn okevm_kzg_free(context: *Settings) void;
extern fn okevm_kzg_verify(context: *const Settings, commitment: *const [48]u8, z: *const [32]u8, y: *const [32]u8, proof: *const [48]u8, valid: *c_int) c_int;

pub const scalar_modulus: u256 = 52435875175126190479447740508185965837690552500527637822603658699938581184513;

/// An executor or caller owns its lazily loaded setup. Settings have a stable heap address
/// and are freed on destruction. Derived crypto data may survive EVM rollback;
/// it contains no account state or caller buffers. The context is not shared
/// concurrently. A caller can lend it to sequential executors/processors.
pub const Context = struct {
    settings: ?*Settings = null,

    pub fn deinit(self: *Context) void {
        if (self.settings) |settings| okevm_kzg_free(settings);
        self.* = undefined;
    }

    fn loaded(self: *Context) !*Settings {
        if (self.settings) |settings| return settings;
        var settings: ?*Settings = null;
        switch (okevm_kzg_load(setup.g1_monomial, setup.g1_monomial.len, setup.g1_lagrange, setup.g1_lagrange.len, setup.g2_monomial, setup.g2_monomial.len, &settings)) {
            0 => {},
            3 => return error.OutOfMemory,
            else => return error.CryptoBackendFailure,
        }
        self.settings = settings orelse return error.CryptoBackendFailure;
        return self.settings.?;
    }

    pub fn execute(self: *Context, allocator: std.mem.Allocator, input: []const u8, gas: *u64, output: *std.ArrayList(u8)) !void {
        if (gas.* < 50000) return error.OutOfGas;
        gas.* -= 50000;
        if (input.len != 192) return error.InvalidPrecompileInput;
        const z = std.mem.readInt(u256, input[32..64], .big);
        const y = std.mem.readInt(u256, input[64..96], .big);
        if (z >= scalar_modulus or y >= scalar_modulus) return error.InvalidPrecompileInput;
        var versioned_hash: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(input[96..144], &versioned_hash, .{});
        versioned_hash[0] = 1;
        if (!std.mem.eql(u8, input[0..32], &versioned_hash)) return error.InvalidPrecompileInput;
        const settings = try self.loaded();
        var valid: c_int = 0;
        switch (okevm_kzg_verify(settings, input[96..144], input[32..64], input[64..96], input[144..192], &valid)) {
            0 => {},
            1 => return error.InvalidPrecompileInput,
            3 => return error.OutOfMemory,
            else => return error.CryptoBackendFailure,
        }
        if (valid != 1) return error.InvalidPrecompileInput;
        var result: [64]u8 = undefined;
        std.mem.writeInt(u256, result[0..32], 4096, .big);
        std.mem.writeInt(u256, result[32..64], scalar_modulus, .big);
        try output.appendSlice(allocator, &result);
    }
};
