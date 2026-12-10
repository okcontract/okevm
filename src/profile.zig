// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const Spec = @import("fork.zig").Spec;

/// Chain policy is separate from the linear Ethereum instruction-fork order.
/// Immutable for one transaction; every scheduled frame carries the same pair.
pub const Profile = enum(u8) {
    ethereum,
    optimism_karst,
    base_denim,
    arbitrum_elara,

    pub fn acceptsFork(self: Profile, fork: Spec) bool {
        return self == .ethereum or fork == .osaka;
    }

    pub fn defaultChainId(self: Profile) u64 {
        return switch (self) {
            .ethereum => 1,
            .optimism_karst => 10,
            .base_denim => 8453,
            .arbitrum_elara => 42161,
        };
    }

    pub fn acceptsChainId(self: Profile, chain_id: u256) bool {
        return self == .ethereum or chain_id == self.defaultChainId();
    }

    pub fn maxBlobGas(self: Profile, fork: Spec) u64 {
        return if (self == .ethereum) fork.maxBlobGas() else 0;
    }

    pub fn blobBaseFee(self: Profile, supplied: u256) u256 {
        return if (self != .ethereum) 1 else supplied;
    }

    /// Fixture-completeness boundary, not an EVM halt or a synthetic system
    /// implementation. OP reserves 2048 proxy and code-namespace addresses.
    /// Calling one requires explicit snapshot code; ordinary EOAs stay empty.
    pub fn requiresSystemCode(self: Profile, address: u160) bool {
        if (self == .ethereum or self == .arbitrum_elara) return false;
        return address >> 11 == @as(u160, 0x4200000000000000000000000000000000000000) >> 11 or
            address >> 11 == @as(u160, 0xc0d3c0d3c0d3c0d3c0d3c0d3c0d3c0d3c0d30000) >> 11 or
            address == 0xdeaddeaddeaddeaddeaddeaddeaddeaddead0000;
    }

    /// Both rollups retain Jovian's BLS limits. OP Karst allows 300 BN254
    /// pairs; Base Denim allows 427. Oversized inputs halt the native frame.
    pub fn acceptsPrecompileInput(self: Profile, address: u160, length: usize) bool {
        if (self == .ethereum or self == .arbitrum_elara) return true;
        return length <= switch (address) {
            8 => @as(usize, if (self == .base_denim) 81_984 else 57_600),
            12 => 288_960,
            14 => 278_784,
            15 => 156_672,
            else => std.math.maxInt(usize),
        };
    }
};

pub const Rules = struct {
    fork: Spec,
    profile: Profile = .ethereum,

    pub fn parse(text: []const u8) ?Rules {
        if (std.mem.eql(u8, text, "OptimismKarst")) return .{ .fork = .osaka, .profile = .optimism_karst };
        if (std.mem.eql(u8, text, "BaseDenim")) return .{ .fork = .osaka, .profile = .base_denim };
        if (std.mem.eql(u8, text, "ArbitrumElara")) return .{ .fork = .osaka, .profile = .arbitrum_elara };
        return .{ .fork = Spec.parse(text) orelse return null };
    }

    pub fn name(self: Rules) []const u8 {
        return switch (self.profile) {
            .ethereum => self.fork.name(),
            .optimism_karst => "OptimismKarst",
            .base_denim => "BaseDenim",
            .arbitrum_elara => "ArbitrumElara",
        };
    }
};
