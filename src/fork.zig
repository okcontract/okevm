// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
/// Immutable execution-rule identity, shared by all frames in a transaction.
/// Historical replay is outside the modern contract-testing target. Keep fork
/// deltas explicit and inherit earlier active rules in subsequent forks.
pub const BlobSchedule = struct { target: u64, max: u64, update_fraction: u64 };

pub const Spec = enum(u8) {
    shanghai,
    cancun,
    prague,
    osaka,
    bpo1,
    bpo2,

    pub fn parse(text: []const u8) ?Spec {
        inline for (.{ Spec.shanghai, Spec.cancun, Spec.prague, Spec.osaka, Spec.bpo1, Spec.bpo2 }) |spec| {
            if (@import("std").mem.eql(u8, text, spec.name())) return spec;
        }
        return null;
    }

    pub inline fn atLeast(self: Spec, other: Spec) bool {
        return @backingInt(self) >= @backingInt(other);
    }

    pub fn name(self: Spec) []const u8 {
        return switch (self) {
            .shanghai => "Shanghai",
            .cancun => "Cancun",
            .prague => "Prague",
            .osaka => "Osaka",
            .bpo1 => "BPO1",
            .bpo2 => "BPO2",
        };
    }

    pub fn precompileCount(self: Spec) u160 {
        return switch (self) {
            .shanghai => 9,
            .cancun => 10,
            .prague => 17,
            .osaka, .bpo1, .bpo2 => 18,
        };
    }

    /// Membership is not a contiguous range: Osaka adds address 0x100.
    pub fn isPrecompile(self: Spec, address: u160) bool {
        const contiguous: u160 = switch (self) {
            .shanghai => 9,
            .cancun => 10,
            else => 17,
        };
        return (address >= 1 and address <= contiguous) or (self.atLeast(.osaka) and address == 0x100);
    }

    pub fn blobSchedule(self: Spec) BlobSchedule {
        return switch (self) {
            .shanghai => .{ .target = 0, .max = 0, .update_fraction = 3338477 },
            .cancun => .{ .target = 3, .max = 6, .update_fraction = 3338477 },
            .prague, .osaka => .{ .target = 6, .max = 9, .update_fraction = 5007716 },
            .bpo1 => .{ .target = 10, .max = 15, .update_fraction = 8346193 },
            .bpo2 => .{ .target = 14, .max = 21, .update_fraction = 11684671 },
        };
    }

    pub fn maxBlobs(self: Spec) u64 {
        return self.blobSchedule().max;
    }

    pub fn targetBlobs(self: Spec) u64 {
        return self.blobSchedule().target;
    }

    pub fn blobUpdateFraction(self: Spec) u64 {
        return self.blobSchedule().update_fraction;
    }

    pub fn maxBlobGas(self: Spec) u64 {
        return self.maxBlobs() * 131072;
    }

    pub fn maxTransactionBlobs(self: Spec) u64 {
        return if (self.atLeast(.osaka)) 6 else self.maxBlobs();
    }

    pub fn transactionGasLimit(self: Spec) u64 {
        return if (self.atLeast(.osaka)) 1 << 24 else @import("std").math.maxInt(u64);
    }

    pub inline fn enablesOpcode(self: Spec, comptime opcode: u8) bool {
        if (comptime opcode == 0x1e) return self.atLeast(.osaka);
        return if (comptime isCancunOpcode(opcode)) self.atLeast(.cancun) else true;
    }
};

pub fn isCancunOpcode(opcode: u8) bool {
    return switch (opcode) {
        0x49, 0x4a, 0x5c, 0x5d, 0x5e => true,
        else => false,
    };
}
