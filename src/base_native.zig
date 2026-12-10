// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Base Denim native storage operations. Gas decisions use immutable values;
//! effects belong to the same journal and checkpoints as interpreted EVM code.
const std = @import("std");
const keccak = @import("keccak.zig");
const Transaction = @import("transaction.zig").Transaction;

pub const Call = struct {
    gas_limit: u64,
    caller: u160,
    call_value: u256 = 0,
    direct_call: bool = true,
    is_static: bool = false,
};

pub const Output = union(enum) {
    none,
    /// Borrowed from the caller's output buffer; it must outlive the result.
    bytes: []const u8,
    word: u256,
    selector: u32,
    error_word: struct { selector: u32, argument: u256 },

    pub fn encode(self: Output, buffer: *[36]u8) []const u8 {
        switch (self) {
            .none => return buffer[0..0],
            .bytes => |bytes| return bytes,
            .word => |value| {
                std.mem.writeInt(u256, buffer[0..32], value, .big);
                return buffer[0..32];
            },
            .selector => |value| {
                std.mem.writeInt(u32, buffer[0..4], value, .big);
                return buffer[0..4];
            },
            .error_word => |value| {
                std.mem.writeInt(u32, buffer[0..4], value.selector, .big);
                std.mem.writeInt(u256, buffer[4..36], value.argument, .big);
                return buffer;
            },
        }
    }
};

pub const Outcome = struct {
    reverted: bool = false,
    output: Output = .none,

    pub fn revert(output: Output) Outcome {
        return .{ .reverted = true, .output = output };
    }
};

pub const Result = struct {
    status: enum { success, revert, exception },
    gas_used: u64,
    gas_refund: i64 = 0,
    output: Output,
};

pub fn topic(comptime signature: []const u8) u256 {
    @setEvalBranchQuota(2000000);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha3.Keccak256.hash(signature, &digest, .{});
    return std.mem.readInt(u256, &digest, .big);
}

pub fn selector(comptime signature: []const u8) u32 {
    return @truncate(comptime topic(signature) >> 224);
}

/// Mapping hashes are not metered by Base's MappingHandler.
pub fn mappingSlot(key: u256, parent: u256) u256 {
    var input: [64]u8 = undefined;
    var digest: [32]u8 = undefined;
    std.mem.writeInt(u256, input[0..32], key, .big);
    std.mem.writeInt(u256, input[32..64], parent, .big);
    keccak.hash(&input, &digest);
    return std.mem.readInt(u256, &digest, .big);
}

pub fn calldataCost(length: u64) u64 {
    return (length / 32 + @intFromBool(length % 32 != 0)) * 6;
}

pub const StoreQuote = struct { gas: u64, refund: i64 };

/// EIP-2200/2929/3529, as selected by the native provider's Osaka GasParams.
/// The stipend guard is checked by the provider before requesting this quote.
pub fn storeQuote(original: u256, current: u256, value: u256, warm: bool) StoreQuote {
    var cost: u64 = 100;
    var refund: i64 = 0;
    if (current != value) {
        if (original == current) {
            if (original == 0) {
                cost = 20000;
            } else {
                cost = 2900;
                if (value == 0) refund += 4800;
            }
        } else {
            if (original != 0) {
                if (current == 0) refund -= 4800;
                if (value == 0) refund += 4800;
            }
            if (original == value) refund += if (original == 0) @as(i64, 19900) else 2800;
        }
    }
    return .{ .gas = cost + @as(u64, if (warm) 0 else 2100), .refund = refund };
}

pub const Meter = struct {
    limit: u64,
    remaining: u64,
    refund: i64 = 0,

    pub fn init(limit: u64) Meter {
        return .{ .limit = limit, .remaining = limit };
    }

    pub fn charge(self: *Meter, cost: u128) !void {
        if (cost > self.remaining) return error.NativeOutOfGas;
        self.remaining -= @intCast(cost);
    }

    pub fn result(self: Meter, outcome: Outcome) Result {
        return .{
            .status = if (outcome.reverted) .revert else .success,
            .gas_used = self.limit - self.remaining,
            .gas_refund = if (outcome.reverted) 0 else self.refund,
            .output = outcome.output,
        };
    }
};

/// Caller owns the native/frame checkpoint. A failed SLOAD/SSTORE publishes no
/// warmth or write; completed operations remain undoable by the enclosing frame.
/// Refunds stay local until a successful native return.
pub const Host = struct {
    tx: *Transaction,
    meter: Meter,
    is_static: bool,

    pub fn init(tx: *Transaction, call: Call) Host {
        return .{ .tx = tx, .meter = .init(call.gas_limit), .is_static = call.is_static };
    }

    pub fn sload(self: *Host, address: u160, key: u256) !u256 {
        try self.meter.charge(if (self.tx.isWarmStorage(address, key)) @as(u64, 100) else 2100);
        const checkpoint = try self.tx.checkpoint();
        errdefer self.tx.revertCheckpoint(checkpoint) catch unreachable;
        _ = try self.tx.warmAccount(address);
        _ = try self.tx.warmStorage(address, key);
        const value = self.tx.world.getStorage(address, key);
        try self.tx.commitCheckpoint(checkpoint);
        return value;
    }

    pub fn sstore(self: *Host, address: u160, key: u256, value: u256) !void {
        if (self.is_static) return error.NativeStaticViolation;
        if (self.meter.remaining <= 2300) return error.NativeOutOfGas;
        const quoted = storeQuote(try self.tx.originalStorage(address, key), self.tx.world.getStorage(address, key), value, self.tx.isWarmStorage(address, key));
        try self.meter.charge(quoted.gas);
        const refund = std.math.add(i64, self.meter.refund, quoted.refund) catch return error.RefundOverflow;
        const checkpoint = try self.tx.checkpoint();
        errdefer self.tx.revertCheckpoint(checkpoint) catch unreachable;
        _ = try self.tx.warmAccount(address);
        _ = try self.tx.warmStorage(address, key);
        try self.tx.setStorage(address, key, value);
        try self.tx.commitCheckpoint(checkpoint);
        self.meter.refund = refund;
    }

    pub fn setCode(self: *Host, address: u160, code: []const u8) !void {
        if (self.is_static) return error.NativeStaticViolation;
        try self.meter.charge(@as(u128, code.len) * 200);
        // load_account warms the account but has no access-gas charge here.
        _ = try self.tx.warmAccount(address);
        if (self.tx.world.getCode(address).len == 0) {
            try self.meter.charge(32000);
            try self.meter.charge(30 + @as(u128, code.len / 32 + @intFromBool(code.len % 32 != 0)) * 6);
        }
        try self.tx.touch(address);
        try self.tx.setCode(address, code);
    }

    /// Account-info lookup warms before charging, without a local rollback on
    /// OOG. This differs deliberately from the provider's SLOAD/SSTORE rules.
    pub fn accountCodeHash(self: *Host, address: u160) !u256 {
        const cold = try self.tx.warmAccount(address);
        try self.meter.charge(if (cold) @as(u64, 2600) else 100);
        return self.tx.world.getCodeHash(address);
    }

    pub fn meteredHash(self: *Host, bytes: []const u8) !u256 {
        try self.meter.charge(30 + @as(u128, bytes.len / 32 + @intFromBool(bytes.len % 32 != 0)) * 6);
        var digest: [32]u8 = undefined;
        keccak.hash(bytes, &digest);
        return std.mem.readInt(u256, &digest, .big);
    }

    pub fn log(self: *Host, address: u160, topics: []const u256, data: []const u8) !void {
        if (self.is_static) return error.NativeStaticViolation;
        if (topics.len > 4) return error.InvalidLogTopics;
        try self.meter.charge(375 + @as(u128, topics.len) * 375 + @as(u128, data.len) * 8);
        try self.tx.appendLog(address, topics, data);
    }
};
