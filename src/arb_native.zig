// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! ArbOS 61 native gas and paged storage. Effects use the shared EVM journal;
//! this accounting neither warms EVM slots nor publishes EVM storage refunds.
const std = @import("std");
const Transaction = @import("transaction.zig").Transaction;

pub const state_address: u160 = 0xa4b05fffffffffffffffffffffffffffffffffff;
pub fn checkState(tx: *const Transaction) !void {
    if (tx.finished) return error.TransactionFinished;
    if (tx.world.getNonce(state_address) != 1 or tx.world.getStorage(state_address, version_slot) != 61) return error.InvalidArbitrumState;
}
pub const Resources = [9]u64;
pub const Resource = enum(u8) { computation = 1, history_growth = 2, storage_read = 3, storage_write = 4, storage_growth = 5, single_dim = 6, calldata = 7 };

pub fn computation(gas: u64) Resources {
    var result: Resources = @splat(0);
    result[1] = gas;
    return result;
}

pub const Meter = struct {
    limit: u64,
    remaining: u64,
    resources: Resources = @splat(0),

    pub fn init(limit: u64) Meter {
        return .{ .limit = limit, .remaining = limit };
    }

    pub fn charge(self: *Meter, kind: Resource, amount: u128) error{ArbitrumOutOfGas}!void {
        if (amount > self.remaining) {
            self.resources[1] += self.remaining;
            self.remaining = 0;
            return error.ArbitrumOutOfGas;
        }
        self.resources[@backingInt(kind)] += @intCast(amount);
        self.remaining -= @intCast(amount);
    }

    pub fn spent(self: Meter) u64 {
        return self.limit - self.remaining;
    }
};

/// Root uses an empty prefix; child namespaces retain their 32-byte hash.
pub const Namespace = union(enum) {
    root,
    hash: u256,

    pub fn child(self: Namespace, name: []const u8) Namespace {
        @setEvalBranchQuota(2000000);
        var hasher = std.crypto.hash.sha3.Keccak256.init(.{});
        var encoded: [32]u8 = undefined;
        if (self == .hash) {
            std.mem.writeInt(u256, &encoded, self.hash, .big);
            hasher.update(&encoded);
        }
        hasher.update(name);
        hasher.final(&encoded);
        return .{ .hash = std.mem.readInt(u256, &encoded, .big) };
    }

    /// Hash the namespace and 248-bit page; preserve the key's low byte.
    pub fn slot(self: Namespace, key: u256) u256 {
        @setEvalBranchQuota(2000000);
        var hasher = std.crypto.hash.sha3.Keccak256.init(.{});
        var encoded: [32]u8 = undefined;
        if (self == .hash) {
            std.mem.writeInt(u256, &encoded, self.hash, .big);
            hasher.update(&encoded);
        }
        std.mem.writeInt(u256, &encoded, key, .big);
        hasher.update(encoded[0..31]);
        hasher.final(&encoded);
        encoded[31] = @truncate(key);
        return std.mem.readInt(u256, &encoded, .big);
    }
};

pub const root: Namespace = .root;
pub const version_slot: u256 = root.slot(0);
pub const outbox: Namespace = root.child(&.{5});
pub const native_owners: Namespace = root.child(&.{10});
pub const blockhashes: Namespace = root.child(&.{6});
pub const l1_number_slot: u256 = blockhashes.slot(0);
const l1_page_zero = blockhashes.slot(0) & ~@as(u256, 255);
const l1_page_one = blockhashes.slot(256) & ~@as(u256, 255);

/// The L1 ring has keys 1...256, spanning two constant storage pages.
pub fn l1Hash(tx: *const Transaction, number: u64) u256 {
    const key: u9 = 1 + @as(u9, @as(u8, @truncate(number)));
    const cell = if (key == 256) l1_page_one else l1_page_zero | @as(u256, key);
    return tx.world.getStorage(state_address, cell);
}

pub const Host = struct {
    tx: *Transaction,
    meter: Meter,

    pub fn get(self: *Host, space: Namespace, key: u256) !u256 {
        if (self.tx.finished) return error.TransactionFinished;
        try self.meter.charge(.storage_read, 800);
        const value = self.tx.world.getStorage(state_address, space.slot(key));
        try self.tx.world.requireAvailable();
        return value;
    }

    pub fn get64(self: *Host, space: Namespace, key: u256) !u64 {
        const value = try self.get(space, key);
        return std.math.cast(u64, value) orelse error.InvalidArbitrumStorageUint64;
    }

    pub fn put(self: *Host, space: Namespace, key: u256, value: u256) !void {
        try self.meter.charge(.storage_write, if (value == 0) @as(u64, 5000) else 20000);
        try self.tx.setStorage(state_address, space.slot(key), value);
    }

    pub fn hashPair(self: *Host, left: u256, right: u256) !u256 {
        try self.meter.charge(.computation, 42);
        var bytes: [64]u8 = undefined;
        std.mem.writeInt(u256, bytes[0..32], left, .big);
        std.mem.writeInt(u256, bytes[32..64], right, .big);
        return hash(&bytes);
    }
};

pub fn hash(bytes: []const u8) u256 {
    var digest: [32]u8 = undefined;
    @import("keccak.zig").hash(bytes, &digest);
    return std.mem.readInt(u256, &digest, .big);
}

pub fn bitLength(size: u64) u7 {
    return @intCast(64 - @clz(size));
}
