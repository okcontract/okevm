// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");

pub const StorageKey = struct { address: u160, slot: u256 };
pub const Request = union(enum) { account: u160, storage: StorageKey };

/// Immutable coverage of an externally authenticated state projection. Values
/// live in World; this records which omissions are known to mean zero. Hosts
/// must validate proofs/anchors before adding coverage. No I/O happens here.
pub const Coverage = struct {
    accounts: std.AutoHashMap(u160, struct { storage_empty: bool }),
    storage: std.AutoHashMap(StorageKey, void),

    pub fn init(allocator: std.mem.Allocator) Coverage {
        return .{ .accounts = .init(allocator), .storage = .init(allocator) };
    }

    pub fn deinit(self: *Coverage) void {
        self.accounts.deinit();
        self.storage.deinit();
        self.* = undefined;
    }

    /// Proven absence also has empty storage. Local overlays may declare fully
    /// owned storage using World.complete_storage, rather than changing proof
    /// coverage. Account values/code must always be supplied together.
    pub fn addAccount(self: *Coverage, address: u160, storage_empty: bool) !void {
        try self.accounts.put(address, .{ .storage_empty = storage_empty });
    }

    pub fn addStorage(self: *Coverage, address: u160, slot: u256) !void {
        if (!self.accounts.contains(address)) return error.MissingAccountCoverage;
        try self.storage.put(.{ .address = address, .slot = slot }, {});
    }
};

/// Borrowed for the entire staged attempt, including clones. Coverage cannot
/// change during execution. The first missing read survives EVM reverts; any
/// missing read prevents transaction commit. Discard the whole attempt, fetch
/// outside the core, then retry from the same prestate with a fresh Guard.
/// Sharing a guard across concurrent attempts is unsupported.
pub const Guard = struct {
    coverage: *const Coverage,
    missing: ?Request = null,

    pub fn account(self: *Guard, address: u160) void {
        if (self.missing == null and !self.coverage.accounts.contains(address)) self.missing = .{ .account = address };
    }

    pub fn storage(self: *Guard, address: u160, slot: u256) void {
        self.account(address);
        if (self.missing != null) return;
        if (!self.coverage.accounts.get(address).?.storage_empty and !self.coverage.storage.contains(.{ .address = address, .slot = slot })) {
            self.missing = .{ .storage = .{ .address = address, .slot = slot } };
        }
    }

    pub fn requireAvailable(self: *const Guard) !void {
        if (self.missing != null) return error.MissingState;
    }
};
