// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const state = @import("state.zig");
const std = @import("std");

pub const Undo = union(enum) {
    account_created: state.Address,
    account_removed: *RemovedAccount,
    balance: struct { address: state.Address, previous: u256 },
    nonce: struct { address: state.Address, previous: u64 },
    code: struct { address: state.Address, previous: state.Code },
    storage: struct { key: state.StorageKey, previous: ?u256 },
    storage_reset: struct { address: state.Address, previous: std.AutoHashMap(u256, u256), complete: bool },
    transient: struct { key: state.StorageKey, previous: ?u256 },
    warm_address: state.Address,
    warm_storage: state.StorageKey,
    cooled_address: state.Address,
    cooled_storage: state.StorageKey,
    touched: state.Address,
    created: state.Address,
    selfdestructed: state.Address,
    test_state: *TestState,
    test_exchange: *TestExchange,
    test_host: TestHostUndo,
    test_transaction_begin: *TestTransaction,
    test_transaction_end: *TestTransaction,
};

pub const RemovedAccount = struct { address: state.Address, account: state.Account, complete: bool };

/// The two journal entries exchange the same maps on rollback. World changes
/// and logs keep their original order across the synthetic transaction.
pub const TestTransaction = struct {
    active: TestState.Active,
    undo_start: usize,
    sender: state.Address,
    recipient: ?state.Address,
    ripemd_touched: bool = false,

    pub fn deinit(self: *TestTransaction, allocator: std.mem.Allocator) void {
        self.active.deinit();
        allocator.destroy(self);
    }
};

pub const TestExchange = struct {
    from: *TestState,
    to: *TestState,
    accounts: []Transfer,
    count: usize,
    stale_active: ?TestState.Active = null,

    pub const Transfer = struct {
        address: state.Address,
        from_complete: bool,
        to_complete: bool,
        displaced: ?state.Account,
    };

    pub fn deinit(self: *TestExchange, allocator: std.mem.Allocator) void {
        if (self.stale_active) |*active| active.deinit();
        for (self.accounts[0..self.count]) |*move| if (move.displaced) |*account| account.deinit(allocator);
        allocator.free(self.accounts);
        allocator.destroy(self);
    }
};

/// An owned test-host change finalized with the enclosing transaction journal.
/// Rollback must be infallible and both outcomes release the owned context.
pub const TestHostUndo = struct {
    context: *anyopaque,
    finish: *const fn (*anyopaque, std.mem.Allocator, bool) void,
};

/// Owned state for a local test snapshot or staged local transaction.
/// Checkpoints, frame memory, and prior logs belong to the active execution.
pub const TestState = struct {
    world: state.World,
    active: ?Active = null,

    pub const Active = struct {
        pub const Scope = struct { transaction: u64 = 0, frame: u64 = 0 };
        scope: Scope = .{},
        originals: std.AutoHashMap(state.StorageKey, u256),
        transient: std.AutoHashMap(state.StorageKey, u256),
        warm_addresses: Addresses,
        test_loaded_addresses: Addresses,
        warm_storage: std.AutoHashMap(state.StorageKey, void),
        touched: Addresses,
        created: Addresses,
        selfdestructed: Addresses,
        refund: i64,

        const Addresses = std.AutoHashMap(state.Address, void);
        pub const maps = .{ "originals", "transient", "warm_addresses", "test_loaded_addresses", "warm_storage", "touched", "created", "selfdestructed" };

        pub fn init(allocator: std.mem.Allocator) Active {
            var copy: Active = undefined;
            copy.scope = .{};
            inline for (maps) |name| @field(copy, name) = @TypeOf(@field(copy, name)).init(allocator);
            copy.refund = 0;
            return copy;
        }

        pub fn clone(self: Active, allocator: std.mem.Allocator) !Active {
            var copy = init(allocator);
            copy.scope = self.scope;
            copy.refund = self.refund;
            errdefer copy.deinit();
            inline for (maps) |name| @field(copy, name) = try @field(self, name).cloneWithAllocator(allocator);
            return copy;
        }

        pub fn deinit(self: *Active) void {
            inline for (maps) |name| @field(self, name).deinit();
        }
    };

    pub fn clone(self: *const TestState, allocator: std.mem.Allocator) !TestState {
        var copy: TestState = .{ .world = try self.world.copyAccounts(allocator) };
        errdefer copy.deinit();
        if (self.active) |active| copy.active = try active.clone(allocator);
        return copy;
    }

    pub fn deinit(self: *TestState) void {
        self.world.deinit();
        if (self.active) |*active| active.deinit();
        self.* = undefined;
    }
};

/// Tokens are checked for both depth and identity. A consumed token cannot
/// silently refer to a later checkpoint that happens to reuse the same depth.
pub const Checkpoint = struct { owner: *const state.World, transaction: u64, depth: usize, identity: u64 };
pub const Mark = struct {
    identity: u64,
    undo_len: usize,
    logs_len: usize,
    refund: i64,
};
