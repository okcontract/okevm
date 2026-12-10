// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const code_analysis = @import("code.zig");
const keccak = @import("keccak.zig");
const word = @import("word.zig");
pub const source = @import("state_source.zig");

pub const Address = u160;
pub const StorageKey = struct { address: Address, slot: u256 };

pub const RemoteAccount = struct { balance: u256, nonce: u64, storage_root: [32]u8, code: []u8 };
/// The source owns its context and outlives every clone of the world.
pub const RemoteSource = struct {
    context: *anyopaque,
    account: *const fn (*anyopaque, std.mem.Allocator, Address) anyerror!?RemoteAccount,
    slot: *const fn (*anyopaque, std.mem.Allocator, Address, u256, [32]u8) anyerror!u256,
    block_hash: *const fn (*anyopaque, u256) anyerror!u256,
    /// Pinned upstream height, independent of the visible test block number.
    block_number: ?u64 = null,
    /// Standard RPC state reads leave the remote storage commitment unknown.
    has_storage_commitments: bool = true,
};
pub const RemoteOverlay = struct {
    const Page = struct { owner: Address, index: u256 };
    source: RemoteSource,
    roots: std.AutoHashMapUnmanaged(Address, [32]u8) = .empty,
    // Each bit records a hydrated slot, including proved zero values and
    // nonzero upstream values subsequently cleared in this world.
    loaded_pages: std.AutoHashMapUnmanaged(Page, u64) = .empty,
    failure: ?anyerror = null,
    /// Head of the test host's immutable saved-fork list, journaled with this overlay.
    test_revision: ?usize = null,

    fn deinit(self: *RemoteOverlay, a: std.mem.Allocator) void {
        self.roots.deinit(a);
        self.loaded_pages.deinit(a);
    }
    fn clone(self: *const RemoteOverlay, a: std.mem.Allocator) !RemoteOverlay {
        var copy: RemoteOverlay = .{ .source = self.source, .failure = self.failure, .test_revision = self.test_revision };
        errdefer copy.deinit(a);
        copy.roots = try self.roots.clone(a);
        copy.loaded_pages = try self.loaded_pages.clone(a);
        return copy;
    }
    fn loadAccount(self: *RemoteOverlay, world: *World, owner: Address) !void {
        if (world.accounts.contains(owner) or self.roots.contains(owner) or world.complete_storage.contains(owner)) return;
        const a = world.allocator;
        try self.roots.ensureUnusedCapacity(a, 1);
        try world.accounts.ensureUnusedCapacity(1);
        const remote = try self.source.account(self.source.context, a, owner);
        if (remote) |record| {
            var acc = Account.init(a);
            acc.balance = record.balance;
            acc.nonce = record.nonce;
            acc.code.bytes = record.code;
            world.accounts.putAssumeCapacity(owner, acc);
        }
        self.roots.putAssumeCapacity(owner, if (remote) |record| record.storage_root else @import("trie.zig").emptyRoot());
    }
    fn loadSlot(self: *RemoteOverlay, world: *World, owner: Address, slot: u256) !void {
        try self.loadAccount(world, owner);
        const acc = world.accounts.getPtr(owner) orelse return;
        if (world.complete_storage.contains(owner) or acc.storage.contains(slot)) return;
        const root = self.roots.get(owner) orelse return;
        if (std.mem.eql(u8, &root, &@import("trie.zig").emptyRoot())) return;
        const page: Page = .{ .owner = owner, .index = slot >> 6 };
        const bit = @as(u64, 1) << @as(u6, @truncate(slot));
        const loaded = self.loaded_pages.get(page) orelse 0;
        if (loaded & bit != 0) return;
        if (loaded == 0) try self.loaded_pages.ensureUnusedCapacity(world.allocator, 1);
        const value = try self.source.slot(self.source.context, world.allocator, owner, slot, root);
        if (value != 0) try acc.storage.put(slot, value);
        self.loaded_pages.putAssumeCapacity(page, loaded | bit);
    }
};

test "trusted RPC can create at a prefunded account with unknown storage" {
    const Source = struct {
        fn account(_: *anyopaque, a: std.mem.Allocator, _: Address) anyerror!?RemoteAccount {
            return .{ .balance = 1, .nonce = 0, .storage_root = @splat(0), .code = try a.alloc(u8, 0) };
        }
        fn slot(_: *anyopaque, _: std.mem.Allocator, _: Address, _: u256, _: [32]u8) anyerror!u256 {
            return 5;
        }
        fn hash(_: *anyopaque, _: u256) anyerror!u256 {
            return error.UnexpectedBlockRead;
        }
    };
    var world = World.init(std.testing.allocator);
    defer world.deinit();
    var context: u8 = 0;
    world.remote = .{ .source = .{
        .context = &context,
        .account = Source.account,
        .slot = Source.slot,
        .block_hash = Source.hash,
        .has_storage_commitments = false,
    } };
    const prefunded: Address = 0x1234;
    try std.testing.expectEqual(1, world.getBalance(prefunded));
    try std.testing.expect(!world.creationCollision(prefunded));
    try std.testing.expectEqual(5, world.getStorage(prefunded, 0));
    try std.testing.expect(world.creationCollision(prefunded));
}

test "fork slot hydration is isolated across owners, pages and snapshots" {
    const Source = struct {
        fn account(_: *anyopaque, allocator: std.mem.Allocator, owner: Address) anyerror!?RemoteAccount {
            return .{ .balance = owner, .nonce = 0, .storage_root = @splat(1), .code = try allocator.dupe(u8, &.{0}) };
        }
        fn slot(ctx: *anyopaque, _: std.mem.Allocator, owner: Address, index: u256, _: [32]u8) anyerror!u256 {
            const calls: *usize = @ptrCast(@alignCast(ctx));
            calls.* += 1;
            return if (index == 63) owner else 0;
        }
        fn blockHash(_: *anyopaque, _: u256) anyerror!u256 {
            return error.UnexpectedBlockRead;
        }
    };
    const a = std.testing.allocator;
    var calls: usize = 0;
    var world = World.init(a);
    defer world.deinit();
    world.remote = .{ .source = .{ .context = &calls, .account = Source.account, .slot = Source.slot, .block_hash = Source.blockHash } };
    for ([_]Address{ 1, 2 }) |owner| {
        try world.setBalance(owner, 1);
        try world.remote.?.roots.put(a, owner, @splat(1));
    }
    try std.testing.expectEqual(1, world.getStorage(1, 63));
    try world.setStorage(1, 63, 0);
    try std.testing.expectEqual(0, world.getStorage(1, 62));
    var snapshot = try world.clone(a);
    defer snapshot.deinit();
    try std.testing.expectEqual(0, snapshot.getStorage(1, 63));
    try std.testing.expectEqual(0, snapshot.getStorage(1, 62));
    try std.testing.expectEqual(2, calls);
    try std.testing.expectEqual(2, snapshot.getStorage(2, 63));
    try std.testing.expectEqual(0, snapshot.getStorage(1, 64));
    try std.testing.expectEqual(0, snapshot.getStorage(1, std.math.maxInt(u256)));
    try std.testing.expectEqual(0, snapshot.getStorage(1, 64));
    try std.testing.expectEqual(0, world.getStorage(1, 64));
    try std.testing.expectEqual(6, calls);
    for (3..12) |owner| {
        try std.testing.expectEqual(@as(u256, owner), snapshot.getBalance(owner));
        try std.testing.expect(!world.accounts.contains(owner));
    }
    try world.requireAvailable();
    try snapshot.requireAvailable();
}

test "fork mutations hydrate authenticated state before overwriting it" {
    const Source = struct {
        slot_calls: usize = 0,

        fn account(_: *anyopaque, allocator: std.mem.Allocator, owner: Address) anyerror!?RemoteAccount {
            return .{
                .balance = owner + 100,
                .nonce = @intCast(owner + 7),
                .storage_root = @splat(1),
                .code = try allocator.dupe(u8, "remote"),
            };
        }
        fn slot(context: *anyopaque, _: std.mem.Allocator, _: Address, _: u256, _: [32]u8) anyerror!u256 {
            const self: *@This() = @ptrCast(@alignCast(context));
            self.slot_calls += 1;
            return 42;
        }
        fn blockHash(_: *anyopaque, _: u256) anyerror!u256 {
            return error.UnexpectedBlockRead;
        }
    };
    var remote_source: Source = .{};
    var world = World.init(std.testing.allocator);
    defer world.deinit();
    world.remote = .{ .source = .{ .context = &remote_source, .account = Source.account, .slot = Source.slot, .block_hash = Source.blockHash } };

    try world.setBalance(1, 17);
    try std.testing.expectEqual(17, world.getBalance(1));
    try std.testing.expectEqual(8, world.getNonce(1));
    try std.testing.expectEqualStrings("remote", world.getCode(1));

    try world.setNonce(1, 19);
    try world.setCode(1, "local");
    try std.testing.expectEqual(17, world.getBalance(1));
    try std.testing.expectEqual(19, world.getNonce(1));
    try std.testing.expectEqualStrings("local", world.getCode(1));

    try world.setStorage(2, 3, 0);
    try std.testing.expectEqual(102, world.getBalance(2));
    try std.testing.expectEqual(9, world.getNonce(2));
    try std.testing.expectEqualStrings("remote", world.getCode(2));
    try std.testing.expectEqual(0, world.getStorage(2, 3));
    try std.testing.expectEqual(1, remote_source.slot_calls);

    try world.setStorage(3, 4, 77);
    try std.testing.expectEqual(103, world.getBalance(3));
    try std.testing.expectEqual(10, world.getNonce(3));
    try std.testing.expectEqualStrings("remote", world.getCode(3));
    try std.testing.expectEqual(77, world.getStorage(3, 4));
    try std.testing.expectEqual(2, remote_source.slot_calls);
    try world.requireAvailable();
}

test "fork mutation does not publish state after hydration failure" {
    const Source = struct {
        fn account(_: *anyopaque, _: std.mem.Allocator, _: Address) anyerror!?RemoteAccount {
            return error.UpstreamUnavailable;
        }
        fn slot(_: *anyopaque, _: std.mem.Allocator, _: Address, _: u256, _: [32]u8) anyerror!u256 {
            return error.UnexpectedSlotRead;
        }
        fn blockHash(_: *anyopaque, _: u256) anyerror!u256 {
            return error.UnexpectedBlockRead;
        }
    };
    var context: u8 = 0;
    var world = World.init(std.testing.allocator);
    defer world.deinit();
    world.remote = .{ .source = .{ .context = &context, .account = Source.account, .slot = Source.slot, .block_hash = Source.blockHash } };

    try std.testing.expectError(error.UpstreamUnavailable, world.setBalance(1, 17));
    try std.testing.expect(!world.accounts.contains(1));
    try std.testing.expectError(error.UpstreamUnavailable, world.setStorage(2, 3, 42));
    try std.testing.expect(!world.accounts.contains(2));
}

pub const HashedAddress = struct {
    address: Address,
    value_hash: u64,

    pub fn init(address: Address) HashedAddress {
        const AutoContext = std.hash_map.AutoContext(Address);
        return .{ .address = address, .value_hash = AutoContext.hash(.{}, address) };
    }

    const Context = struct {
        pub fn hash(_: Context, key: HashedAddress) u64 {
            return key.value_hash;
        }

        pub fn eql(_: Context, key: HashedAddress, address: Address) bool {
            return key.address == address;
        }
    };
};

pub const StorageRead = struct {
    account: ?*Account,
    value: u256,
    value_ptr: ?*u256 = null,
};

pub const Code = struct {
    bytes: []const u8,
    metadata: ?*Metadata = null,
    const Metadata = struct {
        jumpdests: ?[]const bool = null,
        hash: ?u256 = null,
        borrowed: bool = false,
    };
    const empty_hash: u256 = 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470;

    pub fn empty() Code {
        return .{ .bytes = &.{} };
    }

    pub fn init(allocator: std.mem.Allocator, bytes: []const u8) !Code {
        if (bytes.len == 0) return .empty();
        return .{ .bytes = try allocator.dupe(u8, bytes) };
    }

    fn cache(self: *Code, allocator: std.mem.Allocator) !*Metadata {
        if (self.metadata) |metadata| return metadata;
        const metadata = try allocator.create(Metadata);
        metadata.* = .{};
        self.metadata = metadata;
        return metadata;
    }

    pub fn analyzed(self: *Code, allocator: std.mem.Allocator) !code_analysis.View {
        if (self.bytes.len == 0) return .{ .bytes = &.{}, .jumpdests = &.{} };
        const metadata = try self.cache(allocator);
        if (metadata.jumpdests == null) {
            const jumpdests = try allocator.alloc(bool, self.bytes.len);
            code_analysis.analyzeJumpdests(self.bytes, jumpdests);
            metadata.jumpdests = jumpdests;
        }
        return .{ .bytes = self.bytes, .jumpdests = metadata.jumpdests.? };
    }

    /// Derived metadata is filled on first query. Bytecode and its bitmap are
    /// immutable; hashing unused prestate code is unnecessary for execution.
    pub fn getHash(self: *Code, allocator: std.mem.Allocator) !u256 {
        if (self.bytes.len == 0) return empty_hash;
        const metadata = try self.cache(allocator);
        if (metadata.hash) |hash| return hash;
        var digest: [32]u8 = undefined;
        keccak.hash(self.bytes, &digest);
        const value = word.fromBigEndian(&digest);
        metadata.hash = value;
        return value;
    }

    fn borrow(self: *Code, backing: std.mem.Allocator, allocator: std.mem.Allocator) !Code {
        if (self.bytes.len == 0) return .empty();
        const view = try self.analyzed(backing);
        const metadata = try allocator.create(Metadata);
        metadata.* = .{ .jumpdests = view.jumpdests, .hash = self.metadata.?.hash, .borrowed = true };
        return .{ .bytes = view.bytes, .metadata = metadata };
    }

    pub fn deinit(self: *Code, allocator: std.mem.Allocator) void {
        const borrowed = if (self.metadata) |metadata| metadata.borrowed else false;
        if (!borrowed) allocator.free(self.bytes);
        if (self.metadata) |metadata| {
            if (!borrowed) {
                if (metadata.jumpdests) |jumpdests| allocator.free(jumpdests);
            }
            allocator.destroy(metadata);
        }
        self.* = undefined;
    }
};

pub const Account = struct {
    balance: u256 = 0,
    nonce: u64 = 0,
    code: Code,
    storage: std.AutoHashMap(u256, u256),
    // Derived caches can follow committed storage across world copies.
    storage_revision: u64 = 0,

    pub fn init(allocator: std.mem.Allocator) Account {
        return .{ .storage = .init(allocator), .code = .empty() };
    }

    pub fn deinit(self: *Account, allocator: std.mem.Allocator) void {
        self.code.deinit(allocator);
        self.storage.deinit();
        self.* = undefined;
    }

    /// EIP-161 emptiness concerns nonce, balance and code, rather than storage.
    pub fn isEmpty(self: *const Account) bool {
        return self.balance == 0 and self.nonce == 0 and self.code.bytes.len == 0;
    }
};

/// Owned in-memory account state. Use these setters to prepare a test world;
/// mutations during execution belong to Transaction so that they can revert.
/// Borrowed code and account pointers expire on replacement or map growth.
pub const World = struct {
    allocator: std.mem.Allocator,
    accounts: std.AutoHashMap(Address, Account),
    /// Local creation/reset owns all storage in a sparse projection. Kept off
    /// Account so ordinary in-memory state retains its compact value layout.
    complete_storage: std.AutoHashMap(Address, void),
    transaction_active: bool = false,
    transaction_sequence: u64 = 0,
    source_guard: ?*source.Guard = null,
    remote: ?RemoteOverlay = null,

    pub fn init(allocator: std.mem.Allocator) World {
        return .{ .allocator = allocator, .accounts = .init(allocator), .complete_storage = .init(allocator) };
    }

    pub fn deinit(self: *World) void {
        std.debug.assert(!self.transaction_active);
        var iterator = self.accounts.valueIterator();
        while (iterator.next()) |account| account.deinit(self.allocator);
        self.accounts.deinit();
        self.complete_storage.deinit();
        if (self.remote) |*remote| remote.deinit(self.allocator);
        self.* = undefined;
    }

    /// Independent owned snapshot for staged block execution. Derived code
    /// analysis is rebuilt lazily; no code/storage pointers or checkpoint
    /// identities are shared with the source world.
    pub fn clone(self: *const World, allocator: std.mem.Allocator) !World {
        if (self.transaction_active) return error.WorldInUse;
        return self.copyAccounts(allocator);
    }

    /// Clone account metadata while leaving one owned storage map empty.
    /// The caller supplies that account's storage before executing the copy.
    pub fn cloneOmittingStorage(self: *const World, allocator: std.mem.Allocator, comptime address: Address) !World {
        if (self.transaction_active) return error.WorldInUse;
        if (self.remote != null or self.source_guard != null) return error.PartialWorld;
        return self.copyAccountsWithCode(allocator, false, address);
    }

    /// Copy mutable state while borrowing immutable bytecode and jump tables.
    /// Keep the source world and its code alive until the returned world is
    /// deinitialized. The clone owns its metadata and all replacement code.
    pub fn cloneBorrowingCode(self: *World, allocator: std.mem.Allocator) !World {
        if (self.transaction_active) return error.WorldInUse;
        return self.copyAccountsWithCode(allocator, true, null);
    }

    /// Copy account contents without borrowing the active journal. The
    /// caller owns the result and publishes it through its transaction API.
    pub fn copyAccounts(self: *const World, allocator: std.mem.Allocator) !World {
        return self.copyAccountsWithCode(allocator, false, null);
    }

    fn copyAccountsWithCode(self: *const World, allocator: std.mem.Allocator, comptime borrow_code: bool, comptime omit_storage: ?Address) !World {
        var copy = World.init(allocator);
        copy.source_guard = self.source_guard;
        errdefer copy.deinit();
        if (self.remote) |*remote| copy.remote = try remote.clone(allocator);
        copy.complete_storage = try self.complete_storage.cloneWithAllocator(allocator);
        try copy.accounts.ensureTotalCapacity(self.accounts.count());
        var accounts = self.accounts.iterator();
        while (accounts.next()) |entry| {
            var account = Account.init(allocator);
            errdefer account.deinit(allocator);
            account.balance = entry.value_ptr.balance;
            account.nonce = entry.value_ptr.nonce;
            account.storage_revision = entry.value_ptr.storage_revision;
            account.code = if (borrow_code)
                try entry.value_ptr.code.borrow(self.allocator, allocator)
            else
                try Code.init(allocator, entry.value_ptr.code.bytes);
            if (omit_storage != entry.key_ptr.*) account.storage = try entry.value_ptr.storage.cloneWithAllocator(allocator);
            copy.accounts.putAssumeCapacity(entry.key_ptr.*, account);
        }
        return copy;
    }

    pub fn exists(self: *World, address: Address) bool {
        return self.findAccount(address) != null;
    }

    /// Fork reads can grow the account map. A missing value is provisional
    /// until availability or commit succeeds.
    pub inline fn findAccount(self: *World, address: Address) ?*Account {
        if (self.remote != null) {
            @branchHint(.unlikely);
            const remote = &self.remote.?;
            if (remote.failure == null) remote.loadAccount(self, address) catch |err| {
                remote.failure = err;
            };
        }
        if (self.source_guard) |guard| {
            @branchHint(.unlikely);
            guard.account(address);
        }
        return self.accounts.getPtr(address);
    }

    pub fn requireAvailable(self: *const World) !void {
        if (self.remote) |*remote| if (remote.failure) |err| return err;
        if (self.source_guard) |guard| {
            @branchHint(.unlikely);
            try guard.requireAvailable();
        }
    }

    pub fn getBalance(self: *World, address: Address) u256 {
        return if (self.findAccount(address)) |account| account.balance else 0;
    }

    pub fn getNonce(self: *World, address: Address) u64 {
        return if (self.findAccount(address)) |account| account.nonce else 0;
    }

    /// EIP-7610 occupancy. Zero-valued journal entries are bookkeeping, not
    /// non-empty EVM storage. Balance alone does not prevent creation.
    pub fn creationCollision(self: *World, address: Address) bool {
        const account = self.findAccount(address) orelse return false;
        if (account.nonce != 0 or account.code.bytes.len != 0) return true;
        if (self.remote) |*remote| if (remote.source.has_storage_commitments and !self.complete_storage.contains(address)) {
            if (remote.roots.get(address)) |root| if (!std.mem.eql(u8, &root, &@import("trie.zig").emptyRoot())) return true;
        };
        if (self.source_guard) |guard| {
            @branchHint(.unlikely);
            if (!self.complete_storage.contains(address)) if (guard.coverage.accounts.get(address)) |known| if (!known.storage_empty) return true;
        }
        var slots = account.storage.valueIterator();
        while (slots.next()) |value| if (value.* != 0) return true;
        return false;
    }

    pub fn getCode(self: *World, address: Address) []const u8 {
        return if (self.findAccount(address)) |account| account.code.bytes else &.{};
    }

    /// Immutable byte/bitmap slices stay valid across account-map growth, until
    /// code replacement or world teardown. Analysis fills derived metadata once.
    pub fn getAnalyzedCode(self: *World, address: Address) !?code_analysis.View {
        const account = self.findAccount(address);
        try self.requireAvailable();
        return if (account) |known| try known.code.analyzed(self.allocator) else null;
    }

    pub fn getCodeHash(self: *World, address: Address) !u256 {
        const account = self.findAccount(address);
        try self.requireAvailable();
        const known = account orelse return 0;
        return if (known.isEmpty()) 0 else try known.code.getHash(self.allocator);
    }

    pub fn getStorage(self: *World, address: Address, slot: u256) u256 {
        return self.readStorage(address, slot).value;
    }

    /// Read using an address prepared by HashedAddress.init. The account and
    /// slot are still looked up on every read.
    pub fn getStorageHashed(self: *World, key: HashedAddress, slot: u256) u256 {
        if (self.remote != null) return self.readStorage(key.address, slot).value;
        const account = self.accounts.getPtrAdapted(key, HashedAddress.Context{});
        return self.readAccountStorage(key.address, account, slot).value;
    }

    /// The pointers expire on account or slot map mutation. Journal and
    /// original-value allocations leave both maps intact.
    pub inline fn readStorage(self: *World, address: Address, slot: u256) StorageRead {
        if (self.remote != null) {
            @branchHint(.unlikely);
            const remote = &self.remote.?;
            if (remote.failure == null) remote.loadSlot(self, address, slot) catch |err| {
                remote.failure = err;
            };
        }
        return self.readAccountStorage(address, self.accounts.getPtr(address), slot);
    }

    inline fn readAccountStorage(self: *const World, address: Address, account: ?*Account, slot: u256) StorageRead {
        if (self.source_guard) |guard| {
            @branchHint(.unlikely);
            if (account != null and !self.complete_storage.contains(address)) guard.storage(address, slot) else guard.account(address);
        }
        const value_ptr = if (account) |known| known.storage.getPtr(slot) else null;
        return .{ .account = account, .value = if (value_ptr) |value| value.* else 0, .value_ptr = value_ptr };
    }

    fn seedAccount(self: *World, address: Address) !*Account {
        if (self.transaction_active) return error.WorldInUse;
        if (self.remote) |*remote| {
            if (remote.failure) |err| return err;
            try remote.loadAccount(self, address);
        }
        if (self.accounts.getPtr(address)) |account| return account;
        const entry = try self.accounts.getOrPut(address);
        std.debug.assert(!entry.found_existing);
        entry.value_ptr.* = .init(self.allocator);
        return entry.value_ptr;
    }

    pub fn setBalance(self: *World, address: Address, balance: u256) !void {
        (try self.seedAccount(address)).balance = balance;
    }

    pub fn setNonce(self: *World, address: Address, nonce: u64) !void {
        (try self.seedAccount(address)).nonce = nonce;
    }

    pub fn setCode(self: *World, address: Address, code: []const u8) !void {
        if (self.transaction_active) return error.WorldInUse;
        var owned = try Code.init(self.allocator, code);
        errdefer owned.deinit(self.allocator);
        const account = try self.seedAccount(address);
        account.code.deinit(self.allocator);
        account.code = owned;
    }

    pub fn setStorage(self: *World, address: Address, slot: u256, value: u256) !void {
        if (self.transaction_active) return error.WorldInUse;
        // Hydrate before overwriting so a fork mutation preserves the other
        // account fields and a cleared remote slot cannot reappear later.
        if (self.remote) |*remote| {
            if (remote.failure) |err| return err;
            try remote.loadSlot(self, address, slot);
        }
        if (value == 0) {
            if (self.accounts.getPtr(address)) |account| {
                if (account.storage.remove(slot)) account.storage_revision +|= 1;
            }
        } else {
            // Allocate the storage entry before publishing a newly seeded account.
            if (self.accounts.getPtr(address)) |account| {
                try account.storage.put(slot, value);
                account.storage_revision +|= 1;
            } else {
                var account = Account.init(self.allocator);
                errdefer account.deinit(self.allocator);
                try account.storage.put(slot, value);
                account.storage_revision = 1;
                try self.accounts.put(address, account);
            }
        }
    }
};
