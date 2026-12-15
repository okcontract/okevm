// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const state = @import("state.zig");
const journal = @import("journal.zig");
const Spec = @import("fork.zig").Spec;

pub const Address = state.Address;
pub const StorageKey = state.StorageKey;
pub const Checkpoint = journal.Checkpoint;
pub const TestState = journal.TestState;
const AddressSet = std.AutoHashMap(Address, void);

pub const AccessListEntry = struct { address: Address, slots: []const u256 = &.{} };
pub const Options = struct {
    sender: Address,
    recipient: ?Address,
    coinbase: Address = 0,
    access_list: []const AccessListEntry = &.{},
    warmth: Warmth = .transaction,
    fork: Spec = .cancun,
    profile: @import("profile.zig").Profile = .ethereum,
};
/// Test senders and recipients start warm but can be cooled and restored.
pub const Warmth = enum(u8) { transaction, system, test_harness };
pub const Log = struct {
    address: Address,
    topics: [4]u256 = @splat(0),
    topic_count: u8,
    data: []const u8,
};
pub const StorageObserver = struct {
    context: *anyopaque,
    observe: *const fn (*anyopaque, Address, u256, bool) anyerror!void,
};

/// Owns transaction-wide state shared by all frames. Checkpoint commit retains
/// undo entries for an ancestor revert. Revert requires no allocation. Original
/// storage is memoized before the first write and never follows child rollback.
/// The world must outlive this object; only one transaction may borrow it.
pub const Transaction = struct {
    allocator: std.mem.Allocator,
    world: *state.World,
    sender: Address,
    recipient: ?Address,
    coinbase: Address,
    identity: u64,
    undo: std.ArrayList(journal.Undo) = .empty,
    checkpoints: std.ArrayList(journal.Mark) = .empty,
    next_checkpoint: u64 = 0,
    test_scope: TestState.Active.Scope = .{},
    next_test_scope: u64 = 0,
    // EIP-161's consensus exception: an execution touch of address 3 survives
    // EVM reverts. Host-error entry guards restore this separately.
    ripemd_touched: bool = false,
    originals: std.AutoHashMap(StorageKey, u256),
    transient: std.AutoHashMap(StorageKey, u256),
    warm_addresses: AddressSet,
    // Nested test transactions distinguish a loaded cold account from one
    // first encountered in a child. Loading survives a reverted EVM frame.
    test_loaded_addresses: AddressSet,
    track_test_access: bool = false,
    warm_storage: std.AutoHashMap(StorageKey, void),
    touched: AddressSet,
    created: AddressSet,
    selfdestructed: AddressSet,
    logs: std.ArrayList(Log) = .empty,
    refund: i64 = 0,
    finished: bool = false,
    warmth: Warmth = .transaction,
    fork: Spec = .cancun,
    profile: @import("profile.zig").Profile = .ethereum,
    storage_observer: ?StorageObserver = null,

    pub fn init(world: *state.World, options: Options) !Transaction {
        if (world.transaction_active) return error.WorldInUse;
        if (!options.profile.acceptsFork(options.fork)) return error.InvalidExecutionProfile;
        const identity = std.math.add(u64, world.transaction_sequence, 1) catch return error.TransactionSequenceOverflow;
        world.transaction_active = true;
        world.transaction_sequence = identity;
        var self: Transaction = .{
            .allocator = world.allocator,
            .world = world,
            .sender = options.sender,
            .recipient = options.recipient,
            .coinbase = options.coinbase,
            .identity = identity,
            .warmth = options.warmth,
            .fork = options.fork,
            .profile = options.profile,
            .originals = .init(world.allocator),
            .transient = .init(world.allocator),
            .warm_addresses = .init(world.allocator),
            .test_loaded_addresses = .init(world.allocator),
            .warm_storage = .init(world.allocator),
            .touched = .init(world.allocator),
            .created = .init(world.allocator),
            .selfdestructed = .init(world.allocator),
        };
        errdefer self.deinit();
        try self.seedWarmth(options.access_list);
        return self;
    }

    pub fn deinit(self: *Transaction) void {
        if (!self.finished) self.abort();
        self.dropLogs(0);
        self.logs.deinit(self.allocator);
        self.undo.deinit(self.allocator);
        self.checkpoints.deinit(self.allocator);
        self.originals.deinit();
        self.transient.deinit();
        self.warm_addresses.deinit();
        self.test_loaded_addresses.deinit();
        self.warm_storage.deinit();
        self.touched.deinit();
        self.created.deinit();
        self.selfdestructed.deinit();
        self.* = undefined;
    }

    /// Start another transaction on the same world after commit/abort, retaining
    /// buffer/map capacity. Previous logs and checkpoint tokens expire. Failed
    /// access-list allocation leaves this object finished and the world free.
    pub fn restart(self: *Transaction, options: Options) !void {
        if (!self.finished) return error.TransactionAlreadyActive;
        if (self.world.transaction_active) return error.WorldInUse;
        if (!options.profile.acceptsFork(options.fork)) return error.InvalidExecutionProfile;
        const identity = std.math.add(u64, self.world.transaction_sequence, 1) catch return error.TransactionSequenceOverflow;
        std.debug.assert(self.undo.items.len == 0 and self.checkpoints.items.len == 0);
        self.dropLogs(0);
        self.originals.clearRetainingCapacity();
        self.transient.clearRetainingCapacity();
        self.warm_addresses.clearRetainingCapacity();
        self.test_loaded_addresses.clearRetainingCapacity();
        self.warm_storage.clearRetainingCapacity();
        self.touched.clearRetainingCapacity();
        self.created.clearRetainingCapacity();
        self.selfdestructed.clearRetainingCapacity();
        self.refund = 0;
        self.next_checkpoint = 0;
        self.test_scope = .{};
        self.next_test_scope = 0;
        self.ripemd_touched = false;
        self.storage_observer = null;
        self.sender = options.sender;
        self.recipient = options.recipient;
        self.coinbase = options.coinbase;
        self.warmth = options.warmth;
        self.fork = options.fork;
        self.profile = options.profile;
        self.identity = identity;
        self.finished = false;
        self.world.transaction_active = true;
        self.world.transaction_sequence = identity;
        errdefer self.abort();
        try self.seedWarmth(options.access_list);
    }

    fn seedWarmth(self: *Transaction, access_list: []const AccessListEntry) !void {
        if (self.warmth == .test_harness)
            try seedTestAccounts(&self.warm_addresses, &self.test_loaded_addresses, self.sender, self.recipient);
        for (access_list) |entry| {
            try self.warm_addresses.put(entry.address, {});
            for (entry.slots) |slot| try self.warm_storage.put(.{ .address = entry.address, .slot = slot }, {});
        }
    }

    // The two roles can be the same account in an isolated self-call.
    // Cooling changes its access cost while it stays loaded by the caller.
    fn seedTestAccounts(warm: *AddressSet, loaded: *AddressSet, sender: Address, recipient: ?Address) !void {
        for ([_]?Address{ sender, recipient }) |item| {
            const address = item orelse continue;
            try warm.put(address, {});
            try loaded.put(address, {});
        }
    }

    fn active(self: *const Transaction) !void {
        if (self.finished) return error.TransactionFinished;
    }

    pub inline fn observeStorage(self: *const Transaction, address: Address, slot: u256, write: bool) !void {
        if (self.storage_observer) |observer| try observer.observe(observer.context, address, slot, write);
    }

    pub fn checkpoint(self: *Transaction) !Checkpoint {
        try self.active();
        const next = std.math.add(u64, self.next_checkpoint, 1) catch return error.CheckpointOverflow;
        try self.checkpoints.append(self.allocator, .{
            .identity = next,
            .undo_len = self.undo.items.len,
            .logs_len = self.logs.items.len,
            .refund = self.refund,
        });
        self.next_checkpoint = next;
        return .{ .owner = self.world, .transaction = self.identity, .depth = self.checkpoints.items.len, .identity = next };
    }

    fn top(self: *const Transaction, token: Checkpoint) !journal.Mark {
        try self.active();
        if (token.owner != self.world or token.transaction != self.identity or
            self.checkpoints.items.len == 0 or token.depth != self.checkpoints.items.len) return error.InvalidCheckpoint;
        const mark = self.checkpoints.items[token.depth - 1];
        if (token.identity != mark.identity) return error.InvalidCheckpoint;
        return mark;
    }

    pub fn commitCheckpoint(self: *Transaction, token: Checkpoint) !void {
        _ = try self.top(token);
        self.checkpoints.items.len -= 1;
    }

    pub fn revertCheckpoint(self: *Transaction, token: Checkpoint) !void {
        const mark = try self.top(token);
        self.rollbackTo(mark.undo_len);
        self.dropLogs(mark.logs_len);
        self.refund = mark.refund;
        self.checkpoints.items.len -= 1;
    }

    /// Keep the pre-execution writes of a failed signed test transaction
    /// when the native frame reverts to report its error. The caller and
    /// trial still own the undo entries. Logs and refunds remain scoped.
    pub fn retainTestWrites(self: *Transaction) !void {
        try self.active();
        const marks = self.checkpoints.items;
        if (marks.len == 0) return error.InvalidCheckpoint;
        marks[marks.len - 1].undo_len = self.undo.items.len;
    }

    pub fn snapshotTestState(self: *const Transaction) !TestState {
        try self.active();
        if (self.world.source_guard != null) return error.TestStateRequiresLocalWorld;
        const view: TestState = .{
            .world = self.world.*,
            .active = .{
                .scope = self.test_scope,
                .originals = self.originals,
                .transient = self.transient,
                .warm_addresses = self.warm_addresses,
                .test_loaded_addresses = self.test_loaded_addresses,
                .warm_storage = self.warm_storage,
                .touched = self.touched,
                .created = self.created,
                .selfdestructed = self.selfdestructed,
                .refund = self.refund,
            },
        };
        return view.clone(self.allocator);
    }

    pub fn recordTestHostUndo(self: *Transaction, undo: journal.TestHostUndo) !void {
        try self.active();
        try self.undo.append(self.allocator, .{ .test_host = undo });
    }

    /// Open a transaction inside a test harness. Its world writes are still
    /// journaled to the enclosing test and must roll back if the harness reverts.
    pub fn beginTestTransaction(self: *Transaction, sender: Address, recipient: Address) !*journal.TestTransaction {
        try self.active();
        const sequence = std.math.add(u64, self.next_test_scope, 1) catch return error.TransactionSequenceOverflow;
        try self.undo.ensureUnusedCapacity(self.allocator, 1);
        const saved = try self.allocator.create(journal.TestTransaction);
        saved.* = .{ .active = .init(self.allocator), .undo_start = self.undo.items.len, .sender = sender, .recipient = recipient };
        errdefer saved.deinit(self.allocator);
        if (self.warmth == .test_harness)
            try seedTestAccounts(&saved.active.warm_addresses, &saved.active.test_loaded_addresses, sender, recipient);
        self.next_test_scope = sequence;
        saved.active.scope = .{ .transaction = self.identity, .frame = sequence };
        self.exchangeTestTransaction(saved);
        self.undo.appendAssumeCapacity(.{ .test_transaction_begin = saved });
        return saved;
    }

    fn exchangeTestTransaction(self: *Transaction, saved: *journal.TestTransaction) void {
        inline for (TestState.Active.maps) |name|
            std.mem.swap(@TypeOf(@field(self, name)), &@field(self, name), &@field(saved.active, name));
        std.mem.swap(i64, &self.refund, &saved.active.refund);
        std.mem.swap(TestState.Active.Scope, &self.test_scope, &saved.active.scope);
        std.mem.swap(Address, &self.sender, &saved.sender);
        std.mem.swap(?Address, &self.recipient, &saved.recipient);
        std.mem.swap(bool, &self.ripemd_touched, &saved.ripemd_touched);
    }

    pub fn endTestTransaction(self: *Transaction, saved: *journal.TestTransaction) !void {
        try self.finalizeAccounts(true);
        // Reserve before the exchange. On allocation failure the begin entry
        // still owns the child scope and the enclosing journal can unwind it.
        try saved.active.test_loaded_addresses.ensureUnusedCapacity(self.test_loaded_addresses.count());
        try saved.active.warm_addresses.ensureUnusedCapacity(self.warm_addresses.count());
        try saved.active.warm_storage.ensureUnusedCapacity(self.warm_storage.count());
        try self.undo.ensureUnusedCapacity(self.allocator, 1 + @as(usize, self.warm_addresses.count()) + self.warm_storage.count());
        const changes = self.undo.items[saved.undo_start + 1 ..];
        const replaced = for (changes) |entry| {
            if (entry == .test_exchange or entry == .test_state) break true;
        } else false;
        if (replaced) {
            // Ancestor rollback must re-enter the child's fork or snapshot.
            self.undo.appendAssumeCapacity(.{ .test_transaction_end = saved });
        } else {
            var keep = saved.undo_start;
            for (changes) |entry| switch (entry) {
                .transient, .warm_address, .warm_storage, .cooled_address, .cooled_storage, .touched, .created, .selfdestructed => {},
                else => {
                    self.undo.items[keep] = entry;
                    keep += 1;
                },
            };
            self.undo.items.len = keep;
        }
        self.exchangeTestTransaction(saved);
        defer if (!replaced) saved.deinit(self.allocator);
        // The harness retains previously cold accounts. Slots warmed by the
        // isolated execution carry back independently of account warmth.
        var addresses = saved.active.warm_addresses.keyIterator();
        while (addresses.next()) |address| {
            if (self.test_loaded_addresses.contains(address.*) or self.isWarmAccount(address.*)) continue;
            self.warm_addresses.putAssumeCapacity(address.*, {});
            self.undo.appendAssumeCapacity(.{ .warm_address = address.* });
        }
        var loaded = saved.active.test_loaded_addresses.keyIterator();
        while (loaded.next()) |address| self.test_loaded_addresses.putAssumeCapacity(address.*, {});
        var slots = saved.active.warm_storage.keyIterator();
        while (slots.next()) |key| {
            if (self.warm_storage.contains(key.*)) continue;
            self.warm_storage.putAssumeCapacity(key.*, {});
            self.undo.appendAssumeCapacity(.{ .warm_storage = key.* });
        }
    }

    fn finalizeAccounts(self: *Transaction, comptime journaled: bool) !void {
        var destroyed = self.selfdestructed.keyIterator();
        while (destroyed.next()) |addr| if (self.fork == .shanghai or self.created.contains(addr.*))
            try self.removeFinalAccount(addr.*, journaled);
        var touched = self.touched.keyIterator();
        while (touched.next()) |addr| try self.removeFinalEmptyAccount(addr.*, journaled);
        if (self.ripemd_touched) try self.removeFinalEmptyAccount(3, journaled);
    }

    fn removeFinalEmptyAccount(self: *Transaction, addr: Address, comptime journaled: bool) !void {
        if (self.world.accounts.getPtr(addr)) |target| {
            if (target.isEmpty()) try self.removeFinalAccount(addr, journaled);
        }
    }

    fn removeFinalAccount(self: *Transaction, addr: Address, comptime journaled: bool) !void {
        const saved = if (journaled) allocate: {
            if (!self.world.accounts.contains(addr)) return;
            try self.undo.ensureUnusedCapacity(self.allocator, 1);
            break :allocate try self.allocator.create(journal.RemovedAccount);
        } else {};
        const removed = self.world.accounts.fetchRemove(addr) orelse return;
        const complete = self.world.complete_storage.remove(addr);
        if (journaled) {
            saved.* = .{ .address = addr, .account = removed.value, .complete = complete };
            self.undo.appendAssumeCapacity(.{ .account_removed = saved });
        } else {
            var target = removed.value;
            target.deinit(self.allocator);
        }
    }

    pub fn coolTestAccesses(self: *Transaction) !void {
        try self.undo.ensureUnusedCapacity(self.allocator, @as(usize, self.warm_addresses.count()) + self.warm_storage.count());
        var addresses = self.warm_addresses.keyIterator();
        while (addresses.next()) |address| self.undo.appendAssumeCapacity(.{ .cooled_address = address.* });
        var slots = self.warm_storage.keyIterator();
        while (slots.next()) |slot| self.undo.appendAssumeCapacity(.{ .cooled_storage = slot.* });
        self.warm_addresses.clearRetainingCapacity();
        self.warm_storage.clearRetainingCapacity();
    }

    /// Exchange the live state with a parked fork. Both slots must remain at
    /// stable addresses until this transaction commits or aborts. The outgoing
    /// slot must be empty. Persistent accounts travel with the active world.
    pub fn exchangeTestState(self: *Transaction, from: *TestState, to: *TestState, persistent: []const Address) !void {
        try self.active();
        std.debug.assert(from != to and from.active != null and to.active != null);
        std.debug.assert(from.world.remote == null and from.world.accounts.count() == 0);
        std.debug.assert(self.world.source_guard == null and to.world.source_guard == null);
        const change = try self.allocator.create(journal.TestExchange);
        errdefer self.allocator.destroy(change);
        const moves = try self.allocator.alloc(journal.TestExchange.Transfer, persistent.len);
        errdefer self.allocator.free(moves);
        try self.undo.ensureUnusedCapacity(self.allocator, 1);
        try to.world.accounts.ensureUnusedCapacity(@intCast(persistent.len));
        try to.world.complete_storage.ensureUnusedCapacity(@intCast(persistent.len));

        var count: usize = 0;
        for (persistent) |address| {
            const entry = self.world.accounts.fetchRemove(address) orelse continue;
            const displaced = to.world.accounts.fetchPutAssumeCapacity(address, entry.value);
            moves[count] = .{
                .address = address,
                .from_complete = self.world.complete_storage.remove(address),
                .to_complete = to.world.complete_storage.contains(address),
                .displaced = if (displaced) |prior| prior.value else null,
            };
            to.world.complete_storage.putAssumeCapacity(address, {});
            count += 1;
        }
        change.* = .{ .from = from, .to = to, .accounts = moves, .count = count };
        // A fork can be parked in one harness call and selected in a later
        // transaction. Only its persistent world crosses that boundary.
        if (!std.meta.eql(to.active.?.scope, self.test_scope)) {
            change.stale_active = to.active;
            to.active = .init(self.allocator);
            to.active.?.scope = self.test_scope;
        }
        self.swapTestState(to);
        std.mem.swap(TestState, from, to);
        self.undo.appendAssumeCapacity(.{ .test_exchange = change });
    }

    fn rollbackTestExchange(self: *Transaction, change: *journal.TestExchange) void {
        std.mem.swap(TestState, change.from, change.to);
        self.swapTestState(change.to);
        if (change.stale_active) |previous| {
            change.to.active.?.deinit();
            change.to.active = previous;
            change.stale_active = null;
        }
        for (change.accounts[0..change.count]) |*move| {
            const address = move.address;
            const parked = &change.to.world;
            const entry = parked.accounts.fetchRemove(address).?;
            self.world.accounts.putAssumeCapacity(address, entry.value);
            if (move.from_complete) self.world.complete_storage.putAssumeCapacity(address, {});
            if (!move.to_complete) _ = parked.complete_storage.remove(address);
            if (move.displaced) |previous| {
                parked.accounts.putAssumeCapacity(address, previous);
                move.displaced = null;
            }
        }
        change.deinit(self.allocator);
    }

    /// Publish an owned local test state under the current checkpoint.
    /// The replacement's former contents transfer to the journal on success.
    pub fn replaceTestState(self: *Transaction, replacement: *TestState) !void {
        try self.active();
        if (self.world.source_guard != null or replacement.world.source_guard != null or
            replacement.world.transaction_active) return error.TestStateRequiresLocalWorld;
        if (replacement.world.allocator.ptr != self.allocator.ptr or replacement.world.allocator.vtable != self.allocator.vtable)
            return error.TestStateAllocatorMismatch;
        const previous = try self.allocator.create(TestState);
        errdefer self.allocator.destroy(previous);
        try self.undo.append(self.allocator, .{ .test_state = previous });
        previous.* = replacement.*;
        replacement.* = .{ .world = .init(self.allocator) };
        if (previous.active) |*active_state| {
            if (!std.meta.eql(active_state.scope, self.test_scope)) {
                active_state.deinit();
                active_state.* = .init(self.allocator);
                active_state.scope = self.test_scope;
            }
        }
        self.swapTestState(previous);
    }

    fn swapTestState(self: *Transaction, state_value: *TestState) void {
        std.mem.swap(@TypeOf(self.world.accounts), &self.world.accounts, &state_value.world.accounts);
        std.mem.swap(@TypeOf(self.world.complete_storage), &self.world.complete_storage, &state_value.world.complete_storage);
        std.mem.swap(@TypeOf(self.world.remote), &self.world.remote, &state_value.world.remote);
        if (state_value.active) |*active_state| {
            inline for (TestState.Active.maps) |name|
                std.mem.swap(@TypeOf(@field(self, name)), &@field(self, name), &@field(active_state, name));
            std.mem.swap(i64, &self.refund, &active_state.refund);
        }
    }

    pub fn abort(self: *Transaction) void {
        if (self.finished) return;
        self.rollbackTo(0);
        self.dropLogs(0);
        self.refund = 0;
        self.checkpoints.clearRetainingCapacity();
        self.ripemd_touched = false;
        self.finished = true;
        self.world.transaction_active = false;
    }

    /// Commit execution effects, delete created/selfdestructed accounts and
    /// clear touched EIP-161 empties. Fees belong to the transaction adapter.
    /// Committing a child uses commitCheckpoint and never finalizes accounts.
    pub fn commit(self: *Transaction) !void {
        try self.active();
        if (self.world.source_guard) |guard| {
            var touched = self.touched.keyIterator();
            while (touched.next()) |address| guard.account(address.*);
            if (self.ripemd_touched) guard.account(3);
        }
        try self.world.requireAvailable();
        if (self.checkpoints.items.len != 0) return error.ActiveCheckpoint;
        for (self.undo.items) |entry| switch (entry) {
            .account_removed => |change| {
                change.account.deinit(self.allocator);
                self.allocator.destroy(change);
            },
            .test_transaction_begin => |saved| saved.deinit(self.allocator),
            .code => |change| {
                var code = change.previous;
                code.deinit(self.allocator);
            },
            .storage => |change| {
                if (self.world.accounts.getPtr(change.key.address)) |target| {
                    if (target.storage.get(change.key.slot) == 0) _ = target.storage.remove(change.key.slot);
                    target.storage_revision +|= 1;
                }
            },
            .storage_reset => |change| {
                var previous = change.previous;
                previous.deinit();
                if (self.world.accounts.getPtr(change.address)) |target| target.storage_revision +|= 1;
            },
            .test_state => |state_value| {
                state_value.deinit();
                self.allocator.destroy(state_value);
            },
            .test_host => |change| change.finish(change.context, self.allocator, false),
            .test_exchange => |exchange| exchange.deinit(self.allocator),
            else => {},
        };
        self.undo.clearRetainingCapacity();
        try self.finalizeAccounts(false);
        self.transient.clearRetainingCapacity();
        self.finished = true;
        self.world.transaction_active = false;
    }

    fn account(self: *Transaction, address: Address) !*state.Account {
        // Each caller has already read the previous value through World. This
        // lookup only obtains its mutable journal target; auditing it again
        // would duplicate the same account read for every balance/nonce write.
        if (self.world.accounts.getPtr(address)) |existing| return existing;
        const sparse = self.world.source_guard != null or self.world.remote != null;
        if (sparse) {
            try self.world.requireAvailable();
            try self.world.complete_storage.ensureUnusedCapacity(1);
        }
        // Callers reserve undo capacity before publishing a new account.
        try self.world.accounts.ensureUnusedCapacity(1);
        self.world.accounts.putAssumeCapacity(address, .init(self.allocator));
        if (sparse) self.world.complete_storage.putAssumeCapacity(address, {});
        self.undo.appendAssumeCapacity(.{ .account_created = address });
        return self.world.accounts.getPtr(address).?;
    }

    pub fn setBalance(self: *Transaction, address: Address, balance: u256) !void {
        try self.active();
        const existing = self.world.findAccount(address);
        const previous = if (existing) |account_value| account_value.balance else 0;
        if (previous == balance) return;
        try self.undo.ensureUnusedCapacity(self.allocator, 2);
        // Reserving journal space cannot grow the independent account map.
        const target = existing orelse try self.account(address);
        self.undo.appendAssumeCapacity(.{ .balance = .{ .address = address, .previous = previous } });
        target.balance = balance;
    }

    pub fn setNonce(self: *Transaction, address: Address, nonce: u64) !void {
        try self.active();
        const existing = self.world.findAccount(address);
        const previous = if (existing) |account_value| account_value.nonce else 0;
        if (previous == nonce) return;
        try self.undo.ensureUnusedCapacity(self.allocator, 2);
        const target = existing orelse try self.account(address);
        self.undo.appendAssumeCapacity(.{ .nonce = .{ .address = address, .previous = previous } });
        target.nonce = nonce;
    }

    pub inline fn incrementNonce(self: *Transaction, address: Address) !void {
        try self.active();
        const existing = self.world.findAccount(address);
        const previous = if (existing) |account_value| account_value.nonce else 0;
        const nonce = std.math.add(u64, previous, 1) catch return error.NonceOverflow;
        try self.undo.ensureUnusedCapacity(self.allocator, 2);
        const target = existing orelse try self.account(address);
        self.undo.appendAssumeCapacity(.{ .nonce = .{ .address = address, .previous = previous } });
        target.nonce = nonce;
    }

    pub fn setCode(self: *Transaction, address: Address, code: []const u8) !void {
        try self.active();
        const existing = self.world.findAccount(address);
        if (std.mem.eql(u8, if (existing) |account_value| account_value.code.bytes else &.{}, code)) return;
        var owned = try state.Code.init(self.allocator, code);
        errdefer owned.deinit(self.allocator);
        try self.undo.ensureUnusedCapacity(self.allocator, 2);
        const target = existing orelse try self.account(address);
        self.undo.appendAssumeCapacity(.{ .code = .{ .address = address, .previous = target.code } });
        target.code = owned;
    }

    pub fn originalStorage(self: *Transaction, address: Address, slot: u256) !u256 {
        try self.active();
        return self.recordOriginalStorage(.{ .address = address, .slot = slot }, null);
    }

    /// null means the current world value is still the transaction original.
    pub fn knownOriginalStorage(self: *const Transaction, key: StorageKey) ?u256 {
        // Constructor storage has a zero original, even when a historical
        // empty account had storage before it was reset. Do not memoize this
        // override: a reverted creation restores the previous account.
        if (self.created.contains(key.address)) return 0;
        return self.originals.get(key);
    }

    fn recordOriginalStorage(self: *Transaction, key: StorageKey, current: ?u256) !u256 {
        if (self.created.contains(key.address)) return 0;
        const entry = try self.originals.getOrPut(key);
        if (entry.found_existing) return entry.value_ptr.*;
        errdefer _ = self.originals.remove(key);
        const value = current orelse read: {
            const value = self.world.getStorage(key.address, key.slot);
            try self.world.requireAvailable();
            break :read value;
        };
        entry.value_ptr.* = value;
        return value;
    }

    pub const StorageWrite = struct {
        key: StorageKey,
        read: state.StorageRead,
        original: u256,
        value: u256,
    };

    /// Read the slot and record its original value before a write. Use the
    /// returned borrow with this transaction before mutating the world again.
    pub inline fn prepareStorageWrite(self: *Transaction, address: Address, slot: u256, value: u256) !StorageWrite {
        try self.active();
        const key: StorageKey = .{ .address = address, .slot = slot };
        const read = self.world.readStorage(address, slot);
        try self.world.requireAvailable();
        return .{
            .key = key,
            .read = read,
            .original = if (read.value == value)
                self.knownOriginalStorage(key) orelse read.value
            else
                try self.recordOriginalStorage(key, read.value),
            .value = value,
        };
    }

    pub fn setStorage(self: *Transaction, address: Address, slot: u256, value: u256) !void {
        try self.applyStorageWrite(try self.prepareStorageWrite(address, slot, value));
    }

    /// Publish the prepared write and its undo entry after gas is charged.
    pub inline fn applyStorageWrite(self: *Transaction, write: StorageWrite) !void {
        try self.active();
        if (write.read.value == write.value) return;
        const mark = self.undo.items.len;
        errdefer self.rollbackTo(mark);
        try self.undo.ensureUnusedCapacity(self.allocator, if (write.read.account == null) 2 else 1);
        const target = write.read.value_ptr orelse slot: {
            const account_value = write.read.account orelse try self.account(write.key.address);
            try account_value.storage.ensureUnusedCapacity(1);
            const entry = account_value.storage.getOrPutAssumeCapacity(write.key.slot);
            std.debug.assert(!entry.found_existing);
            break :slot entry.value_ptr;
        };
        self.undo.appendAssumeCapacity(.{ .storage = .{
            .key = write.key,
            .previous = if (write.read.value_ptr != null) write.read.value else null,
        } });
        // Keep cleared entries until commit. Rollback can restore existing
        // entries without allocation, even after later writes consumed capacity.
        target.* = write.value;
    }

    pub fn transfer(self: *Transaction, sender: Address, recipient: Address, amount: u256) !void {
        try self.active();
        const balance = self.world.getBalance(sender);
        if (balance < amount) return error.InsufficientBalance;
        if (amount == 0) return;
        if (sender == recipient) return self.touch(sender);
        const received = std.math.add(u256, self.world.getBalance(recipient), amount) catch return error.BalanceOverflow;
        const mark = self.undo.items.len;
        errdefer self.rollbackTo(mark);
        try self.touch(sender);
        try self.touch(recipient);
        try self.setBalance(sender, balance - amount);
        try self.setBalance(recipient, received);
    }

    /// Transfer ownership of the previous storage map into the journal. A
    /// constructor starts with empty storage; revert restores the original map
    /// without allocating, while final commit frees that snapshot.
    pub fn clearStorage(self: *Transaction, address: Address) !void {
        try self.active();
        const found = self.world.findAccount(address);
        try self.world.requireAvailable();
        const target = found orelse return;
        const complete = (self.world.source_guard == null and self.world.remote == null) or self.world.complete_storage.contains(address);
        if (target.storage.count() == 0 and complete) return;
        if (!complete) try self.world.complete_storage.ensureUnusedCapacity(1);
        try self.undo.ensureUnusedCapacity(self.allocator, 1);
        self.undo.appendAssumeCapacity(.{ .storage_reset = .{ .address = address, .previous = target.storage, .complete = complete } });
        target.storage = .init(self.allocator);
        if (!complete) self.world.complete_storage.putAssumeCapacity(address, {});
    }

    pub fn getTransient(self: *const Transaction, address: Address, slot: u256) u256 {
        return self.transient.get(.{ .address = address, .slot = slot }) orelse 0;
    }

    pub fn setTransient(self: *Transaction, address: Address, slot: u256, value: u256) !void {
        try self.active();
        const key: StorageKey = .{ .address = address, .slot = slot };
        const previous = self.transient.get(key);
        if ((previous orelse 0) == value) return;
        try self.undo.ensureUnusedCapacity(self.allocator, 1);
        try self.transient.ensureUnusedCapacity(1);
        self.undo.appendAssumeCapacity(.{ .transient = .{ .key = key, .previous = previous } });
        self.transient.putAssumeCapacity(key, value);
    }

    pub fn isWarmAccount(self: *const Transaction, address: Address) bool {
        if (self.warmth == .system) return self.recipient == address or self.warm_addresses.contains(address);
        if (self.warmth == .transaction and (self.recipient == address or self.sender == address)) return true;
        if (address == self.coinbase or self.fork.isPrecompile(address)) return true;
        if (self.profile == .arbitrum_elara and @import("arb_dispatch.zig").isPrecompile(address)) return true;
        if (self.profile == .base_denim and @import("base_dispatch.zig").isStatic(address)) return true;
        return self.warm_addresses.contains(address);
    }

    pub fn isWarmStorage(self: *const Transaction, address: Address, slot: u256) bool {
        return self.warm_storage.contains(.{ .address = address, .slot = slot });
    }

    const Marker = enum { warm_address, touched, created, selfdestructed };
    fn markAddress(self: *Transaction, address: Address, kind: Marker) !bool {
        try self.active();
        const map = switch (kind) {
            .warm_address => &self.warm_addresses,
            .touched => &self.touched,
            .created => &self.created,
            .selfdestructed => &self.selfdestructed,
        };
        if (map.contains(address)) return false;
        try self.undo.ensureUnusedCapacity(self.allocator, 1);
        try map.ensureUnusedCapacity(1);
        self.undo.appendAssumeCapacity(switch (kind) {
            .warm_address => .{ .warm_address = address },
            .touched => .{ .touched = address },
            .created => .{ .created = address },
            .selfdestructed => .{ .selfdestructed = address },
        });
        map.putAssumeCapacity(address, {});
        return true;
    }

    pub fn warmAccount(self: *Transaction, address: Address) !bool {
        try self.active();
        if (self.isWarmAccount(address)) return false;
        if (self.track_test_access) try self.test_loaded_addresses.put(address, {});
        return self.markAddress(address, .warm_address);
    }

    /// Signed test transactions retain their accesses across enclosing call
    /// reverts. Do not journal these additions. Restart still clears both maps.
    /// Accounts already loaded by the caller keep their previous warmth, while
    /// storage slots merge independently, as for an isolated harness call.
    pub fn retainTestAccesses(self: *Transaction, nested: *const Transaction) !void {
        try self.active();
        try self.retainTestAccount(nested.sender);
        if (nested.recipient) |address| try self.retainTestAccount(address);
        var addresses = nested.warm_addresses.keyIterator();
        while (addresses.next()) |address| try self.retainTestAccount(address.*);
        var slots = nested.warm_storage.keyIterator();
        while (slots.next()) |slot| try self.warm_storage.put(slot.*, {});
    }

    fn retainTestAccount(self: *Transaction, address: Address) !void {
        if (self.isWarmAccount(address) or self.test_loaded_addresses.contains(address)) return;
        try self.test_loaded_addresses.put(address, {});
        try self.warm_addresses.put(address, {});
    }

    pub fn coolTestAccount(self: *Transaction, address: Address) !void {
        try self.active();
        var warm: std.ArrayList(StorageKey) = .empty;
        defer warm.deinit(self.allocator);
        var iterator = self.warm_storage.keyIterator();
        while (iterator.next()) |key| {
            if (key.address == address) try warm.append(self.allocator, key.*);
        }
        try self.undo.ensureUnusedCapacity(self.allocator, warm.items.len + 1);
        if (self.warm_addresses.remove(address)) self.undo.appendAssumeCapacity(.{ .cooled_address = address });
        for (warm.items) |key| {
            _ = self.warm_storage.remove(key);
            self.undo.appendAssumeCapacity(.{ .cooled_storage = key });
        }
    }
    pub fn touch(self: *Transaction, address: Address) !void {
        _ = try self.markAddress(address, .touched);
    }
    pub fn noteExecutionTouch(self: *Transaction, address: Address) void {
        std.debug.assert(!self.finished);
        if (address == 3) self.ripemd_touched = true;
    }
    pub fn markCreated(self: *Transaction, address: Address) !void {
        _ = try self.markAddress(address, .created);
    }
    pub fn markSelfdestructed(self: *Transaction, address: Address) !void {
        _ = try self.markAddress(address, .selfdestructed);
    }

    pub fn warmStorage(self: *Transaction, address: Address, slot: u256) !bool {
        try self.active();
        const key: StorageKey = .{ .address = address, .slot = slot };
        if (self.warm_storage.contains(key)) return false;
        try self.undo.ensureUnusedCapacity(self.allocator, 1);
        try self.warm_storage.ensureUnusedCapacity(1);
        self.undo.appendAssumeCapacity(.{ .warm_storage = key });
        self.warm_storage.putAssumeCapacity(key, {});
        return true;
    }

    pub fn addRefund(self: *Transaction, delta: i64) !void {
        try self.active();
        self.refund = std.math.add(i64, self.refund, delta) catch return error.RefundOverflow;
    }

    pub fn appendLog(self: *Transaction, address: Address, topics: []const u256, data: []const u8) !void {
        try self.active();
        if (topics.len > 4) return error.InvalidLogTopics;
        const owned = try self.allocator.dupe(u8, data);
        errdefer self.allocator.free(owned);
        var log: Log = .{ .address = address, .topic_count = @intCast(topics.len), .data = owned };
        @memcpy(log.topics[0..topics.len], topics);
        try self.logs.append(self.allocator, log);
    }

    fn dropLogs(self: *Transaction, length: usize) void {
        for (self.logs.items[length..]) |log| self.allocator.free(log.data);
        self.logs.items.len = length;
    }

    fn rollbackTo(self: *Transaction, length: usize) void {
        while (self.undo.items.len > length) {
            const entry = self.undo.pop().?;
            switch (entry) {
                .account_created => |address| {
                    var account_value = self.world.accounts.fetchRemove(address).?.value;
                    _ = self.world.complete_storage.remove(address);
                    account_value.deinit(self.allocator);
                },
                .account_removed => |change| {
                    self.world.accounts.putAssumeCapacity(change.address, change.account);
                    if (change.complete) self.world.complete_storage.putAssumeCapacity(change.address, {});
                    self.allocator.destroy(change);
                },
                .test_transaction_end => |saved| self.exchangeTestTransaction(saved),
                .test_transaction_begin => |saved| {
                    self.exchangeTestTransaction(saved);
                    saved.deinit(self.allocator);
                },
                .balance => |change| self.world.accounts.getPtr(change.address).?.balance = change.previous,
                .nonce => |change| self.world.accounts.getPtr(change.address).?.nonce = change.previous,
                .code => |change| {
                    const target = self.world.accounts.getPtr(change.address).?;
                    target.code.deinit(self.allocator);
                    target.code = change.previous;
                },
                .storage => |change| {
                    const slots = &self.world.accounts.getPtr(change.key.address).?.storage;
                    if (change.previous) |previous| slots.putAssumeCapacity(change.key.slot, previous) else _ = slots.remove(change.key.slot);
                },
                .storage_reset => |change| {
                    const target = self.world.accounts.getPtr(change.address).?;
                    target.storage.deinit();
                    target.storage = change.previous;
                    if (!change.complete) _ = self.world.complete_storage.remove(change.address);
                },
                .transient => |change| {
                    if (change.previous) |previous| self.transient.putAssumeCapacity(change.key, previous) else _ = self.transient.remove(change.key);
                },
                .warm_address => |address| _ = self.warm_addresses.remove(address),
                .warm_storage => |key| _ = self.warm_storage.remove(key),
                .cooled_address => |address| self.warm_addresses.putAssumeCapacity(address, {}),
                .cooled_storage => |key| self.warm_storage.putAssumeCapacity(key, {}),
                .touched => |address| _ = self.touched.remove(address),
                .created => |address| _ = self.created.remove(address),
                .selfdestructed => |address| _ = self.selfdestructed.remove(address),
                .test_state => |state_value| {
                    self.swapTestState(state_value);
                    state_value.deinit();
                    self.allocator.destroy(state_value);
                },
                .test_host => |change| change.finish(change.context, self.allocator, true),
                .test_exchange => |exchange| self.rollbackTestExchange(exchange),
            }
        }
    }
};

test "borrowed code survives clone rollback and replacement" {
    const allocator = std.testing.allocator;
    const original: []const u8 = &.{ 0x60, 0x5b, 0x5b, 0x00 };
    const replacement: []const u8 = &.{ 0x5f, 0x00 };
    var setup = state.World.init(allocator);
    defer setup.deinit();
    try setup.setCode(1, original);
    var clone = try setup.cloneBorrowingCode(allocator);
    defer clone.deinit();

    const shared = (try setup.getAnalyzedCode(1)).?;
    const copied = (try clone.getAnalyzedCode(1)).?;
    try std.testing.expect(shared.bytes.ptr == copied.bytes.ptr);
    try std.testing.expect(shared.jumpdests.ptr == copied.jumpdests.ptr);

    const options: Options = .{ .sender = 2, .recipient = 1 };
    var tx = try Transaction.init(&clone, options);
    defer tx.deinit();
    try tx.setCode(1, replacement);
    tx.abort();
    try std.testing.expect((try clone.getAnalyzedCode(1)).?.bytes.ptr == shared.bytes.ptr);

    try tx.restart(options);
    try tx.setCode(1, replacement);
    try tx.commit();
    try std.testing.expectEqualSlices(u8, replacement, clone.getCode(1));
    try std.testing.expectEqualSlices(u8, original, setup.getCode(1));
    try std.testing.expectEqualSlices(bool, &.{ false, false, true, false }, shared.jumpdests);
}
