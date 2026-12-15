// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const state = @import("state.zig");
const transaction = @import("transaction.zig");
const Transaction = transaction.Transaction;
const sender: state.Address = 0x100;
const recipient: state.Address = 0x200;
const external: state.Address = 0x300;

fn seed(world: *state.World) !void {
    try world.setBalance(sender, 100);
    try world.setNonce(sender, 3);
    try world.setCode(sender, &.{ 0x60, 42 });
    try world.setStorage(sender, 7, 41);
}

fn expectInitial(world: *state.World) !void {
    try std.testing.expectEqual(@as(u256, 100), world.getBalance(sender));
    try std.testing.expectEqual(@as(u64, 3), world.getNonce(sender));
    try std.testing.expectEqual(@as(u256, 41), world.getStorage(sender, 7));
    try std.testing.expectEqualSlices(u8, &.{ 0x60, 42 }, world.getCode(sender));
    try std.testing.expect(!world.exists(recipient));
}

test "prepared no-op writes report the original without journaling clean slots" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try world.setStorage(recipient, 1, 7);
    var tx = try Transaction.init(&world, .{ .sender = sender, .recipient = recipient });
    defer tx.deinit();

    const clean = try tx.prepareStorageWrite(recipient, 1, 7);
    try std.testing.expectEqual(@as(u256, 7), clean.original);
    try tx.applyStorageWrite(clean);
    try std.testing.expectEqual(@as(usize, 0), tx.originals.count());

    try tx.setStorage(recipient, 1, 8);
    const dirty = try tx.prepareStorageWrite(recipient, 1, 8);
    try std.testing.expectEqual(@as(u256, 8), dirty.read.value);
    try std.testing.expectEqual(@as(u256, 7), dirty.original);
}

test "nested commit remains reversible by its parent across every state scope" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try seed(&world);
    var tx = try Transaction.init(&world, .{ .sender = sender, .recipient = recipient });
    defer tx.deinit();
    const parent = try tx.checkpoint();
    try tx.setStorage(sender, 7, 42);
    const child = try tx.checkpoint();
    try tx.setStorage(sender, 7, 99);
    try tx.transfer(sender, recipient, 25);
    try tx.incrementNonce(sender);
    try tx.setCode(recipient, &.{0xfe});
    try tx.setTransient(sender, 1, 9);
    try tx.setTransient(recipient, 1, 11);
    _ = try tx.warmAccount(external);
    _ = try tx.warmStorage(recipient, 7);
    try tx.touch(recipient);
    try tx.markCreated(recipient);
    try tx.markSelfdestructed(recipient);
    try tx.appendLog(recipient, &.{ 1, 2 }, &.{ 3, 4 });
    try tx.addRefund(17);
    try tx.commitCheckpoint(child);
    try std.testing.expectEqual(@as(u256, 99), world.getStorage(sender, 7));
    try std.testing.expectEqual(@as(u256, 41), try tx.originalStorage(sender, 7));
    try std.testing.expectEqual(@as(u256, 75), world.getBalance(sender));
    try tx.revertCheckpoint(parent);
    try expectInitial(&world);
    try std.testing.expectEqual(@as(u256, 41), try tx.originalStorage(sender, 7));
    try std.testing.expectEqual(@as(u256, 0), tx.getTransient(sender, 1));
    try std.testing.expectEqual(@as(u256, 0), tx.getTransient(recipient, 1));
    try std.testing.expect(!tx.isWarmAccount(external));
    try std.testing.expect(!tx.isWarmStorage(recipient, 7));
    try std.testing.expect(tx.isWarmAccount(recipient));
    try std.testing.expect(!tx.touched.contains(recipient));
    try std.testing.expect(!tx.created.contains(recipient));
    try std.testing.expect(!tx.selfdestructed.contains(recipient));
    try std.testing.expectEqual(@as(i64, 0), tx.refund);
    try std.testing.expectEqual(@as(usize, 0), tx.logs.items.len);
}

test "local test snapshot replacement rolls back with the enclosing checkpoint" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try seed(&world);
    var tx = try Transaction.init(&world, .{ .sender = sender, .recipient = recipient });
    defer tx.deinit();

    try tx.setStorage(sender, 7, 42);
    try tx.setTransient(sender, 7, 43);
    _ = try tx.warmStorage(external, 7);
    var saved = try tx.snapshotTestState();
    defer saved.deinit();

    try tx.setStorage(sender, 7, 99);
    try tx.setTransient(sender, 7, 98);
    try tx.setStorage(external, 11, 1);
    try tx.coolTestAccount(external);
    const child = try tx.checkpoint();
    var restored = try saved.clone(std.testing.allocator);
    defer restored.deinit();
    try tx.replaceTestState(&restored);
    try std.testing.expectEqual(@as(u256, 42), world.getStorage(sender, 7));
    try std.testing.expectEqual(@as(u256, 43), tx.getTransient(sender, 7));
    try std.testing.expect(tx.isWarmStorage(external, 7));
    try std.testing.expect(!world.exists(external));
    try tx.revertCheckpoint(child);
    try std.testing.expectEqual(@as(u256, 99), world.getStorage(sender, 7));
    try std.testing.expectEqual(@as(u256, 98), tx.getTransient(sender, 7));
    try std.testing.expect(!tx.isWarmStorage(external, 7));
    try std.testing.expectEqual(@as(u256, 1), world.getStorage(external, 11));

    var committed = try saved.clone(std.testing.allocator);
    defer committed.deinit();
    try tx.replaceTestState(&committed);
    try tx.commit();
    try std.testing.expectEqual(@as(u256, 42), world.getStorage(sender, 7));
    try std.testing.expect(!world.exists(external));
}

test "transaction originals and transient ownership survive reentry then reset at the next entry" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try seed(&world);
    var first = try Transaction.init(&world, .{ .sender = sender, .recipient = recipient, .coinbase = external });
    defer first.deinit();
    const parent = try first.checkpoint();
    try first.setStorage(sender, 7, 42);
    try first.setTransient(sender, 3, 5);
    const child = try first.checkpoint();
    try first.setStorage(sender, 7, 55);
    try first.setTransient(sender, 3, 6);
    try first.setTransient(recipient, 3, 7);
    try first.revertCheckpoint(child);
    try std.testing.expectEqual(@as(u256, 42), world.getStorage(sender, 7));
    try std.testing.expectEqual(@as(u256, 41), try first.originalStorage(sender, 7));
    try std.testing.expectEqual(@as(u256, 5), first.getTransient(sender, 3));
    try std.testing.expectEqual(@as(u256, 0), first.getTransient(recipient, 3));
    try first.commitCheckpoint(parent);
    try first.commit();
    try std.testing.expectEqual(@as(u256, 0), first.getTransient(sender, 3));
    var second = try Transaction.init(&world, .{ .sender = sender, .recipient = recipient });
    defer second.deinit();
    try std.testing.expectEqual(@as(u256, 42), try second.originalStorage(sender, 7));
    try std.testing.expectEqual(@as(u256, 0), second.getTransient(sender, 3));
    try std.testing.expect(!second.isWarmAccount(external));
}

test "warm seed and checkpoint identity include world and transaction ownership" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    const slots = [_]u256{ 7, 9 };
    var first = try Transaction.init(&world, .{
        .sender = sender,
        .recipient = recipient,
        .coinbase = external,
        .access_list = &.{.{ .address = 0x400, .slots = &slots }},
    });
    defer first.deinit();
    try std.testing.expect(first.isWarmAccount(sender));
    try std.testing.expect(first.isWarmAccount(recipient));
    try std.testing.expect(first.isWarmAccount(external));
    for (1..11) |address| try std.testing.expect(first.isWarmAccount(@intCast(address)));
    try std.testing.expect(first.isWarmStorage(0x400, 7));
    try std.testing.expect(first.isWarmStorage(0x400, 9));
    const stale = try first.checkpoint();
    const inner = try first.checkpoint();
    try std.testing.expectError(error.InvalidCheckpoint, first.revertCheckpoint(stale));
    try first.revertCheckpoint(inner);
    try first.commitCheckpoint(stale);
    const replacement = try first.checkpoint();
    try std.testing.expectError(error.InvalidCheckpoint, first.revertCheckpoint(stale));
    try first.commitCheckpoint(replacement);
    try first.commit();
    var second = try Transaction.init(&world, .{ .sender = sender, .recipient = recipient });
    defer second.deinit();
    _ = try second.checkpoint();
    try std.testing.expectError(error.InvalidCheckpoint, second.revertCheckpoint(stale));
    var another = state.World.init(std.testing.allocator);
    defer another.deinit();
    var other = try Transaction.init(&another, .{ .sender = sender, .recipient = recipient });
    defer other.deinit();
    const foreign = try other.checkpoint();
    try std.testing.expectError(error.InvalidCheckpoint, second.commitCheckpoint(foreign));
    try std.testing.expectError(error.ActiveCheckpoint, second.commit());
}

test "code snapshots have one owner through replacement commit revert and abort" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try seed(&world);
    var tx = try Transaction.init(&world, .{ .sender = sender, .recipient = recipient });
    defer tx.deinit();
    try tx.setCode(sender, &.{0xaa});
    const child = try tx.checkpoint();
    try tx.setCode(sender, &.{0xbb});
    try tx.setCode(sender, &.{0xcc});
    try tx.revertCheckpoint(child);
    try std.testing.expectEqualSlices(u8, &.{0xaa}, world.getCode(sender));
    try tx.setStorage(sender, 7, 0);
    try tx.commit();
    try std.testing.expectEqualSlices(u8, &.{0xaa}, world.getCode(sender));
    try std.testing.expect(!world.accounts.getPtr(sender).?.storage.contains(7));
    try std.testing.expectError(error.TransactionFinished, tx.setNonce(sender, 9));
    var next = try Transaction.init(&world, .{ .sender = sender, .recipient = recipient });
    defer next.deinit();
    try next.setCode(sender, &.{0xdd});
    next.abort();
    try std.testing.expectEqualSlices(u8, &.{0xaa}, world.getCode(sender));
}

fn allocationScenario(allocator: std.mem.Allocator) !void {
    var world = state.World.init(allocator);
    defer world.deinit();
    try seed(&world);
    // Fill the account table so an incoming transfer can fail after its sender
    // debit. The transfer must undo that debit before returning the host error.
    var address: state.Address = 0x1000;
    while (world.accounts.count() < world.accounts.capacity() * 80 / 100) : (address += 1) {
        try world.setBalance(address, 1);
    }
    var tx = try Transaction.init(&world, .{ .sender = sender, .recipient = recipient });
    defer tx.deinit();
    tx.transfer(sender, recipient, 25) catch |err| {
        try expectInitial(&world);
        return err;
    };
    const steps = struct {
        fn run(context: *Transaction) !void {
            const parent = try context.checkpoint();
            try context.setStorage(sender, 7, 42);
            try context.setStorage(recipient, 8, 88);
            try context.setStorage(sender, 7, 0);
            try context.setTransient(sender, 7, 77);
            _ = try context.warmAccount(external);
            _ = try context.warmStorage(sender, 9);
            try context.touch(sender);
            try context.markCreated(recipient);
            try context.markSelfdestructed(recipient);
            try context.incrementNonce(sender);
            try context.setCode(sender, &.{0xab});
            const child = try context.checkpoint();
            try context.setCode(sender, &.{0xcd});
            try context.appendLog(sender, &.{ 1, 2 }, &.{ 3, 4, 5 });
            try context.addRefund(4800);
            try context.commitCheckpoint(child);
            try context.revertCheckpoint(parent);
        }
    };
    steps.run(&tx) catch |err| {
        tx.abort();
        try expectInitial(&world);
        return err;
    };
    tx.abort();
    try expectInitial(&world);
}

test "every allocation failure leaves journaled state restorable and leaks no ownership" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationScenario, .{});
}

test "world mutation guards and balance nonce refund errors are atomic" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try seed(&world);
    try world.setBalance(recipient, std.math.maxInt(u256));
    try world.setNonce(recipient, std.math.maxInt(u64));
    var tx = try Transaction.init(&world, .{ .sender = sender, .recipient = recipient });
    defer tx.deinit();
    try std.testing.expectError(error.WorldInUse, world.setBalance(sender, 1));
    try std.testing.expectError(error.WorldInUse, Transaction.init(&world, .{ .sender = sender, .recipient = recipient }));
    try std.testing.expectError(error.InsufficientBalance, tx.transfer(sender, recipient, 101));
    try std.testing.expectError(error.BalanceOverflow, tx.transfer(sender, recipient, 1));
    try std.testing.expectError(error.NonceOverflow, tx.incrementNonce(recipient));
    try std.testing.expectEqual(@as(u256, 100), world.getBalance(sender));
    try std.testing.expectEqual(std.math.maxInt(u256), world.getBalance(recipient));
    try tx.addRefund(std.math.maxInt(i64));
    try std.testing.expectError(error.RefundOverflow, tx.addRefund(1));
    try std.testing.expectEqual(std.math.maxInt(i64), tx.refund);
}

test "restart retains capacity while resetting transaction identity and every execution scope" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    var tx = try Transaction.init(&world, .{ .sender = sender, .recipient = recipient });
    defer tx.deinit();
    const stale = try tx.checkpoint();
    try tx.setStorage(recipient, 0, 42);
    try tx.setTransient(recipient, 0, 7);
    _ = try tx.warmAccount(external);
    _ = try tx.warmStorage(recipient, 0);
    try tx.appendLog(recipient, &.{1}, "data");
    try tx.addRefund(19);
    try tx.commitCheckpoint(stale);
    try tx.commit();
    const capacity = tx.undo.capacity;
    const identity = tx.identity;
    try tx.restart(.{ .sender = external, .recipient = null, .coinbase = 0x500, .access_list = &.{.{ .address = 0x600, .slots = &.{3} }} });
    try std.testing.expectEqual(capacity, tx.undo.capacity);
    try std.testing.expect(tx.identity > identity);
    try std.testing.expectEqual(@as(u256, 42), try tx.originalStorage(recipient, 0));
    try std.testing.expectEqual(@as(u256, 0), tx.getTransient(recipient, 0));
    try std.testing.expectEqual(@as(i64, 0), tx.refund);
    try std.testing.expectEqual(@as(usize, 0), tx.logs.items.len);
    try std.testing.expect(!tx.isWarmAccount(sender));
    try std.testing.expect(!tx.isWarmAccount(recipient));
    try std.testing.expect(tx.isWarmAccount(external));
    try std.testing.expect(tx.isWarmAccount(0x500));
    try std.testing.expect(tx.isWarmStorage(0x600, 3));
    try std.testing.expect(!tx.isWarmStorage(recipient, 0));
    const current = try tx.checkpoint();
    try std.testing.expectError(error.InvalidCheckpoint, tx.revertCheckpoint(stale));
    try std.testing.expectError(error.TransactionAlreadyActive, tx.restart(.{ .sender = sender, .recipient = recipient }));
    try tx.revertCheckpoint(current);
    tx.abort();
    var other = try Transaction.init(&world, .{ .sender = sender, .recipient = recipient });
    defer other.deinit();
    try std.testing.expectError(error.WorldInUse, tx.restart(.{ .sender = sender, .recipient = recipient }));
}

fn restartAllocationScenario(allocator: std.mem.Allocator) !void {
    var world = state.World.init(allocator);
    defer world.deinit();
    var tx = try Transaction.init(&world, .{ .sender = sender, .recipient = recipient });
    defer tx.deinit();
    tx.abort();
    tx.restart(.{ .sender = external, .recipient = null, .access_list = &.{.{ .address = 0x700, .slots = &.{ 1, 2, 3 } }} }) catch |err| {
        try std.testing.expect(tx.finished);
        try std.testing.expect(!world.transaction_active);
        try std.testing.expectEqual(@as(usize, 0), world.accounts.count());
        return err;
    };
    const checkpoint = try tx.checkpoint();
    try tx.setStorage(external, 0, 7);
    try tx.revertCheckpoint(checkpoint);
    tx.abort();
    try tx.restart(.{ .sender = sender, .recipient = recipient });
    try tx.commit();
}

test "restart allocation failures release the world and preserve ownership" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, restartAllocationScenario, .{});
}

test "only a test harness can cool its transaction sender and recipient" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    var tx = try Transaction.init(&world, .{ .sender = sender, .recipient = recipient });
    defer tx.deinit();
    for ([_]state.Address{ sender, recipient }) |address| {
        try tx.coolTestAccount(address);
        try std.testing.expect(tx.isWarmAccount(address));
    }
    tx.abort();
    try tx.restart(.{ .sender = sender, .recipient = recipient, .coinbase = external, .warmth = .test_harness });
    for ([_]state.Address{ sender, recipient }) |address| {
        try std.testing.expect(tx.isWarmAccount(address));
        try tx.coolTestAccount(address);
        try std.testing.expect(!tx.isWarmAccount(address));
        try std.testing.expect(tx.test_loaded_addresses.contains(address));
    }
    for ([_]state.Address{ external, 2 }) |address| {
        try tx.coolTestAccount(address);
        try std.testing.expect(tx.isWarmAccount(address));
    }
    tx.abort();
    try tx.restart(.{ .sender = sender, .recipient = recipient, .coinbase = external, .warmth = .system });
    try std.testing.expect(tx.isWarmAccount(recipient));
    try std.testing.expect(!tx.isWarmAccount(sender));
    try std.testing.expect(!tx.isWarmAccount(external));
    try std.testing.expect(!tx.isWarmAccount(2));
}

fn isolatedSelfCall(allocator: std.mem.Allocator) !void {
    var world = state.World.init(allocator);
    defer world.deinit();
    var tx = try Transaction.init(&world, .{ .sender = sender, .recipient = recipient, .warmth = .test_harness });
    defer tx.deinit();
    const enclosing = try tx.checkpoint();
    try tx.coolTestAccount(recipient);
    const child = tx.beginTestTransaction(recipient, recipient) catch |err| {
        try std.testing.expectEqual(sender, tx.sender);
        try std.testing.expectEqual(0, tx.test_scope.frame);
        try std.testing.expect(!tx.isWarmAccount(recipient));
        return err;
    };
    try std.testing.expect(tx.isWarmAccount(recipient));
    try tx.coolTestAccount(recipient);
    try std.testing.expect(!tx.isWarmAccount(recipient));
    try std.testing.expect(tx.test_loaded_addresses.contains(recipient));
    try std.testing.expect(try tx.warmAccount(recipient));
    try tx.endTestTransaction(child);
    try std.testing.expect(!tx.isWarmAccount(recipient));
    try tx.revertCheckpoint(enclosing);
    try std.testing.expect(tx.isWarmAccount(recipient));
}

test "isolated self-call warmth is scoped and allocation failures preserve the caller" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, isolatedSelfCall, .{});
}

test "isolated child accesses merge warm slots and preserve the harness's cold accounts" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    var tx = try Transaction.init(&world, .{ .sender = 0x100, .recipient = 0x200 });
    defer tx.deinit();
    tx.track_test_access = true;
    const enclosing = try tx.checkpoint();
    _ = try tx.warmAccount(0x300);
    try tx.coolTestAccesses();
    const child = try tx.beginTestTransaction(0x200, 0x500);
    _ = try tx.warmAccount(0x300);
    _ = try tx.warmAccount(0x400);
    _ = try tx.warmStorage(0x300, 42);
    try tx.endTestTransaction(child);
    try std.testing.expect(!tx.isWarmAccount(0x300));
    try std.testing.expect(tx.isWarmAccount(0x400));
    try std.testing.expect(tx.isWarmStorage(0x300, 42));
    try tx.revertCheckpoint(enclosing);
    try std.testing.expect(!tx.isWarmAccount(0x400));
    try std.testing.expect(!tx.isWarmStorage(0x300, 42));
}

test "retained test writes stay in the caller journal and exclude logs and refunds" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    var tx = try Transaction.init(&world, .{ .sender = sender, .recipient = recipient });
    defer tx.deinit();
    try std.testing.expectError(error.InvalidCheckpoint, tx.retainTestWrites());
    const parent = try tx.checkpoint();
    const native = try tx.checkpoint();
    try tx.incrementNonce(sender);
    try tx.appendLog(recipient, &.{}, "discarded");
    try tx.addRefund(1);
    try tx.retainTestWrites();
    try tx.setNonce(recipient, 4);
    try tx.revertCheckpoint(native);
    try std.testing.expectEqual(1, world.getNonce(sender));
    try std.testing.expectEqual(0, world.getNonce(recipient));
    try std.testing.expectEqual(0, tx.logs.items.len);
    try std.testing.expectEqual(0, tx.refund);
    try tx.revertCheckpoint(parent);
    try std.testing.expectEqual(0, world.getNonce(sender));
}

test "signed transaction warmth survives a call revert but ends with the trial" {
    const allocator = std.testing.allocator;
    var world = state.World.init(allocator);
    defer world.deinit();
    var tx = try Transaction.init(&world, .{ .sender = sender, .recipient = recipient });
    defer tx.deinit();
    tx.track_test_access = true;
    const prior = try tx.checkpoint();
    _ = try tx.warmAccount(external);
    try tx.revertCheckpoint(prior);

    var staged = state.World.init(allocator);
    defer staged.deinit();
    var nested = try Transaction.init(&staged, .{ .sender = 0x400, .recipient = external });
    defer nested.deinit();
    _ = try nested.warmAccount(0x500);
    _ = try nested.warmStorage(external, 42);
    try nested.commit();

    const enclosing = try tx.checkpoint();
    _ = try tx.warmAccount(0x600);
    try tx.retainTestAccesses(&nested);
    try tx.revertCheckpoint(enclosing);
    try std.testing.expect(tx.isWarmAccount(0x400));
    try std.testing.expect(tx.isWarmAccount(0x500));
    try std.testing.expect(!tx.isWarmAccount(0x600));
    try std.testing.expect(!tx.isWarmAccount(external));
    try std.testing.expect(tx.isWarmStorage(external, 42));
    tx.abort();
    try tx.restart(.{ .sender = sender, .recipient = recipient });
    try std.testing.expect(!tx.isWarmAccount(0x400));
    try std.testing.expect(!tx.isWarmAccount(0x500));
    try std.testing.expect(!tx.isWarmStorage(external, 42));
}

test "isolated test transactions finalize accounts and preserve an enclosing rollback" {
    const allocator = std.testing.allocator;
    var world = state.World.init(allocator);
    defer world.deinit();
    var tx = try transaction.Transaction.init(&world, .{ .sender = 1, .recipient = 2 });
    defer tx.deinit();
    const enclosing = try tx.checkpoint();
    try tx.setTransient(2, 7, 1);
    try tx.setNonce(33, 1);
    const saved = try tx.beginTestTransaction(2, 33);
    try std.testing.expectEqual(@as(u256, 0), tx.getTransient(2, 7));
    try tx.setTransient(2, 7, 2);
    try tx.markCreated(33);
    try tx.markSelfdestructed(33);
    try tx.endTestTransaction(saved);
    try std.testing.expect(!world.accounts.contains(33));
    try std.testing.expectEqual(@as(u256, 1), tx.getTransient(2, 7));
    try tx.revertCheckpoint(enclosing);
    try std.testing.expect(!world.accounts.contains(33));
    try std.testing.expectEqual(@as(u256, 0), tx.getTransient(2, 7));
}

test "a fork parked in a prior isolated call keeps storage and starts cold" {
    const allocator = std.testing.allocator;
    var world = state.World.init(allocator);
    defer world.deinit();
    var left: transaction.TestState = .{ .world = .init(allocator), .active = .init(allocator) };
    defer left.deinit();
    var right: transaction.TestState = .{ .world = .init(allocator), .active = .init(allocator) };
    defer right.deinit();
    var tx = try Transaction.init(&world, .{ .sender = sender, .recipient = recipient });
    defer tx.deinit();
    const mark = try tx.checkpoint();
    const first = try tx.beginTestTransaction(recipient, external);
    try tx.exchangeTestState(&left, &right, &.{});
    try tx.setStorage(external, 7, 9);
    try tx.setTransient(external, 7, 12);
    _ = try tx.warmStorage(external, 7);
    try tx.exchangeTestState(&right, &left, &.{});
    try tx.endTestTransaction(first);
    const second = try tx.beginTestTransaction(recipient, external);
    try tx.exchangeTestState(&left, &right, &.{});
    try std.testing.expectEqual(@as(u256, 9), world.getStorage(external, 7));
    try std.testing.expectEqual(@as(u256, 0), tx.getTransient(external, 7));
    try std.testing.expect(!tx.isWarmStorage(external, 7));
    try tx.endTestTransaction(second);
    try tx.revertCheckpoint(mark);
    try std.testing.expect(!world.exists(external));
    try std.testing.expect(!right.world.exists(external));
}
