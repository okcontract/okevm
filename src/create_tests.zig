// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const engine = @import("vm.zig");
const state = @import("state.zig");
const transaction = @import("transaction.zig");
const Executor = @import("executor.zig").Executor;
const addresses = @import("address.zig");
const word = @import("word.zig");
const sender: state.Address = 0x100;
const factory: state.Address = 0x200;
const beneficiary: state.Address = 0x300;
fn observe(_: ?*anyopaque, _: engine.TraceEvent) void {}
const traces = [_]?engine.TraceFn{ null, observe };
const init_store = [_]u8{ 0x60, 42, 0x5f, 0x55, 0x60, 0, 0x5f, 0x53, 0x60, 1, 0x5f, 0xf3 };

const Program = struct {
    bytes: std.ArrayList(u8) = .empty,
    fn deinit(self: *Program) void {
        self.bytes.deinit(std.testing.allocator);
    }
    fn op(self: *Program, opcode: u8) !void {
        try self.bytes.append(std.testing.allocator, opcode);
    }
    fn push(self: *Program, value: u256) !void {
        try self.op(0x7f);
        try self.bytes.appendSlice(std.testing.allocator, &word.toBigEndian(value));
    }
};

fn factoryCode(init_code: []const u8, create2: bool, value: u256, repeat: usize, halt: u8) !Program {
    var program: Program = .{};
    errdefer program.deinit();
    try program.push(init_code.len);
    try program.push(0); // Patched after the executable prefix is complete.
    try program.push(0);
    try program.op(0x39);
    for (0..repeat) |_| {
        if (create2) try program.push(17);
        try program.push(init_code.len);
        try program.push(0);
        try program.push(value);
        try program.op(if (create2) 0xf5 else 0xf0);
    }
    try program.op(0x3d);
    if (halt == 0xfd) {
        try program.push(0);
        try program.push(0);
    }
    try program.op(halt);
    @memcpy(program.bytes.items[34..66], &word.toBigEndian(program.bytes.items.len));
    try program.bytes.appendSlice(std.testing.allocator, init_code);
    return program;
}

test "root deployment installs code, initializes storage and preserves nonce on EVM failure" {
    for (traces) |trace| {
        var world = state.World.init(std.testing.allocator);
        defer world.deinit();
        try world.setBalance(sender, 100);
        var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = null });
        defer tx.deinit();
        var executor = Executor.init(std.testing.allocator, .{ .trace = trace });
        defer executor.deinit();
        const deployed = try executor.deploy(&tx, .{ .caller = sender, .init_code = &init_store, .value = 7 });
        try std.testing.expectEqual(engine.Status.success, deployed.execution.status);
        try std.testing.expectEqual(@as(u64, 22323), deployed.execution.gas_used);
        try std.testing.expectEqual(addresses.create(sender, 0), deployed.address);
        try std.testing.expectEqual(@as(u64, 1), world.getNonce(sender));
        try std.testing.expectEqual(@as(u64, 1), world.getNonce(deployed.address));
        try std.testing.expectEqual(@as(u256, 42), world.getStorage(deployed.address, 0));
        try std.testing.expectEqual(@as(u256, 7), world.getBalance(deployed.address));
        try std.testing.expectEqualSlices(u8, &.{0}, world.getCode(deployed.address));
        const failed = try executor.deploy(&tx, .{ .caller = sender, .init_code = &.{ 0x60, 42, 0x5f, 0x53, 0x60, 1, 0x5f, 0xfd }, .value = 9 });
        try std.testing.expectEqual(engine.Status.revert, failed.execution.status);
        try std.testing.expectEqualSlices(u8, &.{42}, failed.execution.output);
        try std.testing.expectEqual(@as(u64, 2), world.getNonce(sender));
        try std.testing.expect(!world.exists(failed.address));
        try std.testing.expectEqual(@as(u256, 93), world.getBalance(sender));
        try tx.commit();
        try std.testing.expectEqualSlices(u8, &.{0}, world.getCode(deployed.address));
    }
}

test "CREATE and CREATE2 initialize children and remain reversible by failed ancestors" {
    for (traces) |trace| {
        for ([_]bool{ false, true }) |create2| {
            for ([_]u8{ 0x00, 0xfd, 0xfe }) |halt| {
                var world = state.World.init(std.testing.allocator);
                defer world.deinit();
                try world.setBalance(factory, 100);
                try world.setNonce(factory, 9);
                var code = try factoryCode(&init_store, create2, 5, 1, halt);
                defer code.deinit();
                try world.setCode(factory, code.bytes.items);
                var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = factory });
                defer tx.deinit();
                var executor = Executor.init(std.testing.allocator, .{ .trace = trace });
                defer executor.deinit();
                const result = try executor.run(&tx, .{ .caller = sender, .to = factory });
                const address = if (create2) addresses.create2(factory, 17, &init_store) else addresses.create(factory, 9);
                if (halt == 0x00) {
                    try std.testing.expectEqual(engine.Status.success, result.status);
                    try std.testing.expectEqualSlices(u256, &.{ address, 0 }, result.stack);
                    try std.testing.expectEqual(@as(u64, 10), world.getNonce(factory));
                    try std.testing.expectEqual(@as(u64, 1), world.getNonce(address));
                    try std.testing.expectEqual(@as(u256, 42), world.getStorage(address, 0));
                    try std.testing.expectEqual(@as(u256, 5), world.getBalance(address));
                    try std.testing.expectEqualSlices(u8, &.{0}, world.getCode(address));
                    try std.testing.expect(tx.created.contains(address));
                    try std.testing.expect(tx.isWarmAccount(address));
                } else {
                    try std.testing.expectEqual(if (halt == 0xfd) engine.Status.revert else .exception, result.status);
                    try std.testing.expectEqual(@as(u64, 9), world.getNonce(factory));
                    try std.testing.expectEqual(@as(u256, 100), world.getBalance(factory));
                    try std.testing.expect(!world.exists(address));
                    try std.testing.expect(!tx.created.contains(address));
                    try std.testing.expect(!tx.isWarmAccount(address));
                }
            }
        }
    }
}

test "CREATE2 collisions consume forwarded gas and keep caller nonce and target warmness" {
    for (traces) |trace| {
        var world = state.World.init(std.testing.allocator);
        defer world.deinit();
        var code = try factoryCode(&init_store, true, 0, 2, 0x00);
        defer code.deinit();
        try world.setCode(factory, code.bytes.items);
        var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = factory });
        defer tx.deinit();
        var executor = Executor.init(std.testing.allocator, .{ .trace = trace });
        defer executor.deinit();
        const result = try executor.run(&tx, .{ .caller = sender, .to = factory });
        const address = addresses.create2(factory, 17, &init_store);
        try std.testing.expectEqualSlices(u256, &.{ address, 0, 0 }, result.stack);
        try std.testing.expectEqual(@as(u64, 2), world.getNonce(factory));
        try std.testing.expect(tx.isWarmAccount(address));
        try std.testing.expect(result.gas_remaining < 16_000);
        try std.testing.expectEqual(@as(u256, 42), world.getStorage(address, 0));
    }
}

test "code deposit enforces gas, EIP-170 size and EIP-3541 prefix boundaries" {
    for (traces) |trace| {
        for ([_]u64{ 217, 218 }) |gas| {
            var world = state.World.init(std.testing.allocator);
            defer world.deinit();
            var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = null });
            defer tx.deinit();
            var executor = Executor.init(std.testing.allocator, .{ .trace = trace });
            defer executor.deinit();
            const result = try executor.deploy(&tx, .{ .caller = sender, .init_code = &.{ 0x60, 0, 0x5f, 0x53, 0x60, 1, 0x5f, 0xf3 }, .gas_limit = gas });
            try std.testing.expectEqual(if (gas == 218) engine.Status.success else .exception, result.execution.status);
            try std.testing.expectEqual(gas, result.execution.gas_used);
            try std.testing.expectEqual(@as(u64, 1), world.getNonce(sender));
        }
        for ([_][]const u8{
            &.{ 0x60, 0xef, 0x5f, 0x53, 0x60, 1, 0x5f, 0xf3 },
            &.{ 0x61, 0x60, 1, 0x5f, 0xf3 },
        }, 0..) |init_code, index| {
            var world = state.World.init(std.testing.allocator);
            defer world.deinit();
            var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = null });
            defer tx.deinit();
            var executor = Executor.init(std.testing.allocator, .{ .trace = trace });
            defer executor.deinit();
            const deployed = try executor.deploy(&tx, .{ .caller = sender, .init_code = init_code, .gas_limit = 10_000_000 });
            try std.testing.expectEqual(engine.Status.exception, deployed.execution.status);
            try std.testing.expectEqual(@as(?engine.Fault, if (index == 0) .invalid_code_prefix else .out_of_gas), deployed.execution.reason);
            try std.testing.expectEqual(@as(u64, 0), deployed.execution.gas_remaining);
            try std.testing.expectEqual(@as(usize, 0), deployed.execution.output.len);
            try std.testing.expect(!world.exists(deployed.address));
        }
    }
}

test "Cancun SELFDESTRUCT preserves old code and storage and handles self beneficiaries without overflow" {
    for (traces) |trace| {
        for ([_]bool{ false, true }) |self| {
            var world = state.World.init(std.testing.allocator);
            defer world.deinit();
            const code: []const u8 = if (self) &.{ 0x30, 0xff, 0xfe } else &.{ 0x61, 3, 0, 0xff, 0xfe };
            const balance: u256 = if (self) std.math.maxInt(u256) else 100;
            try world.setBalance(factory, balance);
            try world.setCode(factory, code);
            try world.setStorage(factory, 0, 7);
            var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = factory });
            defer tx.deinit();
            var executor = Executor.init(std.testing.allocator, .{ .trace = trace });
            defer executor.deinit();
            const result = try executor.run(&tx, .{ .caller = sender, .to = factory });
            try std.testing.expectEqual(engine.Status.success, result.status);
            try std.testing.expectEqual(@as(u64, if (self) 5002 else 32603), result.gas_used);
            try tx.commit();
            try std.testing.expectEqualSlices(u8, code, world.getCode(factory));
            try std.testing.expectEqual(@as(u256, 7), world.getStorage(factory, 0));
            try std.testing.expectEqual(if (self) balance else 0, world.getBalance(factory));
            if (!self) try std.testing.expectEqual(balance, world.getBalance(beneficiary));
        }
    }
}

test "constructor SELFDESTRUCT deletes only at transaction finalization and can burn its own balance" {
    for (traces) |trace| {
        for ([_]bool{ false, true }) |self| {
            var world = state.World.init(std.testing.allocator);
            defer world.deinit();
            try world.setBalance(sender, 100);
            var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = null });
            defer tx.deinit();
            var executor = Executor.init(std.testing.allocator, .{ .trace = trace });
            defer executor.deinit();
            const code: []const u8 = if (self) &.{ 0x30, 0xff } else &.{ 0x61, 3, 0, 0xff };
            const deployed = try executor.deploy(&tx, .{ .caller = sender, .init_code = code, .value = 100 });
            try std.testing.expectEqual(engine.Status.success, deployed.execution.status);
            try std.testing.expect(world.exists(deployed.address));
            try std.testing.expect(tx.selfdestructed.contains(deployed.address));
            try std.testing.expectEqual(@as(u64, 1), world.getNonce(deployed.address));
            try tx.commit();
            try std.testing.expect(!world.exists(deployed.address));
            try std.testing.expectEqual(@as(u256, if (self) 0 else 100), world.getBalance(beneficiary));
            try std.testing.expectEqual(@as(u64, 1), world.getNonce(sender));
        }
    }
}

test "storage reset owns its snapshot and restores originals after a reverted creation" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try world.setStorage(factory, 3, 41);
    var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = factory });
    defer tx.deinit();
    try std.testing.expectEqual(@as(u256, 41), try tx.originalStorage(factory, 3));
    const checkpoint = try tx.checkpoint();
    try tx.clearStorage(factory);
    try tx.markCreated(factory);
    try std.testing.expectEqual(@as(u256, 0), try tx.originalStorage(factory, 3));
    try tx.setStorage(factory, 3, 42);
    try tx.revertCheckpoint(checkpoint);
    try std.testing.expectEqual(@as(u256, 41), world.getStorage(factory, 3));
    try std.testing.expectEqual(@as(u256, 41), try tx.originalStorage(factory, 3));
    try tx.touch(factory);
    try tx.commit(); // EIP-161 emptiness ignores storage.
    try std.testing.expect(!world.exists(factory));
}

fn deploymentAllocationScenario(allocator: std.mem.Allocator) !void {
    var world = state.World.init(allocator);
    defer world.deinit();
    try world.setBalance(sender, 100);
    const address = addresses.create(sender, 0);
    try world.setBalance(address, 7);
    try world.setStorage(address, 0, 41);
    var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = null });
    defer tx.deinit();
    // A cleared slot remains in the journal's concrete map until finalization.
    // It is logically empty and must not cause a storage collision.
    try tx.setStorage(address, 0, 0);
    var executor = Executor.init(allocator, .{});
    defer executor.deinit();
    const result = executor.deploy(&tx, .{ .caller = sender, .init_code = &init_store, .value = 5 }) catch |err| {
        try std.testing.expectEqual(@as(u64, 0), world.getNonce(sender));
        try std.testing.expectEqual(@as(u256, 100), world.getBalance(sender));
        try std.testing.expectEqual(@as(u256, 7), world.getBalance(address));
        try std.testing.expectEqual(@as(u256, 0), world.getStorage(address, 0));
        try std.testing.expectEqual(@as(u64, 0), world.getNonce(address));
        try std.testing.expect(!tx.created.contains(address));
        try std.testing.expect(!tx.isWarmAccount(address));
        try std.testing.expectEqual(@as(usize, 0), tx.checkpoints.items.len);
        return err;
    };
    try std.testing.expectEqual(engine.Status.success, result.execution.status);
    try std.testing.expectEqual(@as(u256, 42), world.getStorage(address, 0));
    try tx.commit();
    try std.testing.expectEqualSlices(u8, &.{0}, world.getCode(address));
}

test "deployment allocation failures preserve caller state and cleared-slot bookkeeping" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, deploymentAllocationScenario, .{});
}

test "creation rejects non-empty historical storage but permits balance-only and zero-slot accounts" {
    for (traces) |trace| {
        for ([_]bool{ false, true }) |occupied| {
            var world = state.World.init(std.testing.allocator);
            defer world.deinit();
            const address = addresses.create(sender, 0);
            try world.setBalance(sender, 100);
            try world.setBalance(address, 7);
            try world.setStorage(address, 3, if (occupied) 41 else 0);
            // The zero entry models a slot cleared inside the current journal.
            if (!occupied) try world.accounts.getPtr(address).?.storage.put(3, 0);
            try std.testing.expectEqual(occupied, world.creationCollision(address));
            var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = null });
            defer tx.deinit();
            var executor = Executor.init(std.testing.allocator, .{ .trace = trace });
            defer executor.deinit();
            const result = try executor.deploy(&tx, .{ .caller = sender, .init_code = &init_store, .value = 5, .gas_limit = 100_000 });
            try std.testing.expectEqual(@as(u64, 1), world.getNonce(sender));
            try std.testing.expect(tx.isWarmAccount(address));
            if (occupied) {
                try std.testing.expectEqual(engine.Status.exception, result.execution.status);
                try std.testing.expectEqual(engine.Fault.address_collision, result.execution.reason.?);
                try std.testing.expectEqual(@as(u64, 0), result.execution.gas_remaining);
                try std.testing.expectEqual(@as(u64, 0), world.getNonce(address));
                try std.testing.expectEqual(@as(u256, 41), world.getStorage(address, 3));
                try std.testing.expectEqual(@as(u256, 7), world.getBalance(address));
                try std.testing.expectEqual(@as(u256, 100), world.getBalance(sender));
                try std.testing.expect(!tx.created.contains(address));
            } else {
                try std.testing.expectEqual(engine.Status.success, result.execution.status);
                try std.testing.expectEqual(@as(u256, 42), world.getStorage(address, 0));
                try std.testing.expectEqual(@as(u256, 12), world.getBalance(address));
                try std.testing.expectEqual(@as(u256, 95), world.getBalance(sender));
            }
            try tx.commit();
        }
    }
}
