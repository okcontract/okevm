// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const evm = @import("vm.zig");
const state = @import("state.zig");
const transaction = @import("transaction.zig");
const word = @import("word.zig");
const keccak = @import("keccak.zig");

fn observe(_: ?*anyopaque, _: evm.TraceEvent) void {}
const traces = [_]?evm.TraceFn{ null, observe };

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
        const bytes = word.toBigEndian(value);
        try self.bytes.appendSlice(std.testing.allocator, &bytes);
    }
};

test "transaction frames share original storage, warmness and refunds across reentry" {
    for (traces) |trace| {
        var world = state.World.init(std.testing.allocator);
        defer world.deinit();
        try world.setStorage(0x200, 7, 41);
        var tx = try transaction.Transaction.init(&world, .{ .sender = 0x100, .recipient = 0x200 });
        defer tx.deinit();
        var vm = try evm.Vm.init(std.testing.allocator, .{ .address = 0x200, .trace = trace });
        defer vm.deinit();
        var result = try vm.runTransactionFrame(&tx, &.{ 0x60, 42, 0x60, 7, 0x55 });
        try std.testing.expectEqual(@as(u64, 5006), result.gas_used);
        result = try vm.runTransactionFrame(&tx, &.{ 0x5f, 0x60, 7, 0x55 });
        try std.testing.expectEqual(@as(u64, 105), result.gas_used);
        try std.testing.expectEqual(@as(i64, 4800), result.gas_refund);
        result = try vm.runTransactionFrame(&tx, &.{ 0x60, 41, 0x60, 7, 0x55 });
        try std.testing.expectEqual(@as(u64, 106), result.gas_used);
        try std.testing.expectEqual(@as(i64, 2800), result.gas_refund);
        try std.testing.expectEqual(@as(u256, 41), world.getStorage(0x200, 7));
        try std.testing.expectEqual(@as(u256, 41), try tx.originalStorage(0x200, 7));
        try tx.commit();
    }
}

test "frame revert and exception restore shared effects but preserve prior frames" {
    for (traces) |trace| {
        for ([_]u8{ 0xfd, 0xfe }) |halt| {
            var world = state.World.init(std.testing.allocator);
            defer world.deinit();
            var tx = try transaction.Transaction.init(&world, .{ .sender = 0x100, .recipient = 0x200 });
            defer tx.deinit();
            var vm = try evm.Vm.init(std.testing.allocator, .{ .address = 0x200, .trace = trace });
            defer vm.deinit();
            _ = try vm.runTransactionFrame(&tx, &.{ 0x60, 7, 0x5f, 0x55, 0x60, 9, 0x5f, 0x5d, 0x5f, 0x5f, 0xa0 });
            const code = [_]u8{
                0x60, 8, 0x5f, 0x55, // change persistent storage
                0x60, 10, 0x5f, 0x5d, // change transient storage
                0x60, 1, 0x54, 0x50, // warm a new slot
                0x61, 3, 0, 0x31, 0x50, // warm another account
                0x5f, 0x5f, 0xa0, // append a log
                0x5f, 0x5f, halt,
            };
            const result = try vm.runTransactionFrame(&tx, &code);
            try std.testing.expectEqual(if (halt == 0xfd) evm.Status.revert else .exception, result.status);
            try std.testing.expectEqual(@as(u256, 7), world.getStorage(0x200, 0));
            try std.testing.expectEqual(@as(u256, 9), tx.getTransient(0x200, 0));
            try std.testing.expectEqual(@as(usize, 1), tx.logs.items.len);
            try std.testing.expectEqual(@as(state.Address, 0x200), tx.logs.items[0].address);
            try std.testing.expect(!tx.isWarmStorage(0x200, 1));
            try std.testing.expect(!tx.isWarmAccount(0x300));
            try std.testing.expect(tx.isWarmStorage(0x200, 0));
            vm.config.address = 0x300;
            const other = try vm.runTransactionFrame(&tx, &.{ 0x5f, 0x5c, 0x47, 0x5f, 0x54 });
            try std.testing.expectEqualSlices(u256, &.{ 0, 0, 0 }, other.stack);
            vm.config.address = 0x200;
            const reentry = try vm.runTransactionFrame(&tx, &.{ 0x5f, 0x5c, 0x5f, 0x54 });
            try std.testing.expectEqualSlices(u256, &.{ 9, 7 }, reentry.stack);
            try tx.commit();
        }
    }
}

test "account opcodes mask addresses, distinguish empty accounts and charge warm access" {
    var empty_hash: [32]u8 = undefined;
    keccak.hash(&.{}, &empty_hash);
    var code_hash: [32]u8 = undefined;
    keccak.hash(&.{ 0x60, 42, 0x00 }, &code_hash);
    const cases = .{
        .{ @as(u8, 0x31), @as(state.Address, 0x300), @as(u256, 77) },
        .{ @as(u8, 0x3b), @as(state.Address, 0x400), @as(u256, 3) },
        .{ @as(u8, 0x3f), @as(state.Address, 0x500), @as(u256, 0) },
        .{ @as(u8, 0x3f), @as(state.Address, 0x600), @as(u256, 0) },
        .{ @as(u8, 0x3f), @as(state.Address, 0x300), word.fromBigEndian(&empty_hash) },
        .{ @as(u8, 0x3f), @as(state.Address, 0x400), word.fromBigEndian(&code_hash) },
    };
    for (traces) |trace| {
        inline for (cases) |case| {
            var world = state.World.init(std.testing.allocator);
            defer world.deinit();
            try world.setBalance(0x300, 77);
            try world.setBalance(0x200, 88);
            try world.setCode(0x400, &.{ 0x60, 42, 0x00 });
            try world.setStorage(0x600, 1, 1); // EIP-161 emptiness ignores storage.
            var tx = try transaction.Transaction.init(&world, .{ .sender = 0x100, .recipient = 0x200 });
            defer tx.deinit();
            var program: Program = .{};
            defer program.deinit();
            try program.push((@as(u256, 1) << 255) | case[1]);
            try program.op(case[0]);
            try program.push(case[1]);
            try program.op(case[0]);
            try program.op(0x47);
            var vm = try evm.Vm.init(std.testing.allocator, .{ .address = 0x200, .self_balance = 999, .trace = trace });
            defer vm.deinit();
            const result = try vm.runTransactionFrame(&tx, program.bytes.items);
            try std.testing.expectEqual(evm.Status.success, result.status);
            try std.testing.expectEqual(@as(u64, 2711), result.gas_used);
            try std.testing.expectEqualSlices(u256, &.{ case[2], case[2], 88 }, result.stack);
            try std.testing.expect(tx.isWarmAccount(case[1]));
        }
    }
}

test "EXTCODECOPY pads source data and ignores huge offsets for empty ranges" {
    for (traces) |trace| {
        var world = state.World.init(std.testing.allocator);
        defer world.deinit();
        try world.setCode(0x300, &.{ 0x11, 0x22, 0x33 });
        var tx = try transaction.Transaction.init(&world, .{ .sender = 0x100, .recipient = 0x200 });
        defer tx.deinit();
        var program: Program = .{};
        defer program.deinit();
        for ([_]u256{ 5, 1, 0, 0x300 }) |value| try program.push(value);
        try program.op(0x3c);
        try program.push(5);
        try program.push(0);
        try program.op(0xf3);
        var vm = try evm.Vm.init(std.testing.allocator, .{ .address = 0x200, .trace = trace });
        defer vm.deinit();
        const result = try vm.runTransactionFrame(&tx, program.bytes.items);
        try std.testing.expectEqualSlices(u8, &.{ 0x22, 0x33, 0, 0, 0 }, result.output);
        try std.testing.expectEqual(@as(u64, 2624), result.gas_used);
        program.bytes.clearRetainingCapacity();
        for ([_]u256{ 0, std.math.maxInt(u256), std.math.maxInt(u256), 0x300 }) |value| try program.push(value);
        try program.op(0x3c);
        const empty = try vm.runTransactionFrame(&tx, program.bytes.items);
        try std.testing.expectEqual(evm.Status.success, empty.status);
        try std.testing.expectEqual(@as(u64, 112), empty.gas_used);
        try std.testing.expectEqual(@as(usize, 0), vm.memory.items.len);
    }
}

test "BLOCKHASH and BLOBHASH enforce their protocol index bounds" {
    for (traces) |trace| {
        var world = state.World.init(std.testing.allocator);
        defer world.deinit();
        var tx = try transaction.Transaction.init(&world, .{ .sender = 0x100, .recipient = 0x200 });
        defer tx.deinit();
        var program: Program = .{};
        defer program.deinit();
        for ([_]u256{ 255, 256, 511, 512, 513, std.math.maxInt(u256) }) |number| {
            try program.push(number);
            try program.op(0x40);
        }
        for ([_]u256{ 0, 1, 2, std.math.maxInt(u256) }) |index| {
            try program.push(index);
            try program.op(0x49);
        }
        var vm = try evm.Vm.init(std.testing.allocator, .{
            .address = 0x200,
            .trace = trace,
            .block_number = 512,
            .block_hashes = &.{ .{ .number = 255, .hash = 1 }, .{ .number = 256, .hash = 2 }, .{ .number = 511, .hash = 3 }, .{ .number = 512, .hash = 4 } },
            .blob_hashes = &.{ 5, 6 },
        });
        defer vm.deinit();
        const result = try vm.runTransactionFrame(&tx, program.bytes.items);
        try std.testing.expectEqualSlices(u256, &.{ 0, 2, 3, 0, 0, 0, 5, 6, 0, 0 }, result.stack);
        try std.testing.expectEqual(@as(u64, 162), result.gas_used);
    }
}

fn frameAllocationScenario(allocator: std.mem.Allocator) !void {
    var world = state.World.init(allocator);
    defer world.deinit();
    try world.setStorage(0x200, 0, 41);
    var tx = try transaction.Transaction.init(&world, .{ .sender = 0x100, .recipient = 0x200 });
    defer tx.deinit();
    var vm = try evm.Vm.init(allocator, .{ .address = 0x200 });
    defer vm.deinit();
    const result = vm.runTransactionFrame(&tx, &.{
        0x60, 42,   0x5f, 0x55,
        0x60, 9,    0x5f, 0x5d,
        0x61, 3,    0,    0x31,
        0x50, 0x60, 17,   0x5f,
        0x52, 0x60, 1,    0x60,
        32,   0x5f, 0xa1, 0x60,
        32,   0x5f, 0xf3,
    }) catch |err| {
        try std.testing.expectEqual(@as(u256, 41), world.getStorage(0x200, 0));
        try std.testing.expectEqual(@as(u256, 0), tx.getTransient(0x200, 0));
        try std.testing.expect(!tx.isWarmAccount(0x300));
        try std.testing.expectEqual(@as(usize, 0), tx.logs.items.len);
        try std.testing.expectEqual(@as(usize, 0), tx.checkpoints.items.len);
        try std.testing.expect(vm.transaction == null);
        return err;
    };
    try std.testing.expectEqual(evm.Status.success, result.status);
    try std.testing.expectEqual(@as(usize, 1), tx.logs.items.len);
    try std.testing.expectEqual(@as(u256, 1), tx.logs.items[0].topics[0]);
    try tx.commit();
}

test "host allocation failure rolls back the entire transaction frame" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, frameAllocationScenario, .{});
}
