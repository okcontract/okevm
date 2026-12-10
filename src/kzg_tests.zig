// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const kzg = @import("crypto/kzg.zig");
const state = @import("state.zig");
const Transaction = @import("transaction.zig").Transaction;
const Executor = @import("executor.zig").Executor;
const engine = @import("vm.zig");

fn validInput() [192]u8 {
    // Constant polynomial 2: commitment = 2*G1, proof = infinity, z=1, y=2.
    var input: [192]u8 = @splat(0);
    _ = std.fmt.hexToBytes(input[96..144], "a572cbea904d67468808c8eb50a9450c9721db309128012543902d0ac358a62ae28f75bb8f1c7c42c39a8c5529bf0f4e") catch unreachable;
    std.crypto.hash.sha2.Sha256.hash(input[96..144], input[0..32], .{});
    input[0] = 1;
    input[63] = 1;
    input[95] = 2;
    input[144] = 0xc0;
    return input;
}

test "caller-owned crypto outlives sequential processors and distinct worlds" {
    var crypto: kzg.Context = .{};
    defer crypto.deinit();
    for (0..2) |_| {
        var world = state.World.init(std.testing.allocator);
        defer world.deinit();
        var processor = @import("processor.zig").Processor.initWithCrypto(&world, .{}, &crypto);
        defer processor.deinit();
        var usage: @import("tx_rules.zig").Usage = .{};
        const previous = crypto.settings;
        var receipt = switch (try processor.execute(.{ .sender = 0x100, .nonce = 0, .to = 10, .gas_limit = 120000, .data = &validInput() }, .{}, &usage)) {
            .executed => |receipt| receipt,
            .invalid => return error.UnexpectedInvalidTransaction,
        };
        defer receipt.deinit();
        try std.testing.expectEqual(engine.Status.success, receipt.status);
        try std.testing.expectEqual(@as(usize, 64), receipt.output.len);
        try std.testing.expect(crypto.settings != null);
        if (previous) |settings| try std.testing.expect(settings == crypto.settings.?);
        try std.testing.expect(processor.executor.crypto.settings == null);
        try std.testing.expectEqual(@as(u64, 1), world.getNonce(0x100));
    }
    // Neither processor destroyed the caller's setup; use it once more.
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(std.testing.allocator);
    var gas: u64 = 50000;
    try crypto.execute(std.testing.allocator, &validInput(), &gas, &output);
    try std.testing.expectEqual(@as(usize, 64), output.items.len);
}

test "KZG framing, scalar canonicality and versioned hash reject before setup allocation" {
    var context: kzg.Context = .{};
    defer context.deinit();
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(std.testing.allocator);
    var input = validInput();
    var gas: u64 = 49999;
    try std.testing.expectError(error.OutOfGas, context.execute(std.testing.allocator, &input, &gas, &output));
    for ([_]usize{ 0, 1, 31, 191 }) |size| {
        gas = 50000;
        try std.testing.expectError(error.InvalidPrecompileInput, context.execute(std.testing.allocator, input[0..size], &gas, &output));
    }
    const extended = input ++ [_]u8{0};
    gas = 50000;
    try std.testing.expectError(error.InvalidPrecompileInput, context.execute(std.testing.allocator, &extended, &gas, &output));
    input[0] = 0;
    gas = 50000;
    try std.testing.expectError(error.InvalidPrecompileInput, context.execute(std.testing.allocator, &input, &gas, &output));
    input = validInput();
    std.mem.writeInt(u256, input[32..64], kzg.scalar_modulus, .big);
    gas = 50000;
    try std.testing.expectError(error.InvalidPrecompileInput, context.execute(std.testing.allocator, &input, &gas, &output));
    try std.testing.expect(context.settings == null);
}

test "KZG output allocation failure leaves an owned reusable setup" {
    var context: kzg.Context = .{};
    defer context.deinit();
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(std.testing.allocator);
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var gas: u64 = 50000;
    try std.testing.expectError(error.OutOfMemory, context.execute(failing.allocator(), &validInput(), &gas, &output));
    try std.testing.expect(context.settings != null);
    try std.testing.expectEqual(@as(usize, 0), output.items.len);
    gas = 50000;
    try context.execute(std.testing.allocator, &validInput(), &gas, &output);
    try std.testing.expectEqual(@as(usize, 64), output.items.len);
}

fn allocationScenario(allocator: std.mem.Allocator) !void {
    var world = state.World.init(allocator);
    defer world.deinit();
    try world.setBalance(0x100, 10);
    var tx = try Transaction.init(&world, .{ .sender = 0x100, .recipient = 10 });
    defer tx.deinit();
    var executor = Executor.init(allocator, .{});
    defer executor.deinit();
    const input = validInput();
    const result = executor.run(&tx, .{ .caller = 0x100, .to = 10, .value = 1, .data = &input }) catch |err| {
        try std.testing.expectEqual(@as(u256, 10), world.getBalance(0x100));
        try std.testing.expect(!world.exists(10));
        try std.testing.expectEqual(@as(usize, 0), tx.checkpoints.items.len);
        try std.testing.expectEqual(@as(usize, 0), executor.depth);
        return err;
    };
    try std.testing.expectEqual(engine.Status.success, result.status);
    tx.abort();
    try std.testing.expectEqual(@as(u256, 10), world.getBalance(0x100));
    try std.testing.expect(!world.exists(10));
}

test "KZG host allocation failures restore value transfer and frame ownership" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationScenario, .{});
}
