// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const state = @import("state.zig");
const rules = @import("tx_rules.zig");
const Processor = @import("processor.zig").Processor;
const Receipt = @import("receipt.zig").Receipt;
const engine = @import("vm.zig");

const sender = 0x100;
const target = 0x200;
const beneficiary = 0x300;

fn executed(outcome: @import("processor.zig").Outcome) !Receipt {
    return switch (outcome) {
        .executed => |receipt| receipt,
        .invalid => |reason| {
            std.debug.print("unexpected invalid transaction: {s}\n", .{@tagName(reason)});
            return error.UnexpectedInvalidTransaction;
        },
    };
}

test "decoded dynamic-fee transfer pays effective price and burns only the base fee" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try world.setBalance(sender, 1_000_000);
    var processor = Processor.init(&world, .{});
    defer processor.deinit();
    var usage: rules.Usage = .{};
    const tx: rules.Decoded = .{ .kind = .dynamic_fee, .chain_id = 1, .sender = sender, .nonce = 0, .to = target, .value = 7, .gas_limit = 50000, .fee = .{ .dynamic = .{ .max_fee = 10, .max_priority_fee = 3 } } };
    var receipt = try executed(try processor.execute(tx, .{ .base_fee = 4, .coinbase = beneficiary }, &usage));
    defer receipt.deinit();
    try std.testing.expectEqual(engine.Status.success, receipt.status);
    try std.testing.expectEqual(@as(u64, 21000), receipt.gas_used);
    try std.testing.expectEqual(@as(u64, 29000), receipt.gas_remaining);
    try std.testing.expectEqual(@as(u256, 7), receipt.effective_gas_price);
    try std.testing.expectEqual(@as(u256, 852993), world.getBalance(sender));
    try std.testing.expectEqual(@as(u256, 7), world.getBalance(target));
    try std.testing.expectEqual(@as(u256, 63000), world.getBalance(beneficiary));
    try std.testing.expectEqual(@as(u64, 1), world.getNonce(sender));
    try std.testing.expectEqual(@as(u64, 21000), usage.gas);
    try std.testing.expect(!world.transaction_active);
}

test "EVM revert and exception retain transaction nonce and fees while restoring value" {
    for ([_][]const u8{ &.{ 0x5f, 0x5f, 0xfd }, &.{0xfe} }) |code| {
        var world = state.World.init(std.testing.allocator);
        defer world.deinit();
        try world.setBalance(sender, 1_000_000);
        try world.setCode(target, code);
        var processor = Processor.init(&world, .{});
        defer processor.deinit();
        var usage: rules.Usage = .{};
        var receipt = try executed(try processor.execute(.{ .sender = sender, .nonce = 0, .to = target, .value = 7, .gas_limit = 50000, .fee = .{ .legacy = 7 } }, .{ .base_fee = 4, .coinbase = beneficiary }, &usage));
        defer receipt.deinit();
        const expected: u64 = if (code.len == 1) 50000 else 21004;
        try std.testing.expectEqual(if (code.len == 1) engine.Status.exception else .revert, receipt.status);
        try std.testing.expectEqual(expected, receipt.gas_used);
        try std.testing.expectEqual(@as(u64, 1), world.getNonce(sender));
        try std.testing.expectEqual(@as(u256, 0), world.getBalance(target));
        try std.testing.expectEqual(@as(u256, 1_000_000) - @as(u256, expected) * 7, world.getBalance(sender));
        try std.testing.expectEqual(@as(u256, expected) * 3, world.getBalance(beneficiary));
        try std.testing.expectEqual(@as(usize, 0), receipt.logs.len);
    }
}

test "London refund cap includes intrinsic gas and settles net receipt gas" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try world.setBalance(sender, 1_000_000);
    try world.setCode(target, &.{ 0x5f, 0x5f, 0x55, 0x5f, 0x60, 1, 0x55 });
    try world.setStorage(target, 0, 1);
    try world.setStorage(target, 1, 1);
    var processor = Processor.init(&world, .{});
    defer processor.deinit();
    var usage: rules.Usage = .{};
    var receipt = try executed(try processor.execute(.{ .sender = sender, .nonce = 0, .to = target, .gas_limit = 100000, .fee = .{ .legacy = 1 } }, .{ .coinbase = beneficiary }, &usage));
    defer receipt.deinit();
    try std.testing.expectEqual(@as(i64, 9600), receipt.raw_refund);
    try std.testing.expectEqual(@as(u64, 6201), receipt.refunded_gas);
    try std.testing.expectEqual(@as(u64, 24808), receipt.gas_used);
    try std.testing.expectEqual(@as(u64, 24808), receipt.cumulative_gas_used);
    try std.testing.expectEqual(@as(u256, 1_000_000 - 24808), world.getBalance(sender));
    try std.testing.expectEqual(@as(u256, 24808), world.getBalance(beneficiary));
    try std.testing.expectEqual(@as(u256, 0), world.getStorage(target, 0));
    try std.testing.expectEqual(@as(u256, 0), world.getStorage(target, 1));
}

test "transaction creation meters initcode once and increments nonce once" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try world.setBalance(sender, 1_000_000);
    var processor = Processor.init(&world, .{});
    defer processor.deinit();
    var usage: rules.Usage = .{};
    var receipt = try executed(try processor.execute(.{ .sender = sender, .nonce = 0, .to = null, .data = &.{ 0x60, 1, 0x60, 0, 0xf3 }, .value = 7, .gas_limit = 100000, .fee = .{ .legacy = 1 } }, .{ .coinbase = beneficiary }, &usage));
    defer receipt.deinit();
    try std.testing.expectEqual(@as(u64, 53279), receipt.gas_used);
    const created = @import("address.zig").create(sender, 0);
    try std.testing.expectEqual(@as(?state.Address, created), receipt.created_address);
    try std.testing.expectEqual(@as(u64, 1), world.getNonce(sender));
    try std.testing.expectEqual(@as(u64, 1), world.getNonce(created));
    try std.testing.expectEqual(@as(u256, 7), world.getBalance(created));
    try std.testing.expectEqualSlices(u8, &.{0}, world.getCode(created));
}

test "host failure restores nonce, fees, value and block usage" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try world.setBalance(sender, 1_000_000);
    try world.setCode(target, &.{ 0x5f, 0x5f, 0x52 });
    var processor = Processor.init(&world, .{ .max_memory = 0 });
    defer processor.deinit();
    var usage: rules.Usage = .{};
    try std.testing.expectError(error.MemoryLimitExceeded, processor.execute(.{ .sender = sender, .nonce = 0, .to = target, .value = 7, .gas_limit = 50000, .fee = .{ .legacy = 7 } }, .{ .base_fee = 4, .coinbase = beneficiary }, &usage));
    try std.testing.expectEqual(@as(u256, 1_000_000), world.getBalance(sender));
    try std.testing.expectEqual(@as(u256, 0), world.getBalance(target));
    try std.testing.expectEqual(@as(u64, 0), world.getNonce(sender));
    try std.testing.expect(!world.exists(beneficiary));
    try std.testing.expectEqual(rules.Usage{}, usage);
    try std.testing.expect(!world.transaction_active);
    try std.testing.expect(processor.context.?.finished);
}

test "blob transaction burns actual blob fee while reserving affordability at its cap" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try world.setBalance(sender, 2_000_000);
    var processor = Processor.init(&world, .{});
    defer processor.deinit();
    var usage: rules.Usage = .{};
    const hashes = [_]u256{@as(u256, 1) << 248};
    var receipt = try executed(try processor.execute(.{ .kind = .blob, .chain_id = 1, .sender = sender, .nonce = 0, .to = target, .gas_limit = 50000, .fee = .{ .dynamic = .{ .max_fee = 10, .max_priority_fee = 3 } }, .blob = .{ .max_fee = 5, .hashes = &hashes } }, .{ .base_fee = 4, .coinbase = beneficiary, .blob_base_fee = 2 }, &usage));
    defer receipt.deinit();
    try std.testing.expectEqual(@as(u64, 131072), receipt.blob_gas_used);
    try std.testing.expectEqual(@as(u256, 2), receipt.blob_gas_price);
    try std.testing.expectEqual(@as(u256, 2_000_000 - 147000 - 262144), world.getBalance(sender));
    try std.testing.expectEqual(@as(u256, 63000), world.getBalance(beneficiary));
    try std.testing.expectEqual(@as(u64, 131072), usage.blob_gas);
}

test "validation is read-only and charges duplicate access-list entries" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try world.setBalance(sender, 1_000_000);
    const list = [_]@import("transaction.zig").AccessListEntry{ .{ .address = target, .slots = &.{ 0, 0 } }, .{ .address = target } };
    const tx: rules.Decoded = .{ .kind = .access_list, .chain_id = 1, .sender = sender, .nonce = 0, .to = target, .gas_limit = 100000, .access_list = &list };
    try std.testing.expectEqual(@as(u128, 21000 + 4800 + 3800), rules.intrinsic(tx));
    var bad = tx;
    bad.chain_id = 2;
    try std.testing.expectEqual(rules.Invalid.wrong_chain_id, rules.validate(&world, bad, .{}, .{}).invalid);
    bad = tx;
    bad.nonce = 1;
    try std.testing.expectEqual(rules.Invalid.nonce_mismatch, rules.validate(&world, bad, .{}, .{}).invalid);
    bad = tx;
    bad.fee = .{ .legacy = std.math.maxInt(u256) };
    try std.testing.expectEqual(rules.Invalid.insufficient_balance, rules.validate(&world, bad, .{}, .{}).invalid);
    try std.testing.expectEqual(@as(u64, 0), world.transaction_sequence);
    try std.testing.expectEqual(@as(u256, 1_000_000), world.getBalance(sender));
}

test "zero-tip finalization touches and deletes a preexisting empty beneficiary" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try world.setBalance(sender, 100000);
    try world.setNonce(beneficiary, 0);
    try std.testing.expect(world.exists(beneficiary));
    var processor = Processor.init(&world, .{});
    defer processor.deinit();
    var usage: rules.Usage = .{};
    var receipt = try executed(try processor.execute(.{ .sender = sender, .nonce = 0, .to = target, .gas_limit = 21000 }, .{ .coinbase = beneficiary }, &usage));
    defer receipt.deinit();
    try std.testing.expect(!world.exists(beneficiary));
    try std.testing.expectEqual(@as(u64, 1), world.getNonce(sender));
}

fn allocationScenario(allocator: std.mem.Allocator) !void {
    var world = state.World.init(allocator);
    defer world.deinit();
    try world.setBalance(sender, 1_000_000);
    try world.setCode(target, &.{ 0x60, 42, 0x5f, 0x53, 0x60, 0x99, 0x60, 1, 0x5f, 0xa1, 0x60, 1, 0x5f, 0xf3 });
    var processor = Processor.init(&world, .{});
    defer processor.deinit();
    var usage: rules.Usage = .{};
    const outcome = processor.execute(.{ .sender = sender, .nonce = 0, .to = target, .value = 7, .gas_limit = 100000, .fee = .{ .legacy = 7 } }, .{ .coinbase = beneficiary, .base_fee = 4 }, &usage) catch |err| {
        try std.testing.expectEqual(@as(u64, 0), world.getNonce(sender));
        try std.testing.expectEqual(@as(u256, 1_000_000), world.getBalance(sender));
        try std.testing.expectEqual(@as(u256, 0), world.getBalance(target));
        try std.testing.expect(!world.exists(beneficiary));
        try std.testing.expect(!world.transaction_active);
        try std.testing.expectEqual(rules.Usage{}, usage);
        return err;
    };
    var receipt = try executed(outcome);
    defer receipt.deinit();
    try std.testing.expectEqual(@as(usize, 1), receipt.logs.len);
    try std.testing.expectEqualSlices(u8, &.{42}, receipt.output);
    try std.testing.expectEqualSlices(u8, &.{42}, receipt.logs[0].data);
    try std.testing.expectEqual(@as(u256, 0x99), receipt.logs[0].topics[0]);
}

test "transaction/receipt allocation failures roll back fee and nonce settlement" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationScenario, .{});
}

test "owned receipt output and logs survive context and executor reuse" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try world.setBalance(sender, 1_000_000);
    try world.setCode(target, &.{ 0x60, 42, 0x5f, 0x53, 0x60, 0x99, 0x60, 1, 0x5f, 0xa1, 0x60, 1, 0x5f, 0xf3 });
    var processor = Processor.init(&world, .{});
    defer processor.deinit();
    var usage: rules.Usage = .{};
    var first = try executed(try processor.execute(.{ .sender = sender, .nonce = 0, .to = target, .gas_limit = 100000 }, .{}, &usage));
    defer first.deinit();
    const bloom = first.bloom;
    var second = try executed(try processor.execute(.{ .sender = sender, .nonce = 1, .to = beneficiary, .gas_limit = 21000 }, .{}, &usage));
    defer second.deinit();
    try std.testing.expectEqualSlices(u8, &.{42}, first.output);
    try std.testing.expectEqualSlices(u8, &.{42}, first.logs[0].data);
    try std.testing.expectEqualSlices(u8, &bloom, &first.bloom);
    try std.testing.expectEqual(@as(usize, 0), second.logs.len);
    try std.testing.expectEqual(first.gas_used + second.gas_used, second.cumulative_gas_used);
}

test "fee, intrinsic, sender and blob validation rejects without transaction entry" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try world.setBalance(sender, 1_000_000_000);
    const base: rules.Decoded = .{ .sender = sender, .nonce = 0, .to = target, .gas_limit = 50000, .fee = .{ .legacy = 7 } };
    var bad = base;
    bad.gas_limit = 20999;
    try std.testing.expectEqual(rules.Invalid.intrinsic_gas, rules.validate(&world, bad, .{}, .{}).invalid);
    bad = base;
    bad.gas_limit = 30_000_001;
    try std.testing.expectEqual(rules.Invalid.block_gas_limit, rules.validate(&world, bad, .{}, .{}).invalid);
    bad = base;
    bad.nonce = std.math.maxInt(u64);
    try std.testing.expectEqual(rules.Invalid.nonce_overflow, rules.validate(&world, bad, .{}, .{}).invalid);
    bad = base;
    bad.kind = .dynamic_fee;
    bad.chain_id = 1;
    bad.fee = .{ .dynamic = .{ .max_fee = 4, .max_priority_fee = 5 } };
    try std.testing.expectEqual(rules.Invalid.tip_above_fee_cap, rules.validate(&world, bad, .{}, .{}).invalid);
    bad.fee = .{ .dynamic = .{ .max_fee = 3, .max_priority_fee = 1 } };
    try std.testing.expectEqual(rules.Invalid.fee_cap_below_base_fee, rules.validate(&world, bad, .{ .base_fee = 4 }, .{}).invalid);
    bad = base;
    bad.kind = .blob;
    bad.chain_id = 1;
    bad.fee = .{ .dynamic = .{ .max_fee = 7, .max_priority_fee = 1 } };
    try std.testing.expectEqual(rules.Invalid.missing_blob_fields, rules.validate(&world, bad, .{}, .{}).invalid);
    bad.blob = .{ .max_fee = 1, .hashes = &.{} };
    try std.testing.expectEqual(rules.Invalid.blob_count, rules.validate(&world, bad, .{}, .{}).invalid);
    const hashes = [_]u256{@as(u256, 1) << 248};
    bad.blob = .{ .max_fee = 1, .hashes = &hashes };
    try std.testing.expectEqual(rules.Invalid.blob_fee_cap_below_base_fee, rules.validate(&world, bad, .{ .blob_base_fee = 2 }, .{}).invalid);
    bad.blob = .{ .max_fee = 1, .hashes = &.{0} };
    try std.testing.expectEqual(rules.Invalid.blob_version, rules.validate(&world, bad, .{}, .{}).invalid);
    bad.blob = .{ .max_fee = 1, .hashes = &hashes };
    bad.to = null;
    bad.gas_limit = 100000;
    try std.testing.expectEqual(rules.Invalid.blob_creation, rules.validate(&world, bad, .{}, .{}).invalid);
    bad = base;
    try world.setCode(sender, &.{0});
    try std.testing.expectEqual(rules.Invalid.sender_has_code, rules.validate(&world, bad, .{}, .{}).invalid);
    try std.testing.expectEqual(@as(u64, 0), world.transaction_sequence);
}

test "initcode word charge is part of transaction validity, including a zero-byte constructor" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try world.setBalance(sender, 1_000_000);
    var tx: rules.Decoded = .{ .sender = sender, .nonce = 0, .to = null, .gas_limit = 53005, .data = &.{0} };
    try std.testing.expectEqual(rules.Invalid.intrinsic_gas, rules.validate(&world, tx, .{}, .{}).invalid);
    tx.gas_limit = 53006;
    try std.testing.expectEqual(@as(u64, 53006), rules.validate(&world, tx, .{}, .{}).ready.intrinsic_gas);
    var processor = Processor.init(&world, .{});
    defer processor.deinit();
    var usage: rules.Usage = .{};
    var receipt = try executed(try processor.execute(tx, .{}, &usage));
    defer receipt.deinit();
    try std.testing.expectEqual(engine.Status.success, receipt.status);
    try std.testing.expectEqual(@as(u64, 53006), receipt.gas_used);
    try std.testing.expectEqual(@as(u64, 0), receipt.gas_remaining);
}

test "blob capacity is per block and an oversized list is rejected before fees" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try world.setBalance(sender, 1_000_000_000);
    const hashes: [7]u256 = @splat(@as(u256, 1) << 248);
    var tx: rules.Decoded = .{ .kind = .blob, .chain_id = 1, .sender = sender, .nonce = 0, .to = target, .gas_limit = 50000, .fee = .{ .dynamic = .{ .max_fee = 7, .max_priority_fee = 1 } }, .blob = .{ .max_fee = 1, .hashes = &hashes } };
    try std.testing.expectEqual(rules.Invalid.blob_count, rules.validate(&world, tx, .{}, .{}).invalid);
    tx.blob.?.hashes = hashes[0..1];
    try std.testing.expectEqual(rules.Invalid.blob_gas_limit, rules.validate(&world, tx, .{}, .{ .blob_gas = rules.max_blob_gas }).invalid);
    try std.testing.expectEqual(@as(u64, 0), world.transaction_sequence);
}

test "empty root preserves outer rollback, zero gas and precompile dispatch" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try world.setBalance(sender, 10);
    var context = try @import("transaction.zig").Transaction.init(&world, .{ .sender = sender, .recipient = target });
    defer context.deinit();
    var executor = @import("executor.zig").Executor.init(std.testing.allocator, .{});
    defer executor.deinit();
    const parent = try context.checkpoint();
    const result = try executor.run(&context, .{ .caller = sender, .to = target, .value = 7, .gas_limit = 0 });
    try std.testing.expectEqual(engine.Status.success, result.status);
    try std.testing.expectEqual(@as(u64, 0), result.gas_used);
    try std.testing.expectEqual(@as(u256, 7), world.getBalance(target));
    try std.testing.expectEqual(@as(usize, 0), executor.frames.items.len);
    try context.revertCheckpoint(parent);
    try std.testing.expectEqual(@as(u256, 10), world.getBalance(sender));
    try std.testing.expect(!world.exists(target));
    try std.testing.expectError(error.StaticValueTransfer, executor.run(&context, .{ .caller = sender, .to = target, .value = 1, .static = true }));
    try context.setBalance(target, std.math.maxInt(u256));
    try std.testing.expectError(error.BalanceOverflow, executor.run(&context, .{ .caller = sender, .to = target, .value = 1 }));
    try std.testing.expectEqual(@as(u256, 10), world.getBalance(sender));
    try std.testing.expectEqual(std.math.maxInt(u256), world.getBalance(target));
    const identity = try executor.run(&context, .{ .caller = sender, .to = 4, .gas_limit = 18, .data = &.{ 1, 2 } });
    try std.testing.expectEqual(engine.Status.success, identity.status);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2 }, identity.output);
    try std.testing.expectEqual(@as(u64, 18), identity.gas_used);
    try context.commit();
}

fn emptyAllocationScenario(allocator: std.mem.Allocator) !void {
    var world = state.World.init(allocator);
    defer world.deinit();
    try world.setBalance(sender, 1_000_000);
    var processor = Processor.init(&world, .{});
    defer processor.deinit();
    var usage: rules.Usage = .{};
    const outcome = processor.execute(.{ .sender = sender, .nonce = 0, .to = target, .value = 7, .gas_limit = 50000, .fee = .{ .legacy = 7 } }, .{ .base_fee = 4, .coinbase = beneficiary }, &usage) catch |err| {
        try std.testing.expectEqual(@as(u256, 1_000_000), world.getBalance(sender));
        try std.testing.expectEqual(@as(u64, 0), world.getNonce(sender));
        try std.testing.expect(!world.exists(target));
        try std.testing.expect(!world.transaction_active);
        try std.testing.expectEqual(@as(u64, 0), usage.gas);
        return err;
    };
    var receipt = try executed(outcome);
    defer receipt.deinit();
    try std.testing.expectEqual(@as(u256, 7), world.getBalance(target));
    try std.testing.expectEqual(@as(u64, 21000), receipt.gas_used);
}

test "empty-root transaction rolls nonce, fees and value back on every host allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, emptyAllocationScenario, .{});
}

test "test transaction requires only value and preserves signed gas price without paying fees" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    // BASEFEE, GASPRICE and the sender balance as seen during execution.
    try world.setCode(target, &.{ 0x48, 0x3a, 0x33, 0x31, 0x00 });
    var processor = Processor.init(&world, .{});
    defer processor.deinit();
    const block: rules.Block = .{ .coinbase = beneficiary, .base_fee = 11 };
    var env: @import("executor.zig").TestHost.Environment = .{ .coinbase = beneficiary, .base_fee = 11, .blob_base_fee = 1 };
    const tx: rules.Decoded = .{
        .kind = .dynamic_fee,
        .chain_id = 1,
        .sender = sender,
        .nonce = 0,
        .to = target,
        .value = 7,
        .gas_limit = 50000,
        .fee = .{ .dynamic = .{ .max_fee = 10, .max_priority_fee = 3 } },
    };
    try world.setBalance(sender, 6);
    try std.testing.expectEqual(rules.Invalid.insufficient_balance, (try processor.executeTest(tx, &env, &.{})).invalid);
    try std.testing.expectEqual(0, world.getNonce(sender));
    try world.setBalance(sender, 7);
    var usage: rules.Usage = .{};
    try std.testing.expectEqual(rules.Invalid.fee_cap_below_base_fee, (try processor.execute(tx, block, &usage)).invalid);
    try std.testing.expectEqual(rules.Invalid.insufficient_balance, (try processor.execute(tx, .{}, &usage)).invalid);
    const result = (try processor.executeTest(tx, &env, &.{})).executed;
    try std.testing.expectEqual(engine.Status.success, result.status);
    try std.testing.expectEqualSlices(u256, &.{ 0, 3, 0 }, result.stack);
    try std.testing.expectEqual(0, world.getBalance(sender));
    try std.testing.expectEqual(7, world.getBalance(target));
    try std.testing.expectEqual(0, world.getBalance(beneficiary));
    try std.testing.expectEqual(1, world.getNonce(sender));
    try std.testing.expectEqual(rules.Invalid.nonce_mismatch, (try processor.executeTest(tx, &env, &.{})).invalid);
    var next = tx;
    next.nonce = 1;
    next.value = 0;
    env.base_fee_overridden = true;
    env.gas_price_overridden = true;
    const overridden = (try processor.executeTest(next, &env, &.{})).executed;
    try std.testing.expectEqualSlices(u256, &.{ 11, 0, 0 }, overridden.stack);
}

test "test transaction meters gas and validates blob fees without requiring a fee reserve" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try world.setCode(target, &.{ 0x60, 0x01, 0x00 });
    var processor = Processor.init(&world, .{});
    defer processor.deinit();
    var tx: rules.Decoded = .{
        .kind = .blob,
        .chain_id = 1,
        .sender = sender,
        .nonce = 0,
        .to = target,
        .gas_limit = 21000,
        .fee = .{ .dynamic = .{ .max_fee = 7, .max_priority_fee = 8 } },
        .blob = .{ .max_fee = 1, .hashes = &.{@as(u256, 1) << 248} },
    };
    try std.testing.expectEqual(rules.Invalid.tip_above_fee_cap, (try processor.executeTest(tx, &.{ .blob_base_fee = 1 }, &.{})).invalid);
    tx.fee.dynamic.max_priority_fee = 2;
    try std.testing.expectEqual(rules.Invalid.blob_fee_cap_below_base_fee, (try processor.executeTest(tx, &.{ .blob_base_fee = 2 }, &.{})).invalid);
    const result = (try processor.executeTest(tx, &.{ .blob_base_fee = 1 }, &.{})).executed;
    try std.testing.expectEqual(engine.Status.exception, result.status);
    try std.testing.expectEqual(engine.Fault.out_of_gas, result.reason.?);
    try std.testing.expectEqual(1, world.getNonce(sender));
    try std.testing.expectEqual(0, world.getBalance(sender));
}
