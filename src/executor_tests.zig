// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const evm = @import("vm.zig");
const frame = @import("frame.zig");
const state = @import("state.zig");
const transaction = @import("transaction.zig");
const Executor = @import("executor.zig").Executor;
const TestHost = @import("executor.zig").TestHost;
const word = @import("word.zig");

fn observe(_: ?*anyopaque, _: evm.TraceEvent) void {}
fn unexpectedHostCall(_: ?*anyopaque, _: *transaction.Transaction, _: TestHost.Request, _: std.mem.Allocator, _: *std.ArrayList(u8)) !void {
    unreachable;
}
const traces = [_]?evm.TraceFn{ null, observe };
const sender: state.Address = 0x100;
const root: state.Address = 0x200;
const target: state.Address = 0x300;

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
    fn call(self: *Program, kind: frame.CallKind, address: state.Address, value: u256, gas: u256, output_size: usize) !void {
        for ([_]u256{ output_size, 0, 0, 0 }) |argument| try self.push(argument);
        if (kind == .call or kind == .callcode) try self.push(value);
        try self.push(address);
        try self.push(gas);
        try self.op(switch (kind) {
            .call => 0xf1,
            .callcode => 0xf2,
            .delegatecall => 0xf4,
            .staticcall => 0xfa,
        });
    }
    fn ret(self: *Program, size: usize) !void {
        try self.push(size);
        try self.push(0);
        try self.op(0xf3);
    }
};

test "a reverting frame cannot hide a failed read on a newly selected fork" {
    const allocator = std.testing.allocator;
    const Handler = struct {
        local: transaction.TestState,
        fork: transaction.TestState,

        fn select(ctx: ?*anyopaque, tx: *transaction.Transaction, _: TestHost.Request, _: std.mem.Allocator, _: *std.ArrayList(u8)) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            try tx.exchangeTestState(&self.local, &self.fork, &.{root});
        }
        fn account(_: *anyopaque, _: std.mem.Allocator, _: state.Address) anyerror!?state.RemoteAccount {
            return error.UpstreamRpcError;
        }
        fn slot(_: *anyopaque, _: std.mem.Allocator, _: state.Address, _: u256, _: [32]u8) anyerror!u256 {
            unreachable;
        }
        fn blockHash(_: *anyopaque, _: u256) anyerror!u256 {
            unreachable;
        }
    };
    var handler: Handler = .{
        .local = .{ .world = .init(allocator), .active = .init(allocator) },
        .fork = .{ .world = .init(allocator), .active = .init(allocator) },
    };
    defer handler.local.deinit();
    defer handler.fork.deinit();
    handler.fork.world.remote = .{ .source = .{
        .context = &handler,
        .account = Handler.account,
        .slot = Handler.slot,
        .block_hash = Handler.blockHash,
    } };
    var world = state.World.init(allocator);
    defer world.deinit();
    var program: Program = .{};
    defer program.deinit();
    try program.call(.call, target, 0, 100_000, 0);
    try program.push(0x400);
    try program.op(0x31); // BALANCE reads from the new fork.
    try program.push(0);
    try program.push(0);
    try program.op(0xfd); // REVERT restores the original world.
    try world.setCode(root, program.bytes.items);
    var executor = Executor.initWithTestHost(allocator, .{}, .{ .context = &handler, .addresses = &.{target}, .call = Handler.select });
    defer executor.deinit();
    var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = root });
    defer tx.deinit();
    try std.testing.expectError(error.UpstreamRpcError, executor.run(&tx, .{ .caller = sender, .to = root, .gas_limit = 200_000 }));
    try std.testing.expect(world.remote == null);
    try std.testing.expectEqual(0, tx.checkpoints.items.len);
    try tx.commit();

    // An unavailable root code read must not take the empty-code shortcut.
    world.remote = .{ .source = handler.fork.world.remote.?.source };
    try tx.restart(.{ .sender = sender, .recipient = 0x400 });
    try std.testing.expectError(error.UpstreamRpcError, executor.run(&tx, .{ .caller = sender, .to = 0x400, .gas_limit = 100_000 }));
}

test "test host calls use root and nested checkpoints" {
    const allocator = std.testing.allocator;
    const handler = struct {
        fn run(_: ?*anyopaque, tx: *transaction.Transaction, request: TestHost.Request, output_allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !void {
            try tx.setStorage(root, 1, 42);
            if (std.mem.eql(u8, request.data, &.{1})) return error.UnsupportedTestHostCall;
            try output.append(output_allocator, 42);
            if (std.mem.eql(u8, request.data, &.{2})) return error.TestHostReverted;
        }
    };
    var world = state.World.init(allocator);
    defer world.deinit();
    var program: Program = .{};
    defer program.deinit();
    try program.call(.call, target, 0, 100_000, 0);
    try program.push(0);
    try program.push(0);
    try program.op(0xfd);
    try world.setCode(root, program.bytes.items);
    var executor = Executor.initWithTestHost(allocator, .{}, .{ .addresses = &.{target}, .call = handler.run });
    defer executor.deinit();

    var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = root });
    defer tx.deinit();
    const inner = try executor.run(&tx, .{ .caller = sender, .to = root, .gas_limit = 200_000 });
    try std.testing.expectEqual(evm.Status.revert, inner.status);
    try std.testing.expectEqual(@as(u256, 0), world.getStorage(root, 1));
    try tx.commit();

    try tx.restart(.{ .sender = sender, .recipient = target });
    const direct: frame.Message = .{ .caller = sender, .to = target, .gas_limit = 100_000 };
    var unsupported = direct;
    unsupported.data = &.{1};
    try std.testing.expectError(error.UnsupportedTestHostCall, executor.run(&tx, unsupported));
    try std.testing.expectEqual(@as(u256, 0), world.getStorage(root, 1));
    var reverting = direct;
    reverting.data = &.{2};
    const reverted = try executor.run(&tx, reverting);
    try std.testing.expectEqual(evm.Status.revert, reverted.status);
    try std.testing.expectEqualSlices(u8, &.{42}, reverted.output);
    try std.testing.expectEqual(@as(u256, 0), world.getStorage(root, 1));
    const result = try executor.run(&tx, direct);
    try std.testing.expectEqualSlices(u8, &.{42}, result.output);
    try tx.commit();
    try std.testing.expectEqual(@as(u256, 42), world.getStorage(root, 1));
}

test "test host sees caller gas including unused forwarded gas" {
    const Capture = struct {
        fn call(context: ?*anyopaque, _: *transaction.Transaction, request: TestHost.Request, _: std.mem.Allocator, _: *std.ArrayList(u8)) !void {
            const gas: *?u64 = @ptrCast(@alignCast(context.?));
            gas.* = request.caller_gas_left;
        }
    };
    const allocator = std.testing.allocator;
    var observed: ?u64 = null;
    var paused = false;
    var executor = Executor.initWithTestHost(allocator, .{}, .{
        .addresses = &.{target},
        .context = &observed,
        .call = Capture.call,
        .pause_gas = &paused,
    });
    defer executor.deinit();
    for ([_]u256{ 100, 100_000, std.math.maxInt(u256) }) |forwarded| {
        var world = state.World.init(allocator);
        defer world.deinit();
        var program: Program = .{};
        defer program.deinit();
        try program.call(.call, target, 0, forwarded, 0);
        try world.setCode(root, program.bytes.items);
        for ([_]bool{ false, true }) |pause| {
            paused = pause;
            observed = null;
            var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = root });
            defer tx.deinit();
            const result = try executor.run(&tx, .{ .caller = sender, .to = root, .gas_limit = 200_000 });
            try std.testing.expectEqual(evm.Status.success, result.status);
            try std.testing.expectEqual(result.gas_remaining, observed.?);
        }
        var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = target });
        defer tx.deinit();
        _ = try executor.run(&tx, .{ .caller = sender, .to = target });
        try std.testing.expectEqual(null, observed);
    }
}

test "host requests distinguish delegated code and report entered creations" {
    const Capture = struct {
        const implementation = 0x400;
        calls: usize = 0,
        created: ?state.Address = null,

        fn call(context: ?*anyopaque, _: *transaction.Transaction, request: TestHost.Request, _: std.mem.Allocator, _: *std.ArrayList(u8)) !void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            try std.testing.expectEqual(root, request.caller);
            try std.testing.expectEqual(implementation, request.caller_code.?);
            self.calls += 1;
        }

        fn enter(context: ?*anyopaque, entry: TestHost.CreationEntry) !void {
            const self: *@This() = @ptrCast(@alignCast(context.?));
            try std.testing.expectEqual(root, entry.creator);
            try std.testing.expectEqual(implementation, entry.creator_code);
            try std.testing.expectEqual(2, entry.depth);
            self.created = entry.address;
        }
    };
    const allocator = std.testing.allocator;
    var capture: Capture = .{};
    var executor = Executor.initWithTestHost(allocator, .{}, .{
        .addresses = &.{target},
        .context = &capture,
        .call = Capture.call,
        .enter_creation = Capture.enter,
    });
    defer executor.deinit();
    var world = state.World.init(allocator);
    defer world.deinit();
    var delegated: Program = .{};
    defer delegated.deinit();
    try delegated.call(.call, target, 0, 10_000, 0);
    for (0..3) |_| try delegated.push(0);
    try delegated.op(0xf0); // CREATE with empty init code
    try world.setCode(Capture.implementation, delegated.bytes.items);
    var program: Program = .{};
    defer program.deinit();
    try program.call(.delegatecall, Capture.implementation, 0, 100_000, 0);
    try world.setCode(root, program.bytes.items);
    var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = root });
    defer tx.deinit();
    const result = try executor.run(&tx, .{ .caller = sender, .to = root });
    try std.testing.expectEqual(evm.Status.success, result.status);
    try std.testing.expectEqual(1, capture.calls);
    try std.testing.expectEqual(@import("address.zig").create(root, 0), capture.created.?);
}

test "oversized Solidity suite deployment preserves protocol creation limits" {
    const allocator = std.testing.allocator;
    const handler = struct {
        fn run(_: ?*anyopaque, _: *transaction.Transaction, _: TestHost.Request, _: std.mem.Allocator, _: *std.ArrayList(u8)) !void {}
    };
    var world = state.World.init(allocator);
    defer world.deinit();
    var executor = Executor.initWithTestHost(allocator, .{}, .{ .addresses = &.{target}, .call = handler.run });
    defer executor.deinit();
    var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = null });
    defer tx.deinit();
    // The harness returns 24,577 zero bytes. Padding also exceeds EIP-3860.
    const code = try allocator.alloc(u8, 49_153);
    defer allocator.free(code);
    @memset(code, 0);
    @memcpy(code[0..5], &[_]u8{ 0x61, 0x60, 0x01, 0x5f, 0xf3 });
    const normal = try executor.deploy(&tx, .{ .caller = sender, .init_code = code[0..5], .gas_limit = 6_000_000 });
    try std.testing.expectEqual(evm.Status.exception, normal.execution.status);
    const oversized: frame.Deployment = .{ .caller = sender, .init_code = code, .gas_limit = 6_000_000 };
    try std.testing.expectError(error.InitCodeTooLarge, executor.deploy(&tx, oversized));
    const suite = try executor.deployTestSuite(&tx, oversized);
    try std.testing.expectEqual(evm.Status.success, suite.execution.status);
    try tx.commit();
    try std.testing.expectEqual(@as(usize, 24_577), world.getCode(suite.address).len);
}

test "test environment is visible to resumed frames and the host observes child logs" {
    const allocator = std.testing.allocator;
    const child: state.Address = 0x400;
    const Handler = struct {
        environment: TestHost.Environment = .{ .timestamp = 1 },
        observed: bool = false,

        fn run(opaque_context: ?*anyopaque, _: *transaction.Transaction, _: TestHost.Request, _: std.mem.Allocator, _: *std.ArrayList(u8)) !void {
            const self: *@This() = @ptrCast(@alignCast(opaque_context.?));
            self.environment.timestamp = 77;
        }

        fn complete(opaque_context: ?*anyopaque, call: TestHost.Completion, _: std.mem.Allocator, _: *std.ArrayList(u8)) !evm.Status {
            const self: *@This() = @ptrCast(@alignCast(opaque_context.?));
            try std.testing.expectEqual(evm.Status.success, call.status);
            try std.testing.expectEqual(@as(usize, 1), call.logs.len);
            try std.testing.expectEqual(child, call.logs[0].address);
            try std.testing.expectEqualSlices(u8, &word.toBigEndian(77), call.logs[0].data);
            try std.testing.expect(call.gas.limit > call.gas.remaining);
            self.observed = true;
            return call.status;
        }
    };
    var handler: Handler = .{};
    var world = state.World.init(allocator);
    defer world.deinit();
    try world.setCode(child, &.{ 0x42, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xa0, 0x00 });
    var program: Program = .{};
    defer program.deinit();
    try program.call(.call, target, 0, 100_000, 0);
    try program.op(0x50);
    try program.call(.call, child, 0, 100_000, 0);
    try program.op(0x50);
    try program.op(0x42);
    try program.op(0x5f);
    try program.op(0x52);
    try program.ret(32);
    try world.setCode(root, program.bytes.items);

    var executor = Executor.initWithTestHost(allocator, .{}, .{
        .addresses = &.{target},
        .context = &handler,
        .environment = &handler.environment,
        .call = Handler.run,
        .after_call = Handler.complete,
    });
    defer executor.deinit();
    var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = root });
    defer tx.deinit();
    const result = try executor.run(&tx, .{ .caller = sender, .to = root, .gas_limit = 300_000 });
    try std.testing.expectEqual(evm.Status.success, result.status);
    try std.testing.expectEqualSlices(u8, &word.toBigEndian(77), result.output);
    try std.testing.expect(handler.observed);
    try tx.commit();
}

test "test frames follow changed rules and use separate Arbitrum block numbers" {
    const allocator = std.testing.allocator;
    const Handler = struct {
        environment: TestHost.Environment = .{},

        fn changeRules(opaque_context: ?*anyopaque, _: *transaction.Transaction, _: TestHost.Request, _: std.mem.Allocator, _: *std.ArrayList(u8)) !void {
            const self: *@This() = @ptrCast(@alignCast(opaque_context.?));
            self.environment.rules = .{ .fork = .osaka, .profile = .arbitrum_elara };
            self.environment.chain_id = 42161;
            self.environment.block_number = 25_000_000;
            self.environment.arbitrum = .{ .block_number = 520_000_000 };
        }
    };
    var handler: Handler = .{};
    var world = state.World.init(allocator);
    defer world.deinit();
    const arb = @import("arb_native.zig");
    try world.setNonce(arb.state_address, 1);
    try world.setStorage(arb.state_address, arb.version_slot, 61);

    var program: Program = .{};
    defer program.deinit();
    try program.call(.call, target, 0, 100_000, 0);
    try program.op(0x50); // POP
    try program.push(@as(u256, @backingInt(@import("arb_sys.zig").Method.block_number)) << 224);
    try program.push(0);
    try program.op(0x52); // MSTORE
    try program.push(32);
    try program.push(32);
    try program.push(4);
    try program.push(0);
    try program.push(0x64);
    try program.push(100_000);
    try program.op(0xfa); // STATICCALL to ArbSys, writing at offset 32
    try program.op(0x50);
    try program.op(0x43); // NUMBER
    try program.push(0);
    try program.op(0x52);
    try program.ret(64);
    try world.setCode(root, program.bytes.items);

    var executor = Executor.initWithTestHost(allocator, .{}, .{
        .addresses = &.{target},
        .context = &handler,
        .environment = &handler.environment,
        .call = Handler.changeRules,
    });
    defer executor.deinit();
    var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = root });
    defer tx.deinit();
    const result = try executor.run(&tx, .{ .caller = sender, .to = root, .gas_limit = 300_000 });
    try std.testing.expectEqual(evm.Status.success, result.status);
    try std.testing.expectEqualSlices(u8, &word.toBigEndian(25_000_000), result.output[0..32]);
    try std.testing.expectEqualSlices(u8, &word.toBigEndian(520_000_000), result.output[32..64]);
}

test "CALL transfers value and preserves return data separately from its bounded output copy" {
    for (traces) |trace| {
        var world = state.World.init(std.testing.allocator);
        defer world.deinit();
        try world.setBalance(root, 1000);
        try world.setCode(target, &.{ 0x60, 42, 0x5f, 0x53, 0x60, 1, 0x5f, 0xf3 });
        var program: Program = .{};
        defer program.deinit();
        try program.push(std.math.maxInt(u256));
        try program.push(0);
        try program.op(0x52);
        try program.call(.call, target, 7, 50_000, 32);
        try program.op(0x3d);
        try program.push(0);
        try program.op(0x51);
        for ([_]u256{ 1, 0, 32 }) |value| try program.push(value);
        try program.op(0x3e);
        try program.push(32);
        try program.op(0x51);
        try world.setCode(root, program.bytes.items);
        var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = root });
        defer tx.deinit();
        var executor = Executor.init(std.testing.allocator, .{ .trace = trace });
        defer executor.deinit();
        const ancestor = try tx.checkpoint();
        const result = try executor.run(&tx, .{ .caller = sender, .to = root });
        try std.testing.expectEqual(evm.Status.success, result.status);
        const copied: u256 = (@as(u256, 42) << 248) | (std.math.maxInt(u256) >> 8);
        try std.testing.expectEqualSlices(u256, &.{ 1, 1, copied, @as(u256, 42) << 248 }, result.stack);
        try std.testing.expectEqual(@as(u256, 993), world.getBalance(root));
        try std.testing.expectEqual(@as(u256, 7), world.getBalance(target));
        try tx.revertCheckpoint(ancestor);
        try std.testing.expectEqual(@as(u256, 1000), world.getBalance(root));
        try std.testing.expectEqual(@as(u256, 0), world.getBalance(target));
    }
}

test "all CALL contexts distinguish code address, storage address, caller and inherited value" {
    const code = [_]u8{
        0x30, 0x5f, 0x52, 0x33, 0x60, 32,   0x52, 0x34, 0x60, 64,  0x52,
        0x32, 0x60, 96,   0x52, 0x47, 0x60, 128,  0x52, 0x60, 160, 0x5f,
        0xf3,
    };
    for (traces) |trace| {
        for ([_]frame.CallKind{ .call, .callcode, .delegatecall, .staticcall }) |kind| {
            var world = state.World.init(std.testing.allocator);
            defer world.deinit();
            try world.setBalance(sender, 100);
            try world.setBalance(root, 50);
            try world.setBalance(target, 60);
            try world.setCode(target, &code);
            var program: Program = .{};
            defer program.deinit();
            try program.call(kind, target, 9, 50_000, 160);
            try program.ret(160);
            try world.setCode(root, program.bytes.items);
            var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = root });
            defer tx.deinit();
            var executor = Executor.init(std.testing.allocator, .{ .trace = trace });
            defer executor.deinit();
            const result = try executor.run(&tx, .{ .caller = sender, .to = root, .value = 5 });
            try std.testing.expectEqual(evm.Status.success, result.status);
            try std.testing.expectEqualSlices(u256, &.{1}, result.stack);
            const address: u256 = if (kind == .call or kind == .staticcall) target else root;
            const caller: u256 = if (kind == .delegatecall) sender else root;
            const value: u256 = switch (kind) {
                .call, .callcode => 9,
                .delegatecall => 5,
                .staticcall => 0,
            };
            const balance: u256 = switch (kind) {
                .call => 69,
                .staticcall => 60,
                else => 55,
            };
            for ([_]u256{ address, caller, value, sender, balance }, 0..) |expected, index| {
                try std.testing.expectEqual(expected, word.fromBigEndian(result.output[index * 32 ..][0..32]));
            }
        }
    }
}

test "child reverts discard storage, transient, logs and inner warmness while preserving call target access" {
    for (traces) |trace| {
        var world = state.World.init(std.testing.allocator);
        defer world.deinit();
        try world.setStorage(target, 0, 7);
        try world.setCode(target, &.{
            0x60, 8,    0x5f, 0x55, 0x60, 9,    0x5f, 0x5d, 0x5f, 0x5f, 0xa0,
            0x61, 4,    0,    0x31, 0x50, 0x60, 42,   0x5f, 0x53, 0x60, 1,
            0x5f, 0xfd,
        });
        var program: Program = .{};
        defer program.deinit();
        try program.call(.call, target, 0, 50_000, 32);
        try program.op(0x3d);
        try program.ret(1);
        try world.setCode(root, program.bytes.items);
        var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = root });
        defer tx.deinit();
        var executor = Executor.init(std.testing.allocator, .{ .trace = trace });
        defer executor.deinit();
        const result = try executor.run(&tx, .{ .caller = sender, .to = root });
        try std.testing.expectEqualSlices(u256, &.{ 0, 1 }, result.stack);
        try std.testing.expectEqualSlices(u8, &.{42}, result.output);
        try std.testing.expectEqual(@as(u256, 7), world.getStorage(target, 0));
        try std.testing.expectEqual(@as(u256, 0), tx.getTransient(target, 0));
        try std.testing.expectEqual(@as(usize, 0), tx.logs.items.len);
        try std.testing.expect(!tx.isWarmStorage(target, 0));
        try std.testing.expect(!tx.isWarmAccount(0x400));
        try std.testing.expect(tx.isWarmAccount(target));
        try std.testing.expectEqual(@as(i64, 0), result.gas_refund);
    }
}

test "STATICCALL isolates mutation failures and CALLCODE value remains permitted in a static parent" {
    for (traces) |trace| {
        const codes = [_][]const u8{
            &.{ 0x60, 1, 0x5f, 0x55 },
            &.{ 0x60, 1, 0x5f, 0x5d },
            &.{ 0x5f, 0x5f, 0xa0 },
        };
        for (codes) |code| {
            var world = state.World.init(std.testing.allocator);
            defer world.deinit();
            try world.setCode(target, code);
            var program: Program = .{};
            defer program.deinit();
            try program.call(.staticcall, target, 0, 10_000, 0);
            try program.op(0x3d);
            try world.setCode(root, program.bytes.items);
            var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = root });
            defer tx.deinit();
            var executor = Executor.init(std.testing.allocator, .{ .trace = trace });
            defer executor.deinit();
            const result = try executor.run(&tx, .{ .caller = sender, .to = root });
            try std.testing.expectEqual(evm.Status.success, result.status);
            try std.testing.expectEqualSlices(u256, &.{ 0, 0 }, result.stack);
            try std.testing.expectEqual(@as(u64, 12620), result.gas_used);
        }
        var world = state.World.init(std.testing.allocator);
        defer world.deinit();
        try world.setBalance(root, 50);
        try world.setCode(target, &.{ 0x34, 0x5f, 0x52, 0x60, 32, 0x5f, 0xf3 });
        var program: Program = .{};
        defer program.deinit();
        try program.call(.callcode, target, 7, 10_000, 32);
        try program.ret(32);
        try world.setCode(root, program.bytes.items);
        var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = root });
        defer tx.deinit();
        var executor = Executor.init(std.testing.allocator, .{ .trace = trace });
        defer executor.deinit();
        const result = try executor.run(&tx, .{ .caller = sender, .to = root, .static = true });
        try std.testing.expectEqual(evm.Status.success, result.status);
        try std.testing.expectEqualSlices(u256, &.{1}, result.stack);
        try std.testing.expectEqual(@as(u256, 7), word.fromBigEndian(result.output));
    }
}

test "iterative scheduler enforces EVM depth without native call recursion" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    // CALL self with GAS and five zero arguments, then STOP. The innermost
    // frame receives a failed-call bit; its parent succeeds and unwinds.
    try world.setCode(root, &.{ 0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x61, 2, 0, 0x5a, 0xf1 });
    var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = root });
    defer tx.deinit();
    var executor = Executor.init(std.testing.allocator, .{});
    defer executor.deinit();
    const result = try executor.run(&tx, .{ .caller = sender, .to = root, .gas_limit = std.math.maxInt(u64) });
    try std.testing.expectEqual(evm.Status.success, result.status);
    try std.testing.expectEqualSlices(u256, &.{1}, result.stack);
    try std.testing.expectEqual(@as(usize, 1025), executor.frames.items.len);
    try std.testing.expectEqual(@as(usize, 0), executor.depth);
    try std.testing.expectEqual(@as(usize, 0), tx.checkpoints.items.len);
}

test "native SHA256 and identity calls charge gas and unsupported precompiles never act as empty accounts" {
    for (traces) |trace| {
        for ([_]state.Address{ 2, 4 }) |address| {
            var world = state.World.init(std.testing.allocator);
            defer world.deinit();
            var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = address });
            defer tx.deinit();
            var executor = Executor.init(std.testing.allocator, .{ .trace = trace });
            defer executor.deinit();
            const gas: u64 = if (address == 2) 72 else 18;
            const result = try executor.run(&tx, .{ .caller = sender, .to = address, .data = "abc", .gas_limit = gas });
            try std.testing.expectEqual(evm.Status.success, result.status);
            try std.testing.expectEqual(gas, result.gas_used);
            if (address == 4) {
                try std.testing.expectEqualStrings("abc", result.output);
            } else {
                const digest = std.fmt.hexToBytes;
                var expected: [32]u8 = undefined;
                _ = try digest(&expected, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
                try std.testing.expectEqualSlices(u8, &expected, result.output);
            }
            const failed = try executor.run(&tx, .{ .caller = sender, .to = address, .data = "abc", .gas_limit = gas - 1 });
            try std.testing.expectEqual(evm.Status.exception, failed.status);
            try std.testing.expectEqual(@as(?evm.Fault, .out_of_gas), failed.reason);
            try std.testing.expectEqual(@as(usize, 0), failed.output.len);
            const malformed = try executor.run(&tx, .{ .caller = sender, .to = 10 });
            try std.testing.expectEqual(evm.Status.exception, malformed.status);
            try std.testing.expectEqual(@as(?evm.Fault, .invalid_precompile_input), malformed.reason);
            try std.testing.expectEqual(@as(usize, 0), tx.checkpoints.items.len);
        }
    }
}

test "local Arbitrum tests intercept only direct ArbSys block-number queries" {
    const a = std.testing.allocator;
    var world = state.World.init(a);
    defer world.deinit();
    const address = @import("arb_sys.zig").address;
    try world.setCode(address, &.{ 0x60, 42, 0x5f, 0x52, 0x60, 32, 0x5f, 0xf3 });
    var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = address });
    defer tx.deinit();
    var executor = Executor.initWithTestHost(a, .{ .chain_id = 42161, .block_number = 123456 }, .{ .addresses = &.{}, .call = unexpectedHostCall });
    defer executor.deinit();
    var msg: frame.Message = .{ .caller = sender, .to = address, .data = &.{ 0xa3, 0xb1, 0xb3, 0x1d }, .gas_limit = 802 };
    try std.testing.expectEqual(evm.Status.exception, (try executor.run(&tx, msg)).status);
    msg.gas_limit = 803;
    const success = try executor.run(&tx, msg);
    try std.testing.expectEqual(@as(u64, 803), success.gas_used);
    try std.testing.expectEqualSlices(u8, &word.toBigEndian(123456), success.output);
    executor.config.chain_id = 1;
    try std.testing.expectEqualSlices(u8, &word.toBigEndian(42), (try executor.run(&tx, msg)).output);
    executor.config.chain_id = 42161;
    msg.data = &.{ 0xd1, 0x27, 0xf5, 0x4a };
    try std.testing.expectEqualSlices(u8, &word.toBigEndian(42), (try executor.run(&tx, msg)).output);
}

fn allocationScenario(allocator: std.mem.Allocator, isolate: bool) !void {
    var world = state.World.init(allocator);
    defer world.deinit();
    try world.setBalance(root, 100);
    try world.setStorage(root, 0, 41);
    try world.setCode(root, &.{
        0x60, 42,   0x5f, 0x55, // root write before CALL
        0x60, 32,   0x5f, 0x5f,
        0x5f, 0x60, 5,    0x61,
        3,    0,    0x61, 0xc3,
        0x50, 0xf1, 0x60, 32,
        0x5f, 0xf3,
    });
    try world.setCode(target, &.{
        0x60, 7,  0x5f, 0x55, 0x60, 9,  0x5f, 0x5d,
        0x60, 42, 0x5f, 0x52, 0x60, 32, 0x5f, 0xa0,
        0x60, 32, 0x5f, 0xf3,
    });
    var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = root });
    defer tx.deinit();
    const ancestor = try tx.checkpoint();
    try tx.setTransient(root, 9, 9);
    var executor = Executor.init(allocator, .{});
    if (isolate) executor.test_host = .{ .addresses = &.{}, .isolate = true, .call = unexpectedHostCall };
    defer executor.deinit();
    const result = executor.run(&tx, .{ .caller = sender, .to = root }) catch |err| {
        try std.testing.expectEqual(@as(u256, 41), world.getStorage(root, 0));
        try std.testing.expectEqual(@as(u256, 0), world.getStorage(target, 0));
        try std.testing.expectEqual(@as(u256, 100), world.getBalance(root));
        try std.testing.expectEqual(@as(u256, 0), world.getBalance(target));
        try std.testing.expectEqual(@as(u256, 9), tx.getTransient(root, 9));
        try std.testing.expectEqual(@as(u256, 0), tx.getTransient(target, 0));
        try std.testing.expectEqual(@as(usize, 0), tx.logs.items.len);
        try std.testing.expectEqual(@as(usize, 1), tx.checkpoints.items.len);
        try std.testing.expectEqual(@as(usize, 0), executor.depth);
        for (executor.frames.items) |item| try std.testing.expect(item.vm.transaction == null);
        return err;
    };
    try std.testing.expectEqual(evm.Status.success, result.status);
    try std.testing.expectEqual(@as(u256, 42), word.fromBigEndian(result.output));
    try std.testing.expectEqual(if (isolate) @as(u256, 0) else 9, tx.getTransient(target, 0));
    try std.testing.expectEqual(@as(u64, @intFromBool(isolate)), world.getNonce(root));
    try tx.revertCheckpoint(ancestor);
    try std.testing.expectEqual(@as(u256, 41), world.getStorage(root, 0));
    try std.testing.expectEqual(@as(u256, 0), world.getStorage(target, 0));
}

test "allocation errors unwind every scheduled frame and leave ancestor checkpoints usable" {
    for ([_]bool{ false, true }) |isolate|
        try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationScenario, .{isolate});
}

test "selected test host addresses participate in harness isolation" {
    const handler = struct {
        fn run(_: ?*anyopaque, _: *transaction.Transaction, _: TestHost.Request, _: std.mem.Allocator, _: *std.ArrayList(u8)) !void {}
    };
    const allocator = std.testing.allocator;
    var program: Program = .{};
    defer program.deinit();
    try program.call(.call, target, 0, 100_000, 0);
    try program.call(.staticcall, target, 0, 100_000, 0);
    for ([_]bool{ true, false }) |isolate| {
        for ([_]bool{ true, false }) |selected| {
            var world = state.World.init(allocator);
            defer world.deinit();
            try world.setCode(root, program.bytes.items);
            var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = root, .warmth = .test_harness });
            defer tx.deinit();
            var executor = Executor.initWithTestHost(allocator, .{}, .{
                .addresses = &.{target},
                .isolated_addresses = if (selected) &.{target} else &.{},
                .isolate = isolate,
                .call = handler.run,
            });
            defer executor.deinit();
            const result = try executor.run(&tx, .{ .caller = sender, .to = root });
            try std.testing.expectEqual(evm.Status.success, result.status);
            try std.testing.expectEqual(@as(u64, @intFromBool(isolate and selected)), world.getNonce(root));
            try std.testing.expectEqual(!(isolate and selected), tx.isWarmAccount(target));
        }
    }
}

test "isolated harness calls have fresh storage originals, warmth and transient storage" {
    const Observation = struct {
        used: [2]u64 = undefined,
        count: usize = 0,

        fn complete(ctx: ?*anyopaque, child: TestHost.Completion, _: std.mem.Allocator, _: *std.ArrayList(u8)) !evm.Status {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.used[self.count] = child.gas.limit - child.gas.remaining;
            self.count += 1;
            return child.status;
        }
    };
    var program: Program = .{};
    defer program.deinit();
    for (0..2) |_| try program.call(.call, target, 0, 100000, 32);
    try program.ret(32);
    for ([_]bool{ true, false }) |isolated| {
        const allocator = std.testing.allocator;
        var world = state.World.init(allocator);
        defer world.deinit();
        try world.setCode(root, program.bytes.items);
        // Increment transient slot zero and return its value. Increment permanent slot zero as well.
        try world.setCode(target, &.{ 0x5f, 0x5c, 0x60, 1, 0x01, 0x80, 0x5f, 0x5d, 0x5f, 0x52, 0x5f, 0x54, 0x60, 1, 0x01, 0x5f, 0x55, 0x60, 32, 0x5f, 0xf3 });
        var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = root });
        defer tx.deinit();
        var observed: Observation = .{};
        var executor = Executor.initWithTestHost(allocator, .{}, .{
            .addresses = &.{},
            .context = &observed,
            .call = unexpectedHostCall,
            .after_call = Observation.complete,
            .isolate = isolated,
        });
        defer executor.deinit();
        const result = try executor.run(&tx, .{ .caller = sender, .to = root });
        try std.testing.expectEqual(evm.Status.success, result.status);
        try std.testing.expectEqual(@as(u256, 2), world.getStorage(target, 0));
        try std.testing.expectEqual(if (isolated) @as(u256, 1) else 2, word.fromBigEndian(result.output));
        try std.testing.expectEqual(@as(usize, 2), observed.count);
        // Isolated calls both pay for a cold read; only the first initializes the slot.
        try std.testing.expectEqual(if (isolated) @as(u64, 17100) else 21900, observed.used[0] - observed.used[1]);
        try std.testing.expectEqual(isolated, observed.used[0] >= 43000);
    }
}

test "isolated refunds are capped per call and credited to the harness" {
    const Capture = struct {
        fn complete(context: ?*anyopaque, child: TestHost.Completion, _: std.mem.Allocator, _: *std.ArrayList(u8)) !evm.Status {
            const gas: *TestHost.Gas = @ptrCast(@alignCast(context.?));
            gas.* = child.gas;
            return child.status;
        }
    };
    const allocator = std.testing.allocator;
    var world = state.World.init(allocator);
    defer world.deinit();
    var clear: Program = .{};
    defer clear.deinit();
    for (0..10) |slot| {
        try world.setStorage(target, slot, 1);
        try clear.push(0);
        try clear.push(slot);
        try clear.op(0x55);
    }
    try world.setCode(target, clear.bytes.items);
    var harness: Program = .{};
    defer harness.deinit();
    try harness.call(.call, target, 0, 100000, 0);
    try world.setCode(root, harness.bytes.items);
    var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = root });
    defer tx.deinit();
    var gas: TestHost.Gas = .{};
    var executor = Executor.initWithTestHost(allocator, .{}, .{
        .addresses = &.{},
        .context = &gas,
        .call = unexpectedHostCall,
        .after_call = Capture.complete,
        .isolate = true,
    });
    defer executor.deinit();
    const result = try executor.run(&tx, .{ .caller = sender, .to = root });
    try std.testing.expectEqual(evm.Status.success, result.status);
    try std.testing.expect(gas.refund > 0 and gas.refund < 48000);
    try std.testing.expectEqual((gas.limit - gas.remaining) / 5, @as(u64, @intCast(gas.refund)));
    try std.testing.expectEqual(gas.refund, result.gas_refund);
}

test "world code caches stay bound to owned bytes through replacement, map growth and rollback" {
    for (traces) |trace| {
        var world = state.World.init(std.testing.allocator);
        defer world.deinit();
        var input = [_]u8{ 0x60, 3, 0x56, 0x5b, 0x60, 42, 0x5f, 0x52, 0x60, 32, 0x5f, 0xf3 };
        try world.setCode(root, &input);
        input[3] = 0; // The caller's buffer no longer contains a valid target.
        const hash = try world.getCodeHash(root);
        var tx = try transaction.Transaction.init(&world, .{ .sender = sender, .recipient = root });
        defer tx.deinit();
        var executor = Executor.init(std.testing.allocator, .{ .trace = trace });
        defer executor.deinit();
        for (0..100) |index| try tx.setBalance(@intCast(0x1000 + index), 1);
        const initial = try executor.run(&tx, .{ .caller = sender, .to = root });
        try std.testing.expectEqual(@as(u256, 42), word.fromBigEndian(initial.output));
        const checkpoint = try tx.checkpoint();
        try tx.setCode(root, &input);
        try std.testing.expect(try world.getCodeHash(root) != hash);
        const invalid = try executor.run(&tx, .{ .caller = sender, .to = root });
        try std.testing.expectEqual(evm.Status.exception, invalid.status);
        try std.testing.expectEqual(@as(?evm.Fault, .invalid_jump), invalid.reason);
        try tx.revertCheckpoint(checkpoint);
        try std.testing.expectEqual(hash, try world.getCodeHash(root));
        const restored = try executor.run(&tx, .{ .caller = sender, .to = root });
        try std.testing.expectEqual(@as(u256, 42), word.fromBigEndian(restored.output));
        try tx.commit();
    }
}
