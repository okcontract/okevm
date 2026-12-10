const std = @import("std");
const evm = @import("vm.zig");
const word = @import("word.zig");
const frame_ops = @import("frame_ops.zig");

test "PUSH0 kernel preserves all storage on failure and writes only the new slot" {
    const Case = struct { height: usize, gas: u64, status: u8, next_height: usize, remaining: u64 };
    for ([_]Case{
        .{ .height = 0, .gas = 0, .status = 2, .next_height = 0, .remaining = 0 },
        .{ .height = 0, .gas = 1, .status = 2, .next_height = 0, .remaining = 1 },
        .{ .height = 0, .gas = 2, .status = 0, .next_height = 1, .remaining = 0 },
        .{ .height = 0, .gas = 3, .status = 0, .next_height = 1, .remaining = 1 },
        .{ .height = 1023, .gas = 2, .status = 0, .next_height = 1024, .remaining = 0 },
        .{ .height = 1024, .gas = 0, .status = 1, .next_height = 1024, .remaining = 0 },
        .{ .height = 1024, .gas = 1, .status = 1, .next_height = 1024, .remaining = 1 },
        .{ .height = 1024, .gas = 2, .status = 1, .next_height = 1024, .remaining = 2 },
        .{ .height = std.math.maxInt(usize), .gas = 2, .status = 1, .next_height = std.math.maxInt(usize), .remaining = 2 },
    }) |case| {
        var stack: [1024]u256 = @splat(std.math.maxInt(u256));
        var height = case.height;
        var gas = case.gas;
        try std.testing.expectEqual(case.status, frame_ops.pushZero(&stack, &height, &gas));
        try std.testing.expectEqual(case.next_height, height);
        try std.testing.expectEqual(case.remaining, gas);
        for (stack, 0..) |value, index| {
            const expected: u256 = if (case.status == 0 and index == case.height) 0 else std.math.maxInt(u256);
            try std.testing.expectEqual(expected, value);
        }
    }
}

test "PUSH0 simultaneous faults keep diagnostic priority in both engines" {
    const Observer = struct {
        fn observe(_: ?*anyopaque, _: evm.TraceEvent) void {}
    };
    const code: [1025]u8 = @splat(0x5f);
    for ([_]u64{ 2046, 2047, 2048, 2049, 2050 }) |gas| {
        for ([_]?evm.TraceFn{ null, Observer.observe }) |trace| {
            var vm = try evm.Vm.init(std.testing.allocator, .{ .gas_limit = gas, .trace = trace });
            defer vm.deinit();
            const result = try vm.run(&code);
            const expected: evm.Fault = if (gas < 2048) .out_of_gas else .stack_overflow;
            try std.testing.expectEqual(evm.Status.exception, result.status);
            try std.testing.expectEqual(@as(?evm.Fault, expected), result.reason);
            try std.testing.expectEqual(gas, result.gas_used);
            try std.testing.expectEqual(@as(u64, 0), result.gas_remaining);
            try std.testing.expectEqual(@as(usize, if (gas < 2048) 1023 else 1024), result.stack.len);
        }
    }
}

test "PUSH decoder preserves every width and truncation position" {
    var vm = try evm.Vm.init(std.testing.allocator, .{});
    defer vm.deinit();
    var code: [66]u8 = undefined;
    for (1..33) |width| {
        @memset(&code, 0xfe);
        code[0] = @intCast(0x5f + width);
        for (0..width) |i| code[i + 1] = @truncate(i * 37 + width);
        for (0..width + 1) |available| {
            var expected: u256 = 0;
            for (0..width) |i| expected = (expected << 8) | (if (i < available) @as(u256, code[i + 1]) else 0);
            const result = try vm.run(code[0 .. available + 1]);
            try std.testing.expectEqual(evm.Status.success, result.status);
            try std.testing.expectEqual(@as(u64, 3), result.gas_used);
            try std.testing.expectEqualSlices(u256, &.{expected}, result.stack);
        }
        // Exercise the bounded wide-load path with later opcode bytes present.
        // STOP ends execution before the invalid filler after the immediate.
        code[width + 1] = 0x00;
        var expected: u256 = 0;
        for (code[1 .. width + 1]) |byte| expected = (expected << 8) | byte;
        const result = try vm.run(&code);
        try std.testing.expectEqual(evm.Status.success, result.status);
        try std.testing.expectEqual(@as(u64, 3), result.gas_used);
        try std.testing.expectEqualSlices(u256, &.{expected}, result.stack);
    }
}

test "traced and untraced dispatch produce the same frame effects" {
    const Observer = struct {
        fn observe(_: ?*anyopaque, _: evm.TraceEvent) void {}
    };
    var plain = try evm.Vm.init(std.testing.allocator, .{ .gas_limit = 100_000 });
    defer plain.deinit();
    var traced = try evm.Vm.init(std.testing.allocator, .{ .gas_limit = 100_000, .trace = Observer.observe });
    defer traced.deinit();
    const programs = [_][]const u8{
        &.{ 0x60, 7, 0x5f, 0x55, 0x5f, 0x54 },
        &.{ 0x60, 9, 0x5f, 0x55, 0x60, 42, 0x5f, 0x52, 0x60, 32, 0x5f, 0xfd },
        &.{ 0x60, 11, 0x5f, 0x55, 0xfe },
        &.{ 0x60, 42, 0x5f, 0x52, 0x60, 32, 0x5f, 0xa0, 0x60, 32, 0x5f, 0xf3 },
        &.{ 0x60, 5, 0x5f, 0x5d, 0x5f, 0x5c },
        &.{ 0x5b, 0x5f, 0x56 },
    };
    for (programs) |code| {
        const a = try plain.run(code);
        const b = try traced.run(code);
        try std.testing.expectEqual(a.status, b.status);
        try std.testing.expectEqual(a.reason, b.reason);
        try std.testing.expectEqual(a.gas_used, b.gas_used);
        try std.testing.expectEqual(a.gas_refund, b.gas_refund);
        try std.testing.expectEqualSlices(u8, a.output, b.output);
        try std.testing.expectEqualSlices(u256, a.stack, b.stack);
        try std.testing.expectEqual(plain.getStorage(0), traced.getStorage(0));
        try std.testing.expectEqual(plain.logs.items.len, traced.logs.items.len);
        for (plain.logs.items, traced.logs.items) |x, y| {
            try std.testing.expectEqual(x.topic_count, y.topic_count);
            try std.testing.expectEqualSlices(u8, x.data, y.data);
        }
    }
}

test "fast and traced PUSH arithmetic preserve gas boundaries and partial fault state" {
    const Observer = struct {
        fn observe(_: ?*anyopaque, _: evm.TraceEvent) void {}
    };
    var fast = try evm.Vm.init(std.testing.allocator, .{});
    defer fast.deinit();
    var traced = try evm.Vm.init(std.testing.allocator, .{ .trace = Observer.observe });
    defer traced.deinit();
    var code: [67]u8 = undefined;
    for ([_]u8{ 0x01, 0x02, 0x03, 0x16, 0x17, 0x18, 0x1b, 0x1c }) |opcode| {
        for (1..33) |width| {
            @memset(&code, 0xab);
            code[0] = 0x7f;
            code[33] = @intCast(0x5f + width);
            code[34 + width] = opcode;
            for (0..16) |gas| {
                fast.config.gas_limit = gas;
                traced.config.gas_limit = gas;
                const a = try fast.run(code[0 .. 35 + width]);
                const b = try traced.run(code[0 .. 35 + width]);
                try std.testing.expectEqual(a.status, b.status);
                try std.testing.expectEqual(a.reason, b.reason);
                try std.testing.expectEqual(a.gas_remaining, b.gas_remaining);
                try std.testing.expectEqualSlices(u256, a.stack, b.stack);
                try std.testing.expectEqual(fast.pc, traced.pc);
                try std.testing.expectEqual(fast.last_pc, traced.last_pc);
                try std.testing.expectEqual(fast.last_opcode, traced.last_opcode);
            }
            // Without the initial PUSH32, the second instruction underflows.
            fast.config.gas_limit = 100;
            traced.config.gas_limit = 100;
            const a = try fast.run(code[33 .. 35 + width]);
            const b = try traced.run(code[33 .. 35 + width]);
            try std.testing.expectEqual(a.reason, b.reason);
            try std.testing.expectEqualSlices(u256, a.stack, b.stack);
            try std.testing.expectEqual(fast.last_pc, traced.last_pc);
        }
    }
    const full = @as([1024]u8, @splat(0x5f)) ++ [_]u8{ 0x60, 1, 0x01 };
    fast.config.gas_limit = 100_000;
    traced.config.gas_limit = 100_000;
    const a = try fast.run(&full);
    const b = try traced.run(&full);
    try std.testing.expectEqual(a.reason, b.reason);
    try std.testing.expectEqualSlices(u256, a.stack, b.stack);
    try std.testing.expectEqual(fast.last_pc, traced.last_pc);
    const almost_full = @as([1023]u8, @splat(0x5f)) ++ [_]u8{ 0x60, 1, 0x01 };
    const c = try fast.run(&almost_full);
    const d = try traced.run(&almost_full);
    try std.testing.expectEqual(evm.Status.success, c.status);
    try std.testing.expectEqual(c.gas_used, d.gas_used);
    try std.testing.expectEqualSlices(u256, c.stack, d.stack);
    const observable = [_]u8{ 0x60, 42, 0x60, 7, 0x01, 0x58, 0x5a };
    const e = try fast.run(&observable);
    const f = try traced.run(&observable);
    try std.testing.expectEqualSlices(u256, e.stack, f.stack);
    try std.testing.expectEqual(e.gas_used, f.gas_used);
}

test "addition frame returns forty two and exact execution gas" {
    var vm = try evm.Vm.init(std.testing.allocator, .{});
    defer vm.deinit();
    const r = try vm.run(&.{ 0x60, 20, 0x60, 22, 0x01, 0x5f, 0x52, 0x60, 32, 0x5f, 0xf3 });
    try std.testing.expectEqual(evm.Status.success, r.status);
    try std.testing.expectEqual(@as(u64, 22), r.gas_used);
    try std.testing.expectEqual(@as(usize, 32), r.output.len);
    try std.testing.expectEqual(@as(u8, 42), r.output[31]);
}

fn expectFault(expected: evm.Fault, r: evm.Result) !void {
    try std.testing.expectEqual(evm.Status.exception, r.status);
    try std.testing.expectEqual(@as(?evm.Fault, expected), r.reason);
    try std.testing.expectEqual(@as(u64, 0), r.gas_remaining);
    try std.testing.expectEqual(@as(i64, 0), r.gas_refund);
}

test "arithmetic operand order" {
    var vm = try evm.Vm.init(std.testing.allocator, .{});
    defer vm.deinit();
    const cases = .{ .{ @as(u8, 3), @as(u256, 17) }, .{ @as(u8, 4), @as(u256, 6) }, .{ @as(u8, 6), @as(u256, 2) }, .{ @as(u8, 10), @as(u256, 8000) }, .{ @as(u8, 16), @as(u256, 0) }, .{ @as(u8, 17), @as(u256, 1) } };
    inline for (cases) |c| {
        const r = try vm.run(&.{ 0x60, 3, 0x60, 20, c[0] });
        try std.testing.expectEqual(evm.Status.success, r.status);
        try std.testing.expectEqualSlices(u256, &.{c[1]}, r.stack);
    }
}

test "256-bit edge arithmetic and signed division" {
    const max = std.math.maxInt(u256);
    const min: u256 = @as(u256, 1) << 255;
    try std.testing.expectEqual(min, word.sdiv(min, max));
    try std.testing.expectEqual(@as(u256, 0) -% 2, word.sdiv(@as(u256, 0) -% 7, 3));
    try std.testing.expectEqual(@as(u256, 0) -% 1, word.smod(@as(u256, 0) -% 7, 3));
    try std.testing.expectEqual(@as(u256, 0), word.sdiv(7, 0));
    try std.testing.expectEqual(@as(u256, 0), word.smod(7, 0));
    try std.testing.expectEqual(@as(u256, 0), word.addmod(max, max, max));
    try std.testing.expectEqual(@as(u256, 0), word.mulmod(max, max, max));
    try std.testing.expectEqual(@as(u256, 1), word.mulmod(min, 2, max));
    try std.testing.expectEqual(@as(u256, 0), word.mulmod(max, max, 0));
    try std.testing.expectEqual(@as(u256, 1), word.exp(0, 0));
}

test "shifts byte and sign extension boundaries" {
    const max = std.math.maxInt(u256);
    try std.testing.expectEqual(@as(u256, 0), word.shl(256, max));
    try std.testing.expectEqual(@as(u256, 0), word.shr(256, max));
    try std.testing.expectEqual(max, word.sar(256, max));
    try std.testing.expectEqual(@as(u256, 0), word.sar(256, 1));
    try std.testing.expectEqual(max, word.sar(1, max));
    try std.testing.expectEqual(max, word.signextend(0, 255));
    try std.testing.expectEqual(@as(u256, 127), word.signextend(0, 127));
    try std.testing.expectEqual(max, word.signextend(31, max));
    try std.testing.expectEqual(@as(u256, 0), word.byte(32, max));
    try std.testing.expectEqual(@as(u256, 255), word.byte(31, max));
}

test "big endian conversion" {
    const value: u256 = 0x0123456789abcdef112233445566778899aabbccddeeff00123456789abcdef01;
    const bytes = word.toBigEndian(value);
    try std.testing.expectEqual(value, word.fromBigEndian(&bytes));
    try std.testing.expectEqual(@as(u256, 0x1234), word.fromBigEndian(&.{ 0x12, 0x34 }));
    try std.testing.expectEqual(@as(u256, 0), word.fromBigEndian(&.{}));
}

test "jump validation excludes PUSH bytes and untaken jump ignores target" {
    var vm = try evm.Vm.init(std.testing.allocator, .{});
    defer vm.deinit();
    try expectFault(.invalid_jump, try vm.run(&.{ 0x60, 4, 0x56, 0x61, 0x5b, 0, 0 }));
    const r = try vm.run(&.{ 0x60, 4, 0x56, 0xfe, 0x5b, 0x60, 42, 0 });
    try std.testing.expectEqualSlices(u256, &.{42}, r.stack);
    try std.testing.expectEqual(@as(u64, 15), r.gas_used);
    try std.testing.expectEqual(evm.Status.success, (try vm.run(&.{ 0x5f, 0x60, 255, 0x57, 0 })).status);
}

test "truncated PUSH right pads" {
    var vm = try evm.Vm.init(std.testing.allocator, .{});
    defer vm.deinit();
    try std.testing.expectEqualSlices(u256, &.{0xab00}, (try vm.run(&.{ 0x61, 0xab })).stack);
    try std.testing.expectEqualSlices(u256, &.{@as(u256, 0x12) << 248}, (try vm.run(&.{ 0x7f, 0x12 })).stack);
    try std.testing.expectEqualSlices(u256, &.{0}, (try vm.run(&.{0x60})).stack);
}

test "CALLDATALOAD and copies pad on the right" {
    var vm = try evm.Vm.init(std.testing.allocator, .{ .calldata = &.{ 0x11, 0x22, 0x33 } });
    defer vm.deinit();
    try std.testing.expectEqualSlices(u256, &.{@as(u256, 0x2233) << 240}, (try vm.run(&.{ 0x60, 1, 0x35 })).stack);
    const code = [_]u8{0x7f} ++ @as([32]u8, @splat(0xff)) ++ [_]u8{ 0x5f, 0x52, 0x60, 4, 0x60, 1, 0x5f, 0x37, 0x60, 4, 0x5f, 0xf3 };
    try std.testing.expectEqualSlices(u8, &.{ 0x22, 0x33, 0, 0 }, (try vm.run(&code)).output);
    const codecopy = [_]u8{ 0x60, 4, 0x60, 11, 0x5f, 0x39, 0x60, 4, 0x5f, 0xf3, 0, 0xaa, 0xbb };
    try std.testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb, 0, 0 }, (try vm.run(&codecopy)).output);
}

test "GAS and PC expose instruction position and charged gas" {
    var vm = try evm.Vm.init(std.testing.allocator, .{ .gas_limit = 100 });
    defer vm.deinit();
    try std.testing.expectEqualSlices(u256, &.{ 98, 96 }, (try vm.run(&.{ 0x5a, 0x5a })).stack);
    try std.testing.expectEqualSlices(u256, &.{ 255, 2 }, (try vm.run(&.{ 0x60, 255, 0x58 })).stack);
}

test "memory expands incrementally and zeroes new bytes" {
    var vm = try evm.Vm.init(std.testing.allocator, .{});
    defer vm.deinit();
    const r = try vm.run(&.{ 0x60, 1, 0x5f, 0x52, 0x60, 2, 0x60, 1, 0x52, 0x59, 0 });
    try std.testing.expectEqualSlices(u256, &.{64}, r.stack);
    try std.testing.expectEqual(@as(u64, 25), r.gas_used);
    try std.testing.expectEqual(@as(u8, 2), vm.memory.items[32]);
    try std.testing.expectEqual(@as(u8, 0), vm.memory.items[63]);
}

test "host memory cap and EVM OOG are distinct" {
    var vm = try evm.Vm.init(std.testing.allocator, .{ .gas_limit = 1000, .max_memory = 0 });
    defer vm.deinit();
    try std.testing.expectError(error.MemoryLimitExceeded, vm.run(&.{ 0x5f, 0x51 }));
    const huge = [_]u8{0x7f} ++ @as([32]u8, @splat(0xff)) ++ [_]u8{0x51};
    try expectFault(.out_of_gas, try vm.run(&huge));
    const empty = [_]u8{ 0x5f, 0x7f } ++ @as([32]u8, @splat(0xff)) ++ [_]u8{0xf3};
    const r = try vm.run(&empty);
    try std.testing.expectEqual(evm.Status.success, r.status);
    try std.testing.expectEqual(@as(usize, 0), vm.memory.items.len);
    vm.config.gas_limit = 5;
    try expectFault(.out_of_gas, try vm.run(&.{ 0x5f, 0x51 }));
}

test "memory range narrowing rejects high limbs and u64 addition overflow" {
    var vm = try evm.Vm.init(std.testing.allocator, .{ .gas_limit = std.math.maxInt(u64), .max_memory = 0 });
    defer vm.deinit();
    const Range = struct { offset: u256, size: u256 };
    const ranges = [_]Range{
        .{ .offset = @as(u256, 1) << 64, .size = 1 },
        .{ .offset = 0, .size = @as(u256, 1) << 64 },
        .{ .offset = std.math.maxInt(u64), .size = 1 },
        .{ .offset = std.math.maxInt(u64) - 31, .size = 32 },
        .{ .offset = std.math.maxInt(u64) - 32, .size = 32 },
    };
    for (ranges) |range| {
        var code: [67]u8 = undefined;
        code[0] = 0x7f;
        code[1..33].* = word.toBigEndian(range.size);
        code[33] = 0x7f;
        code[34..66].* = word.toBigEndian(range.offset);
        code[66] = 0xf3;
        try expectFault(.out_of_gas, try vm.run(&code));
        try std.testing.expectEqual(@as(usize, 0), vm.memory.items.len);
    }
}

test "stack and invalid opcode exceptions consume gas" {
    var vm = try evm.Vm.init(std.testing.allocator, .{});
    defer vm.deinit();
    try expectFault(.stack_underflow, try vm.run(&.{1}));
    const full: [1024]u8 = @splat(0x5f);
    try std.testing.expectEqual(@as(usize, 1024), (try vm.run(&full)).stack.len);
    const over: [1025]u8 = @splat(0x5f);
    try expectFault(.stack_overflow, try vm.run(&over));
    try expectFault(.invalid_opcode, try vm.run(&.{0xfe}));
}

test "SSTORE clean dirty and original values with refunds" {
    var vm = try evm.Vm.init(std.testing.allocator, .{});
    defer vm.deinit();
    var r = try vm.run(&.{ 0x60, 1, 0x5f, 0x55 });
    try std.testing.expectEqual(@as(u64, 22105), r.gas_used);
    try vm.setStorage(0, 0);
    r = try vm.run(&.{ 0x60, 1, 0x5f, 0x55, 0x5f, 0x5f, 0x55 });
    try std.testing.expectEqual(@as(u64, 22209), r.gas_used);
    try std.testing.expectEqual(@as(i64, 19900), r.gas_refund);
    try std.testing.expectEqual(@as(u256, 0), vm.getStorage(0));
    try vm.setStorage(0, 7);
    r = try vm.run(&.{ 0x5f, 0x5f, 0x55 });
    try std.testing.expectEqual(@as(u64, 5004), r.gas_used);
    try std.testing.expectEqual(@as(i64, 4800), r.gas_refund);
    try vm.setStorage(0, 7);
    r = try vm.run(&.{ 0x5f, 0x5f, 0x55, 0x60, 7, 0x5f, 0x55 });
    try std.testing.expectEqual(@as(u64, 5109), r.gas_used);
    try std.testing.expectEqual(@as(i64, 2800), r.gas_refund);
    r = try vm.run(&.{ 0x5f, 0x5f, 0x55, 0x60, 8, 0x5f, 0x55 });
    try std.testing.expectEqual(@as(i64, 0), r.gas_refund);
    try std.testing.expectEqual(@as(u256, 8), vm.getStorage(0));
}

test "standalone storage journals only writes and restores cleared and inserted slots" {
    var vm = try evm.Vm.init(std.testing.allocator, .{});
    defer vm.deinit();
    for (0..1024) |key| try vm.setStorage(key, key + 1);
    const stop = try vm.run(&.{0});
    try std.testing.expectEqual(evm.Status.success, stop.status);
    try std.testing.expectEqual(@as(u32, 0), vm.original_storage.capacity());

    // Clear slot 0, insert slot 1024 and overwrite slot 1 twice.
    const writes = [_]u8{ 0x5f, 0x5f, 0x55, 0x60, 7, 0x61, 4, 0, 0x55, 0x60, 3, 0x60, 1, 0x55, 0x60, 4, 0x60, 1, 0x55 };
    const reverted = try vm.run(&(writes ++ [_]u8{ 0x5f, 0x5f, 0xfd }));
    try std.testing.expectEqual(evm.Status.revert, reverted.status);
    try std.testing.expectEqual(@as(u32, 1024), vm.storage.count());
    try std.testing.expectEqual(@as(u256, 1), vm.getStorage(0));
    try std.testing.expectEqual(@as(u256, 2), vm.getStorage(1));
    try std.testing.expectEqual(@as(u256, 0), vm.getStorage(1024));
    try std.testing.expectEqual(evm.Status.success, (try vm.run(&writes)).status);
    try std.testing.expectEqual(@as(u256, 0), vm.getStorage(0));
    try std.testing.expectEqual(@as(u256, 4), vm.getStorage(1));
    try std.testing.expectEqual(@as(u256, 7), vm.getStorage(1024));
}

test "warm storage and SSTORE sentry" {
    var vm = try evm.Vm.init(std.testing.allocator, .{ .gas_limit = 2304, .warm_storage = &.{0} });
    defer vm.deinit();
    try expectFault(.out_of_gas, try vm.run(&.{ 0x5f, 0x5f, 0x55 }));
    vm.config.gas_limit = 2305;
    try std.testing.expectEqual(@as(u64, 104), (try vm.run(&.{ 0x5f, 0x5f, 0x55 })).gas_used);
    try std.testing.expectEqual(@as(u64, 204), (try vm.run(&.{ 0x5f, 0x54, 0x5f, 0x54 })).gas_used);
    vm.config.warm_storage = &.{};
    try std.testing.expectEqual(@as(u64, 2204), (try vm.run(&.{ 0x5f, 0x54, 0x5f, 0x54 })).gas_used);
}

test "REVERT restores effects and retains data and unused gas" {
    var vm = try evm.Vm.init(std.testing.allocator, .{});
    defer vm.deinit();
    try vm.setStorage(0, 7);
    const code = [_]u8{ 0x60, 9, 0x5f, 0x55, 0x60, 0xab, 0x5f, 0x53, 0x60, 0x42, 0x60, 1, 0x5f, 0xa1, 0x60, 1, 0x5f, 0xfd };
    const r = try vm.run(&code);
    try std.testing.expectEqual(evm.Status.revert, r.status);
    try std.testing.expect(r.gas_remaining > 0);
    try std.testing.expectEqualSlices(u8, &.{0xab}, r.output);
    try std.testing.expectEqual(@as(u256, 7), vm.getStorage(0));
    try std.testing.expectEqual(@as(usize, 0), vm.logs.items.len);
    try std.testing.expectEqual(@as(i64, 0), r.gas_refund);
}

test "EVM and host failures roll back state" {
    var vm = try evm.Vm.init(std.testing.allocator, .{});
    defer vm.deinit();
    try vm.setStorage(0, 7);
    const prefix = [_]u8{ 0x60, 9, 0x5f, 0x55, 0x5f, 0x5f, 0xa0 };
    const fault = prefix ++ [_]u8{0xfe};
    try expectFault(.invalid_opcode, try vm.run(&fault));
    try std.testing.expectEqual(@as(u256, 7), vm.getStorage(0));
    try std.testing.expectEqual(@as(usize, 0), vm.logs.items.len);
    const host = prefix ++ [_]u8{ 0x5f, 0x31 };
    try std.testing.expectError(error.UnsupportedOpcode, vm.run(&host));
    try std.testing.expectEqual(@as(u256, 7), vm.getStorage(0));
    try std.testing.expectEqual(@as(usize, 0), vm.logs.items.len);
}

test "transient state and memory reset across runs" {
    var vm = try evm.Vm.init(std.testing.allocator, .{});
    defer vm.deinit();
    try std.testing.expectEqualSlices(u256, &.{42}, (try vm.run(&.{ 0x60, 42, 0x5f, 0x5d, 0x5f, 0x5c })).stack);
    try std.testing.expectEqualSlices(u256, &.{0}, (try vm.run(&.{ 0x5f, 0x5c })).stack);
    _ = try vm.run(&.{ 0x60, 1, 0x5f, 0x52 });
    try std.testing.expectEqualSlices(u256, &.{0}, (try vm.run(&.{ 0x5f, 0x51 })).stack);
}

test "MCOPY overlaps in both directions" {
    var vm = try evm.Vm.init(std.testing.allocator, .{ .calldata = "abcdef" });
    defer vm.deinit();
    const init = [_]u8{ 0x60, 6, 0x5f, 0x5f, 0x37 };
    const ret = [_]u8{ 0x60, 6, 0x5f, 0xf3 };
    const right = init ++ [_]u8{ 0x60, 4, 0x5f, 0x60, 2, 0x5e } ++ ret;
    try std.testing.expectEqualSlices(u8, "ababcd", (try vm.run(&right)).output);
    const left = init ++ [_]u8{ 0x60, 4, 0x60, 2, 0x5f, 0x5e } ++ ret;
    try std.testing.expectEqualSlices(u8, "cdefef", (try vm.run(&left)).output);
}

test "MCOPY total memory cost precedes host allocation cap" {
    var vm = try evm.Vm.init(std.testing.allocator, .{ .max_memory = 32 });
    defer vm.deinit();
    const code = [_]u8{ 0x60, 1, 0x7f } ++ @as([32]u8, @splat(0xff)) ++ [_]u8{ 0x60, 64, 0x5e };
    try expectFault(.out_of_gas, try vm.run(&code));
    const empty = [_]u8{ 0x5f, 0x7f } ++ @as([32]u8, @splat(0xff)) ++ [_]u8{ 0x80, 0x5e };
    try std.testing.expectEqual(evm.Status.success, (try vm.run(&empty)).status);
    try std.testing.expectEqual(@as(usize, 0), vm.memory.items.len);
}

test "static frame effects and empty return data bounds" {
    var vm = try evm.Vm.init(std.testing.allocator, .{ .static = true });
    defer vm.deinit();
    try expectFault(.static_violation, try vm.run(&.{ 0x5f, 0x5f, 0x55 }));
    try expectFault(.static_violation, try vm.run(&.{ 0x5f, 0x5f, 0x5d }));
    try expectFault(.static_violation, try vm.run(&.{ 0x5f, 0x5f, 0xa0 }));
    try std.testing.expectEqualSlices(u256, &.{0}, (try vm.run(&.{ 0x5f, 0x5c })).stack);
    try expectFault(.return_data_out_of_bounds, try vm.run(&.{ 0x5f, 0x60, 1, 0x5f, 0x3e }));
    try std.testing.expectEqual(evm.Status.success, (try vm.run(&.{ 0x5f, 0x5f, 0x5f, 0x3e })).status);
}

test "Keccak empty input" {
    var vm = try evm.Vm.init(std.testing.allocator, .{});
    defer vm.deinit();
    const r = try vm.run(&.{ 0x5f, 0x5f, 0x20 });
    try std.testing.expectEqualSlices(u256, &.{0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470}, r.stack);
    try std.testing.expectEqual(@as(u64, 34), r.gas_used);
}

const Capture = struct {
    count: usize = 0,
    pcs: [4]usize = undefined,
    gas: [4]u64 = undefined,
    top: [4]u256 = undefined,
    fn trace(ctx: ?*anyopaque, event: evm.TraceEvent) void {
        const self: *Capture = @ptrCast(@alignCast(ctx.?));
        self.pcs[self.count] = event.pc;
        self.gas[self.count] = event.gas_after;
        self.top[self.count] = event.stack[event.stack.len - 1];
        self.count += 1;
    }
};
test "trace reports original PCs and post-instruction stack" {
    var capture = Capture{};
    var vm = try evm.Vm.init(std.testing.allocator, .{ .gas_limit = 100, .trace = Capture.trace, .trace_context = &capture });
    defer vm.deinit();
    _ = try vm.run(&.{ 0x60, 20, 0x60, 22, 0x01 });
    try std.testing.expectEqual(@as(usize, 3), capture.count);
    try std.testing.expectEqualSlices(usize, &.{ 0, 2, 4 }, capture.pcs[0..3]);
    try std.testing.expectEqualSlices(u64, &.{ 97, 94, 91 }, capture.gas[0..3]);
    try std.testing.expectEqualSlices(u256, &.{ 20, 22, 42 }, capture.top[0..3]);
}

fn allocationScenario(allocator: std.mem.Allocator) !void {
    var vm = try evm.Vm.init(allocator, .{});
    defer vm.deinit();
    try vm.setStorage(0, 7);
    const code = [_]u8{ 0x60, 9, 0x5f, 0x55, 0x60, 8, 0x60, 1, 0x55, 0x60, 3, 0x60, 2, 0x5d, 0x60, 42, 0x5f, 0x52, 0x60, 32, 0x5f, 0xa0, 0x60, 32, 0x5f, 0xf3 };
    const r = vm.run(&code) catch |err| {
        try std.testing.expectEqual(@as(u256, 7), vm.getStorage(0));
        try std.testing.expectEqual(@as(u32, 1), vm.storage.count());
        try std.testing.expectEqual(@as(usize, 0), vm.logs.items.len);
        return err;
    };
    try std.testing.expectEqual(evm.Status.success, r.status);
    try std.testing.expectEqual(@as(u256, 9), vm.getStorage(0));
    try std.testing.expectEqual(@as(u256, 8), vm.getStorage(1));
    try std.testing.expectEqual(@as(usize, 1), vm.logs.items.len);
    try std.testing.expectEqual(@as(usize, 32), r.output.len);
}
test "allocation failures preserve state and free buffers" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationScenario, .{});
}
