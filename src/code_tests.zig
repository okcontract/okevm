const std = @import("std");
const evm = @import("vm.zig");
const AnalyzedCode = @import("code.zig").AnalyzedCode;

fn expectEquivalent(raw: evm.Result, cached: evm.Result) !void {
    try std.testing.expectEqual(raw.status, cached.status);
    try std.testing.expectEqual(raw.reason, cached.reason);
    try std.testing.expectEqual(raw.gas_used, cached.gas_used);
    try std.testing.expectEqual(raw.gas_remaining, cached.gas_remaining);
    try std.testing.expectEqual(raw.gas_refund, cached.gas_refund);
    try std.testing.expectEqualSlices(u8, raw.output, cached.output);
    try std.testing.expectEqualSlices(u256, raw.stack, cached.stack);
}

test "analyzed code owns immutable bytes and skips PUSH payloads" {
    const expected = [_]u8{ 0x60, 0x5b, 0x61, 0x5b, 0x5b, 0x5b, 0x7f, 0x5b };
    var source = expected;
    var code = try AnalyzedCode.init(std.testing.allocator, &source);
    defer code.deinit();
    @memset(&source, 0xfe);
    try std.testing.expectEqualSlices(u8, &expected, code.bytes);
    try std.testing.expectEqualSlices(bool, &.{ false, false, false, false, false, true, false, false }, code.jumpdests);
}

test "raw and analyzed execution agree on words jumps copying and rollback" {
    const programs = [_][]const u8{
        &.{},
        &.{ 0x60, 20, 0x60, 22, 0x01, 0x5f, 0x52, 0x60, 32, 0x5f, 0xf3 },
        &.{ 0x60, 4, 0x56, 0xfe, 0x5b, 0x58, 0x5a, 0x38, 0x00 },
        &.{ 0x60, 4, 0x56, 0x61, 0x5b, 0x00, 0x00 },
        &.{ 0x5f, 0x60, 255, 0x57, 0x00 },
        &.{ 0x38, 0x5f, 0x5f, 0x39, 0x38, 0x5f, 0xf3 },
        &.{ 0x7f, 0xab },
        &.{ 0x60, 9, 0x5f, 0x55, 0x5f, 0x5f, 0xfd },
        &.{ 0x60, 9, 0x5f, 0x55, 0xfe },
    };
    for (programs) |program| {
        var code = try AnalyzedCode.init(std.testing.allocator, program);
        defer code.deinit();
        var raw_vm = try evm.Vm.init(std.testing.allocator, .{});
        defer raw_vm.deinit();
        var cached_vm = try evm.Vm.init(std.testing.allocator, .{});
        defer cached_vm.deinit();
        try raw_vm.setStorage(0, 42);
        try cached_vm.setStorage(0, 42);
        for (0..2) |_| {
            try expectEquivalent(try raw_vm.run(program), try cached_vm.runAnalyzed(&code));
            try std.testing.expectEqual(raw_vm.getStorage(0), cached_vm.getStorage(0));
            try std.testing.expectEqualSlices(u8, raw_vm.memory.items, cached_vm.memory.items);
            try std.testing.expectEqual(@as(usize, 0), cached_vm.active_jumpdests.len);
            try std.testing.expectEqual(@as(usize, 0), cached_vm.jumpdests.items.len);
        }
    }
}

test "analyzed code preserves exact CODECOPY bytes and code size" {
    const program = [_]u8{ 0x38, 0x5f, 0x5f, 0x39, 0x38, 0x5f, 0xf3 };
    var code = try AnalyzedCode.init(std.testing.allocator, &program);
    defer code.deinit();
    var vm = try evm.Vm.init(std.testing.allocator, .{});
    defer vm.deinit();
    const result = try vm.runAnalyzed(&code);
    try std.testing.expectEqual(evm.Status.success, result.status);
    try std.testing.expectEqualSlices(u8, &program, result.output);
}

const Record = struct { pc: usize, opcode: u8, gas_before: u64, gas_after: u64, stack_len: usize, top: u256, memory_size: usize };
const Capture = struct {
    records: [32]Record = undefined,
    len: usize = 0,
    fn trace(context: ?*anyopaque, event: evm.TraceEvent) void {
        const self: *Capture = @ptrCast(@alignCast(context.?));
        self.records[self.len] = .{ .pc = event.pc, .opcode = event.opcode, .gas_before = event.gas_before, .gas_after = event.gas_after, .stack_len = event.stack.len, .top = if (event.stack.len == 0) 0 else event.stack[event.stack.len - 1], .memory_size = event.memory_size };
        self.len += 1;
    }
};

test "raw and analyzed traces have the same original PCs gas and stack" {
    const program = [_]u8{ 0x60, 4, 0x56, 0xfe, 0x5b, 0x58, 0x5a, 0x01, 0x5f, 0x52, 0x60, 32, 0x5f, 0xf3 };
    var code = try AnalyzedCode.init(std.testing.allocator, &program);
    defer code.deinit();
    var raw_capture = Capture{};
    var cached_capture = Capture{};
    var raw_vm = try evm.Vm.init(std.testing.allocator, .{ .trace = Capture.trace, .trace_context = &raw_capture });
    defer raw_vm.deinit();
    var cached_vm = try evm.Vm.init(std.testing.allocator, .{ .trace = Capture.trace, .trace_context = &cached_capture });
    defer cached_vm.deinit();
    try expectEquivalent(try raw_vm.run(&program), try cached_vm.runAnalyzed(&code));
    try std.testing.expectEqualSlices(Record, raw_capture.records[0..raw_capture.len], cached_capture.records[0..cached_capture.len]);
}

test "one VM alternates analyzed and raw code without retaining borrowed maps" {
    var vm = try evm.Vm.init(std.testing.allocator, .{});
    defer vm.deinit();
    {
        var source = [_]u8{ 0x60, 4, 0x56, 0xfe, 0x5b, 0x60, 42 };
        var code = try AnalyzedCode.init(std.testing.allocator, &source);
        defer code.deinit();
        @memset(&source, 0xfe);
        try std.testing.expectEqualSlices(u256, &.{42}, (try vm.runAnalyzed(&code)).stack);
        try std.testing.expectEqual(@as(usize, 0), vm.active_jumpdests.len);
    }
    const raw = try vm.run(&.{ 0x60, 4, 0x56, 0xfe, 0x5b, 0x60, 9 });
    try std.testing.expectEqualSlices(u256, &.{9}, raw.stack);
    try std.testing.expectEqual(@as(usize, 0), vm.active_jumpdests.len);
}

fn allocationScenario(allocator: std.mem.Allocator) !void {
    const program = [_]u8{ 0x60, 9, 0x5f, 0x55, 0x60, 42, 0x5f, 0x52, 0x60, 32, 0x5f, 0xa0, 0x60, 32, 0x5f, 0xf3 };
    var code = try AnalyzedCode.init(allocator, &program);
    defer code.deinit();
    var vm = try evm.Vm.init(allocator, .{});
    defer vm.deinit();
    try vm.setStorage(0, 7);
    const result = vm.runAnalyzed(&code) catch |err| {
        try std.testing.expectEqual(@as(u256, 7), vm.getStorage(0));
        try std.testing.expectEqual(@as(usize, 0), vm.logs.items.len);
        try std.testing.expectEqual(@as(usize, 0), vm.active_jumpdests.len);
        return err;
    };
    try std.testing.expectEqual(evm.Status.success, result.status);
    try std.testing.expectEqual(@as(u256, 9), vm.getStorage(0));
    try std.testing.expectEqual(@as(usize, 32), result.output.len);
    try std.testing.expectEqual(@as(usize, 0), vm.active_jumpdests.len);
}

test "analyzed code and execution clean up all injected allocation failures" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationScenario, .{});
}
