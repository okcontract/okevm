//! Untraced execution with the instruction pointer, gas and stack height kept
//! as local values. Frame initialization, rollback and result ownership remain
//! the caller's responsibility. Dynamic instructions delegate to Vm.step.
const std = @import("std");
const frame_ops = @import("frame_ops.zig");
const word = @import("word.zig");
const opcodes = @import("opcodes.zig");
const Status = @import("frame.zig").Control;

fn isLocal(comptime opcode: u8) bool {
    return switch (opcode) {
        0x00...0x1e,
        0x30,
        0x32...0x36,
        0x38,
        0x3a,
        0x3d,
        0x41...0x48,
        0x4a,
        0x50,
        0x56...0x5b,
        0x5f...0x9f,
        => true,
        else => false,
    };
}

inline fn decodePush(code: []const u8, pc: usize, comptime count: usize) u256 {
    const available = @min(count, code.len - pc);
    return if (available == count) switch (count) {
        1 => code[pc],
        2 => std.mem.bigToNative(u16, std.mem.bytesAsValue(u16, code[pc..][0..2]).*),
        4 => std.mem.bigToNative(u32, std.mem.bytesAsValue(u32, code[pc..][0..4]).*),
        8 => std.mem.bigToNative(u64, std.mem.bytesAsValue(u64, code[pc..][0..8]).*),
        32 => word.fromBigEndian(code[pc..][0..32]),
        else => if (code.len - pc >= 32)
            word.fromBigEndian(code[pc..][0..32]) >> @as(u8, @intCast((32 - count) * 8))
        else
            word.fromBigEndian(code[pc..][0..count]),
    } else word.shl((count - available) * 8, word.fromBigEndian(code[pc..][0..available]));
}

// Keep field-address calculations out of the dispatch loop's live registers.
// This function runs only at an interpreter exit, including exceptional exits.
noinline fn sync(vm: anytype, pc: usize, gas: u64, sp: usize, last_pc: usize, last_opcode: u8) void {
    vm.pc = pc;
    vm.gas = gas;
    vm.stack_len = sp;
    vm.last_pc = last_pc;
    vm.last_opcode = last_opcode;
}

pub fn execute(vm: anytype, code: []const u8) !Status {
    if (vm.transaction != null) return executeContext(vm, code, true);
    return executeContext(vm, code, false);
}

pub fn executeContext(vm: anytype, code: []const u8, comptime with_transaction: bool) !Status {
    return executeResources(vm, code, with_transaction, false);
}

pub fn executeResources(vm: anytype, code: []const u8, comptime with_transaction: bool, comptime with_resources: bool) !Status {
    @setEvalBranchQuota(100_000);
    var pc = vm.pc;
    var gas = vm.gas;
    var resource_gas = gas;
    // Local instructions only consume computation. Attribute a whole local
    // segment at its boundary rather than writing a counter on each opcode.
    defer if (with_resources) @import("arb_resources.zig").computation(&vm.resources, resource_gas - gas);
    var sp = vm.stack_len;
    var last_pc = vm.last_pc;
    var last_opcode = vm.last_opcode;
    std.debug.assert(sp <= vm.stack_buf.len);
    defer sync(vm, pc, gas, sp, last_pc, last_opcode);
    if (pc >= code.len) return .success;
    dispatch: switch (code[pc]) {
        inline 0...255 => |opcode| {
            last_pc = pc;
            last_opcode = opcode;
            pc += 1;
            if (!vm.config.fork.enablesOpcode(opcode)) return error.InvalidOpcode;
            const info = opcodes.table[opcode];
            switch (info.kind) {
                .host => if (!with_transaction) return error.UnsupportedOpcode,
                .invalid => return error.InvalidOpcode,
                .implemented => {},
            }
            if (comptime isLocal(opcode)) {
                if (comptime opcode == 0x5f) {
                    comptime std.debug.assert(info.gas == 2 and info.inputs == 0 and info.outputs == 1);
                    switch (frame_ops.pushZero(&vm.stack_buf, &sp, &gas)) {
                        0 => {},
                        1 => return error.StackOverflow,
                        2 => return error.OutOfGas,
                        else => unreachable,
                    }
                    if (pc >= code.len) return .success;
                    continue :dispatch code[pc];
                }
                if (sp < info.inputs) return error.StackUnderflow;
                if (comptime info.outputs > info.inputs) {
                    if (sp - info.inputs + info.outputs > 1024) return error.StackOverflow;
                }
                if (gas < info.gas) return error.OutOfGas;
                gas -= info.gas;
                switch (opcode) {
                    0x00 => return .success,
                    0x01...0x07, 0x0b, 0x10...0x14, 0x16...0x18, 0x1a...0x1d => {
                        const a = vm.stack_buf[sp - 1];
                        const b = vm.stack_buf[sp - 2];
                        sp -= 1;
                        vm.stack_buf[sp - 1] = switch (opcode) {
                            0x01 => a +% b,
                            0x02 => word.mul(a, b),
                            0x03 => a -% b,
                            0x04 => word.div(a, b),
                            0x05 => word.sdiv(a, b),
                            0x06 => word.mod(a, b),
                            0x07 => word.smod(a, b),
                            0x0b => word.signextend(a, b),
                            0x10 => @intFromBool(a < b),
                            0x11 => @intFromBool(a > b),
                            0x12 => @intFromBool(word.signedLt(a, b)),
                            0x13 => @intFromBool(word.signedGt(a, b)),
                            0x14 => @intFromBool(a == b),
                            0x16 => a & b,
                            0x17 => a | b,
                            0x18 => a ^ b,
                            0x1a => word.byte(a, b),
                            0x1b => word.shl(a, b),
                            0x1c => word.shr(a, b),
                            0x1d => word.sar(a, b),
                            else => unreachable,
                        };
                    },
                    0x08 => {
                        const a = vm.stack_buf[sp - 1];
                        const b = vm.stack_buf[sp - 2];
                        const m = vm.stack_buf[sp - 3];
                        sp -= 2;
                        vm.stack_buf[sp - 1] = word.addmod(a, b, m);
                    },
                    0x09 => {
                        word.mulmodStack(vm.stack_buf[sp - 3 ..][0..3]);
                        sp -= 2;
                    },
                    0x0a => {
                        const base = vm.stack_buf[sp - 1];
                        const exponent = vm.stack_buf[sp - 2];
                        sp -= 2;
                        const cost: u64 = 50 * ((256 - @as(u64, @clz(exponent)) + 7) / 8);
                        if (gas < cost) return error.OutOfGas;
                        gas -= cost;
                        vm.stack_buf[sp] = word.exp(base, exponent);
                        sp += 1;
                    },
                    0x15 => vm.stack_buf[sp - 1] = @intFromBool(vm.stack_buf[sp - 1] == 0),
                    0x19 => vm.stack_buf[sp - 1] = ~vm.stack_buf[sp - 1],
                    0x1e => vm.stack_buf[sp - 1] = @import("clz.zig").calculate(vm.stack_buf[sp - 1]),
                    0x30,
                    0x32...0x34,
                    0x36,
                    0x38,
                    0x3a,
                    0x3d,
                    0x41...0x48,
                    0x4a,
                    0x58...0x5a,
                    => {
                        vm.stack_buf[sp] = switch (opcode) {
                            0x30 => vm.config.address & std.math.maxInt(u160),
                            0x32 => vm.config.origin & std.math.maxInt(u160),
                            0x33 => vm.config.caller & std.math.maxInt(u160),
                            0x34 => vm.config.value,
                            0x36 => vm.config.calldata.len,
                            0x38 => code.len,
                            0x3a => if (with_resources) try vm.gasPrice() else vm.config.gas_price,
                            0x3d => vm.return_data.items.len,
                            0x41 => vm.config.coinbase & std.math.maxInt(u160),
                            0x42 => vm.config.timestamp,
                            0x43 => vm.config.block_number,
                            0x44 => vm.config.prev_randao,
                            0x45 => vm.config.block_gas_limit,
                            0x46 => vm.config.chain_id,
                            0x47 => if (with_transaction) vm.transaction.?.world.getBalance(@truncate(vm.config.address)) else vm.config.self_balance,
                            0x48 => vm.config.base_fee,
                            0x4a => try vm.blobBaseFee(),
                            0x58 => last_pc,
                            0x59 => vm.memory.items.len,
                            0x5a => gas,
                            else => unreachable,
                        };
                        sp += 1;
                    },
                    0x35 => {
                        const offset = vm.stack_buf[sp - 1];
                        const data = vm.config.calldata;
                        var value: u256 = 0;
                        if (offset < data.len) {
                            const start: usize = @intCast(offset);
                            if (data.len - start >= 32) {
                                value = word.fromBigEndian(data[start..][0..32]);
                            } else {
                                var padded: [32]u8 = @splat(0);
                                @memcpy(padded[0 .. data.len - start], data[start..]);
                                value = word.fromBigEndian(&padded);
                            }
                        }
                        vm.stack_buf[sp - 1] = value;
                    },
                    0x50 => sp -= 1,
                    0x56, 0x57 => {
                        const destination = vm.stack_buf[sp - 1];
                        const condition: u256 = if (opcode == 0x57) vm.stack_buf[sp - 2] else 1;
                        sp -= if (opcode == 0x57) 2 else 1;
                        if (condition != 0) {
                            if (destination >= vm.active_jumpdests.len) return error.InvalidJump;
                            const index: usize = @intCast(destination);
                            if (!vm.active_jumpdests[index]) return error.InvalidJump;
                            pc = index;
                        }
                    },
                    0x5b => {},
                    0x60...0x7f => {
                        const count = opcode - 0x5f;
                        const immediate = decodePush(code, pc, count);
                        pc += count;
                        // The PUSH checks and base charge have already run.
                        // Native-word immediates have known zero upper limbs.
                        // Fold a following pure binary operation only when it
                        // cannot fail; otherwise materialize the ordinary PUSH
                        // and let the next dispatch preserve the exact fault.
                        if (count <= 2 and sp != 0 and pc < code.len) switch (code[pc]) {
                            inline 0x01, 0x02, 0x03, 0x16, 0x17, 0x18, 0x1b, 0x1c => |next| {
                                const next_cost = opcodes.table[next].gas;
                                if (gas >= next_cost) {
                                    const other = vm.stack_buf[sp - 1];
                                    vm.stack_buf[sp - 1] = switch (next) {
                                        0x01 => immediate +% other,
                                        0x02 => word.mul(immediate, other),
                                        0x03 => immediate -% other,
                                        0x16 => immediate & other,
                                        0x17 => immediate | other,
                                        0x18 => immediate ^ other,
                                        0x1b => word.shl(immediate, other),
                                        0x1c => word.shr(immediate, other),
                                        else => unreachable,
                                    };
                                    gas -= next_cost;
                                    last_pc = pc;
                                    last_opcode = next;
                                    pc += 1;
                                    if (pc >= code.len) return .success;
                                    continue :dispatch code[pc];
                                }
                            },
                            else => {},
                        };
                        vm.stack_buf[sp] = immediate;
                        sp += 1;
                    },
                    0x80...0x8f => {
                        vm.stack_buf[sp] = vm.stack_buf[sp - (opcode - 0x7f)];
                        sp += 1;
                    },
                    0x90...0x9f => std.mem.swap(u256, &vm.stack_buf[sp - 1], &vm.stack_buf[sp - (opcode - 0x8e)]),
                    else => unreachable,
                }
            } else {
                // Vm.step owns stack/gas checks for delegated instructions, so
                // synchronize before calling and never charge them twice.
                vm.pc = pc;
                vm.gas = gas;
                vm.stack_len = sp;
                vm.last_pc = last_pc;
                vm.last_opcode = last_opcode;
                if (with_resources) @import("arb_resources.zig").computation(&vm.resources, resource_gas - gas);
                const halt = (if (with_resources) vm.stepResourceContext(code, opcode, with_transaction) else vm.stepContext(code, opcode, with_transaction)) catch |err| {
                    pc = vm.pc;
                    gas = vm.gas;
                    resource_gas = gas;
                    sp = vm.stack_len;
                    last_pc = vm.last_pc;
                    last_opcode = vm.last_opcode;
                    return err;
                };
                pc = vm.pc;
                gas = vm.gas;
                resource_gas = gas;
                sp = vm.stack_len;
                last_pc = vm.last_pc;
                last_opcode = vm.last_opcode;
                if (halt) |status| return status;
            }
            if (pc >= code.len) return .success;
            continue :dispatch code[pc];
        },
    }
}

// The instruction-at-a-time primitive remains an independent control-state
// oracle for this interpreter. Compare raw transitions before frame rollback,
// including the stack and gas left behind by an exceptional instruction.
fn referenceExecute(vm: *@import("vm.zig").Vm, code: []const u8) !Status {
    @setEvalBranchQuota(100_000);
    if (vm.pc >= code.len) return .success;
    dispatch: switch (code[vm.pc]) {
        inline 0...255 => |opcode| {
            vm.last_pc = vm.pc;
            vm.last_opcode = opcode;
            vm.pc += 1;
            if (try vm.step(code, opcode)) |status| return status;
            if (vm.pc >= code.len) return .success;
            continue :dispatch code[vm.pc];
        },
    }
}

fn prepareTestVm(vm: *@import("vm.zig").Vm, code: []const u8, initial_stack: []const u256) !void {
    vm.gas = vm.config.gas_limit;
    vm.stack_len = initial_stack.len;
    @memcpy(vm.stack_buf[0..initial_stack.len], initial_stack);
    try vm.jumpdests.resize(vm.allocator, code.len);
    @import("code.zig").analyzeJumpdests(code, vm.jumpdests.items);
    vm.active_jumpdests = vm.jumpdests.items;
    try vm.setStorage(1, 7);
    try vm.original_storage.put(1, 7);
    for (vm.config.warm_storage) |key| try vm.warm.put(key, {});
}

fn expectSameMap(comptime V: type, expected: *const std.AutoHashMap(u256, V), actual: *const std.AutoHashMap(u256, V)) !void {
    try std.testing.expectEqual(expected.count(), actual.count());
    var it = expected.iterator();
    while (it.next()) |entry| {
        try std.testing.expect(actual.contains(entry.key_ptr.*));
        if (V != void) try std.testing.expectEqual(entry.value_ptr.*, actual.get(entry.key_ptr.*).?);
    }
}

fn expectSameExecution(code: []const u8, config: @import("vm.zig").Config, initial_stack: []const u256) !void {
    const Vm = @import("vm.zig").Vm;
    var expected = try Vm.init(std.testing.allocator, config);
    defer expected.deinit();
    var actual = try Vm.init(std.testing.allocator, config);
    defer actual.deinit();
    try prepareTestVm(&expected, code, initial_stack);
    try prepareTestVm(&actual, code, initial_stack);
    var expected_error: ?anyerror = null;
    var actual_error: ?anyerror = null;
    const expected_status: ?Status = referenceExecute(&expected, code) catch |err| blk: {
        expected_error = err;
        break :blk null;
    };
    const actual_status: ?Status = execute(&actual, code) catch |err| blk: {
        actual_error = err;
        break :blk null;
    };
    try std.testing.expectEqual(expected_error, actual_error);
    try std.testing.expectEqual(expected_status, actual_status);
    try std.testing.expectEqual(expected.pc, actual.pc);
    try std.testing.expectEqual(expected.last_pc, actual.last_pc);
    try std.testing.expectEqual(expected.last_opcode, actual.last_opcode);
    try std.testing.expectEqual(expected.gas, actual.gas);
    try std.testing.expectEqual(expected.refund, actual.refund);
    try std.testing.expectEqualSlices(u256, expected.stack_buf[0..expected.stack_len], actual.stack_buf[0..actual.stack_len]);
    try std.testing.expectEqualSlices(u8, expected.memory.items, actual.memory.items);
    try std.testing.expectEqualSlices(u8, expected.output.items, actual.output.items);
    try expectSameMap(u256, &expected.storage, &actual.storage);
    try expectSameMap(u256, &expected.transient, &actual.transient);
    try expectSameMap(void, &expected.warm, &actual.warm);
    try std.testing.expectEqual(expected.logs.items.len, actual.logs.items.len);
    for (expected.logs.items, actual.logs.items) |left, right| {
        try std.testing.expectEqual(left.topic_count, right.topic_count);
        try std.testing.expectEqualSlices(u256, &left.topics, &right.topics);
        try std.testing.expectEqualSlices(u8, left.data, right.data);
    }
}

test "hot state agrees with checked steps for every opcode and partial faults" {
    var seeded: [20]u256 = undefined;
    for (&seeded, 0..) |*value, i| value.* = @as(u256, 0x123456789abcdef0) << @as(u8, @intCast((i % 4) * 64)) | (i + 1);
    for (0..256) |opcode| {
        var code: [34]u8 = @splat(0);
        code[0] = @intCast(opcode);
        for (code[1..33], 0..) |*byte_value, i| byte_value.* = @truncate(i * 23 + 7);
        code[33] = 0;
        try expectSameExecution(&code, .{}, &.{});
        try expectSameExecution(&code, .{}, &seeded);
        try expectSameExecution(&code, .{ .gas_limit = 1 }, &seeded);
    }
    const full_stack: [1024]u256 = @splat(1);
    for ([_]u8{ 0x30, 0x58, 0x5a, 0x5f, 0x60, 0x7f, 0x80, 0x8f }) |opcode| {
        try expectSameExecution(&.{ opcode, 0 }, .{}, &full_stack);
    }
    // EXP consumes its two inputs before discovering insufficient dynamic gas.
    try expectSameExecution(&.{0x0a}, .{ .gas_limit = 10 }, &.{ 1, 7 });
    // Delegated memory failures must restore both the consumed inputs and gas.
    try expectSameExecution(&.{0x52}, .{ .gas_limit = 3 }, &.{ 7, 32 });
    try expectSameExecution(&.{0x52}, .{ .max_memory = 32 }, &.{ 7, 32 });
    try expectSameExecution(&.{0x3e}, .{}, &.{ 1, 0, 0 });
}

test "hot state preserves immediate widths context and jump semantics" {
    var data: [65]u8 = undefined;
    for (&data, 0..) |*byte_value, i| byte_value.* = @truncate(i * 29);
    const config = @import("vm.zig").Config{
        .calldata = &data,
        .address = std.math.maxInt(u256),
        .caller = 0x12345,
        .origin = 0x6789a,
        .value = 0xbeef,
        .coinbase = std.math.maxInt(u256),
        .gas_price = 9,
        .chain_id = 42,
        .timestamp = 123456,
        .block_number = 987654,
        .prev_randao = 123,
        .block_gas_limit = 987,
        .self_balance = 654,
        .base_fee = 321,
        .blob_base_fee = 111,
    };
    for (1..33) |width| {
        var code: [34]u8 = @splat(0);
        code[0] = @intCast(0x5f + width);
        for (code[1..33], 0..) |*byte_value, i| byte_value.* = @truncate(i * 17 + 11);
        code[width + 1] = 0;
        for (0..width + 1) |available| try expectSameExecution(code[0 .. 1 + available], config, &.{});
        try expectSameExecution(&code, config, &.{});
    }
    try expectSameExecution(&.{ 0x30, 0x32, 0x33, 0x34, 0x36, 0x38, 0x3a, 0x3d, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x4a, 0x58, 0x59, 0x5a }, config, &.{});
    for ([_]u256{ 0, 33, 64, 65, std.math.maxInt(u256) }) |offset| try expectSameExecution(&.{0x35}, config, &.{offset});
    for (0x80..0xa0) |opcode| {
        var stack: [17]u256 = undefined;
        for (&stack, 0..) |*value, i| value.* = i;
        try expectSameExecution(&.{@intCast(opcode)}, config, &stack);
    }
    try expectSameExecution(&.{ 0x60, 3, 0x56, 0x5b, 0x58, 0x00 }, config, &.{});
    try expectSameExecution(&.{ 0x60, 1, 0x60, 7, 0x57, 0xfe, 0xfe, 0x5b, 0x58 }, config, &.{});
    try expectSameExecution(&.{ 0x60, 0, 0x60, 0xff, 0x57, 0x58 }, config, &.{});
    try expectSameExecution(&.{ 0x60, 1, 0x56 }, config, &.{});
    try expectSameExecution(&.{ 0x5b, 0x5f, 0x56 }, .{ .gas_limit = 100 }, &.{});
}

test "hot state synchronizes memory storage logs and halting instructions" {
    const code = [_]u8{
        0x60, 0x42, 0x5f, 0x52, // MSTORE
        0x60, 0xab, 0x60, 0x20, 0x53, // MSTORE8
        0x5f, 0x51, // MLOAD
        0x60, 0x21, 0x5f, 0x20, // KECCAK256
        0x60, 0x21, 0x5f, 0x60, 0x40, 0x5e, // MCOPY
        0x60, 0x08, 0x60, 0x01, 0x60, 0x80, 0x37, // CALLDATACOPY
        0x60, 0x08, 0x5f, 0x60, 0xc0, 0x39, // CODECOPY
        0x60, 0x09, 0x60, 0x01, 0x55, // SSTORE
        0x60, 0x01, 0x54, // SLOAD
        0x60, 0x07, 0x60, 0x01, 0x55, // restore original slot
        0x60, 0x33, 0x60, 0x02, 0x5d, // TSTORE
        0x60, 0x02, 0x5c, // TLOAD
        0x60, 0x77, 0x60, 0x20, 0x5f, 0xa1, // LOG1
        0x59, 0x58, 0x5a, // context after delegated operations
        0x60, 0x80, 0x5f, 0xf3, // RETURN
    };
    try expectSameExecution(&code, .{ .calldata = "abcdefghijk", .warm_storage = &.{1} }, &.{});
    var reverting = code;
    reverting[reverting.len - 1] = 0xfd;
    try expectSameExecution(&reverting, .{}, &.{});
    try expectSameExecution(&code, .{ .static = true }, &.{});
    try expectSameExecution(&.{0x5d}, .{ .static = true }, &.{ 7, 1 });
    try expectSameExecution(&.{0xa0}, .{ .static = true }, &.{ 0, 0 });
}

test "hot state agrees on seeded mixed arithmetic programs" {
    var prng = std.Random.DefaultPrng.init(0x38d5326c1a97f0be);
    const random = prng.random();
    const arithmetic = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d };
    var code: std.ArrayList(u8) = .empty;
    defer code.deinit(std.testing.allocator);
    for (0..64) |_| {
        code.clearRetainingCapacity();
        for (0..32) |_| {
            const opcode = arithmetic[random.uintLessThan(usize, arithmetic.len)];
            for (0..opcodes.table[opcode].inputs) |_| {
                const width = random.uintLessThan(u8, 33);
                try code.append(std.testing.allocator, 0x5f + width);
                for (0..width) |_| try code.append(std.testing.allocator, random.int(u8));
            }
            try code.append(std.testing.allocator, opcode);
        }
        try expectSameExecution(code.items, .{}, &.{});
    }
}

test "hot pairs preserve dependent results truncation and delegated state" {
    // Each pair consumes the previous pair's result. At 16 gas, MUL faults
    // with [10, 5] and 4 raw gas left. At 17 gas, the final ADD underflows
    // with [50]. Compare before frame-level exceptional gas normalization.
    const dependent = [_]u8{ 0x60, 7, 0x60, 3, 0x01, 0x60, 5, 0x02, 0x01 };
    for (0..24) |gas| {
        try expectSameExecution(&dependent, .{ .gas_limit = @intCast(gas) }, &.{});
    }
    const observed = [_]u8{ 0x60, 7, 0x60, 3, 0x01, 0x60, 5, 0x02, 0x58, 0x5a };
    try expectSameExecution(&observed, .{ .gas_limit = 100 }, &.{});

    // A nonempty initial stack makes the fusion eligibility check reach its
    // lookahead bounds condition. Test every missing-byte count, plus an exact
    // final PUSH, with opcode-like bytes inside the immediate itself.
    var truncated = [_]u8{ 0, 0x01, 0x02, 0x16, 0x1b, 0x5b, 0x03, 0x18, 0x1c };
    for (1..9) |width| {
        truncated[0] = @intCast(0x5f + width);
        for (0..width + 1) |available| {
            try expectSameExecution(truncated[0 .. 1 + available], .{ .gas_limit = 3 }, &.{std.math.maxInt(u256)});
        }
    }

    // A fused ADD supplies MSTORE, MLOAD supplies a subsequent fused MUL,
    // and PC/GAS observe the resumed local state. The gas sweep includes
    // failures both before and during delegated memory expansion.
    const memory_roundtrip = [_]u8{
        0x60, 7,    0x60, 3,    0x01,
        0x5f, 0x52, 0x5f, 0x51, 0x60,
        2,    0x02, 0x58, 0x5a,
    };
    for (0..37) |gas| {
        try expectSameExecution(&memory_roundtrip, .{ .gas_limit = @intCast(gas) }, &.{});
    }
}

test "immediate jumps preserve gas boundaries, fault state and conditional destinations" {
    var program: [14]u8 = @splat(0);
    for (1..9) |width| {
        for ([_]u8{ 0x56, 0x57 }) |jump_opcode| {
            @memset(&program, 0);
            program[0] = @intCast(0x5f + width);
            program[width] = @intCast(width + 2);
            program[width + 1] = jump_opcode;
            program[width + 2] = 0x5b;
            program[width + 3] = 0x5a;
            program[width + 4] = 0x58;
            const code = program[0 .. width + 6];
            for (0..30) |gas| {
                try expectSameExecution(code, .{ .gas_limit = @intCast(gas) }, &.{});
                try expectSameExecution(code, .{ .gas_limit = @intCast(gas) }, &.{0});
                try expectSameExecution(code, .{ .gas_limit = @intCast(gas) }, &.{1});
            }
            program[width] = 0; // Not a jump destination; untaken JUMPI is valid.
            for ([_]u64{ 3, 10, 11, 12, 13, 14, 100 }) |gas| {
                try expectSameExecution(code, .{ .gas_limit = gas }, &.{0});
                try expectSameExecution(code, .{ .gas_limit = gas }, &.{1});
            }
            @memset(program[1 .. width + 1], 0xff);
            try expectSameExecution(code, .{}, &.{0});
            try expectSameExecution(code, .{}, &.{1});
        }
    }
    const full: [1024]u256 = @splat(1);
    try expectSameExecution(&.{ 0x60, 3, 0x56, 0x5b }, .{}, &full);
    try expectSameExecution(&.{ 0x60, 3, 0x57, 0x5b }, .{}, &full);
    try expectSameExecution(&.{ 0x60, 3, 0x56, 0x5b }, .{}, full[0..1023]);
    try expectSameExecution(&.{ 0x60, 3, 0x57, 0x5b }, .{}, full[0..1023]);
}
