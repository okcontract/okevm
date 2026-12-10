// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! ArbOS 61 frame binding. Native addresses remain warm independently of code.
//! Pending interfaces are host errors, so missing support cannot look like an EOA.
const std = @import("std");
const native = @import("arb_native.zig");
const sys = @import("arb_sys_host.zig");
const Transaction = @import("transaction.zig").Transaction;

pub fn isPrecompile(address: u160) bool {
    return switch (address) {
        0x64...0x69, 0x6b...0x74, 0xff, 0xa4b05 => true,
        else => false,
    };
}

fn allGas(call: sys.Call, status: @FieldType(sys.Result, "status")) sys.Result {
    return .{ .status = status, .gas_used = call.gas_limit, .resources = native.computation(call.gas_limit), .output = &.{} };
}

fn info(tx: *Transaction, call: sys.Call, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !sys.Result {
    if (data.len < 4) return allGas(call, .revert);
    const selector = std.mem.readInt(u32, data[0..4], .big);
    const balance = selector == 0xf8b2cb4f; // getBalance(address)
    if ((!balance and selector != 0x7e105ce2) or !call.direct or call.value != 0) return allGas(call, .revert);
    if (call.gas_limit < 800) return allGas(call, .exception);
    var meter: native.Meter = .init(call.gas_limit);
    try meter.charge(.storage_read, 800);
    meter.charge(.calldata, (@as(u128, data.len - 4) + 31) / 32 * 3) catch return allGas(call, .revert);
    if (data.len < 36) return allGas(call, .revert);
    const account: u160 = @truncate(std.mem.readInt(u256, data[4..36], .big));
    const start = output.items.len;
    errdefer output.items.len = start;
    const success = blk: {
        if (balance) {
            meter.charge(.computation, 700) catch break :blk false;
            meter.charge(.computation, 3) catch break :blk false;
            var encoded: [32]u8 = undefined;
            std.mem.writeInt(u256, &encoded, tx.world.getBalance(account), .big);
            try output.appendSlice(allocator, &encoded);
        } else {
            meter.charge(.storage_read, 2100) catch break :blk false;
            const code = tx.world.getCode(account);
            const words = (code.len + 31) / 32;
            meter.charge(.storage_read, @as(u128, words) * 3) catch break :blk false;
            meter.charge(.computation, @as(u128, words + 2) * 3) catch break :blk false;
            try output.resize(allocator, start + 64 + words * 32);
            const encoded = output.items[start..];
            @memset(encoded, 0);
            std.mem.writeInt(u256, encoded[0..32], 32, .big);
            std.mem.writeInt(u256, encoded[32..64], code.len, .big);
            @memcpy(encoded[64..][0..code.len], code);
        }
        break :blk true;
    };
    return .{ .status = if (success) .success else .revert, .gas_used = meter.spent(), .resources = meter.resources, .output = output.items[start..] };
}

/// Requires the enclosing frame's checkpoint and distinct calldata/output.
pub fn execute(tx: *Transaction, address: u160, call: sys.Call, environment: sys.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !sys.Result {
    try native.checkState(tx);
    return switch (address) {
        0x64 => sys.run(tx, call, environment, data, allocator, output),
        0x65 => info(tx, call, data, allocator, output),
        0x66 => @import("arb_address_table.zig").run(tx, call, environment, data, allocator, output),
        // The retained ArbBLS ABI has no methods. Every selector is unknown.
        0x67 => allGas(call, .revert),
        0x68 => @import("arb_legacy.zig").FunctionTable.run(tx, call, environment, data, allocator, output),
        0x69 => @import("arb_managers.zig").burn(call, data),
        0x6b => @import("arb_owner_public.zig").run(tx, call, environment, data, allocator, output),
        0x6c => @import("arb_gas_info.zig").run(tx, call, environment, data, allocator, output),
        0x6d => @import("arb_aggregator.zig").run(tx, call, environment, data, allocator, output),
        0x6e => @import("arb_retryable.zig").run(tx, call, environment, data, allocator, output),
        0x6f => @import("arb_legacy.zig").Statistics.run(tx, call, environment, data, allocator, output),
        0x70 => @import("arb_owner.zig").run(tx, call, environment, data, allocator, output),
        0x73 => @import("arb_managers.zig").NativeToken.run(tx, call, environment, data, allocator, output),
        0x74 => @import("arb_managers.zig").Filter.run(tx, call, environment, data, allocator, output),
        // The production chain does not enable the debug precompile wrapper.
        0xff => allGas(call, .exception),
        else => if (isPrecompile(address)) error.UnsupportedArbitrumSystemContract else error.InvalidArbitrumNativeAddress,
    };
}
