// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Denim native lookup and EVM-frame adapter. The enclosing frame owns rollback;
//! components publish refunds once. Output is copied into the frame allocator,
//! which may differ from the allocator of the shared transaction journal.
const std = @import("std");
const native = @import("base_native.zig");
const context = @import("base_tx_context.zig");
const nonce = @import("base_nonce.zig");
const activation = @import("base_activation.zig");
const policy = @import("base_policy.zig");
const factory = @import("base_factory.zig");
const b20 = @import("base_b20.zig");
const Transaction = @import("transaction.zig").Transaction;

pub const Target = enum { context, nonce, activation, policy, factory, asset, stablecoin };

pub fn isStatic(address: u160) bool {
    return address == context.address or address == nonce.address or address == activation.address or address == policy.address or address == factory.address;
}

pub fn lookup(address: u160) ?Target {
    return switch (address) {
        context.address => .context,
        nonce.address => .nonce,
        activation.address => .activation,
        policy.address => .policy,
        factory.address => .factory,
        else => if (factory.hasPrefix(address)) switch (@as(u8, @truncate(address >> 72))) {
            0 => .asset,
            1 => .stablecoin,
            else => null,
        } else null,
    };
}

fn status(value: anytype) @FieldType(native.Result, "status") {
    return switch (value) {
        .success => .success,
        .revert => .revert,
        .exception => .exception,
    };
}

/// Requires an enclosing EVM checkpoint. A host error unwinds that checkpoint,
/// including any effects completed before allocating the frame's output copy.
/// Calldata must not alias the output buffer; scheduled calls borrow calldata
/// from their caller's memory and own a separate output buffer.
pub fn execute(tx: *Transaction, address: u160, call: native.Call, environment: b20.Environment, calldata: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !native.Result {
    const target = lookup(address) orelse return error.InvalidBaseNativeAddress;
    var scratch: std.ArrayList(u8) = .empty;
    defer scratch.deinit(tx.allocator);
    const result: native.Result = switch (target) {
        .context => blk: {
            const value = try context.run(tx, .{ .gas_limit = call.gas_limit, .call_value = call.call_value, .direct_call = call.direct_call }, calldata);
            break :blk .{ .status = status(value.status), .gas_used = value.gas_used, .output = switch (value.output) {
                .word => |word| .{ .word = word },
                .selector => |selector| .{ .selector = selector },
                .none => .none,
            } };
        },
        .nonce => blk: {
            const value = try nonce.run(tx, .{ .gas_limit = call.gas_limit, .call_value = call.call_value, .direct_call = call.direct_call }, calldata);
            break :blk .{ .status = status(value.status), .gas_used = value.gas_used, .output = switch (value.output) {
                .word => |word| .{ .word = word },
                .selector => |selector| .{ .selector = selector },
                .panic => |code| .{ .error_word = .{ .selector = 0x4e487b71, .argument = code } },
                .none => .none,
            } };
        },
        .activation => try activation.run(tx, call, .{}, calldata),
        .policy => try policy.run(tx, call, calldata, &scratch),
        .factory => try factory.run(tx, call, environment, calldata, &scratch),
        .asset, .stablecoin => try b20.run(tx, address, if (target == .asset) .asset else .stablecoin, call, environment, calldata, &scratch),
    };
    var buffer: [36]u8 = undefined;
    const start = output.items.len;
    errdefer output.items.len = start;
    try output.appendSlice(allocator, result.output.encode(&buffer));
    return .{ .status = result.status, .gas_used = result.gas_used, .gas_refund = result.gas_refund, .output = .{ .bytes = output.items[start..] } };
}
