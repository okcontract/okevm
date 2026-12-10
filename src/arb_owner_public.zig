// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Arbitrum One's public ownership, fee-account and configuration interface.
const std = @import("std");
const abi = @import("arb_abi.zig");
const native = @import("arb_native.zig");
const sets = @import("arb_address_set.zig");
const Transaction = @import("transaction.zig").Transaction;
pub const address: u160 = 0x6b;

pub const Method = enum(u32) {
    is_owner = 0x26ef7f68,
    rectify_owner = 0x6fe86373,
    owners = 0x516b4e0f,
    native_token_from = 0x3fecbab0,
    is_native_owner = 0xc686f4db,
    native_owners = 0x3f8601e4,
    filtering_from = 0xc1d355b8,
    is_filterer = 0xb32352c3,
    filterers = 0x595fbb5a,
    filtered_funds_recipient = 0x3caa5f12,
    network_fee_account = 0x2d9125e9,
    infra_fee_account = 0xee95a824,
    brotli_level = 0x22d499c7,
    parent_gas_floor = 0x49ccdaff,
    scheduled_upgrade = 0x81ef944c,
    calldata_price_increase = 0x2aa9551e,
    collect_tips = 0x8e34a64d,
    max_stylus_fragments = 0xe5a7f893,
};

pub fn writes(method: Method) bool {
    return method == .rectify_owner;
}

pub fn apply(host: *native.Host, method: Method, _: abi.Call, _: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !void {
    const result: u256 = switch (method) {
        .is_owner, .is_native_owner, .is_filterer => blk: {
            const space = switch (method) {
                .is_owner => sets.owners,
                .is_native_owner => sets.native_owners,
                .is_filterer => sets.filterers,
                else => unreachable,
            };
            break :blk @intFromBool(try sets.contains(host, space, @truncate(try abi.argument(data, 0))));
        },
        .owners => return sets.all(host, sets.owners, allocator, output),
        .native_owners => return sets.all(host, sets.native_owners, allocator, output),
        .filterers => return sets.all(host, sets.filterers, allocator, output),
        .rectify_owner => {
            const account: u160 = @truncate(try abi.argument(data, 0));
            try sets.rectify(host, sets.owners, account);
            try host.meter.charge(.history_growth, 1006);
            var encoded: [32]u8 = undefined;
            std.mem.writeInt(u256, &encoded, account, .big);
            try host.tx.appendLog(address, &.{native.hash("ChainOwnerRectified(address)")}, &encoded);
            return;
        },
        .native_token_from => try host.get64(native.root, 8),
        .filtering_from => try host.get64(native.root, 9),
        .filtered_funds_recipient => @as(u160, @truncate(try host.get(native.root, 10))),
        .network_fee_account => @as(u160, @truncate(try host.get(native.root, 3))),
        .infra_fee_account => @as(u160, @truncate(try host.get(native.root, 6))),
        .brotli_level => try host.get64(native.root, 7),
        .parent_gas_floor => try host.get64(native.root.child(&.{0}), 12),
        .scheduled_upgrade => {
            const version = try host.get64(native.root, 1);
            const timestamp = try host.get64(native.root, 2);
            try abi.word(allocator, output, if (version > 61) version else 0);
            try abi.word(allocator, output, if (version > 61) timestamp else 0);
            return;
        },
        .calldata_price_increase => @intFromBool(try host.get(native.root.child(&.{9}), 0) & 1 != 0),
        .collect_tips => @intFromBool(try host.get64(native.root, 11) != 0),
        .max_stylus_fragments => blk: {
            // The production parameter decoder charges one warm read, then
            // reads packed parameters for free. This getter does not run Wasm.
            try host.meter.charge(.computation, 100);
            const space = native.root.child(&.{8}).child(&.{0});
            const encoded_params = host.tx.world.getStorage(native.state_address, space.slot(0));
            break :blk @as(u8, @truncate(encoded_params >> 16));
        },
    };
    try abi.word(allocator, output, result);
}

pub fn run(tx: *Transaction, call: abi.Call, environment: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !abi.Result {
    return abi.run(@This(), tx, call, environment, data, allocator, output);
}
