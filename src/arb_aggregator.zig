// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Arbitrum One batch-poster membership, fee collectors and legacy queries.
const std = @import("std");
const abi = @import("arb_abi.zig");
const native = @import("arb_native.zig");
const sets = @import("arb_address_set.zig");
const Transaction = @import("transaction.zig").Transaction;
pub const address: u160 = 0x6d;
pub const sequencer: u160 = 0xa4b000000000000000000073657175656e636572;
pub const table = native.root.child(&.{0}).child(&.{0});
pub const posters = table.child(&.{0});
pub const info = table.child(&.{1});

pub const Method = enum(u32) {
    preferred = 0x52f10740,
    default = 0x875883f2,
    posters = 0xe10573a3,
    add_poster = 0xdf41e1e2,
    fee_collector = 0x9c2c5bb5,
    set_fee_collector = 0x29149799,
    tx_base_fee = 0x049764af,
    set_tx_base_fee = 0x5be6888b,
};

pub fn writes(method: Method) bool {
    return method == .add_poster or method == .set_fee_collector or method == .set_tx_base_fee;
}

fn posterInfo(account: u160) native.Namespace {
    var encoded: [20]u8 = undefined;
    std.mem.writeInt(u160, &encoded, account, .big);
    return info.child(&encoded);
}

pub fn apply(host: *native.Host, method: Method, call: abi.Call, _: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !void {
    switch (method) {
        .preferred => {
            _ = try abi.argument(data, 0);
            try abi.word(allocator, output, sequencer);
            try abi.word(allocator, output, 1);
        },
        .default => try abi.word(allocator, output, sequencer),
        .posters => try sets.all(host, posters, allocator, output),
        .add_poster => {
            const account: u160 = @truncate(try abi.argument(data, 0));
            if (!try sets.contains(host, sets.owners, call.caller)) return error.ArbitrumNativeRevert;
            if (try sets.contains(host, posters, account)) return;
            // AddPoster checks membership again before initializing both fields.
            if (try sets.contains(host, posters, account)) return error.ArbitrumNativeRevert;
            try host.put(posterInfo(account), 0, 0);
            try host.put(posterInfo(account), 1, account);
            try sets.add(host, posters, account);
        },
        .fee_collector, .set_fee_collector => {
            const account: u160 = @truncate(try abi.argument(data, 0));
            const collector: u160 = if (method == .set_fee_collector) @truncate(try abi.argument(data, 1)) else 0;
            if (!try sets.contains(host, posters, account)) return error.ArbitrumNativeRevert;
            const old: u160 = @truncate(try host.get(posterInfo(account), 1));
            if (method == .fee_collector) return abi.word(allocator, output, old);
            if (call.caller != account and call.caller != old and !try sets.contains(host, sets.owners, call.caller)) return error.ArbitrumNativeRevert;
            try host.put(posterInfo(account), 1, collector);
        },
        .tx_base_fee => {
            _ = try abi.argument(data, 0);
            try abi.word(allocator, output, 0);
        },
        .set_tx_base_fee => {
            _ = try abi.argument(data, 0);
            _ = try abi.argument(data, 1);
        },
    }
}

pub fn run(tx: *Transaction, call: abi.Call, environment: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !abi.Result {
    return abi.run(@This(), tx, call, environment, data, allocator, output);
}
