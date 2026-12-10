// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Contract-visible legacy interfaces retained by the current ArbOS client.
const std = @import("std");
const abi = @import("arb_abi.zig");
const native = @import("arb_native.zig");
const Transaction = @import("transaction.zig").Transaction;

pub const FunctionTable = struct {
    pub const Method = enum(u32) { upload = 0xce2ae159, size = 0x88987068, get = 0xb464631b };
    pub fn writes(method: Method) bool {
        return method == .upload;
    }
    pub fn apply(_: *native.Host, method: Method, _: abi.Call, _: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !void {
        switch (method) {
            .upload => _ = try abi.dynamic(data, 0),
            .size => {
                _ = try abi.argument(data, 0);
                try abi.word(allocator, output, 0);
            },
            .get => {
                _ = try abi.argument(data, 0);
                _ = try abi.argument(data, 1);
                return error.ArbitrumNativeRevert;
            },
        }
    }
    pub fn run(tx: *Transaction, call: abi.Call, environment: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !abi.Result {
        return abi.run(@This(), tx, call, environment, data, allocator, output);
    }
};

pub const Statistics = struct {
    pub const Method = enum(u32) { stats = 0xc59d4847 };
    pub fn writes(_: Method) bool {
        return false;
    }
    pub fn apply(_: *native.Host, _: Method, _: abi.Call, environment: abi.Environment, _: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !void {
        // Native handlers see the L2 block context; NUMBER separately uses L1.
        try abi.word(allocator, output, environment.context.l2_block_number);
        for (0..5) |_| try abi.word(allocator, output, 0);
    }
    pub fn run(tx: *Transaction, call: abi.Call, environment: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !abi.Result {
        return abi.run(@This(), tx, call, environment, data, allocator, output);
    }
};
