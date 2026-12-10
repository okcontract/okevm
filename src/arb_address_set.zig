// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! ArbOS address sets. Native reads/writes use the enclosing journal and meter;
//! the list and reverse mapping retain the client's distinct integer semantics.
const std = @import("std");
const native = @import("arb_native.zig");
const abi = @import("arb_abi.zig");

pub const owners = native.root.child(&.{4});
pub const native_owners = native.root.child(&.{10});
pub const filterers = native.root.child(&.{11});

pub fn contains(host: *native.Host, space: native.Namespace, account: u160) !bool {
    return try host.get(space.child(&.{0}), account) != 0;
}

pub fn all(host: *native.Host, space: native.Namespace, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !void {
    const count = @min(try host.get64(space, 0), 65536);
    try abi.word(allocator, output, 32);
    try abi.word(allocator, output, count);
    for (0..count) |index| try abi.word(allocator, output, @as(u160, @truncate(try host.get(space, index + 1))));
}

pub fn add(host: *native.Host, space: native.Namespace, account: u160) !void {
    if (try contains(host, space, account)) return;
    const size = try host.get64(space, 0);
    const slot = size +% 1;
    try host.put(space.child(&.{0}), account, slot);
    try host.put(space, slot, account);
    // StorageBackedUint64.Increment rereads the size after both writes. Retain
    // this order even for a corrupt maximum-size list whose next slot is zero.
    const next = std.math.add(u64, try host.get64(space, 0), 1) catch return error.ArbitrumAddressSetOverflow;
    try host.put(space, 0, next);
}

pub fn rectify(host: *native.Host, space: native.Namespace, account: u160) !void {
    if (!try contains(host, space, account)) return error.ArbitrumNativeRevert;
    const slot: u64 = @truncate(try host.get(space.child(&.{0}), account));
    const stored = try host.get(space, slot);
    const size = try host.get64(space, 0);
    if (stored == account and slot <= size) return error.ArbitrumNativeRevert;
    try host.put(space.child(&.{0}), account, 0);
    try add(host, space, account);
}

pub fn remove(host: *native.Host, space: native.Namespace, account: u160) !void {
    const slot: u64 = @truncate(try host.get(space.child(&.{0}), account));
    if (slot == 0) return;
    try host.put(space.child(&.{0}), account, 0);
    const size = try host.get64(space, 0);
    if (slot < size) {
        const last = try host.get(space, size);
        try host.put(space, slot, last);
        try host.put(space.child(&.{0}), last, slot);
    }
    try host.put(space, size, 0);
    const next = std.math.sub(u64, try host.get64(space, 0), 1) catch return error.ArbitrumAddressSetUnderflow;
    try host.put(space, 0, next);
}
