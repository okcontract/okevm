// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! ArbOS 61 rented ticket state, expiry queue and escrow. These operations use
//! their caller's native meter and journal checkpoint; no EVM refund is created.
const std = @import("std");
const native = @import("arb_native.zig");
pub const root = native.root.child(&.{2});
pub const queue = root.child(&.{0});
pub const lifetime: u64 = 604800;

pub fn space(id: u256) native.Namespace {
    var encoded: [32]u8 = undefined;
    std.mem.writeInt(u256, &encoded, id, .big);
    return root.child(&encoded);
}

pub fn escrow(id: u256) u160 {
    var bytes: [48]u8 = undefined;
    @memcpy(bytes[0..16], "retryable escrow");
    std.mem.writeInt(u256, bytes[16..48], id, .big);
    return @truncate(native.hash(&bytes));
}

pub fn open(host: *native.Host, id: u256, timestamp: u64) !bool {
    const ticket = space(id);
    const raw_timeout = try host.get64(ticket, 5);
    if (raw_timeout == 0) return false;
    if (raw_timeout < timestamp) {
        const windows = try host.get64(ticket, 6);
        if (raw_timeout +% windows *% lifetime < timestamp) return false;
    }
    return true;
}

/// The block/test scheduler checks a queued ticket before opening a transaction.
/// This reader has no journal effects and does not publish EVM/native gas.
pub fn live(world: *@import("state.zig").World, id: u256, timestamp: u64) !bool {
    const ticket = space(id);
    const raw = std.math.cast(u64, world.getStorage(native.state_address, ticket.slot(5))) orelse return error.InvalidArbitrumStorageUint64;
    if (raw == 0) return false;
    if (raw < timestamp) {
        const windows = std.math.cast(u64, world.getStorage(native.state_address, ticket.slot(6))) orelse return error.InvalidArbitrumStorageUint64;
        if (raw +% windows *% lifetime < timestamp) return false;
    }
    return true;
}

pub fn timeout(host: *native.Host, id: u256) !u64 {
    const raw = try host.get64(space(id), 5);
    const windows = try host.get64(space(id), 6);
    return raw +% windows *% lifetime;
}

fn words(length: u64) u64 {
    return (length +% 31) / 32;
}

pub fn size(host: *native.Host, id: u256, timestamp: u64) !u64 {
    if (!try open(host, id, timestamp)) return 0;
    const length: u64 = @truncate(try host.get(space(id).child(&.{1}), 0));
    return 224 +% 32 *% words(length);
}

pub fn appendQueue(host: *native.Host, id: u256) !void {
    const next = std.math.add(u64, try host.get64(queue, 0), 1) catch return error.ArbitrumRetryableQueueOverflow;
    try host.put(queue, 0, next);
    try host.put(queue, next - 1, id);
}

/// StartBlock calls this twice, including when the first entry is not expired.
/// An unexpired head blocks later entries; each consumed lifetime has its own
/// queue entry. Native storage errors abort the enclosing host transaction.
pub fn reapOne(host: *native.Host, timestamp: u64) !void {
    const tail = try host.get64(queue, 0);
    const head = try host.get64(queue, 1);
    if (tail == head) return;
    const id = try host.get(queue, head);
    const ticket = space(id);
    const raw = try host.get64(ticket, 5);
    var windows: u64 = 0;
    if (raw != 0) {
        windows = try host.get64(ticket, 6);
        if (raw >= timestamp) return;
    }
    const next = std.math.add(u64, head, 1) catch return error.ArbitrumRetryableQueueOverflow;
    try host.put(queue, 1, next);
    try host.put(queue, head, 0);
    if (raw == 0) return;
    if (windows == 0) {
        _ = try delete(host, id);
    } else {
        try host.put(ticket, 5, raw +% lifetime);
        try host.put(ticket, 6, windows - 1);
    }
}

pub fn keepalive(host: *native.Host, id: u256, timestamp: u64) !u64 {
    if (!try open(host, id, timestamp)) return error.ArbitrumNativeRevert;
    const previous = try timeout(host, id);
    if (previous > timestamp +% lifetime) return error.ArbitrumNativeRevert;
    try appendQueue(host, id);
    const next = std.math.add(u64, try host.get64(space(id), 6), 1) catch return error.ArbitrumRetryableWindowsOverflow;
    try host.put(space(id), 6, next);
    try host.meter.charge(.computation, 58000);
    return previous +% lifetime;
}

pub fn calldata(host: *native.Host, id: u256, allocator: std.mem.Allocator) ![]u8 {
    const data = space(id).child(&.{1});
    var left: u64 = @truncate(try host.get(data, 0));
    var result: std.ArrayList(u8) = .empty;
    errdefer result.deinit(allocator);
    var index: u64 = 1;
    var encoded: [32]u8 = undefined;
    while (left >= 32) : (index += 1) {
        std.mem.writeInt(u256, &encoded, try host.get(data, index), .big);
        try result.appendSlice(allocator, &encoded);
        left -= 32;
    }
    // Native bytes always reads a last, left-padded partial word, even at zero
    // length or an exact word boundary. Read before allocating its output.
    std.mem.writeInt(u256, &encoded, try host.get(data, index), .big);
    try result.appendSlice(allocator, encoded[32 - @as(usize, @intCast(left)) ..]);
    return result.toOwnedSlice(allocator);
}

pub fn delete(host: *native.Host, id: u256) !bool {
    const ticket = space(id);
    if (try host.get(ticket, 5) == 0) return false;
    const beneficiary: u160 = @truncate(try host.get(ticket, 4));
    const from = escrow(id);
    const amount = host.tx.world.getBalance(from);
    // Native TransferBalance uses SubBalance then AddBalance, including the
    // latter's empty-account touch at zero and modulo-256 destination balance.
    if (amount != 0) try host.tx.touch(from);
    try host.tx.setBalance(from, 0);
    try host.tx.touch(beneficiary);
    try host.tx.setBalance(beneficiary, host.tx.world.getBalance(beneficiary) +% amount);
    for (0..7) |field| try host.put(ticket, field, 0);
    const data = ticket.child(&.{1});
    var left: u64 = @truncate(try host.get(data, 0));
    var index: u64 = 1;
    while (left != 0) : (index += 1) {
        try host.put(data, index, 0);
        left -|= 32;
    }
    try host.put(data, 0, 0);
    return true;
}

pub const Template = struct { id: u256, from: u160, to: ?u160, value: u256, beneficiary: u160, timeout: u64, data: []const u8 };

/// Trusted L1-submission binding supplies a unique ID and nonzero timeout.
/// Owns a nested checkpoint; transfers/fee settlement are separate.
pub fn create(host: *native.Host, ticket: Template) !void {
    try native.checkState(host.tx);
    const checkpoint = try host.tx.checkpoint();
    errdefer host.tx.revertCheckpoint(checkpoint) catch unreachable;
    const target = space(ticket.id);
    try host.put(target, 0, 0);
    try host.put(target, 1, ticket.from);
    try host.put(target, 2, if (ticket.to) |to| to else @as(u256, 1) << 255);
    try host.put(target, 3, ticket.value);
    try host.put(target, 4, ticket.beneficiary);
    const data = target.child(&.{1});
    var left: u64 = @truncate(try host.get(data, 0));
    var index: u64 = 1;
    while (left != 0) : (index += 1) {
        try host.put(data, index, 0);
        left -|= 32;
    }
    try host.put(data, 0, 0);
    try host.put(data, 0, ticket.data.len);
    var offset: usize = 0;
    while (ticket.data.len - offset >= 32) : (offset += 32) try host.put(data, 1 + offset / 32, std.mem.readInt(u256, ticket.data[offset..][0..32], .big));
    var last: [32]u8 = @splat(0);
    @memcpy(last[32 - (ticket.data.len - offset) ..], ticket.data[offset..]);
    try host.put(data, 1 + offset / 32, std.mem.readInt(u256, &last, .big));
    try host.put(target, 5, ticket.timeout);
    try host.put(target, 6, 0);
    try appendQueue(host, ticket.id);
    try host.tx.commitCheckpoint(checkpoint);
}
