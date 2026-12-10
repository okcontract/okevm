// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Denim asset extensions to the shared B-20 state machine.
const std = @import("std");
const b20 = @import("base_b20.zig");
const native = @import("base_native.zig");
const abi = @import("base_abi.zig");
const wire = @import("base_b20_abi.zig");
const storage = @import("base_storage.zig");
const Token = b20.Token;
const ns = b20.asset_namespace;
pub const wad: u256 = 1000000000000000000;
pub const operator_role: u256 = native.topic("OPERATOR_ROLE");

fn requireOperator(token: *Token) !void {
    if (!token.privileged) try token.ensureRole(operator_role);
}
fn rawMultiplier(token: *Token) !u256 {
    const value = try token.get(ns + 1);
    return if (value == 0) wad else value;
}
fn pendingMultiplier(token: *Token) !u128 {
    return @truncate(try token.get(ns + 4));
}
fn pendingAt(token: *Token) !u64 {
    return @truncate((try token.get(ns + 4)) >> 128);
}
fn writePending(token: *Token, value: u128, at: u64) !void {
    const previous = try token.get(ns + 4);
    const mask = (@as(u256, 1) << 192) - 1;
    try token.set(ns + 4, (previous & ~mask) | @as(u256, value) | (@as(u256, at) << 128));
}
pub fn effectiveMultiplier(token: *Token) !u256 {
    const at = try pendingAt(token);
    if (at != 0 and token.environment.timestamp >= at) return try pendingMultiplier(token);
    return rawMultiplier(token);
}
fn scaled(token: *Token, value: u256) !u256 {
    const multiplier = try effectiveMultiplier(token);
    return (std.math.mul(u256, value, multiplier) catch return error.NativeIntegerOverflow) / wad;
}
fn raw(token: *Token, value: u256) !u256 {
    const multiplier = try effectiveMultiplier(token);
    const product = std.math.mul(u256, value, wad) catch return error.NativeIntegerOverflow;
    if (multiplier == 0) return error.InvalidNativeMultiplierState;
    return product / multiplier;
}
fn updateMultiplier(token: *Token, value: u256) !void {
    const now = token.environment.timestamp;
    try requireOperator(token);
    if (value == 0 or value > b20.max_supply_cap) return token.fail("InvalidMultiplier()", &.{});
    const pending = try pendingMultiplier(token);
    const at = try pendingAt(token);
    const old = try effectiveMultiplier(token);
    try token.set(ns + 1, value);
    if (at != 0) try writePending(token, 0, 0);
    if (at > now) try token.emit("UIMultiplierUpdateCancelled(uint256,uint256)", &.{}, &.{ pending, at });
    try token.emit("MultiplierUpdated(uint256)", &.{}, &.{value});
    try token.emit("UIMultiplierUpdated(uint256,uint256,uint256)", &.{}, &.{ old, value, now });
}
fn scheduleMultiplier(token: *Token, value: u256, at: u256) !void {
    const now = token.environment.timestamp;
    try requireOperator(token);
    if (value == 0 or value > b20.max_supply_cap) return token.fail("InvalidMultiplier()", &.{});
    if (at <= now) return token.fail("EffectiveAtInPast(uint256)", &.{at});
    if (at > std.math.maxInt(u64)) return token.fail("EffectiveAtTooFar(uint256)", &.{at});
    const previous_at = try pendingAt(token);
    if (previous_at > now) return token.fail("UIMultiplierUpdateExists(uint256)", &.{previous_at});
    if (previous_at != 0) try token.set(ns + 1, try pendingMultiplier(token));
    const old = try rawMultiplier(token);
    try writePending(token, @intCast(value), @intCast(at));
    try token.emit("UIMultiplierUpdated(uint256,uint256,uint256)", &.{}, &.{ old, value, at });
}
fn cancelMultiplier(token: *Token) !void {
    try requireOperator(token);
    const pending = try pendingMultiplier(token);
    const at = try pendingAt(token);
    if (at <= token.environment.timestamp) return token.fail("UIMultiplierUpdateDoesNotExist()", &.{});
    try writePending(token, 0, 0);
    try token.emit("UIMultiplierUpdateCancelled(uint256,uint256)", &.{}, &.{ pending, at });
}
fn extraMetadata(token: *Token, key: []const u8, value: []const u8) !void {
    if (!token.privileged) try token.ensureRole(b20.Role.metadata.id());
    if (key.len == 0) return token.fail("InvalidMetadataKey()", &.{});
    try storage.writeBytes(token.host, token.owner, storage.stringSlot(key, ns + 3), value);
    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(token.host.tx.allocator);
    const encoder = try abi.Encoder.init(token.host.tx.allocator, &data, 2);
    try encoder.dynamicBytes(0, key);
    try encoder.dynamicBytes(1, value);
    try token.host.log(token.owner, &.{comptime native.topic("ExtraMetadataUpdated(string,string)")}, data.items);
}
fn batchMint(token: *Token, recipients: abi.Words, amounts: abi.Words) !void {
    try token.ensureNotPaused(1);
    if (!token.privileged) try token.ensureRole(b20.Role.mint.id());
    if (recipients.len() != amounts.len()) return token.fail("LengthMismatch(uint256,uint256)", &.{ recipients.len(), amounts.len() });
    if (recipients.len() == 0) return token.fail("EmptyBatch()", &.{});
    var inner = token.*;
    // The outer batch checks the mint role once. Each item still checks pause,
    // recipients, mint policy, supply/cap and balances with the same meter.
    inner.privileged = true;
    for (0..recipients.len()) |i| try inner.mint(@intCast(recipients.get(i)), amounts.get(i));
}

/// The raw selector guard excludes nested announcements before ABI decoding.
/// All subcalls keep the caller/privilege and use direct routing, with no EVM
/// call-frame overhead, input-word charge or second initialization lookup.
pub fn announce(token: *Token, request: wire.Request) !void {
    try requireOperator(token);
    const id = request.text(1);
    const slot = storage.stringSlot(id, ns + 2);
    if (try token.getBool(slot)) return token.failBytes("AnnouncementIdAlreadyUsed(string)", id);
    try token.set(slot, 1);
    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(token.host.tx.allocator);
    const encoder = try abi.Encoder.init(token.host.tx.allocator, &data, 3);
    try encoder.dynamicBytes(0, id);
    try encoder.dynamicBytes(1, request.text(2));
    try encoder.dynamicBytes(2, request.text(3));
    try token.host.log(token.owner, &.{ comptime native.topic("Announcement(address,string,string,string)"), token.caller }, data.items);

    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(token.host.tx.allocator);
    var inner = token.*;
    inner.output = &output;
    inner.output_start = 0;
    const calls = request.calls(0);
    for (0..calls.count) |i| {
        const call = calls.get(i);
        if (call.len < 4) return token.failBytes("InternalCallMalformed(bytes)", call);
        if (std.mem.readInt(u32, call[0..4], .big) == @backingInt(wire.Method.announce)) return token.fail("AnnouncementInProgress()", &.{});
        output.clearRetainingCapacity();
        inner.routeNested(call) catch |err| switch (err) {
            error.NativeRevert, error.NativeAbiFailure, error.NativeStaticViolation => return token.failBytes("InternalCallFailed(bytes)", call),
            error.NativePanic => {
                token.output.items.len = token.output_start;
                try token.output.appendSlice(token.host.tx.allocator, output.items);
                return err;
            },
            else => return err,
        };
    }
    data.clearRetainingCapacity();
    const end = try abi.Encoder.init(token.host.tx.allocator, &data, 1);
    try end.dynamicBytes(0, id);
    try token.host.log(token.owner, &.{comptime native.topic("EndAnnouncement(string)")}, data.items);
}

pub fn execute(token: *Token, request: wire.Request) !void {
    const args = request.words;
    switch (request.method) {
        .OPERATOR_ROLE => try token.returnWord(operator_role),
        .WAD_PRECISION => try token.returnWord(wad),
        .MAX_UI_MULTIPLIER => try token.returnWord(b20.max_supply_cap),
        .multiplier, .uiMultiplier => try token.returnWord(try effectiveMultiplier(token)),
        .newUIMultiplier => {
            const at = try pendingAt(token);
            try token.returnWord(if (at > token.environment.timestamp) try pendingMultiplier(token) else try effectiveMultiplier(token));
        },
        .effectiveAt => try token.returnWord(try pendingAt(token)),
        .toScaledBalance, .toUIAmount => try token.returnWord(try scaled(token, args[0])),
        .toRawBalance, .fromUIAmount => try token.returnWord(try raw(token, args[0])),
        .scaledBalanceOf, .balanceOfUI => try token.returnWord(try scaled(token, try token.get(b20.balanceSlot(request.account(0))))),
        .totalSupplyUI => {
            const multiplier = try effectiveMultiplier(token);
            const supply = try token.get(b20.namespace + 3);
            const product = std.math.mul(u256, supply, multiplier) catch return error.NativeIntegerOverflow;
            try token.returnWord(product / wad);
        },
        .updateMultiplier => try updateMultiplier(token, args[0]),
        .updateUIMultiplier => try scheduleMultiplier(token, args[0], args[1]),
        .cancelUIMultiplierUpdate => try cancelMultiplier(token),
        .supportsInterface => try token.returnWord(@intFromBool(switch (@as(u32, @truncate(args[0] >> 224))) {
            0x01ffc9a7, 0xa60bf13d, 0x4bd27648, 0xd890fd71, 0x57854fc3 => true,
            else => false,
        })),
        .batchMint => try batchMint(token, request.array(0), request.array(1)),
        .isAnnouncementIdUsed => try token.returnWord(@intFromBool(try token.getBool(storage.stringSlot(request.text(0), ns + 2)))),
        .extraMetadata => try token.returnString(storage.stringSlot(request.text(0), ns + 3)),
        .updateExtraMetadata => try extraMetadata(token, request.text(0), request.text(1)),
        // Root routing owns announce; nested routing rejects it before here.
        else => unreachable,
    }
}
