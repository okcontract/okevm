// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Base Denim activation registry. ABI decisions and slot derivation are pure;
//! storage, code, events and refunds use the shared EVM transaction journal.
const std = @import("std");
const native = @import("base_native.zig");
const Transaction = @import("transaction.zig").Transaction;

pub const address: u160 = 0x8453000000000000000000000000000000000001;
pub const namespace: u256 = 0x43ee1bbe25e988521cccd8b2c8fbd38c8287ebff8e074e825a70dfd3885cce00;
pub const admin_slot: u256 = namespace + 1;
pub const mainnet_admin: u160 = 0xce3a3bee7e72e2a24079f3c0cb3b97740ed425a9;
pub const Feature = enum {
    policy_registry,
    b20_stablecoin,
    b20_asset,

    pub fn id(self: Feature) u256 {
        return switch (self) {
            .policy_registry => comptime native.topic("base.policy_registry"),
            .b20_stablecoin => comptime native.topic("base.b20_stablecoin"),
            .b20_asset => comptime native.topic("base.b20_asset"),
        };
    }
};
pub const Call = native.Call;
pub const Result = native.Result;
pub const Config = struct { fallback_admin: u160 = mainnet_admin };

pub const Method = enum(u32) {
    is_activated = native.selector("isActivated(bytes32)"),
    check_activated = native.selector("checkActivated(bytes32)"),
    admin = native.selector("admin()"),
    set_admin = native.selector("setAdmin(address)"),
    activate = native.selector("activate(bytes32)"),
    deactivate = native.selector("deactivate(bytes32)"),
};
pub const Request = struct { selector: u32, method: ?Method, argument: u256 = 0 };

pub fn featureSlot(feature: u256) u256 {
    return native.mappingSlot(feature, namespace);
}

pub fn decode(calldata: []const u8) Request {
    const selector = if (calldata.len < 4) 0 else std.mem.readInt(u32, calldata[0..4], .big);
    var request: Request = .{ .selector = selector, .method = std.enums.fromInt(Method, selector) };
    if (request.method) |method| {
        if (method != .admin) {
            if (calldata.len < 36) {
                request.method = null;
            } else {
                request.argument = std.mem.readInt(u256, calldata[4..36], .big);
                if (method == .set_admin and request.argument > std.math.maxInt(u160)) request.method = null;
            }
        }
    }
    return request;
}

fn reverted(comptime signature: []const u8) native.Outcome {
    return .revert(.{ .selector = comptime native.selector(signature) });
}

fn revertedWord(comptime signature: []const u8, argument: u256) native.Outcome {
    return .revert(.{ .error_word = .{ .selector = comptime native.selector(signature), .argument = argument } });
}

fn effectiveAdmin(host: *native.Host, config: Config) !u160 {
    const stored: u160 = @truncate(try host.sload(address, admin_slot));
    return if (stored == 0) config.fallback_admin else stored;
}

fn dispatch(host: *native.Host, call: Call, config: Config, calldata: []const u8) !native.Outcome {
    if (!call.direct_call) return reverted("DelegateCallNotAllowed()");
    if (call.call_value != 0) return reverted("NonPayable()");
    try host.meter.charge(native.calldataCost(@intCast(calldata.len)));
    const request = decode(calldata);
    const method = request.method orelse return .revert(.{ .selector = request.selector });
    if (method == .admin) return .{ .output = .{ .word = try effectiveAdmin(host, config) } };
    const mutating = method != .is_activated and method != .check_activated;
    if (mutating) {
        if (call.is_static) return reverted("StaticCallNotAllowed()");
        if (method == .set_admin and request.argument == 0) return reverted("ZeroAdminAddress()");
        // A zero caller is rejected before reading admin storage.
        if (call.caller == 0) return revertedWord("Unauthorized(address)", call.caller);
        const admin = try effectiveAdmin(host, config);
        if (admin == 0 or call.caller != admin) return revertedWord("Unauthorized(address)", call.caller);
    }
    if (method == .set_admin) {
        try host.setCode(address, &.{0xef});
        try host.sstore(address, admin_slot, request.argument);
        try host.log(address, &.{ comptime native.topic("AdminChanged(address,address,address)"), call.caller, request.argument, call.caller }, &.{});
        return .{};
    }
    const key = featureSlot(request.argument);
    const stored = try host.sload(address, key);
    if (stored > 1) return revertedWord("Panic(uint256)", 0x21);
    const active = stored == 1;
    switch (method) {
        .is_activated => return .{ .output = .{ .word = @intFromBool(active) } },
        .check_activated => return if (active) .{} else revertedWord("FeatureNotActivated(bytes32)", request.argument),
        .activate => {
            if (active) return revertedWord("AlreadyActivated(bytes32)", request.argument);
            try host.setCode(address, &.{0xef});
            try host.sstore(address, key, 1);
            try host.log(address, &.{ comptime native.topic("FeatureActivated(bytes32,address)"), request.argument, call.caller }, &.{});
        },
        .deactivate => {
            if (!active) return revertedWord("FeatureNotActivated(bytes32)", request.argument);
            try host.sstore(address, key, 0);
            try host.log(address, &.{ comptime native.topic("FeatureDeactivated(bytes32,address)"), request.argument, call.caller }, &.{});
        },
        .admin, .set_admin => unreachable,
    }
    return .{};
}

/// This is the native-wrapper boundary, before EVM frame rollback. Completed
/// operations on a native revert/exception remain in the caller's checkpoint.
/// Host errors roll back this invocation atomically. A successful invocation
/// publishes its refund once; the enclosing EVM binding must not add it again.
pub fn run(tx: *Transaction, call: Call, config: Config, calldata: []const u8) !Result {
    if (tx.finished) return error.TransactionFinished;
    const checkpoint = try tx.checkpoint();
    errdefer tx.revertCheckpoint(checkpoint) catch unreachable;
    var host = native.Host.init(tx, call);
    const outcome = dispatch(&host, call, config, calldata) catch |err| switch (err) {
        error.NativeOutOfGas => {
            try tx.commitCheckpoint(checkpoint);
            return .{ .status = .exception, .gas_used = 0, .output = .none };
        },
        error.NativeStaticViolation => native.Outcome.revert(.none),
        else => return err,
    };
    const result = host.meter.result(outcome);
    if (result.status == .success) try tx.addRefund(result.gas_refund);
    try tx.commitCheckpoint(checkpoint);
    return result;
}
