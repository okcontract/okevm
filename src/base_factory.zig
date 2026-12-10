// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Current Base B-20 factory. Creation uses the same token routes, storage host,
//! meter and journal as subsequent calls; the local creation checkpoint owns
//! code, initialization, roles, logs and all post-creation calls.
const std = @import("std");
const abi = @import("base_abi.zig");
const native = @import("base_native.zig");
const b20 = @import("base_b20.zig");
const activation = @import("base_activation.zig");
const storage = @import("base_storage.zig");
const Transaction = @import("transaction.zig").Transaction;

pub const address = b20.factory_address;
pub const marker_hash: u256 = native.topic(&.{0xef});
const empty_hash: u256 = 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470;
pub const Method = enum(u32) {
    create = native.selector("createB20(uint8,bytes32,bytes,bytes[])"),
    get_address = native.selector("getB20Address(uint8,address,bytes32)"),
    is_b20 = native.selector("isB20(address)"),
    is_initialized = native.selector("isB20Initialized(address)"),
};
pub const Request = struct {
    method: Method,
    variant: b20.Variant = .asset,
    account: u160 = 0,
    salt: u256 = 0,
    params: []const u8 = &.{},
    calls: abi.ByteArrays = .{ .heads = &.{}, .count = 0 },
};
const Params = struct { version: u8, name: []const u8, symbol: []const u8, admin: u160, decimals: u8 = 6, currency: []const u8 = &.{} };

pub fn hasPrefix(token: u160) bool {
    return token >> 80 == @as(u80, 0xb2) << 72;
}
pub fn addressFromHash(variant: b20.Variant, hash: u256) u160 {
    return (@as(u160, 0xb2) << 152) | (@as(u160, @backingInt(variant)) << 72) | @as(u160, @intCast(hash >> 184));
}
pub fn decode(calldata: []const u8) ?Request {
    if (calldata.len < 4) return null;
    const method = std.enums.fromInt(Method, std.mem.readInt(u32, calldata[0..4], .big)) orelse return null;
    const data = calldata[4..];
    var request: Request = .{ .method = method };
    const first = abi.word(data, 0) orelse return null;
    switch (method) {
        .create, .get_address => {
            if (first > 1) return null;
            request.variant = if (first == 0) .asset else .stablecoin;
            if (method == .create) {
                request.salt = abi.word(data, 1) orelse return null;
                request.params = abi.bytes(data, 2) orelse return null;
                request.calls = abi.byteArrays(data, 3) orelse return null;
            } else {
                const account = abi.word(data, 1) orelse return null;
                if (account > std.math.maxInt(u160)) return null;
                request.account = @intCast(account);
                request.salt = abi.word(data, 2) orelse return null;
            }
        },
        .is_b20, .is_initialized => {
            if (first > std.math.maxInt(u160)) return null;
            request.account = @intCast(first);
        },
    }
    return request;
}

const Factory = struct {
    token: b20.Token,

    fn hash(self: *Factory, creator: u160, salt: u256) !u256 {
        var data: [64]u8 = undefined;
        std.mem.writeInt(u256, data[0..32], creator, .big);
        std.mem.writeInt(u256, data[32..64], salt, .big);
        return self.token.host.meteredHash(&data);
    }

    fn params(self: *Factory, variant: b20.Variant, data: []const u8) !Params {
        // abi.encode(a dynamic struct) has an outer tuple indirection.
        const tuple = abi.tail(data, 0) orelse return self.token.failSelector(@backingInt(Method.create), &.{});
        const version = abi.word(tuple, 0) orelse return self.token.failSelector(@backingInt(Method.create), &.{});
        const name = abi.bytes(tuple, 1) orelse return self.token.failSelector(@backingInt(Method.create), &.{});
        const symbol = abi.bytes(tuple, 2) orelse return self.token.failSelector(@backingInt(Method.create), &.{});
        const admin = abi.word(tuple, 3) orelse return self.token.failSelector(@backingInt(Method.create), &.{});
        if (version > 255 or admin > std.math.maxInt(u160) or !std.unicode.utf8ValidateSlice(name) or !std.unicode.utf8ValidateSlice(symbol)) return self.token.failSelector(@backingInt(Method.create), &.{});
        var result: Params = .{ .version = @intCast(version), .name = name, .symbol = symbol, .admin = @intCast(admin) };
        if (variant == .asset) {
            const decimals = abi.word(tuple, 4) orelse return self.token.failSelector(@backingInt(Method.create), &.{});
            if (decimals > 255) return self.token.failSelector(@backingInt(Method.create), &.{});
            result.decimals = @intCast(decimals);
        } else {
            result.currency = abi.bytes(tuple, 4) orelse return self.token.failSelector(@backingInt(Method.create), &.{});
            if (!std.unicode.utf8ValidateSlice(result.currency)) return self.token.failSelector(@backingInt(Method.create), &.{});
        }
        return result;
    }

    fn created(self: *Factory, owner: u160, variant: b20.Variant, init: Params) !void {
        const allocator = self.token.host.tx.allocator;
        var variant_params: std.ArrayList(u8) = .empty;
        defer variant_params.deinit(allocator);
        if (variant == .stablecoin) {
            const outer = try abi.Encoder.init(allocator, &variant_params, 1);
            outer.set(0, 32);
            const fields = try abi.Encoder.init(allocator, &variant_params, 2);
            fields.set(0, 1);
            try fields.dynamicBytes(1, init.currency);
        }
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(allocator);
        const encoder = try abi.Encoder.init(allocator, &data, 4);
        try encoder.dynamicBytes(0, init.name);
        try encoder.dynamicBytes(1, init.symbol);
        encoder.set(2, init.decimals);
        try encoder.dynamicBytes(3, variant_params.items);
        try self.token.host.log(address, &.{ comptime native.topic("B20Created(address,uint8,string,string,uint8,bytes)"), owner, @backingInt(variant) }, data.items);
    }

    fn create(self: *Factory, request: Request) !u160 {
        const hashed = try self.hash(self.token.caller, request.salt);
        const feature = if (request.variant == .asset) activation.Feature.b20_asset else activation.Feature.b20_stablecoin;
        const active = try self.token.host.sload(activation.address, activation.featureSlot(feature.id()));
        if (active > 1) return self.token.panic(0x21);
        if (active == 0) return self.token.fail("FeatureNotActivated(bytes32)", &.{feature.id()});
        const init = try self.params(request.variant, request.params);
        if (init.version != 1) return self.token.fail("UnsupportedVersion(uint8,uint8)", &.{ init.version, @backingInt(request.variant) });
        if (request.variant == .asset and (init.decimals < 6 or init.decimals > 18)) return self.token.fail("InvalidDecimals(uint8)", &.{init.decimals});
        const owner = addressFromHash(request.variant, hashed);
        const previous_hash = try self.token.host.accountCodeHash(owner);
        if (previous_hash != 0 and previous_hash != empty_hash) return self.token.fail("TokenAlreadyExists(address)", &.{owner});

        const tx = self.token.host.tx;
        const checkpoint = try tx.checkpoint();
        var committed = false;
        defer if (!committed) tx.revertCheckpoint(checkpoint) catch unreachable;
        try self.token.host.setCode(owner, &.{0xef});
        if (request.variant == .stablecoin) {
            if (init.currency.len == 0) {
                try self.token.failBytes("MissingRequiredField(string)", "currency");
                unreachable;
            }
            for (init.currency) |byte| if (byte < 'A' or byte > 'Z') {
                try self.token.failBytes("InvalidCurrency(string)", init.currency);
                unreachable;
            };
        }
        try storage.writeBytes(self.token.host, owner, b20.namespace, init.name);
        try storage.writeBytes(self.token.host, owner, b20.namespace + 1, init.symbol);
        try self.token.host.sstore(owner, b20.namespace + 12, b20.max_supply_cap);
        if (request.variant == .asset) {
            try self.token.host.sstore(owner, b20.asset_namespace, init.decimals);
            try self.token.host.sstore(owner, b20.asset_namespace + 1, 0);
        } else try storage.writeBytes(self.token.host, owner, b20.stablecoin_namespace, init.currency);
        try self.created(owner, request.variant, init);

        var token = self.token;
        token.owner = owner;
        token.variant = request.variant;
        token.caller = address;
        token.privileged = true;
        if (init.admin != 0) try token.grantUnchecked(0, init.admin, address);
        for (0..request.calls.count) |index| {
            token.output.items.len = token.output_start;
            token.route(request.calls.get(index)) catch |err| switch (err) {
                error.NativeAbiFailure, error.NativeStaticViolation => return self.token.fail("InitCallFailed(uint256)", &.{index}),
                error.NativeRevert => {
                    if (token.output.items.len == token.output_start) return self.token.fail("InitCallFailed(uint256)", &.{index});
                    return err;
                },
                else => return err,
            };
        }
        token.output.items.len = token.output_start;
        try tx.commitCheckpoint(checkpoint);
        committed = true;
        return owner;
    }

    fn dispatch(self: *Factory, call: native.Call, calldata: []const u8) !void {
        if (!call.direct_call) return self.token.fail("DelegateCallNotAllowed()", &.{});
        if (call.call_value != 0) return self.token.fail("NonPayable()", &.{});
        try self.token.host.meter.charge(native.calldataCost(@intCast(calldata.len)));
        const request = decode(calldata) orelse return self.token.failSelector(if (calldata.len < 4) 0 else std.mem.readInt(u32, calldata[0..4], .big), &.{});
        const value: u256 = switch (request.method) {
            .get_address => addressFromHash(request.variant, try self.hash(request.account, request.salt)),
            .is_b20 => @intFromBool(hasPrefix(request.account)),
            .is_initialized => if (!hasPrefix(request.account)) 0 else @intFromBool(try self.token.host.accountCodeHash(request.account) == marker_hash),
            .create => try self.create(request),
        };
        try self.token.returnWord(value);
    }
};

/// Calldata and output must not alias; output is allocated with tx.allocator.
/// Creation's local checkpoint reverts native initialization failures while
/// retaining prior feature/collision accesses. Host errors restore the entire
/// invocation. Successful refunds publish exactly once to the transaction.
pub fn run(tx: *Transaction, call: native.Call, environment: b20.Environment, calldata: []const u8, output: *std.ArrayList(u8)) !native.Result {
    if (tx.finished) return error.TransactionFinished;
    const start = output.items.len;
    errdefer output.items.len = start;
    const checkpoint = try tx.checkpoint();
    errdefer tx.revertCheckpoint(checkpoint) catch unreachable;
    var host = native.Host.init(tx, call);
    var factory: Factory = .{ .token = .{ .host = &host, .owner = address, .variant = .asset, .environment = environment, .caller = call.caller, .output = output, .output_start = start } };
    var reverted = false;
    factory.dispatch(call, calldata) catch |err| switch (err) {
        error.NativeOutOfGas => {
            output.items.len = start;
            try tx.commitCheckpoint(checkpoint);
            return .{ .status = .exception, .gas_used = 0, .output = .none };
        },
        error.NativeRevert, error.NativeAbiFailure, error.NativePanic => reverted = true,
        error.NativeIntegerOverflow => {
            const encoded = factory.token.panic(0x11);
            if (encoded != error.NativePanic) return encoded;
            reverted = true;
        },
        error.NativeStaticViolation => {
            output.items.len = start;
            reverted = true;
        },
        else => return err,
    };
    const result = host.meter.result(.{ .reverted = reverted, .output = .{ .bytes = output.items[start..] } });
    if (result.status == .success) try tx.addRefund(result.gas_refund);
    try tx.commitCheckpoint(checkpoint);
    return result;
}
