// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! ArbOS 61 ArbSys context/alias methods. Decoding and quotation borrow values;
//! the journal adapter owns state effects, output storage and rollback.
const std = @import("std");

pub const address: u160 = 0x64;
pub const format_version: u64 = 61;
pub const alias_offset: u160 = 0x1111000000000000000000000000000000001111;

pub const Method = enum(u32) {
    block_number = 0xa3b1b31d,
    block_hash = 0x2b407a82,
    chain_id = 0xd127f54a,
    version = 0x051038f2,
    storage_gas = 0xa94597ff,
    top_level = 0x08bd624c,
    map_alias = 0x4dbbd506,
    was_aliased = 0x175a260b,
    caller_without_alias = 0xd74523b3,
    withdraw_eth = 0x25e16063,
    send_tx_to_l1 = 0x928c169a,
    send_merkle_tree_state = 0x7aeecd2a,
};

pub const Request = struct {
    length: u64,
    method: ?Method = null,
    valid: bool = false,
    argument: u256 = 0,
    /// Borrowed dynamic message bytes, resolved before any output is written.
    data: []const u8 = &.{},
};

pub const Context = struct {
    gas_limit: u64,
    call_value: u256 = 0,
    direct_call: bool = true,
    l2_block_number: u64,
    chain_id: u64 = 42161,
    /// Native frame depth, including the precompile entry itself.
    depth: usize = 1,
    origin: u160 = 0,
    /// Caller of the preceding interpreted frame, or zero at depth <= 1.
    callers_caller: u160 = 0,
    top_transaction_type: ?u8 = null,
    /// The host supplies an authenticated/owned recent L2 hash on demand.
    /// A missing in-range hash is a host error, never a fabricated success.
    requested_block_hash: ?u256 = null,
};

pub const Result = struct {
    status: enum { success, revert, exception },
    gas_used: u64,
    output: union(enum) {
        none,
        word: u256,
        invalid_block: struct { requested: u256, current: u64 },
    },

    pub fn encode(self: Result, buffer: *[68]u8) []const u8 {
        switch (self.output) {
            .none => return buffer[0..0],
            .word => |word| {
                std.mem.writeInt(u256, buffer[0..32], word, .big);
                return buffer[0..32];
            },
            .invalid_block => |value| {
                std.mem.writeInt(u32, buffer[0..4], 0xd5dc642d, .big);
                std.mem.writeInt(u256, buffer[4..36], value.requested, .big);
                std.mem.writeInt(u256, buffer[36..68], value.current, .big);
                return buffer;
            },
        }
    }
};

pub fn mapAlias(sender: u160) u160 {
    return sender +% alias_offset;
}

pub fn unmapAlias(sender: u160) u160 {
    return sender -% alias_offset;
}

/// Only unsigned, contract and retry messages alias their L1 caller. A deposit
/// or retryable submission does not itself select this call-stack behavior.
pub fn aliasesCaller(transaction_type: ?u8) bool {
    return if (transaction_type) |kind| switch (kind) {
        0x65, 0x66, 0x68 => true,
        else => false,
    } else false;
}

pub fn decode(calldata: []const u8) Request {
    var request: Request = .{ .length = @intCast(calldata.len) };
    if (calldata.len < 4) return request;
    request.method = std.enums.fromInt(Method, std.mem.readInt(u32, calldata[0..4], .big)) orelse return request;
    switch (request.method.?) {
        .block_hash => {
            if (calldata.len < 36) return request;
            request.argument = std.mem.readInt(u256, calldata[4..36], .big);
        },
        .map_alias => {
            if (calldata.len < 68) return request;
            const sender = std.mem.readInt(u256, calldata[4..36], .big);
            // Nitro uses Geth's ABI unpacker, which keeps the low 160 bits of
            // address words. The unused destination still occupies a word.
            request.argument = @as(u160, @truncate(sender));
        },
        .withdraw_eth, .send_tx_to_l1 => {
            if (calldata.len < 36) return request;
            request.argument = @as(u160, @truncate(std.mem.readInt(u256, calldata[4..36], .big)));
            if (request.method.? == .send_tx_to_l1) {
                if (calldata.len < 68) return request;
                const args = calldata[4..];
                const offset = std.math.cast(usize, std.mem.readInt(u256, args[32..64], .big)) orelse return request;
                if (offset > args.len - 32) return request;
                const length = std.math.cast(usize, std.mem.readInt(u256, args[offset..][0..32], .big)) orelse return request;
                const start = offset + 32;
                if (length > args.len - start) return request;
                request.data = args[start..][0..length];
            }
        },
        else => {},
    }
    request.valid = true;
    return request;
}

fn burnAll(context: Context, status: @FieldType(Result, "status")) Result {
    return .{ .status = status, .gas_used = context.gas_limit, .output = .none };
}

pub const Error = error{ MissingArbitrumBlockHash, ArbitrumJournalRequired };

/// No allocation, storage access or frame mutation. The caller must supply the
/// same ArbOS 61 context throughout one entry. No journal warming occurs.
pub fn quote(context: Context, request: Request) Error!Result {
    const method = request.method orelse return burnAll(context, .revert);
    switch (method) {
        .withdraw_eth, .send_tx_to_l1, .send_merkle_tree_state => return error.ArbitrumJournalRequired,
        else => {},
    }
    if ((method != .map_alias and !context.direct_call) or context.call_value != 0) return burnAll(context, .revert);
    const base_cost: u64 = if (method == .map_alias) 0 else 800;
    // OpenArbosState can fail before ABI argument billing. In the pinned Go
    // wrapper this is an exceptional halt; later ABI/copy failures revert.
    if (context.gas_limit < base_cost) return burnAll(context, .exception);
    const bytes = request.length -| 4;
    const input_cost = (bytes / 32 + @intFromBool(bytes % 32 != 0)) * 3;
    const cost = base_cost + input_cost;
    if (context.gas_limit < cost or !request.valid) return burnAll(context, .revert);
    const aliased = (context.depth < 2 or context.origin == context.callers_caller) and aliasesCaller(context.top_transaction_type);
    var output: @FieldType(Result, "output") = .{ .word = switch (method) {
        .block_number => context.l2_block_number,
        .chain_id => context.chain_id,
        .version => @as(u256, format_version) + 55,
        .storage_gas => 0,
        .top_level => @intFromBool(context.depth <= 2),
        .map_alias => mapAlias(@truncate(request.argument)),
        .was_aliased => @intFromBool(aliased),
        .caller_without_alias => blk: {
            const caller = if (context.depth > 1) context.callers_caller else 0;
            break :blk if (aliased) unmapAlias(caller) else caller;
        },
        .block_hash => 0,
        .withdraw_eth, .send_tx_to_l1, .send_merkle_tree_state => unreachable,
    } };
    if (method == .block_hash) {
        const requested = request.argument;
        if (requested > std.math.maxInt(u64) or requested >= context.l2_block_number or
            @as(u64, @intCast(requested)) +% 256 < context.l2_block_number)
        {
            output = .{ .invalid_block = .{ .requested = requested, .current = context.l2_block_number } };
        } else {
            output = .{ .word = context.requested_block_hash orelse return error.MissingArbitrumBlockHash };
        }
    }
    const output_cost: u64 = if (output == .invalid_block) 9 else 3;
    if (context.gas_limit - cost < output_cost) return burnAll(context, .revert);
    return .{ .status = if (output == .invalid_block) .revert else .success, .gas_used = cost + output_cost, .output = output };
}

pub fn execute(context: Context, calldata: []const u8) Error!Result {
    return quote(context, decode(calldata));
}
