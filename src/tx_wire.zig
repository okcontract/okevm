// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const rlp = @import("rlp.zig");
const rules = @import("tx_rules.zig");
const transaction = @import("transaction.zig");
const recovery = @import("crypto/recovery.zig");
const authorization = @import("authorization.zig");

pub const Error = rlp.Error || error{ UnsupportedTransactionType, TransactionFieldCount, InvalidTransactionAddress, InvalidAccessList, InvalidStorageKey, InvalidBlobHash, InvalidSignature, InvalidAuthorization };

/// Owns the decoded lists and borrows calldata from the signed envelope.
pub const Signed = struct {
    allocator: std.mem.Allocator,
    decoded: rules.Decoded,

    pub fn deinit(self: *Signed) void {
        freeAccess(self.allocator, self.decoded.access_list);
        if (self.decoded.blob) |blob| self.allocator.free(blob.hashes);
        self.allocator.free(self.decoded.authorizations);
        self.* = undefined;
    }
};

fn freeAccess(allocator: std.mem.Allocator, access: []const transaction.AccessListEntry) void {
    for (access) |entry| allocator.free(entry.slots);
    allocator.free(access);
}

fn address(item: rlp.Item) Error!?u160 {
    const bytes = try item.bytes();
    if (bytes.len == 0) return null;
    if (bytes.len != 20) return error.InvalidTransactionAddress;
    return std.mem.readInt(u160, bytes[0..20], .big);
}

fn accessList(allocator: std.mem.Allocator, item: rlp.Item) (Error || std.mem.Allocator.Error)![]transaction.AccessListEntry {
    var entries: std.ArrayList(transaction.AccessListEntry) = .empty;
    errdefer {
        for (entries.items) |entry| allocator.free(entry.slots);
        entries.deinit(allocator);
    }
    var cursor = try item.list();
    while (try cursor.next()) |child| {
        var entry = try child.list();
        const owner = (try address(try entry.next() orelse return error.InvalidAccessList)) orelse return error.InvalidAccessList;
        var keys = try (try entry.next() orelse return error.InvalidAccessList).list();
        try entry.end();
        var slots: std.ArrayList(u256) = .empty;
        errdefer slots.deinit(allocator);
        while (try keys.next()) |key| {
            const bytes = try key.bytes();
            if (bytes.len != 32) return error.InvalidStorageKey;
            try slots.append(allocator, std.mem.readInt(u256, bytes[0..32], .big));
        }
        const owned = try slots.toOwnedSlice(allocator);
        errdefer allocator.free(owned);
        try entries.append(allocator, .{ .address = owner, .slots = owned });
    }
    return entries.toOwnedSlice(allocator);
}

fn blobHashes(allocator: std.mem.Allocator, item: rlp.Item) (Error || std.mem.Allocator.Error)![]u256 {
    var hashes: std.ArrayList(u256) = .empty;
    errdefer hashes.deinit(allocator);
    var cursor = try item.list();
    while (try cursor.next()) |hash| {
        const bytes = try hash.bytes();
        if (bytes.len != 32) return error.InvalidBlobHash;
        try hashes.append(allocator, std.mem.readInt(u256, bytes[0..32], .big));
    }
    return hashes.toOwnedSlice(allocator);
}

/// Low-s transaction canonicality is deliberately stricter than ECRECOVER.
pub fn canonicalSignature(r: u256, s: u256) bool {
    return authorization.canonicalSignature(r, s);
}

fn authorizationList(allocator: std.mem.Allocator, item: rlp.Item) (Error || std.mem.Allocator.Error)![]authorization.Tuple {
    var tuples: std.ArrayList(authorization.Tuple) = .empty;
    errdefer tuples.deinit(allocator);
    var cursor = try item.list();
    while (try cursor.next()) |child| {
        var fields = try child.list();
        const chain_id = try (try fields.next() orelse return error.InvalidAuthorization).integer(u256);
        const destination = (try address(try fields.next() orelse return error.InvalidAuthorization)) orelse return error.InvalidAuthorization;
        const nonce = try (try fields.next() orelse return error.InvalidAuthorization).integer(u64);
        const parity = try (try fields.next() orelse return error.InvalidAuthorization).integer(u8);
        const r = try (try fields.next() orelse return error.InvalidAuthorization).integer(u256);
        const s = try (try fields.next() orelse return error.InvalidAuthorization).integer(u256);
        try fields.end();
        try tuples.append(allocator, .{ .chain_id = chain_id, .address = destination, .nonce = nonce, .y_parity = parity, .r = r, .s = s });
    }
    return tuples.toOwnedSlice(allocator);
}

pub fn decode(allocator: std.mem.Allocator, bytes: []const u8) (Error || std.mem.Allocator.Error)!Signed {
    if (bytes.len == 0) return error.EmptyInput;
    const typed = bytes[0] < 0x80;
    const kind: rules.Kind = if (!typed) .legacy else switch (bytes[0]) {
        1 => .access_list,
        2 => .dynamic_fee,
        3 => .blob,
        4 => .authorization,
        else => return error.UnsupportedTransactionType,
    };
    const outer = try rlp.one(bytes[@intFromBool(typed)..]);
    var cursor = try outer.list();
    var fields: [14]rlp.Item = undefined;
    var offsets: [14]usize = undefined;
    var count: usize = 0;
    while (try cursor.next()) |item| {
        if (count == fields.len) return error.TransactionFieldCount;
        fields[count] = item;
        offsets[count] = cursor.offset - item.encoded.len;
        count += 1;
    }
    const required: usize = switch (kind) {
        .legacy => 9,
        .access_list => 11,
        .dynamic_fee => 12,
        .blob => 14,
        .authorization => 13,
        else => unreachable,
    };
    if (count != required) return error.TransactionFieldCount;
    var tx: rules.Decoded = .{ .kind = kind, .sender = undefined, .nonce = 0, .gas_limit = 0, .to = null };
    var index: usize = 0;
    if (typed) {
        tx.chain_id = try fields[index].integer(u256);
        index += 1;
    }
    tx.nonce = try fields[index].integer(u64);
    index += 1;
    if (kind == .legacy or kind == .access_list) {
        tx.fee = .{ .legacy = try fields[index].integer(u256) };
        index += 1;
    } else {
        tx.fee = .{ .dynamic = .{ .max_priority_fee = try fields[index].integer(u256), .max_fee = try fields[index + 1].integer(u256) } };
        index += 2;
    }
    tx.gas_limit = try fields[index].integer(u64);
    tx.to = try address(fields[index + 1]);
    if (kind == .authorization and tx.to == null) return error.InvalidTransactionAddress;
    tx.value = try fields[index + 2].integer(u256);
    tx.data = try fields[index + 3].bytes();
    index += 4;
    tx.access_list = if (typed) try accessList(allocator, fields[index]) else &.{};
    errdefer freeAccess(allocator, tx.access_list);
    if (typed) index += 1;
    if (kind == .blob) {
        const fee = try fields[index].integer(u256);
        tx.blob = .{ .max_fee = fee, .hashes = try blobHashes(allocator, fields[index + 1]) };
        index += 2;
    }
    errdefer if (tx.blob) |blob| allocator.free(blob.hashes);
    if (kind == .authorization) {
        tx.authorizations = try authorizationList(allocator, fields[index]);
        index += 1;
    }
    errdefer allocator.free(tx.authorizations);
    const v = try fields[index].integer(u256);
    const r = try fields[index + 1].integer(u256);
    const s = try fields[index + 2].integer(u256);
    if (!canonicalSignature(r, s)) return error.InvalidSignature;
    const parity: u1 = if (typed) blk: {
        if (v > 1) return error.InvalidSignature;
        break :blk @intCast(v);
    } else if (v == 27 or v == 28) @intCast(v - 27) else blk: {
        if (v < 35) return error.InvalidSignature;
        tx.chain_id = (v - 35) / 2;
        break :blk @intCast((v - 35) % 2);
    };
    // Reuse the canonical field bytes. Only the list header and legacy chain-ID
    // suffix change for signing; no whole-payload allocation/copy is needed.
    const signing_payload = outer.payload[0..offsets[index]];
    var suffix_buffer: [35]u8 = undefined;
    var suffix_length: usize = 0;
    if (!typed) if (tx.chain_id) |chain| {
        var encoded: [33]u8 = undefined;
        const chain_bytes = rlp.encodeInteger(chain, &encoded);
        @memcpy(suffix_buffer[0..chain_bytes.len], chain_bytes);
        suffix_buffer[chain_bytes.len] = 0x80;
        suffix_buffer[chain_bytes.len + 1] = 0x80;
        suffix_length = chain_bytes.len + 2;
    };
    const payload_length = std.math.add(usize, signing_payload.len, suffix_length) catch return error.RlpLengthOverflow;
    var header: [9]u8 = undefined;
    var hasher = std.crypto.hash.sha3.Keccak256.init(.{});
    if (typed) hasher.update(bytes[0..1]);
    hasher.update(rlp.prefix(true, payload_length, &header));
    hasher.update(signing_payload);
    hasher.update(suffix_buffer[0..suffix_length]);
    var signing_hash: [32]u8 = undefined;
    hasher.final(&signing_hash);
    tx.sender = recovery.recover(signing_hash, parity, r, s) orelse return error.InvalidSignature;
    return .{ .allocator = allocator, .decoded = tx };
}
