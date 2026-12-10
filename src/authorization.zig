// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const state = @import("state.zig");
const transaction = @import("transaction.zig");
const recovery = @import("crypto/recovery.zig");
const rlp = @import("rlp.zig");

pub const tuple_cost: u64 = 25000;
pub const existing_refund: i64 = 12500;
pub const Tuple = struct {
    chain_id: u256,
    address: state.Address,
    nonce: u64,
    y_parity: u8,
    r: u256,
    s: u256,
};

/// Exact delegation indicators only. Other 0xef-prefixed code remains ordinary
/// code; resolving this target is a separate, fork-gated execution operation.
pub fn target(code: []const u8) ?state.Address {
    if (code.len != 23 or !std.mem.eql(u8, code[0..3], &.{ 0xef, 1, 0 })) return null;
    return std.mem.readInt(u160, code[3..23], .big);
}

pub fn indicator(address: state.Address) [23]u8 {
    var code: [23]u8 = undefined;
    code[0..3].* = .{ 0xef, 1, 0 };
    std.mem.writeInt(u160, code[3..23], address, .big);
    return code;
}

/// Low-s canonicality shared by signed transaction and authorization recovery.
pub fn canonicalSignature(r: u256, s: u256) bool {
    return r > 0 and r < recovery.order and s > 0 and s <= recovery.order / 2;
}

/// Allocation-free Keccak(0x05 || RLP([chain_id,address20,nonce])). The exact
/// bounded payload is at most 33 + 21 + 9 = 63 bytes, including field prefixes.
pub fn signingHash(chain_id: u256, address: state.Address, nonce: u64) [32]u8 {
    var payload: [63]u8 = undefined;
    var integer: [33]u8 = undefined;
    const chain = rlp.encodeInteger(chain_id, &integer);
    @memcpy(payload[0..chain.len], chain);
    var length = chain.len;
    payload[length] = 0x94;
    std.mem.writeInt(u160, payload[length + 1 ..][0..20], address, .big);
    length += 21;
    const encoded_nonce = rlp.encodeInteger(nonce, &integer);
    @memcpy(payload[length..][0..encoded_nonce.len], encoded_nonce);
    length += encoded_nonce.len;
    var header: [9]u8 = undefined;
    var hasher = std.crypto.hash.sha3.Keccak256.init(.{});
    hasher.update(&.{5});
    hasher.update(rlp.prefix(true, length, &header));
    hasher.update(payload[0..length]);
    var result: [32]u8 = undefined;
    hasher.final(&result);
    return result;
}

pub fn authority(tuple: Tuple) ?state.Address {
    if (tuple.y_parity > 1 or !canonicalSignature(tuple.r, tuple.s)) return null;
    return recovery.recover(signingHash(tuple.chain_id, tuple.address, tuple.nonce), @intCast(tuple.y_parity), tuple.r, tuple.s);
}

/// Transaction-entry convenience warming, after the authorization phase and
/// before the root EVM checkpoint. System calls do not use this entry rule.
pub fn warmDestination(context: *transaction.Transaction, recipient: state.Address) !void {
    if (context.fork.atLeast(.prague)) if (target(context.world.getCode(recipient))) |destination| {
        _ = try context.warmAccount(destination);
    };
}

/// Apply the Prague authorization phase after incrementing the outer sender's
/// nonce, before the EVM entry checkpoint. The caller owns fork/kind/intrinsic
/// validation. Invalid tuples are ignored; their recovered authority is warmed
/// before code/nonce checks. Host failure restores the entire phase. Success
/// keeps undo entries for outer host abort, but survives a later EVM revert.
pub fn apply(context: *transaction.Transaction, chain_id: u256, tuples: []const Tuple) !usize {
    const checkpoint = try context.checkpoint();
    errdefer context.revertCheckpoint(checkpoint) catch context.abort();
    var applied: usize = 0;
    for (tuples) |tuple| {
        if ((tuple.chain_id != 0 and tuple.chain_id != chain_id) or tuple.nonce == std.math.maxInt(u64)) continue;
        const owner = authority(tuple) orelse continue;
        _ = try context.warmAccount(owner);
        const code = context.world.getCode(owner);
        if (code.len != 0 and target(code) == null) continue;
        if (context.world.getNonce(owner) != tuple.nonce) continue;
        // Prague's deployed-client rule uses trie existence, including a
        // historical empty account, as in pinned Geth/py-evm. Later gas forks
        // require their own state-dependent authorization quotation.
        if (context.world.exists(owner)) try context.addRefund(existing_refund);
        try context.touch(owner);
        if (tuple.address == 0) {
            try context.setCode(owner, &.{});
        } else {
            try context.setCode(owner, &indicator(tuple.address));
        }
        try context.incrementNonce(owner);
        applied += 1;
    }
    try context.commitCheckpoint(checkpoint);
    return applied;
}
