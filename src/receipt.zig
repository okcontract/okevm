// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const transaction = @import("transaction.zig");
const engine = @import("vm.zig");
const state = @import("state.zig");
const rules = @import("tx_rules.zig");
const keccak = @import("keccak.zig");

pub const Bloom = [256]u8;
pub const Op = struct {
    l1_fee: u256 = 0,
    operator_fee: u256 = 0,
    base_fee: u256 = 0,
    da_footprint: u64 = 0,
    da_footprint_scalar: u16 = 0,
    deposit_nonce: ?u64 = null,
    deposit_receipt_version: ?u64 = null,
};
pub const Arbitrum = struct {
    resources: @import("arb_native.zig").Resources,
    poster_gas: u64,
    poster_fee: u256,
    calldata_units: u64,
    held_gas: u64,
    /// Quoted discount. A retry's fee accounts may be unable to pay it.
    multi_gas_refund: u512,
    scheduled: []@import("arb_retryable.zig").RetryTransaction = &.{},
};

fn addBloom(bloom: *Bloom, data: []const u8) void {
    var digest: [32]u8 = undefined;
    keccak.hash(data, &digest);
    for (0..3) |index| {
        const bit = std.mem.readInt(u16, digest[index * 2 ..][0..2], .big) & 2047;
        bloom[255 - bit / 8] |= @as(u8, 1) << @as(u3, @intCast(bit % 8));
    }
}

pub fn logsBloom(logs: []const transaction.Log) Bloom {
    var bloom: Bloom = @splat(0);
    for (logs) |log| {
        std.debug.assert(log.topic_count <= 4);
        var encoded: [32]u8 = undefined;
        std.mem.writeInt(u160, encoded[0..20], log.address, .big);
        addBloom(&bloom, encoded[0..20]);
        for (log.topics[0..log.topic_count]) |topic| {
            std.mem.writeInt(u256, &encoded, topic, .big);
            addBloom(&bloom, &encoded);
        }
    }
    return bloom;
}

/// Owns output and log data independently of executor/context reuse. Wire/RLP
/// receipt encoding and trie roots belong to the state-transition adapter.
pub const Receipt = struct {
    allocator: std.mem.Allocator,
    kind: rules.Kind,
    status: engine.Status,
    reason: ?engine.Fault,
    gas_used: u64,
    cumulative_gas_used: u64,
    gas_remaining: u64,
    raw_refund: i64,
    refunded_gas: u64,
    floor_adjustment: u64 = 0,
    /// Owned only for rollup receipts; Ethereum receipts keep a small header.
    op: ?*const Op = null,
    arbitrum: ?*const Arbitrum = null,
    effective_gas_price: u256,
    blob_gas_used: u64,
    blob_gas_price: u256,
    created_address: ?state.Address,
    output: []const u8,
    logs: []transaction.Log,
    bloom: Bloom,

    pub fn clone(allocator: std.mem.Allocator, tx: rules.Decoded, result: engine.Result, logs: []const transaction.Log, fees: rules.Settlement, charge: rules.Charge, cumulative: u64, created: ?state.Address, blob_price: u256) !Receipt {
        const output = try allocator.dupe(u8, result.output);
        errdefer allocator.free(output);
        const owned_logs = try allocator.alloc(transaction.Log, logs.len);
        var copied: usize = 0;
        errdefer {
            for (owned_logs[0..copied]) |log| allocator.free(log.data);
            allocator.free(owned_logs);
        }
        for (owned_logs, logs) |*target, source| {
            target.* = source;
            target.data = try allocator.dupe(u8, source.data);
            copied += 1;
        }
        return .{
            .allocator = allocator,
            .kind = tx.kind,
            .status = result.status,
            .reason = result.reason,
            .gas_used = fees.gas_used,
            .cumulative_gas_used = cumulative,
            .gas_remaining = result.gas_remaining,
            .raw_refund = result.gas_refund,
            .refunded_gas = fees.refunded_gas,
            .floor_adjustment = fees.floor_adjustment,
            .effective_gas_price = charge.effective_gas_price,
            .blob_gas_used = charge.blob_gas,
            .blob_gas_price = if (charge.blob_gas != 0) blob_price else 0,
            .created_address = created,
            .output = output,
            .logs = owned_logs,
            .bloom = logsBloom(logs),
        };
    }

    pub fn deinit(self: *Receipt) void {
        if (self.op) |extra| self.allocator.destroy(extra);
        if (self.arbitrum) |extra| {
            for (extra.scheduled) |attempt| self.allocator.free(attempt.data);
            self.allocator.free(extra.scheduled);
            self.allocator.destroy(extra);
        }
        self.allocator.free(self.output);
        for (self.logs) |log| self.allocator.free(log.data);
        self.allocator.free(self.logs);
        self.* = undefined;
    }
};
