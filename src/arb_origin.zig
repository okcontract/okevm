// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! One transaction payloads. The caller authenticates L1 inclusion or scheduling;
//! canonical RLP and sender fields alone do not provide that authentication.
const std = @import("std");
const native = @import("arb_native.zig");
const tickets = @import("arb_retryable_state.zig");
const pricing = @import("arb_gas_info.zig");
const Transaction = @import("transaction.zig").Transaction;
const rules = @import("tx_rules.zig");
pub const system_address: u160 = 0xa4b05;

pub const Retry = struct { id: u256, refund_to: u160, max_refund: u256, submission_fee_refund: u256 };
pub const Submission = struct { request_id: u256, l1_base_fee: u256, deposit: u256, to: ?u160, value: u256, data: []const u8, beneficiary: u160, max_submission_fee: u256, refund_to: u160 };
pub const Metadata = union(enum) {
    deposit,
    unsigned,
    contract,
    internal,
    retry: Retry,
    submission: Submission,

    pub fn kind(self: Metadata) rules.Kind {
        return switch (self) {
            .deposit => .arbitrum_deposit,
            .unsigned => .arbitrum_unsigned,
            .contract => .arbitrum_contract,
            .internal => .arbitrum_internal,
            .retry => .arbitrum_retry,
            .submission => .arbitrum_submission,
        };
    }
};

pub const End = struct { status: @import("vm.zig").Status = .success, gas: u64 = 0, ticket: ?u256 = null };

pub fn credit(tx: *Transaction, address: u160, amount: u256) !void {
    try tx.touch(address);
    try tx.setBalance(address, tx.world.getBalance(address) +% amount);
}

/// Native transfer keeps zero-value destination touches and modulo balances.
pub fn transfer(tx: *Transaction, from: u160, to: u160, amount: u256) !bool {
    const balance = tx.world.getBalance(from);
    if (balance < amount) return false;
    if (amount != 0) try tx.touch(from);
    try tx.setBalance(from, balance - amount);
    try credit(tx, to, amount);
    return true;
}

pub fn take(available: *u256, requested: u256) u256 {
    const amount = @min(available.*, requested);
    available.* -= amount;
    return amount;
}

fn filteredRecipient(tx: *const Transaction) u160 {
    const recipient: u160 = @truncate(tx.world.getStorage(native.state_address, native.root.slot(10)));
    return if (recipient != 0) recipient else @truncate(tx.world.getStorage(native.state_address, native.root.slot(3)));
}

pub fn isFiltered(world: *@import("state.zig").World, hash: u256) bool {
    return world.getStorage(@import("arb_managers.zig").Filter.state_address, native.root.slot(hash)) == 1;
}

pub fn deposit(tx: *Transaction, input: rules.Decoded, hash: u256) !End {
    const destination = input.to orelse return .{ .status = .exception };
    const filtered = isFiltered(tx.world, hash);
    try credit(tx, input.sender, input.value);
    try tx.setBalance(input.sender, tx.world.getBalance(input.sender) -% input.value);
    try credit(tx, if (filtered) filteredRecipient(tx) else destination, input.value);
    return .{ .status = if (filtered) .revert else .success };
}

pub fn startRetry(tx: *Transaction, input: rules.Decoded, retry: Retry, timestamp: u64, base_fee: u256) !?End {
    var host: native.Host = .{ .tx = tx, .meter = .init(std.math.maxInt(u64)) };
    if (!try tickets.open(&host, retry.id, timestamp)) return .{ .status = .exception };
    if (!try transfer(tx, tickets.escrow(retry.id), input.sender, input.value)) return .{ .status = .exception };
    const prepaid = std.math.cast(u256, @as(u512, base_fee) * input.gas_limit) orelse return error.ArbitrumFeeOverflow;
    try credit(tx, input.sender, prepaid);
    return null;
}

fn narrow(value: u512) !u256 {
    return std.math.cast(u256, value) orelse error.ArbitrumFeeOverflow;
}

pub fn submit(tx: *Transaction, input: rules.Decoded, payload: Submission, hash: u256, timestamp: u64, base_fee: u256) !End {
    const filtered = isFiltered(tx.world, hash);
    const refund_to = if (filtered) filteredRecipient(tx) else payload.refund_to;
    const beneficiary = if (filtered) refund_to else payload.beneficiary;
    const failed: End = .{ .status = if (filtered) .revert else .exception };
    const network: u160 = @truncate(tx.world.getStorage(native.state_address, native.root.slot(3)));
    var available = payload.deposit -| payload.value;
    try credit(tx, input.sender, payload.deposit);
    if (tx.world.getBalance(input.sender) < payload.max_submission_fee) return failed;
    const fee_wide = @as(u512, payload.l1_base_fee) * (1400 + @as(u512, payload.data.len) * 6);
    if (fee_wide > payload.max_submission_fee) return failed;
    const fee: u256 = @intCast(fee_wide);
    std.debug.assert(try transfer(tx, input.sender, network, fee));
    const withheld_submission = take(&available, fee);
    _ = try transfer(tx, input.sender, refund_to, take(&available, payload.max_submission_fee - fee));
    if (!try transfer(tx, input.sender, tickets.escrow(hash), payload.value)) {
        _ = try transfer(tx, network, input.sender, fee);
        _ = try transfer(tx, input.sender, refund_to, withheld_submission);
        return failed;
    }
    var host: native.Host = .{ .tx = tx, .meter = .init(std.math.maxInt(u64)) };
    try tickets.create(&host, .{ .id = hash, .timeout = timestamp +% tickets.lifetime, .from = input.sender, .to = payload.to, .value = payload.value, .beneficiary = beneficiary, .data = payload.data });
    try tx.appendLog(0x6e, &.{ native.hash("TicketCreated(bytes32)"), hash }, &.{});
    const finish: End = .{ .status = if (filtered) .revert else .success, .ticket = hash };
    const fee_cap = switch (input.fee) {
        .legacy => |price| price,
        .dynamic => |caps| caps.max_fee,
    };
    const max_cost = @as(u512, fee_cap) * input.gas_limit;
    if (tx.world.getBalance(input.sender) < max_cost or input.gas_limit < 21000 or fee_cap < base_fee) {
        _ = try transfer(tx, input.sender, refund_to, take(&available, @intCast(@min(max_cost, std.math.maxInt(u256)))));
        return finish;
    }
    const gas_cost = try narrow(@as(u512, base_fee) * input.gas_limit);
    var network_cost = gas_cost;
    const infra: u160 = @truncate(tx.world.getStorage(native.state_address, native.root.slot(6)));
    if (infra != 0) {
        const price = @min(tx.world.getStorage(native.state_address, pricing.l2.slot(3)), base_fee);
        if (!try transfer(tx, input.sender, infra, take(&network_cost, try narrow(@as(u512, price) * input.gas_limit)))) return finish;
    }
    if (network_cost != 0 and !try transfer(tx, input.sender, network, network_cost)) return finish;
    const withheld_gas = take(&available, gas_cost);
    const price_refund = try narrow(@as(u512, fee_cap - base_fee) * input.gas_limit);
    _ = try transfer(tx, input.sender, refund_to, take(&available, price_refund));
    available += withheld_gas;
    available += withheld_submission;
    var result = finish;
    result.gas = input.gas_limit;
    if (filtered) return result;
    const retry: @import("arb_retryable.zig").RetryTransaction = .{ .chain_id = input.chain_id.?, .nonce = 0, .from = input.sender, .fee_cap = base_fee, .gas = input.gas_limit, .to = payload.to, .value = payload.value, .data = payload.data, .id = hash, .refund_to = refund_to, .max_refund = available, .submission_fee_refund = fee };
    const next = std.math.add(u64, try host.get64(tickets.space(hash), 0), 1) catch return error.ArbitrumRetryableTriesOverflow;
    try host.put(tickets.space(hash), 0, next);
    var data: [128]u8 = undefined;
    std.mem.writeInt(u256, data[0..32], input.gas_limit, .big);
    std.mem.writeInt(u256, data[32..64], refund_to, .big);
    std.mem.writeInt(u256, data[64..96], available, .big);
    std.mem.writeInt(u256, data[96..128], fee, .big);
    try tx.appendLog(0x6e, &.{ native.hash("RedeemScheduled(bytes32,bytes32,uint64,uint64,address,uint256,uint256)"), hash, try @import("arb_retryable.zig").transactionHash(tx.allocator, retry), 0 }, &data);
    return result;
}

fn refund(tx: *Transaction, from: u160, sender: u160, retry: Retry, maximum: *u256, value: u512) !void {
    const to_refund: u256 = @intCast(@min(value, maximum.*));
    maximum.* -= to_refund;
    _ = try transfer(tx, from, retry.refund_to, to_refund);
    const rest = value - to_refund;
    if (rest <= std.math.maxInt(u256)) _ = try transfer(tx, from, sender, @intCast(rest));
}

pub fn endRetry(tx: *Transaction, input: rules.Decoded, retry: Retry, base_fee: u256, cost_base_fee: u256, left: u64, resources: native.Resources, success: bool) !u512 {
    const unused = try narrow(@as(u512, base_fee) * left);
    const balance = tx.world.getBalance(input.sender);
    if (balance >= unused) {
        if (unused != 0) try tx.touch(input.sender);
        try tx.setBalance(input.sender, balance - unused);
    }
    const spent = try narrow(@as(u512, base_fee) * (input.gas_limit - left));
    var maximum = retry.max_refund;
    const network: u160 = @truncate(tx.world.getStorage(native.state_address, native.root.slot(3)));
    if (success) try refund(tx, network, input.sender, retry, &maximum, retry.submission_fee_refund) else _ = take(&maximum, retry.submission_fee_refund);
    _ = take(&maximum, spent);
    var network_refund = unused;
    const infra: u160 = @truncate(tx.world.getStorage(native.state_address, native.root.slot(6)));
    if (infra != 0) {
        const price = @min(tx.world.getStorage(native.state_address, pricing.l2.slot(3)), base_fee);
        try refund(tx, infra, input.sender, retry, &maximum, take(&network_refund, try narrow(@as(u512, price) * left)));
    }
    try refund(tx, network, input.sender, retry, &maximum, network_refund);
    var discount: u512 = 0;
    if (try @import("arb_tx_rules.zig").resourceCost(tx.world, resources, cost_base_fee)) |cost| {
        if (@as(i512, spent) > cost) {
            discount = @intCast(@as(i512, spent) - cost);
            try refund(tx, network, input.sender, retry, &maximum, discount);
        }
    }
    if (success) {
        var host: native.Host = .{ .tx = tx, .meter = .init(std.math.maxInt(u64)) };
        _ = try tickets.delete(&host, retry.id);
    } else if (!try transfer(tx, input.sender, tickets.escrow(retry.id), input.value)) return error.ArbitrumRetryableEscrowInvariant;
    try @import("arb_tx_rules.zig").growBacklog(tx, input.gas_limit - left, resources);
    return discount;
}
