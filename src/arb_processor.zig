// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Arbitrum One ordinary transaction adapter. L1-origin transaction kinds use
//! separate entry rules; an Ethereum/OP settlement path is never selected here.
const std = @import("std");
const engine = @import("vm.zig");
const transaction = @import("transaction.zig");
const Processor = @import("processor.zig").Processor;
const Outcome = @import("processor.zig").Outcome;
const Receipt = @import("receipt.zig").Receipt;
const rules = @import("tx_rules.zig");
const fees = @import("arb_tx_rules.zig");
const native = @import("arb_native.zig");
const pricing = @import("arb_gas_info.zig");
const retryables = @import("arb_retryable_state.zig");
const Retry = @import("arb_retryable.zig").RetryTransaction;
const origin = @import("arb_origin.zig");

fn begin(self: *Processor, input: rules.Decoded, block: rules.Block) !*transaction.Transaction {
    const system = input.kind == .arbitrum_internal;
    const options: transaction.Options = .{ .sender = if (system) @import("system_call.zig").sender else input.sender, .recipient = if (system) @import("system_call.zig").history_address else input.to, .coinbase = block.coinbase, .access_list = input.access_list, .fork = .osaka, .profile = .arbitrum_elara, .warmth = if (system) .system else .transaction };
    if (self.context) |*context| try context.restart(options) else self.context = try .init(self.world, options);
    return &self.context.?;
}

fn receiptPrice(world: *@import("state.zig").World, input: rules.Decoded, base_fee: u256, poster: u160) !u256 {
    return fees.receiptPrice(input, base_fee, try fees.collectTips(world, poster));
}

fn finishEarly(self: *Processor, input: rules.Decoded, block: rules.Block, usage: *rules.Usage, end: origin.End) !Outcome {
    const context = &self.context.?;
    errdefer context.abort();
    const cumulative = std.math.add(u64, usage.gas, end.gas) catch {
        context.abort();
        return .{ .invalid = .block_gas_overflow };
    };
    const unreserved = std.math.add(u64, usage.unreserved_gas, end.gas) catch {
        context.abort();
        return .{ .invalid = .block_gas_overflow };
    };
    var output: [32]u8 = undefined;
    if (end.ticket) |id| std.mem.writeInt(u256, &output, id, .big);
    const result: engine.Result = .{ .status = end.status, .reason = null, .gas_used = end.gas, .gas_remaining = input.gas_limit - end.gas, .gas_refund = 0, .output = if (end.ticket != null) &output else &.{}, .stack = &.{} };
    var receipt = try Receipt.clone(self.world.allocator, input, result, context.logs.items, .{ .gas_used = end.gas, .refunded_gas = 0, .sender_refund = 0, .beneficiary_tip = 0 }, .{ .intrinsic_gas = 0, .initcode_gas = 0, .effective_gas_price = try receiptPrice(self.world, input, block.base_fee, block.coinbase), .priority_fee = 0, .upfront_fee = 0, .blob_gas = 0, .blob_fee = 0 }, cumulative, null, 0);
    errdefer receipt.deinit();
    const owned = try self.world.allocator.create(@import("receipt.zig").Arbitrum);
    var resources: native.Resources = @splat(0);
    resources[6] = end.gas;
    owned.* = .{ .resources = resources, .poster_gas = 0, .poster_fee = 0, .calldata_units = 0, .held_gas = 0, .multi_gas_refund = 0 };
    receipt.arbitrum = owned;
    owned.scheduled = try scheduled(self.world.allocator, context, block.timestamp, block.base_fee);
    try context.commit();
    usage.gas = cumulative;
    usage.unreserved_gas = unreserved;
    return .{ .executed = receipt };
}

fn credit(tx: *transaction.Transaction, address: u160, amount: u256) !void {
    try tx.touch(address);
    try tx.setBalance(address, tx.world.getBalance(address) +% amount);
}

fn transfer(tx: *transaction.Transaction, from: u160, to: u160, amount: u256) !void {
    const balance = tx.world.getBalance(from);
    if (balance < amount) return error.InsufficientBalance;
    if (amount != 0) try tx.touch(from);
    try tx.setBalance(from, balance - amount);
    try credit(tx, to, amount);
}

fn scheduled(allocator: std.mem.Allocator, tx: *transaction.Transaction, timestamp: u64, base_fee: u256) ![]Retry {
    var attempts: std.ArrayList(Retry) = .empty;
    errdefer {
        for (attempts.items) |attempt| allocator.free(attempt.data);
        attempts.deinit(allocator);
    }
    var host: native.Host = .{ .tx = tx, .meter = .init(std.math.maxInt(u64)) };
    const event = native.hash("RedeemScheduled(bytes32,bytes32,uint64,uint64,address,uint256,uint256)");
    for (tx.logs.items) |log| {
        if (log.address != 0x6e or log.topic_count != 4 or log.topics[0] != event or log.data.len != 128) continue;
        const id = log.topics[1];
        if (!try retryables.open(&host, id, timestamp)) continue;
        const space = retryables.space(id);
        const nonce = std.math.cast(u64, log.topics[3]) orelse continue;
        const gas = std.math.cast(u64, std.mem.readInt(u256, log.data[0..32], .big)) orelse continue;
        const to = try host.get(space, 2);
        const data = try retryables.calldata(&host, id, allocator);
        errdefer allocator.free(data);
        try attempts.append(allocator, .{ .chain_id = 42161, .nonce = nonce, .from = @truncate(try host.get(space, 1)), .to = if (to == @as(u256, 1) << 255) null else @truncate(to), .fee_cap = base_fee, .gas = gas, .value = try host.get(space, 3), .data = data, .id = id, .refund_to = @truncate(std.mem.readInt(u256, log.data[32..64], .big)), .max_refund = std.mem.readInt(u256, log.data[64..96], .big), .submission_fee_refund = std.mem.readInt(u256, log.data[96..128], .big) });
    }
    return attempts.toOwnedSlice(allocator);
}

pub fn execute(self: *Processor, tx: rules.Decoded, metadata: ?*const rules.Op, block: rules.Block, usage: *rules.Usage) !Outcome {
    if (self.running) return error.ProcessorAlreadyRunning;
    if (self.world.transaction_active) return error.WorldInUse;
    if (block.profile != .arbitrum_elara or block.fork != .osaka or block.chain_id != 42161) return error.InvalidExecutionProfile;
    if (usage.gas -% usage.unreserved_gas > block.gas_limit or usage.blob_gas != 0) return error.InvalidBlockEnvironment;
    var l2 = (self.executor.config.arbitrum orelse return error.MissingArbitrumContext).*;
    if (l2.block_number < 22207817 or self.world.getNonce(native.state_address) != 1 or self.world.getStorage(native.state_address, native.version_slot) != 61 or (tx.kind != .arbitrum_internal and self.world.getStorage(native.state_address, native.l1_number_slot) != block.number)) return error.InvalidArbitrumContext;
    const extra = metadata orelse return .{ .invalid = .missing_enveloped_transaction };
    if (extra.deposit != null) return .{ .invalid = .unexpected_deposit };
    const envelope = extra.envelope orelse return .{ .invalid = .missing_enveloped_transaction };
    if (tx.kind.isArbitrum()) {
        if (tx.chain_id == null) return .{ .invalid = .wrong_chain_id };
        const payload = extra.arbitrum orelse return .{ .invalid = .missing_arbitrum_metadata };
        if (payload.kind() != tx.kind) return .{ .invalid = .unexpected_arbitrum_metadata };
    } else if (extra.arbitrum != null) return .{ .invalid = .unexpected_arbitrum_metadata };
    self.running = true;
    defer self.running = false;
    var early = false;
    errdefer if (early) self.context.?.abort();
    if (extra.arbitrum) |payload| switch (payload.*) {
        .deposit, .submission, .retry, .internal => {
            const context = try begin(self, tx, block);
            early = true;
            switch (payload.*) {
                .deposit => return finishEarly(self, tx, block, usage, try origin.deposit(context, tx, native.hash(envelope))),
                .internal => return finishEarly(self, tx, block, usage, try @import("arb_internal.zig").execute(context, &self.executor, tx, block, l2)),
                .submission => |submission| return finishEarly(self, tx, block, usage, try origin.submit(context, tx, submission, native.hash(envelope), block.timestamp, block.base_fee)),
                .retry => |retry| if (try origin.startRetry(context, tx, retry, block.timestamp, block.base_fee)) |end| return finishEarly(self, tx, block, usage, end),
                else => unreachable,
            }
        },
        else => {},
    };
    const tips = try fees.collectTips(self.world, block.coinbase);
    const floor = fees.calldataFloorEnabled(self.world);
    const sender: rules.SenderState = if (self.world.findAccount(tx.sender)) |account|
        .{ .nonce = account.nonce, .balance = account.balance, .has_code = account.code.bytes.len != 0, .delegated = @import("authorization.zig").target(account.code.bytes) != null }
    else
        .{ .nonce = 0, .balance = 0, .has_code = false };
    const charge = switch (fees.validate(sender, tx, block, usage.*, tips, floor)) {
        .invalid => |reason| {
            if (early) self.context.?.abort();
            return .{ .invalid = reason };
        },
        .ready => |charge| charge,
    };
    const block_base_fee = l2.block_base_fee orelse block.base_fee;
    const posting = try fees.posting(self.world.allocator, self.world, envelope, block.coinbase, block_base_fee, charge.effective_gas_price, !tx.kind.isArbitrum());
    const units = if (posting.units != 0) try fees.get64(self.world, pricing.l1, 6) +% posting.units else 0;
    if (posting.gas > tx.gas_limit - charge.intrinsic_gas) {
        if (early) self.context.?.abort();
        return .{ .invalid = .intrinsic_gas };
    }
    const poster_fee = std.math.cast(u256, posting.fee) orelse return error.ArbitrumFeeOverflow;
    const maximum = (try fees.get64(self.world, pricing.l2, 7)) -| charge.intrinsic_gas;
    const available = tx.gas_limit - charge.intrinsic_gas - posting.gas;
    const budget = @min(maximum, available);
    const held = available - budget;
    const tip_recipient: u160 = @truncate(self.world.getStorage(native.state_address, native.root.slot(3)));
    const filtered = origin.isFiltered(self.world, native.hash(envelope));
    // RevertedTxHook skips EVM creation, including its initcode-size check.
    if (!filtered and tx.to == null and tx.data.len > 49152) {
        if (early) self.context.?.abort();
        return .{ .invalid = .initcode_too_large };
    }
    const context = if (early) &self.context.? else try begin(self, tx, block);
    errdefer context.abort();
    const old_config = self.executor.config;
    defer self.executor.config = old_config;
    l2.transaction_type = @backingInt(tx.kind);
    l2.poster_fee = poster_fee;
    const retry = if (extra.arbitrum != null and extra.arbitrum.?.* == .retry) extra.arbitrum.?.retry else null;
    l2.current_retryable = if (retry) |attempt| attempt.id else null;
    l2.current_refund_to = if (retry) |attempt| attempt.refund_to else null;
    self.executor.config.arbitrum = &l2;
    self.executor.config.profile = .arbitrum_elara;
    self.executor.config.fork = .osaka;
    self.executor.config.chain_id = 42161;
    self.executor.config.block_number = block.number;
    self.executor.config.timestamp = block.timestamp;
    self.executor.config.coinbase = block.coinbase;
    self.executor.config.block_gas_limit = block.gas_limit;
    self.executor.config.base_fee = block.base_fee;
    self.executor.config.blob_base_fee = 1;
    self.executor.config.prev_randao = block.prev_randao;
    self.executor.config.block_hashes = block.block_hashes;
    self.executor.config.blob_hashes = &.{};
    // Geth's EVM retains the original transaction price when the message's
    // paid price drops its tip. A live CollectTips change can expose it later.
    self.executor.config.gas_price = fees.effectivePrice(tx, block.base_fee);
    try context.touch(tx.sender);
    try context.setBalance(tx.sender, sender.balance - charge.upfront_fee);
    if (posting.units != 0) try context.setStorage(native.state_address, pricing.l1.slot(6), units);
    var created: ?u160 = null;
    var result: engine.Result = undefined;
    var resources: native.Resources = @splat(0);
    if (filtered) {
        try context.setNonce(tx.sender, context.world.getNonce(tx.sender) +% 1);
        result = .{ .status = .revert, .reason = null, .gas_used = budget, .gas_remaining = 0, .gas_refund = 0, .output = &.{}, .stack = &.{} };
        resources = native.computation(budget);
    } else {
        const gas = budget + charge.initcode_gas;
        if (tx.to) |to| {
            try context.setNonce(tx.sender, context.world.getNonce(tx.sender) +% 1);
            if (tx.kind == .authorization) _ = try @import("authorization.zig").apply(context, 42161, tx.authorizations);
            try @import("authorization.zig").warmDestination(context, to);
            result = try self.executor.run(context, .{ .caller = tx.sender, .to = to, .value = tx.value, .gas_limit = gas, .data = tx.data });
        } else {
            const deployed = try self.executor.deploy(context, .{ .caller = tx.sender, .value = tx.value, .init_code = tx.data, .gas_limit = gas });
            result = deployed.execution;
            if (result.status == .success) created = deployed.address;
        }
        resources = self.executor.resources;
    }
    if (result.gas_refund < 0) return error.NegativeTransactionRefund;
    var intrinsic = fees.intrinsic(tx);
    // Root deployment includes initcode word gas; charge it once in total.
    if (!filtered) intrinsic.resources[1] -= charge.initcode_gas;
    for (&resources, intrinsic.resources) |*amount, initial| amount.* +|= @intCast(initial);
    resources[6] +|= posting.gas;
    const settlement = fees.settle(tx.gas_limit, result.gas_remaining + held, @intCast(result.gas_refund), posting.gas, charge.effective_gas_price, charge.priority_fee, charge.calldata_floor);
    resources[7] +|= settlement.floor_adjustment;
    const left = tx.gas_limit - settlement.gas_used;
    if (left != 0) try credit(context, tx.sender, settlement.sender_refund);
    try credit(context, tip_recipient, settlement.beneficiary_tip);
    var multi_refund: u512 = 0;
    if (retry) |attempt| {
        multi_refund = try origin.endRetry(context, tx, attempt, block.base_fee, block_base_fee, left, resources, result.status == .success);
    } else {
        const network: u160 = @truncate(self.world.getStorage(native.state_address, native.root.slot(3)));
        const infra: u160 = @truncate(self.world.getStorage(native.state_address, native.root.slot(6)));
        const compute = settlement.gas_used -| posting.gas;
        const all_compute = @as(u512, block_base_fee) * compute;
        const infra_price = @min(self.world.getStorage(native.state_address, pricing.l2.slot(3)), block_base_fee);
        const infra_cost = if (infra != 0) @as(u512, infra_price) * compute else 0;
        if (infra != 0) try credit(context, infra, std.math.cast(u256, infra_cost) orelse return error.ArbitrumFeeOverflow);
        if (all_compute > infra_cost) try credit(context, network, std.math.cast(u256, all_compute - infra_cost) orelse return error.ArbitrumFeeOverflow);
        try credit(context, fees.poster_pool, poster_fee);
        const old_l1_fees = self.world.getStorage(native.state_address, pricing.l1.slot(11));
        const l1_fees = std.math.add(u256, old_l1_fees, poster_fee) catch return error.ArbitrumFeeOverflow;
        try context.setStorage(native.state_address, pricing.l1.slot(11), l1_fees);
        if (try fees.resourceCost(self.world, resources, block_base_fee)) |cost| {
            const difference: i512 = @intCast(@as(u512, block_base_fee) * settlement.gas_used);
            if (difference > cost) {
                const amount = std.math.cast(u256, difference - cost) orelse return error.ArbitrumFeeOverflow;
                multi_refund = amount;
                try transfer(context, network, tx.sender, amount);
            }
        }
        if (charge.effective_gas_price != 0) {
            var backlog_resources = resources;
            backlog_resources[6] -|= posting.gas;
            try fees.growBacklog(context, compute, backlog_resources);
        }
    }
    const cumulative = usage.gas +% settlement.gas_used;
    var receipt_result = result;
    receipt_result.gas_remaining = left;
    var receipt = try Receipt.clone(self.world.allocator, tx, receipt_result, context.logs.items, settlement, charge, cumulative, created, 0);
    errdefer receipt.deinit();
    receipt.effective_gas_price = try receiptPrice(self.world, tx, block.base_fee, block.coinbase);
    const owned = try self.world.allocator.create(@import("receipt.zig").Arbitrum);
    receipt.arbitrum = owned;
    owned.* = .{ .resources = resources, .poster_gas = posting.gas, .poster_fee = poster_fee, .calldata_units = posting.units, .held_gas = held, .multi_gas_refund = multi_refund };
    owned.scheduled = try scheduled(self.world.allocator, context, block.timestamp, block.base_fee);
    try context.commit();
    usage.gas = cumulative;
    return .{ .executed = receipt };
}
