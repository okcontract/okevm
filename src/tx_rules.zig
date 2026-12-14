// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const state = @import("state.zig");
const transaction = @import("transaction.zig");
const engine = @import("vm.zig");

pub const Kind = enum(u8) {
    legacy = 0,
    access_list = 1,
    dynamic_fee = 2,
    blob = 3,
    authorization = 4,
    arbitrum_deposit = 0x64,
    arbitrum_unsigned = 0x65,
    arbitrum_contract = 0x66,
    arbitrum_retry = 0x68,
    arbitrum_submission = 0x69,
    arbitrum_internal = 0x6a,
    deposit = 0x7e,

    pub fn isArbitrum(self: Kind) bool {
        return switch (self) {
            .arbitrum_deposit, .arbitrum_unsigned, .arbitrum_contract, .arbitrum_retry, .arbitrum_submission, .arbitrum_internal => true,
            else => false,
        };
    }
};
pub const Deposit = struct { source_hash: [32]u8, mint: u128 = 0, system: bool = false };
/// Borrowed by rollup transactions. The deposit payload is OP-specific.
/// Keeping the envelope/deposit payload
/// behind one pointer avoids copying rollup-only fields in the shared EVM ABI.
pub const Op = struct { envelope: ?[]const u8 = null, deposit: ?Deposit = null, arbitrum: ?*const @import("arb_origin.zig").Metadata = null };
pub const DynamicFee = struct { max_fee: u256, max_priority_fee: u256 };
pub const Fee = union(enum) { legacy: u256, dynamic: DynamicFee };
pub const Blob = struct { max_fee: u256, hashes: []const u256 };

/// A decoded transaction whose sender has already been authenticated by the
/// caller. Canonical wire decoding and signature checks are a separate boundary.
/// All slices are borrowed for the duration of processing.
pub const Decoded = struct {
    kind: Kind = .legacy,
    sender: state.Address,
    chain_id: ?u256 = null,
    nonce: u64,
    gas_limit: u64,
    to: ?state.Address,
    value: u256 = 0,
    data: []const u8 = &.{},
    fee: Fee = .{ .legacy = 0 },
    access_list: []const transaction.AccessListEntry = &.{},
    blob: ?Blob = null,
    authorizations: []const @import("authorization.zig").Tuple = &.{},
};

/// Execution-side Cancun block environment. Header ancestry, base/blob fee
/// derivation and block wire validation belong to the block adapter.
pub const Block = struct {
    chain_id: u256 = 1,
    number: u64 = 0,
    timestamp: u64 = 0,
    coinbase: state.Address = 0,
    gas_limit: u64 = 30_000_000,
    base_fee: u256 = 0,
    blob_base_fee: u256 = 1,
    prev_randao: u256 = 0,
    block_hashes: []const engine.BlockHash = &.{},
    fork: @import("fork.zig").Spec = .cancun,
    profile: @import("profile.zig").Profile = .ethereum,
    deposit_contract: state.Address = 0x00000000219ab540356cbb839cbe05303d7705fa,
};

pub const Usage = struct {
    gas: u64 = 0,
    blob_gas: u64 = 0,
    da_footprint: u64 = 0,
    /// One submissions report prepaid gas without reserving the block pool.
    unreserved_gas: u64 = 0,
};
pub const blob_gas_per_blob: u64 = 131072;
pub const max_blob_gas: u64 = 786432;

pub const Invalid = enum {
    unsupported_transaction_type,
    wrong_chain_id,
    incompatible_fee_type,
    legacy_access_list,
    sender_has_code,
    nonce_mismatch,
    nonce_overflow,
    block_gas_limit,
    intrinsic_gas,
    initcode_too_large,
    fee_cap_below_base_fee,
    tip_above_fee_cap,
    insufficient_balance,
    unexpected_blob_fields,
    missing_blob_fields,
    blob_creation,
    blob_count,
    blob_gas_limit,
    blob_version,
    blob_fee_cap_below_base_fee,
    unexpected_authorizations,
    empty_authorization_list,
    authorization_creation,
    transaction_gas_limit,
    missing_enveloped_transaction,
    block_da_limit,
    missing_deposit,
    unexpected_deposit,
    missing_arbitrum_metadata,
    unexpected_arbitrum_metadata,
    block_gas_overflow,
};

pub const Charge = struct {
    intrinsic_gas: u64,
    initcode_gas: u64,
    effective_gas_price: u256,
    priority_fee: u256,
    upfront_fee: u256,
    blob_gas: u64,
    blob_fee: u256,
    calldata_floor: u64 = 0,
};
pub const Validation = union(enum) { invalid: Invalid, ready: Charge };
pub const SenderState = struct { nonce: u64, balance: u256, has_code: bool, delegated: bool = false };

pub const Intrinsic = struct { gas: u128, calldata_floor: u128 };

/// Pure quotations share one byte scan. Fork policy selects whether the Prague
/// floor is required; access lists and all authorization tuples are charged.
pub fn intrinsicQuote(tx: Decoded) Intrinsic {
    var quote = messageIntrinsic(tx.to == null, tx.data);
    for (tx.access_list) |entry| quote.gas +|= 2400 + 1900 * @as(u128, entry.slots.len);
    if (tx.kind == .authorization) quote.gas +|= @as(u128, tx.authorizations.len) * @import("authorization.zig").tuple_cost;
    return quote;
}

/// Base, calldata and initcode costs shared by signed transactions and test calls.
pub fn messageIntrinsic(creation: bool, data: []const u8) Intrinsic {
    var gas: u128 = 21000;
    if (creation) gas += 32000 + initcodeGas(data.len);
    // Count with a machine-sized accumulator (bounded by the slice length),
    // then widen once. This lets the compiler vectorize the byte scan rather
    // than carrying a 128-bit gas addition through every input byte.
    var zeroes: usize = 0;
    for (data) |byte| zeroes += @intFromBool(byte == 0);
    const tokens = @as(u128, zeroes) + @as(u128, data.len - zeroes) * 4;
    gas += tokens * 4;
    return .{ .gas = gas, .calldata_floor = 21000 + tokens * 10 };
}

/// Legacy API retains its ordinary intrinsic quotation before Prague activation.
pub fn intrinsic(tx: Decoded) u128 {
    return intrinsicQuote(tx).gas;
}

pub fn initcodeGas(length: usize) u64 {
    // usize is at most 64 bits on supported targets; division precedes addition.
    return @as(u64, @intCast(length / 32 + @intFromBool(length % 32 != 0))) * 2;
}

/// Read-only validation and fee quotation. No journal, allocator, mutation or
/// native crypto calls are reached here. The processor validates Usage first.
pub fn validate(world: *state.World, tx: Decoded, block: Block, usage: Usage) Validation {
    return validateSnapshot(senderSnapshot(world, tx.sender), tx, block, usage);
}

pub fn validateWithAdditionalCost(world: *state.World, tx: Decoded, block: Block, usage: Usage, additional_cost: u256) Validation {
    return validateSnapshotWithAdditionalCost(senderSnapshot(world, tx.sender), tx, block, usage, additional_cost);
}

fn senderSnapshot(world: *state.World, address: state.Address) SenderState {
    // Acquire one consistent value snapshot with one account lookup. The map
    // pointer stays inside this reader; the rule kernel only receives values.
    return if (world.findAccount(address)) |account|
        .{ .nonce = account.nonce, .balance = account.balance, .has_code = account.code.bytes.len != 0, .delegated = @import("authorization.zig").target(account.code.bytes) != null }
    else
        .{ .nonce = 0, .balance = 0, .has_code = false };
}

/// A value-only rule kernel: snapshot acquisition is outside this closure, so
/// later capture/proofs need not import the world's map implementation.
pub fn validateSnapshot(sender: SenderState, tx: Decoded, block: Block, usage: Usage) Validation {
    return validateSnapshotCore(.standard, sender, tx, block, usage, 0);
}

pub fn validateSnapshotWithAdditionalCost(sender: SenderState, tx: Decoded, block: Block, usage: Usage, additional_cost: u256) Validation {
    return validateSnapshotCore(.additional, sender, tx, block, usage, additional_cost);
}

/// Test transactions still validate the signed prices and expose GASPRICE,
/// but only the transfer value must be affordable. No gas is bought.
pub fn validateTest(world: *state.World, tx: Decoded, block: Block) Validation {
    return validateSnapshotCore(.value_only, senderSnapshot(world, tx.sender), tx, block, .{}, 0);
}

const Payment = enum { standard, additional, value_only };

fn validateSnapshotCore(comptime payment: Payment, sender: SenderState, tx: Decoded, block: Block, usage: Usage, additional_cost: u256) Validation {
    if (block.profile == .arbitrum_elara) return .{ .invalid = .unsupported_transaction_type };
    std.debug.assert(usage.gas <= block.gas_limit and usage.blob_gas <= block.profile.maxBlobGas(block.fork));
    // Force-included deposits use their separate mint/nonce/failure phase.
    if (tx.kind == .deposit or tx.kind.isArbitrum()) return .{ .invalid = .unsupported_transaction_type };
    if (block.profile != .ethereum) {
        if (tx.kind == .blob) return .{ .invalid = .unsupported_transaction_type };
    }
    if (tx.kind == .authorization) {
        if (!block.fork.atLeast(.prague)) return .{ .invalid = .unsupported_transaction_type };
        if (tx.authorizations.len == 0) return .{ .invalid = .empty_authorization_list };
        if (tx.to == null) return .{ .invalid = .authorization_creation };
    } else if (tx.authorizations.len != 0) return .{ .invalid = .unexpected_authorizations };
    if (block.fork == .shanghai and tx.kind == .blob) return .{ .invalid = .unsupported_transaction_type };
    if (tx.chain_id) |chain| {
        if (chain != block.chain_id) return .{ .invalid = .wrong_chain_id };
    } else if (tx.kind != .legacy) return .{ .invalid = .wrong_chain_id };
    if ((tx.kind == .legacy or tx.kind == .access_list) != (tx.fee == .legacy)) return .{ .invalid = .incompatible_fee_type };
    if (tx.kind == .legacy and tx.access_list.len != 0) return .{ .invalid = .legacy_access_list };
    if (sender.has_code and !(block.fork.atLeast(.prague) and sender.delegated)) return .{ .invalid = .sender_has_code };
    if (tx.nonce == std.math.maxInt(u64)) return .{ .invalid = .nonce_overflow };
    if (sender.nonce != tx.nonce) return .{ .invalid = .nonce_mismatch };
    if (tx.gas_limit > block.fork.transactionGasLimit()) return .{ .invalid = .transaction_gas_limit };
    if (tx.gas_limit > block.gas_limit - usage.gas) return .{ .invalid = .block_gas_limit };
    if (tx.to == null and tx.data.len > 49152) return .{ .invalid = .initcode_too_large };
    const quote = intrinsicQuote(tx);
    if (quote.gas > tx.gas_limit or (block.fork.atLeast(.prague) and quote.calldata_floor > tx.gas_limit)) return .{ .invalid = .intrinsic_gas };
    const maximum_fee = switch (tx.fee) {
        .legacy => |price| price,
        .dynamic => |fee| fee.max_fee,
    };
    if (maximum_fee < block.base_fee) return .{ .invalid = .fee_cap_below_base_fee };
    const priority: u256 = switch (tx.fee) {
        .legacy => maximum_fee - block.base_fee,
        .dynamic => |fee| blk: {
            if (fee.max_priority_fee > fee.max_fee) return .{ .invalid = .tip_above_fee_cap };
            break :blk @min(fee.max_priority_fee, fee.max_fee - block.base_fee);
        },
    };
    var blob_gas: u64 = 0;
    var blob_fee: u512 = 0;
    var maximum_blob_fee: u512 = 0;
    if (tx.kind == .blob) {
        const blob = tx.blob orelse return .{ .invalid = .missing_blob_fields };
        if (tx.to == null) return .{ .invalid = .blob_creation };
        if (blob.hashes.len == 0 or blob.hashes.len > block.fork.maxTransactionBlobs()) return .{ .invalid = .blob_count };
        blob_gas = @as(u64, @intCast(blob.hashes.len)) * blob_gas_per_blob;
        if (blob_gas > block.fork.maxBlobGas() - usage.blob_gas) return .{ .invalid = .blob_gas_limit };
        for (blob.hashes) |hash| if (hash >> 248 != 1) return .{ .invalid = .blob_version };
        if (blob.max_fee < block.blob_base_fee) return .{ .invalid = .blob_fee_cap_below_base_fee };
        blob_fee = @as(u512, block.blob_base_fee) * blob_gas;
        maximum_blob_fee = @as(u512, blob.max_fee) * blob_gas;
    } else if (tx.blob != null) return .{ .invalid = .unexpected_blob_fields };
    const extra = if (payment == .additional) additional_cost else 0;
    const worst_cost = if (payment == .value_only) tx.value else @as(u512, maximum_fee) * tx.gas_limit + maximum_blob_fee + tx.value + extra;
    if (worst_cost > sender.balance) return .{ .invalid = .insufficient_balance };
    const effective = block.base_fee + priority; // <= maximum_fee
    const upfront = if (payment == .value_only) 0 else @as(u512, effective) * tx.gas_limit + blob_fee + extra;
    return .{ .ready = .{
        .intrinsic_gas = @intCast(quote.gas),
        .initcode_gas = if (tx.to == null) initcodeGas(tx.data.len) else 0,
        .effective_gas_price = effective,
        .priority_fee = priority,
        .upfront_fee = @intCast(upfront),
        .blob_gas = blob_gas,
        .blob_fee = if (payment == .value_only) 0 else @intCast(blob_fee),
        .calldata_floor = if (block.fork.atLeast(.prague)) @intCast(quote.calldata_floor) else 0,
    } };
}

pub const Settlement = struct { gas_used: u64, refunded_gas: u64, sender_refund: u256, beneficiary_tip: u256, floor_adjustment: u64 = 0 };

/// Pure London/Cancun refund cap and fee settlement arithmetic. The quote's
/// affordability check bounds each product by the sender's initial balance.
pub fn settle(limit: u64, remaining: u64, raw_refund: u64, price: u256, priority: u256) Settlement {
    return settleWithFloor(limit, remaining, raw_refund, price, priority, 0);
}

/// The EIP-7623 floor is applied after the London refund cap. refunded_gas is
/// that capped counter; floor_adjustment records the extra charged gas. The
/// actual sender repayment is (limit - gas_used) * price. Quotation validation
/// guarantees floor <= limit and bounds the products by initial affordability.
pub fn settleWithFloor(limit: u64, remaining: u64, raw_refund: u64, price: u256, priority: u256, floor: u64) Settlement {
    std.debug.assert(remaining <= limit and priority <= price and floor <= limit);
    const before_refund = limit - remaining;
    const refunded = @min(raw_refund, before_refund / 5);
    const after_refund = before_refund - refunded;
    const used = @max(after_refund, floor);
    return .{
        .gas_used = used,
        .refunded_gas = refunded,
        .sender_refund = @intCast(@as(u512, limit - used) * price),
        .beneficiary_tip = @intCast(@as(u512, used) * priority),
        .floor_adjustment = used - after_refund,
    };
}
