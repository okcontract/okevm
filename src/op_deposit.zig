// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const rules = @import("tx_rules.zig");

pub const Quote = struct { intrinsic_gas: u64, initcode_gas: u64, calldata_floor: u64 };

/// A failed OP deposit is an executed failure, retaining the pre-transaction
/// nonce/mint phase. User nonce, sender code, fee caps and the 2^24 user gas cap
/// do not participate. L1 provenance is an explicit caller contract.
pub fn quote(tx: rules.Decoded, deposit: rules.Deposit, balance: u256) ?Quote {
    if (deposit.system or tx.access_list.len != 0 or tx.authorizations.len != 0 or tx.blob != null) return null;
    // OP validates deposit origin on L1 and skips the user transaction's
    // EIP-3860 initcode-size check. Word metering and intrinsic/floor checks
    // still apply; CREATE instructions inside the EVM retain their own limit.
    if (balance +| deposit.mint < tx.value) return null;
    const intrinsic = rules.intrinsicQuote(tx);
    if (intrinsic.gas > tx.gas_limit or intrinsic.calldata_floor > tx.gas_limit) return null;
    return .{ .intrinsic_gas = @intCast(intrinsic.gas), .initcode_gas = if (tx.to == null) rules.initcodeGas(tx.data.len) else 0, .calldata_floor = @intCast(intrinsic.calldata_floor) };
}

/// OP-Reth's failed-deposit recovery uses checked balance increment: on
/// overflow it retains the original balance. Its normal mint phase saturates.
pub fn failedBalance(balance: u256, mint: u128) u256 {
    return std.math.add(u256, balance, mint) catch balance;
}
