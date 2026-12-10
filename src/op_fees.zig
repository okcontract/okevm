// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const state = @import("state.zig");

pub const l1_block: u160 = 0x4200000000000000000000000000000000000015;
pub const base_fee_vault: u160 = 0x4200000000000000000000000000000000000019;
pub const l1_fee_vault: u160 = 0x420000000000000000000000000000000000001a;
pub const operator_fee_vault: u160 = 0x420000000000000000000000000000000000001b;

/// Value snapshot of Karst's Ecotone/Isthmus/Jovian L1Block fields. Acquiring
/// storage stays outside the arithmetic kernel and does not warm EVM slots.
pub const Parameters = struct {
    l1_base_fee: u256,
    l1_blob_base_fee: u256,
    base_fee_scalar: u32,
    blob_fee_scalar: u32,
    operator_fee_scalar: u32,
    operator_fee_constant: u64,
    da_footprint_scalar: u16,

    pub fn read(world: *state.World) Parameters {
        const fee_scalars = world.getStorage(l1_block, 3);
        const operator_scalars = world.getStorage(l1_block, 8);
        return .{
            .l1_base_fee = world.getStorage(l1_block, 1),
            .l1_blob_base_fee = world.getStorage(l1_block, 7),
            .base_fee_scalar = @truncate(fee_scalars >> 96),
            .blob_fee_scalar = @truncate(fee_scalars >> 64),
            .operator_fee_scalar = @truncate(operator_scalars >> 64),
            .operator_fee_constant = @truncate(operator_scalars),
            .da_footprint_scalar = @truncate(operator_scalars >> 96),
        };
    }
};

pub const Charge = struct { l1_fee: u256, operator_upfront: u256, da_footprint: u64, parameters: Parameters };

pub fn operatorFee(parameters: Parameters, gas: u64) u256 {
    return @as(u256, gas) * parameters.operator_fee_scalar * 100 + parameters.operator_fee_constant;
}

/// OP-Reth's saturated word arithmetic is explicit, including before division.
/// The fixed-size operator fields bound that product below 2^104.
pub fn l1Fee(parameters: Parameters, estimated_scaled: u64) u256 {
    const calldata_price = parameters.l1_base_fee *| 16 *| parameters.base_fee_scalar;
    const blob_price = parameters.l1_blob_base_fee *| parameters.blob_fee_scalar;
    return @as(u256, estimated_scaled) *| (calldata_price +| blob_price) / 1_000_000_000_000;
}

pub fn quote(parameters: Parameters, input: []const u8, gas_limit: u64) !Charge {
    const estimated = try @import("fastlz.zig").estimatedSizeScaled(input);
    const exempt = input.len == 0 or input[0] == 0x7e;
    return .{
        .l1_fee = if (exempt) 0 else l1Fee(parameters, estimated),
        .operator_upfront = if (exempt) 0 else operatorFee(parameters, gas_limit),
        .da_footprint = if (input.len != 0 and input[0] == 0x7e) 0 else estimated / 1_000_000 * parameters.da_footprint_scalar,
        .parameters = parameters,
    };
}
