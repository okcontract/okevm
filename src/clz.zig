// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0

/// EIP-7939's value-only word kernel, including CLZ(0) = 256.
pub inline fn calculate(value: u256) u256 {
    // EVM words are usually nonzero in their high limb. Stop at the first
    // nonzero limb instead of asking the backend to lower a 256-bit CLZ.
    inline for (.{ 192, 128, 64, 0 }) |shift| {
        const limb: u64 = @truncate(value >> shift);
        if (limb != 0) return @as(u256, @clz(limb)) + (192 - shift);
    }
    return 256;
}
