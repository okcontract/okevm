// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");

pub const field_modulus: u512 = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;
pub const scalar_modulus: u256 = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
pub const Operation = enum(u8) { g1_add = 11, g1_msm = 12, g2_add = 13, g2_msm = 14, pairing = 15, map_g1 = 16, map_g2 = 17 };

extern fn okevm_bls_add(group: c_uint, input: [*]const u8, output: [*]u8) c_int;
extern fn okevm_bls_scratch(operation: c_uint, count: usize) usize;
extern fn okevm_bls_msm(group: c_uint, input: [*]const u8, count: usize, scratch: [*]u64, output: [*]u8) c_int;
extern fn okevm_bls_pair(input: [*]const u8, count: usize, scratch: [*]u64, output: *[32]u8) c_int;
extern fn okevm_bls_map(group: c_uint, input: [*]const u8, output: [*]u8) c_int;

/// Pure EIP-2537 gas, calculated before input validation. Incomplete trailing
/// tuples do not round up. The last discount applies beyond 128 MSM terms.
pub fn requiredGas(operation: Operation, length: usize) u128 {
    return switch (operation) {
        .g1_add => 375,
        .g2_add => 600,
        .map_g1 => 5500,
        .map_g2 => 23800,
        .pairing => 37700 + @as(u128, length / 384) * 32600,
        .g1_msm, .g2_msm => cost: {
            const g1 = operation == .g1_msm;
            const count = length / @as(usize, if (g1) 160 else 288);
            if (count == 0) break :cost 0;
            const discount = (if (g1) g1_discounts else g2_discounts)[@min(count, 128) - 1];
            break :cost @as(u128, count) * @as(u128, if (g1) 12000 else 22500) * discount / 1000;
        },
    };
}

/// Check the entire 64-byte wire field before a native conversion can reduce it.
pub fn canonicalFields(bytes: []const u8) bool {
    std.debug.assert(bytes.len % 64 == 0);
    var offset: usize = 0;
    while (offset < bytes.len) : (offset += 64) {
        if (std.mem.readInt(u512, bytes[offset..][0..64], .big) >= field_modulus) return false;
    }
    return true;
}

fn resultCode(code: c_int) error{ InvalidPrecompileInput, CryptoBackendFailure }!void {
    switch (code) {
        1 => {},
        0 => return error.InvalidPrecompileInput,
        else => return error.CryptoBackendFailure,
    }
}

/// Complete EIP-2537 component, independent of fork activation. Input is borrowed;
/// output and all native scratch use the caller's allocator. Invalidity, gas
/// exhaustion and host resource failures remain distinct. No state is retained.
pub fn execute(allocator: std.mem.Allocator, operation: Operation, input: []const u8, gas: *u64, output: *std.ArrayList(u8)) !void {
    const cost = requiredGas(operation, input.len);
    if (cost > gas.*) return error.OutOfGas;
    gas.* -= @intCast(cost);
    const length: usize = switch (operation) {
        .g1_add => 256,
        .g2_add => 512,
        .g1_msm => 160,
        .g2_msm => 288,
        .pairing => 384,
        .map_g1 => 64,
        .map_g2 => 128,
    };
    const variable = operation == .g1_msm or operation == .g2_msm or operation == .pairing;
    if (if (variable) input.len == 0 or input.len % length != 0 else input.len != length) return error.InvalidPrecompileInput;
    const msm = operation == .g1_msm or operation == .g2_msm;
    var offset: usize = 0;
    while (offset < input.len) : (offset += length) {
        if (!canonicalFields(input[offset .. offset + length - @as(usize, if (msm) 32 else 0)])) return error.InvalidPrecompileInput;
    }
    const group: c_uint = if (operation == .g1_add or operation == .g1_msm or operation == .map_g1) 1 else 2;
    const output_length: usize = switch (operation) {
        .g1_add, .g1_msm, .map_g1 => 128,
        .g2_add, .g2_msm, .map_g2 => 256,
        .pairing => 32,
    };
    var result: [256]u8 = undefined;
    switch (operation) {
        .g1_add, .g2_add => try resultCode(okevm_bls_add(group, input.ptr, &result)),
        .map_g1, .map_g2 => try resultCode(okevm_bls_map(group, input.ptr, &result)),
        .g1_msm, .g2_msm, .pairing => {
            const count = input.len / length;
            const bytes = okevm_bls_scratch(@backingInt(operation), count);
            if (bytes == 0) return error.OutOfMemory;
            std.debug.assert(bytes % @sizeOf(u64) == 0);
            // A single MSM term needs only its decoded point and scalar. Keep
            // bounded scratch on the stack; the checked size avoids assuming
            // any native curve layout and preserves heap fallback if it grows.
            var local: [64]u64 = undefined;
            const stack_scratch = msm and count == 1 and bytes <= @sizeOf(@TypeOf(local));
            const scratch = if (stack_scratch) local[0 .. bytes / @sizeOf(u64)] else try allocator.alloc(u64, bytes / @sizeOf(u64));
            defer if (!stack_scratch) allocator.free(scratch);
            if (operation == .pairing) {
                try resultCode(okevm_bls_pair(input.ptr, count, scratch.ptr, result[0..32]));
            } else {
                try resultCode(okevm_bls_msm(group, input.ptr, count, scratch.ptr, &result));
            }
        },
    }
    try output.appendSlice(allocator, result[0..output_length]);
}

// EIP-2537 discount constants; source identity is retained with the vectors.
pub const g1_discounts: [128]u16 = .{
    1000, 949, 848, 797, 764, 750, 738, 728, 719, 712, 705, 698, 692, 687, 682, 677,
    673,  669, 665, 661, 658, 654, 651, 648, 645, 642, 640, 637, 635, 632, 630, 627,
    625,  623, 621, 619, 617, 615, 613, 611, 609, 608, 606, 604, 603, 601, 599, 598,
    596,  595, 593, 592, 591, 589, 588, 586, 585, 584, 582, 581, 580, 579, 577, 576,
    575,  574, 573, 572, 570, 569, 568, 567, 566, 565, 564, 563, 562, 561, 560, 559,
    558,  557, 556, 555, 554, 553, 552, 551, 550, 549, 548, 547, 547, 546, 545, 544,
    543,  542, 541, 540, 540, 539, 538, 537, 536, 536, 535, 534, 533, 532, 532, 531,
    530,  529, 528, 528, 527, 526, 525, 525, 524, 523, 522, 522, 521, 520, 520, 519,
};
pub const g2_discounts: [128]u16 = .{
    1000, 1000, 923, 884, 855, 832, 812, 796, 782, 770, 759, 749, 740, 732, 724, 717,
    711,  704,  699, 693, 688, 683, 679, 674, 670, 666, 663, 659, 655, 652, 649, 646,
    643,  640,  637, 634, 632, 629, 627, 624, 622, 620, 618, 615, 613, 611, 609, 607,
    606,  604,  602, 600, 598, 597, 595, 593, 592, 590, 589, 587, 586, 584, 583, 582,
    580,  579,  578, 576, 575, 574, 573, 571, 570, 569, 568, 567, 566, 565, 563, 562,
    561,  560,  559, 558, 557, 556, 555, 554, 553, 552, 552, 551, 550, 549, 548, 547,
    546,  545,  545, 544, 543, 542, 541, 541, 540, 539, 538, 537, 537, 536, 535, 535,
    534,  533,  532, 532, 531, 530, 530, 529, 528, 528, 527, 526, 526, 525, 524, 524,
};
