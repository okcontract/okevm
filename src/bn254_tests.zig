// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const bn = @import("crypto/bn254.zig");
const native = @import("precompile.zig");

fn words(comptime count: usize, values: [count]u256) [count * 32]u8 {
    var result: [count * 32]u8 = undefined;
    for (values, 0..) |value, index| std.mem.writeInt(u256, result[index * 32 ..][0..32], value, .big);
    return result;
}

const g2 = [4]u256{
    11559732032986387107991004021392285783925812861821192530917403151452391805634,
    10857046999023057135944570762232829481370756359578518086990519993285655852781,
    4082367875863433681332203403145435568316851327593401208105741076214120093531,
    8495653923123431417604973247489272438418190587263600148770280649306958101930,
};

test "BN254 wire coordinates are canonical rather than reduced" {
    try std.testing.expect(bn.canonicalCoordinates(&words(2, .{ 0, bn.field_modulus - 1 })));
    try std.testing.expect(!bn.canonicalCoordinates(&words(2, .{ 0, bn.field_modulus })));
    try std.testing.expect(!bn.canonicalCoordinates(&words(2, .{ std.math.maxInt(u256), 0 })));
}

test "BN254 add and multiply known points, infinity, full scalars and framing" {
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(std.testing.allocator);
    const doubled = words(2, .{
        1368015179489954701390400359078579693043519447331113978918064868415326638035,
        9918110051302171585080402603319702774565515993150576347155970296011118125764,
    });
    var gas: u64 = 150;
    try native.execute(std.testing.allocator, 6, &words(4, .{ 1, 2, 1, 2 }), &gas, &output);
    try std.testing.expectEqual(@as(u64, 0), gas);
    try std.testing.expectEqualSlices(u8, &doubled, output.items);
    output.clearRetainingCapacity();
    gas = 6000;
    try native.execute(std.testing.allocator, 7, &words(3, .{ 1, 2, 2 }), &gas, &output);
    try std.testing.expectEqualSlices(u8, &doubled, output.items);
    for ([_]u256{ 0, bn.group_order, bn.group_order + 1, std.math.maxInt(u256) }) |scalar| {
        output.clearRetainingCapacity();
        gas = 6000;
        try native.execute(std.testing.allocator, 7, &words(3, .{ 1, 2, scalar }), &gas, &output);
        const expected = if (scalar == 0 or scalar == bn.group_order) words(2, .{ 0, 0 }) else if (scalar == bn.group_order + 1) words(2, .{ 1, 2 }) else words(2, .{
            21415159568991615317144600033915305503576371596506956373206836402282692989778,
            8573070896319864868535933562264623076420652926303237982078693068147657243287,
        });
        try std.testing.expectEqualSlices(u8, &expected, output.items);
    }
    for ([_]u160{ 6, 7 }) |address| {
        output.clearRetainingCapacity();
        gas = if (address == 6) 150 else 6000;
        try native.execute(std.testing.allocator, address, &.{}, &gas, &output);
        try std.testing.expectEqualSlices(u8, &words(2, .{ 0, 0 }), output.items);
    }
    output.clearRetainingCapacity();
    gas = 150;
    try native.execute(std.testing.allocator, 6, &words(2, .{ 1, 2 }), &gas, &output);
    try std.testing.expectEqualSlices(u8, &words(2, .{ 1, 2 }), output.items);
    output.clearRetainingCapacity();
    gas = 150;
    const extended = words(4, .{ 1, 2, 1, 2 }) ++ [_]u8{255};
    try native.execute(std.testing.allocator, 6, &extended, &gas, &output);
    try std.testing.expectEqualSlices(u8, &doubled, output.items);
}

test "BN254 invalid points fail even for zero scalar and gas is charged first" {
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(std.testing.allocator);
    for ([_][2]u256{ .{ 1, 1 }, .{ bn.field_modulus, 0 }, .{ 0, 1 }, .{ 1, bn.field_modulus + 2 } }) |point| {
        var gas: u64 = 6000;
        try std.testing.expectError(error.InvalidPrecompileInput, native.execute(std.testing.allocator, 7, &words(3, .{ point[0], point[1], 0 }), &gas, &output));
        try std.testing.expectEqual(@as(u64, 0), gas);
        gas = 5999;
        try std.testing.expectError(error.OutOfGas, native.execute(std.testing.allocator, 7, &words(3, .{ point[0], point[1], 0 }), &gas, &output));
    }
    var gas: u64 = 149;
    try std.testing.expectError(error.OutOfGas, native.execute(std.testing.allocator, 6, &.{}, &gas, &output));
}

test "BN254 pairing checks cancellation, false results, infinity and exact gas" {
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(std.testing.allocator);
    var gas: u64 = 45000;
    try native.execute(std.testing.allocator, 8, &.{}, &gas, &output);
    try std.testing.expectEqualSlices(u8, &words(1, .{1}), output.items);
    output.clearRetainingCapacity();
    const first = words(6, .{ 1, 2, g2[0], g2[1], g2[2], g2[3] });
    gas = 79000;
    try native.execute(std.testing.allocator, 8, &first, &gas, &output);
    try std.testing.expectEqualSlices(u8, &words(1, .{0}), output.items);
    output.clearRetainingCapacity();
    const cancel = first ++ words(6, .{ 1, bn.field_modulus - 2, g2[0], g2[1], g2[2], g2[3] });
    gas = 113000;
    try native.execute(std.testing.allocator, 8, &cancel, &gas, &output);
    try std.testing.expectEqual(@as(u64, 0), gas);
    try std.testing.expectEqualSlices(u8, &words(1, .{1}), output.items);
    gas = 112999;
    try std.testing.expectError(error.OutOfGas, native.execute(std.testing.allocator, 8, &cancel, &gas, &output));
    output.clearRetainingCapacity();
    gas = 79000;
    try native.execute(std.testing.allocator, 8, &words(6, .{ 0, 0, g2[0], g2[1], g2[2], g2[3] }), &gas, &output);
    try std.testing.expectEqualSlices(u8, &words(1, .{1}), output.items);
}

test "BN254 pairing rejects non-subgroup G2 even when paired with infinity" {
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(std.testing.allocator);
    // A point on y²=x³+3/(9+i) whose order is not q (py-ecc control).
    const non_subgroup = [4]u256{
        1,                                                                            0,
        3499505209057624827709920819629410982529044040404494099368353913743455207650, 5857410223677516958241855868975604786906559121396168184066542210254491971240,
    };
    for ([_][2]u256{ .{ 1, 2 }, .{ 0, 0 } }) |point| {
        const input = words(6, .{ point[0], point[1], non_subgroup[0], non_subgroup[1], non_subgroup[2], non_subgroup[3] });
        var gas: u64 = 79000;
        try std.testing.expectError(error.InvalidPrecompileInput, native.execute(std.testing.allocator, 8, &input, &gas, &output));
    }
    var gas: u64 = 79000;
    try std.testing.expectError(error.InvalidPrecompileInput, native.execute(std.testing.allocator, 8, &words(6, .{ 0, 0, bn.field_modulus, 0, 0, 0 }), &gas, &output));
    gas = 100000;
    try std.testing.expectError(error.InvalidPrecompileInput, native.execute(std.testing.allocator, 8, &.{0}, &gas, &output));
}
