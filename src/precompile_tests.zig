// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const native = @import("precompile.zig");
const recovery = @import("crypto/recovery.zig");
const ripemd = @import("crypto/ripemd160.zig");
const modexp = @import("crypto/modexp.zig");
const state = @import("state.zig");
const Transaction = @import("transaction.zig").Transaction;
const Executor = @import("executor.zig").Executor;
const engine = @import("vm.zig");

fn checkHash(input: []const u8, expected: []const u8) !void {
    var bytes: [20]u8 = undefined;
    _ = try std.fmt.hexToBytes(&bytes, expected);
    try std.testing.expectEqualSlices(u8, &bytes, &ripemd.hash(input));
}

test "RIPEMD-160 published short, multiblock and million-byte vectors" {
    try checkHash("", "9c1185a5c5e9fc54612808977ee8f548b2258d31");
    try checkHash("a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe");
    try checkHash("abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc");
    try checkHash("message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36");
    try checkHash("abcdefghijklmnopqrstuvwxyz", "f71c27109c692c1b56bbdceb5b9d2865b3708dbc");
    try checkHash("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "12a053384a9c0c88e405a06c27dcf49ada62eb2b");
    try checkHash("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "b0e20b6e3116640286ed3a87a5713079b21f5189");
    try checkHash("12345678901234567890123456789012345678901234567890123456789012345678901234567890", "9b752e45573d4b39f4dbd3323cab82bf63326bfb");
    const million = try std.testing.allocator.alloc(u8, 1_000_000);
    defer std.testing.allocator.free(million);
    @memset(million, 'a');
    try checkHash(million, "52783243c1697bdbe16d37f97f68f08325dc1528");
}

const generator_x: u256 = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798;
const private_one_address: u160 = 0x7e5f4552091a69125d5dfcb7b8c2659029395bdf;

fn recoveryInput() [128]u8 {
    var input: [128]u8 = @splat(0);
    input[63] = 27;
    std.mem.writeInt(u256, input[64..96], generator_x, .big);
    std.mem.writeInt(u256, input[96..128], generator_x, .big);
    return input;
}

test "public-key recovery accepts high s, reduces hashes and rejects invalid scalars" {
    const hash: [32]u8 = @splat(0);
    try std.testing.expectEqual(@as(?u160, private_one_address), recovery.recover(hash, 0, generator_x, generator_x));
    try std.testing.expectEqual(@as(?u160, private_one_address), recovery.recover(hash, 1, generator_x, recovery.order - generator_x));
    var unreduced: [32]u8 = undefined;
    std.mem.writeInt(u256, &unreduced, recovery.order + 1, .big);
    try std.testing.expectEqual(@as(?u160, private_one_address), recovery.recover(unreduced, 0, generator_x, generator_x + 1));
    for ([_]u256{ 0, recovery.order, std.math.maxInt(u256) }) |invalid| {
        try std.testing.expectEqual(@as(?u160, null), recovery.recover(hash, 0, invalid, 1));
        try std.testing.expectEqual(@as(?u160, null), recovery.recover(hash, 0, 1, invalid));
    }
    // z=s and R=G gives a neutral numerator and must reject.
    var one: [32]u8 = @splat(0);
    one[31] = 1;
    try std.testing.expectEqual(@as(?u160, null), recovery.recover(one, 0, generator_x, 1));
}

test "selected recovery backend agrees with independent Zig group arithmetic" {
    var random: u256 = 0x534543503235364b31;
    for (0..32) |i| {
        random = random *% 0x5851f42d4c957f2d +% 0x14057b7ef767814f;
        const r = random % (recovery.order - 1) + 1;
        random = random *% 0x5851f42d4c957f2d +% 0x14057b7ef767814f;
        const s = random % (recovery.order - 1) + 1;
        random = random *% 0x5851f42d4c957f2d +% 0x14057b7ef767814f;
        var hash: [32]u8 = undefined;
        std.mem.writeInt(u256, &hash, random, .big);
        const parity: u1 = @truncate(i);
        try std.testing.expectEqual(recoverStandard(hash, parity, r, s), recovery.recover(hash, parity, r, s));
    }
}

fn blakeInput() [213]u8 {
    var input: [213]u8 = @splat(0);
    input[3] = 12;
    _ = std.fmt.hexToBytes(input[4..68], "48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b") catch unreachable;
    input[68..71].* = "abc".*;
    input[196] = 3;
    input[212] = 1;
    return input;
}

test "ECRECOVER padding, invalid v, trailing bytes and gas boundaries" {
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(std.testing.allocator);
    var input = recoveryInput();
    var gas: u64 = 3000;
    try native.execute(std.testing.allocator, 1, &input, &gas, &output);
    try std.testing.expectEqual(@as(u64, 0), gas);
    try std.testing.expectEqual(@as(usize, 32), output.items.len);
    try std.testing.expectEqual(private_one_address, std.mem.readInt(u160, output.items[12..32], .big));
    output.clearRetainingCapacity();
    gas = 2999;
    try std.testing.expectError(error.OutOfGas, native.execute(std.testing.allocator, 1, &input, &gas, &output));
    gas = 3000;
    input[32] = 1;
    try native.execute(std.testing.allocator, 1, &input, &gas, &output);
    try std.testing.expectEqual(@as(usize, 0), output.items.len);
    gas = 3000;
    try native.execute(std.testing.allocator, 1, &.{}, &gas, &output);
    try std.testing.expectEqual(@as(usize, 0), output.items.len);
    var extended: [129]u8 = undefined;
    extended[0..128].* = recoveryInput();
    extended[128] = 0xff;
    gas = 3000;
    try native.execute(std.testing.allocator, 1, &extended, &gas, &output);
    try std.testing.expectEqual(@as(usize, 32), output.items.len);
}

test "RIPEMD precompile word rounding, zero padding and exact gas" {
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(std.testing.allocator);
    const input: [33]u8 = @splat(0xab);
    for ([_]usize{ 0, 1, 31, 32, 33 }) |length| {
        const cost: u64 = 600 + 120 * @as(u64, @intCast((length + 31) / 32));
        var gas = cost - 1;
        try std.testing.expectError(error.OutOfGas, native.execute(std.testing.allocator, 3, input[0..length], &gas, &output));
        gas = cost;
        try native.execute(std.testing.allocator, 3, input[0..length], &gas, &output);
        try std.testing.expectEqual(@as(u64, 0), gas);
        try std.testing.expectEqualSlices(u8, &(@as([12]u8, @splat(0))), output.items[0..12]);
        try std.testing.expectEqualSlices(u8, &ripemd.hash(input[0..length]), output.items[12..32]);
        output.clearRetainingCapacity();
    }
}

test "EIP-152 abc vector, zero rounds, invalid flag/length and bounded round charging" {
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(std.testing.allocator);
    var input = blakeInput();
    var gas: u64 = 12;
    try native.execute(std.testing.allocator, 9, &input, &gas, &output);
    var expected: [64]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");
    try std.testing.expectEqualSlices(u8, &expected, output.items);
    output.clearRetainingCapacity();
    gas = 11;
    try std.testing.expectError(error.OutOfGas, native.execute(std.testing.allocator, 9, &input, &gas, &output));
    gas = 12;
    input[212] = 2;
    try std.testing.expectError(error.InvalidPrecompileInput, native.execute(std.testing.allocator, 9, &input, &gas, &output));
    try std.testing.expectError(error.InvalidPrecompileInput, native.execute(std.testing.allocator, 9, input[0..212], &gas, &output));
    input[212] = 1;
    input[0..4].* = @splat(0xff);
    gas = 1_000_000;
    try std.testing.expectError(error.OutOfGas, native.execute(std.testing.allocator, 9, &input, &gas, &output));
    input[0..4].* = @splat(0);
    gas = 0;
    try native.execute(std.testing.allocator, 9, &input, &gas, &output);
    try std.testing.expectEqual(@as(usize, 64), output.items.len);
    try std.testing.expectEqual(@as(u64, 0x6a09e667f3bcc908), std.mem.readInt(u64, output.items[0..8], .little));
}

fn allocationScenario(allocator: std.mem.Allocator) !void {
    for ([_]state.Address{ 1, 3, 6, 7, 8, 9 }) |address| {
        var world = state.World.init(allocator);
        defer world.deinit();
        try world.setBalance(0x100, 10);
        if (address == 3) try world.setNonce(3, 0);
        var tx = try Transaction.init(&world, .{ .sender = 0x100, .recipient = address });
        defer tx.deinit();
        var executor = Executor.init(allocator, .{});
        defer executor.deinit();
        const ecdsa = recoveryInput();
        const blake = blakeInput();
        const result = executor.run(&tx, .{ .caller = 0x100, .to = address, .value = 1, .data = switch (address) {
            1 => &ecdsa,
            3 => "abc",
            6, 7, 8 => &.{},
            9 => &blake,
            else => unreachable,
        } }) catch |err| {
            try std.testing.expectEqual(@as(u256, 10), world.getBalance(0x100));
            try std.testing.expectEqual(address == 3, world.exists(address));
            try std.testing.expect(!tx.ripemd_touched);
            try std.testing.expectEqual(@as(usize, 0), tx.checkpoints.items.len);
            try std.testing.expectEqual(@as(usize, 0), executor.depth);
            return err;
        };
        try std.testing.expectEqual(engine.Status.success, result.status);
        tx.abort();
        try std.testing.expectEqual(@as(u256, 10), world.getBalance(0x100));
        try std.testing.expectEqual(address == 3, world.exists(address));
        try std.testing.expect(!tx.ripemd_touched);
    }
}

test "precompile host allocation failures restore value transfers and frame ownership" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationScenario, .{});
}

test "RIPEMD touch survives EVM failure, expires on restart and is restored on host error" {
    var world = state.World.init(std.testing.allocator);
    defer world.deinit();
    try world.setNonce(3, 0);
    try world.setCode(0x200, &.{ 0x5f, 0x5f, 0x52 });
    var tx = try Transaction.init(&world, .{ .sender = 0x100, .recipient = 3 });
    defer tx.deinit();
    var executor = Executor.init(std.testing.allocator, .{ .max_memory = 0 });
    defer executor.deinit();
    const result = try executor.run(&tx, .{ .caller = 0x100, .to = 3, .data = "abc", .gas_limit = 719 });
    try std.testing.expectEqual(engine.Status.exception, result.status);
    try std.testing.expect(tx.ripemd_touched);
    try std.testing.expect(world.exists(3));
    try std.testing.expectError(error.MemoryLimitExceeded, executor.run(&tx, .{ .caller = 0x100, .to = 0x200 }));
    try std.testing.expect(tx.ripemd_touched);
    try tx.commit();
    try std.testing.expect(!world.exists(3));
    try tx.restart(.{ .sender = 0x100, .recipient = 0x200 });
    try std.testing.expect(!tx.ripemd_touched);
    try std.testing.expectError(error.MemoryLimitExceeded, executor.run(&tx, .{ .caller = 0x100, .to = 0x200 }));
    try std.testing.expect(!tx.ripemd_touched);
}

test "MODEXP gas guards retain floor remainders and handle full-width lengths" {
    try std.testing.expectEqual(@as(u64, 200), try modexp.gasCost(0, std.math.maxInt(u256), 0, 0, 200));
    try std.testing.expectError(error.OutOfGas, modexp.gasCost(0, 0, 0, 0, 199));
    try std.testing.expectEqual(@as(u64, 208), try modexp.gasCost(200, 1, 0, 1, 208));
    try std.testing.expectError(error.OutOfGas, modexp.gasCost(200, 1, 0, 1, 207));
    try std.testing.expectEqual(@as(u64, 602), try modexp.gasCost(32, 32, 0, @as(u256, 1) << 113, 602));
    try std.testing.expectError(error.OutOfGas, modexp.gasCost(32, 32, 0, @as(u256, 1) << 113, 601));
    try std.testing.expectEqual(@as(u64, 682), try modexp.gasCost(128, 33, 0, 0, 682));
    try std.testing.expectError(error.OutOfGas, modexp.gasCost(std.math.maxInt(u256), 0, 0, 0, std.math.maxInt(u64)));
    try std.testing.expectError(error.OutOfGas, modexp.gasCost(0, std.math.maxInt(u256), 1, 0, 200));
}

fn encodedModexp(allocator: std.mem.Allocator, base: []const u8, exponent: []const u8, modulus: []const u8) ![]u8 {
    const input = try allocator.alloc(u8, 96 + base.len + exponent.len + modulus.len);
    std.mem.writeInt(u256, input[0..32], base.len, .big);
    std.mem.writeInt(u256, input[32..64], exponent.len, .big);
    std.mem.writeInt(u256, input[64..96], modulus.len, .big);
    @memcpy(input[96..][0..base.len], base);
    @memcpy(input[96 + base.len ..][0..exponent.len], exponent);
    @memcpy(input[96 + base.len + exponent.len ..], modulus);
    return input;
}

test "MODEXP EIP-198 Fermat vector at EIP-2565's exact price" {
    const prime: u256 = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f;
    var modulus: [32]u8 = undefined;
    var exponent: [32]u8 = undefined;
    std.mem.writeInt(u256, &modulus, prime, .big);
    std.mem.writeInt(u256, &exponent, prime - 1, .big);
    const input = try encodedModexp(std.testing.allocator, &.{3}, &exponent, &modulus);
    defer std.testing.allocator.free(input);
    var gas: u64 = 1360;
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(std.testing.allocator);
    try native.execute(std.testing.allocator, 5, input, &gas, &output);
    try std.testing.expectEqual(@as(u64, 0), gas);
    try std.testing.expectEqual(@as(usize, 32), output.items.len);
    try std.testing.expectEqual(@as(u256, 1), std.mem.readInt(u256, output.items[0..32], .big));
}

test "MODEXP arbitrary even modulus and missing modulus bytes" {
    var modulus: [66]u8 = @splat(0);
    modulus[0] = 1;
    modulus[65] = 2;
    var expected: [66]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, "0005caa750eed2c2db3da2223988ba935636b65195ead132e821e51da28614981a900ad40481795f860fd5aa2e909d49512e0f9fd4959e5993451136c1ecb1f67d55");
    const input = try encodedModexp(std.testing.allocator, &.{3}, &.{ 1, 0, 1 }, &modulus);
    defer std.testing.allocator.free(input);
    var gas: u64 = 432;
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(std.testing.allocator);
    try native.execute(std.testing.allocator, 5, input, &gas, &output);
    try std.testing.expectEqualSlices(u8, &expected, output.items);
    output.clearRetainingCapacity();
    gas = 432;
    // The last declared modulus byte is now a right-padded zero.
    try native.execute(std.testing.allocator, 5, input[0 .. input.len - 1], &gas, &output);
    // The modulus is 2^520: the result is the low 520 bits of 3^65537.
    _ = try std.fmt.hexToBytes(&expected, "00e3be452de56d6e26b32e6e5e212c00ad3f7a562d3090ce7da68e41ccdf31ca8e53130f30f0e51898e31d5fd8bb3304242f8147b115da7072140cba2490badc0003");
    try std.testing.expectEqualSlices(u8, &expected, output.items);
}

fn modexpAllocationScenario(allocator: std.mem.Allocator) !void {
    for ([_]u8{ 2, 3 }) |last_byte| {
        var modulus: [66]u8 = @splat(0);
        modulus[0] = 1;
        modulus[65] = last_byte;
        const dense: [32]u8 = @splat(0xff);
        const input = try encodedModexp(allocator, &.{3}, if (last_byte == 3) &dense else &.{ 1, 0, 1 }, &modulus);
        defer allocator.free(input);
        var world = state.World.init(allocator);
        defer world.deinit();
        try world.setBalance(0x100, 10);
        var tx = try Transaction.init(&world, .{ .sender = 0x100, .recipient = 5 });
        defer tx.deinit();
        var executor = Executor.init(allocator, .{});
        defer executor.deinit();
        const result = executor.run(&tx, .{ .caller = 0x100, .to = 5, .value = 1, .data = input }) catch |err| {
            try std.testing.expectEqual(@as(u256, 10), world.getBalance(0x100));
            try std.testing.expect(!world.exists(5));
            try std.testing.expectEqual(@as(usize, 0), tx.checkpoints.items.len);
            try std.testing.expectEqual(@as(usize, 0), executor.depth);
            return err;
        };
        try std.testing.expectEqual(engine.Status.success, result.status);
        tx.abort();
        try std.testing.expectEqual(@as(u256, 10), world.getBalance(0x100));
    }
}

test "MODEXP big-integer allocation failures restore root value and ownership" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, modexpAllocationScenario, .{});
}

test "Montgomery carry and reduction boundaries agree with word arithmetic at every limb width" {
    const arithmetic = @import("word.zig");
    var random: u256 = 0x4d6f6e74676f6d657279;
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(std.testing.allocator);
    for (1..5) |width| {
        const mask: u256 = if (width == 4) std.math.maxInt(u256) else (@as(u256, 1) << @as(u8, @intCast(64 * width))) - 1;
        for (0..40) |i| {
            random = random *% 0x5851f42d4c957f2d +% 0x14057b7ef767814f;
            const modulus = if (i < 8) mask - 2 * i else (random & mask) | (@as(u256, 1) << @as(u8, @intCast(64 * width - 1))) | 1;
            random = random *% 0x5851f42d4c957f2d +% 0x14057b7ef767814f;
            const base = switch (i) {
                0 => modulus - 1,
                1 => modulus,
                2 => modulus +% 1,
                3 => std.math.maxInt(u256),
                else => random,
            };
            var b: [32]u8 = undefined;
            var m: [32]u8 = undefined;
            std.mem.writeInt(u256, &b, base, .big);
            std.mem.writeInt(u256, &m, modulus, .big);
            const input = try encodedModexp(std.testing.allocator, &b, &.{2}, &m);
            defer std.testing.allocator.free(input);
            var gas: u64 = 200;
            output.clearRetainingCapacity();
            try native.execute(std.testing.allocator, 5, input, &gas, &output);
            try std.testing.expectEqual(arithmetic.mulmod(base, base, modulus), std.mem.readInt(u256, output.items[0..32], .big));
            try std.testing.expectEqual(@as(u64, 0), gas);
        }
    }
}

test "empty base and zero exponent return one modulo a nontrivial modulus" {
    const input = try encodedModexp(std.testing.allocator, &.{}, &.{}, &.{7});
    defer std.testing.allocator.free(input);
    var output: std.ArrayList(u8) = .empty;
    defer output.deinit(std.testing.allocator);
    var gas: u64 = 200;
    try native.execute(std.testing.allocator, 5, input, &gas, &output);
    try std.testing.expectEqualSlices(u8, &.{1}, output.items);
}

fn recoverStandard(hash: [32]u8, parity: u1, r: u256, s: u256) ?u160 {
    const Curve = std.crypto.ecc.Secp256k1;
    const Scalar = Curve.scalar.Scalar;
    const order = recovery.order;
    if (r == 0 or r >= order or s == 0 or s >= order) return null;
    var compressed: [33]u8 = undefined;
    compressed[0] = 2 + @as(u8, parity);
    std.mem.writeInt(u256, compressed[1..33], r, .big);
    const point = Curve.fromSec1(&compressed) catch return null;
    var r_bytes: [32]u8 = undefined;
    var s_bytes: [32]u8 = undefined;
    std.mem.writeInt(u256, &r_bytes, r, .big);
    std.mem.writeInt(u256, &s_bytes, s, .big);
    const inverse = (Scalar.fromBytes(r_bytes, .big) catch unreachable).invert();
    const s_scalar = Scalar.fromBytes(s_bytes, .big) catch unreachable;
    // A 256-bit hash needs at most one reduction modulo the curve order.
    const hash_word = std.mem.readInt(u256, &hash, .big);
    var reduced: [32]u8 = undefined;
    std.mem.writeInt(u256, &reduced, if (hash_word >= order) hash_word - order else hash_word, .big);
    const z = Scalar.fromBytes(reduced, .big) catch unreachable;
    const public_key = Curve.mulDoubleBasePublic(Curve.basePoint, z.neg().mul(inverse).toBytes(.big), point, s_scalar.mul(inverse).toBytes(.big), .big) catch return null;
    public_key.rejectIdentity() catch return null;
    const encoded = public_key.toUncompressedSec1();
    var digest: [32]u8 = undefined;
    @import("keccak.zig").hash(encoded[1..], &digest);
    return std.mem.readInt(u160, digest[12..32], .big);
}
