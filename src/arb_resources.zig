// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! ArbOS 61 resource attribution. Reads borrow the pre-instruction state; the
//! ordinary interpreter remains responsible for gas, execution and mutation.
const std = @import("std");
const native = @import("arb_native.zig");
const opcodes = @import("opcodes.zig");
pub const Resources = native.Resources;

pub fn add(target: *Resources, source: Resources) void {
    for (target, source) |*a, b| a.* +|= b;
}

pub fn computation(target: *Resources, amount: u64) void {
    target[1] +|= amount;
}

pub const Quote = struct {
    other: Resources = @splat(0),

    pub fn record(self: Quote, target: *Resources, total: u64) void {
        var non_computation: u64 = 0;
        for (self.other) |amount| non_computation += amount;
        std.debug.assert(non_computation <= total);
        add(target, self.other);
        computation(target, total - non_computation);
    }
};

fn back(vm: anytype, index: usize) u256 {
    return vm.stack_buf[vm.stack_len - index - 1];
}

fn end(offset: u256, length: u256) ?u64 {
    if (length == 0) return 0;
    const sum = std.math.add(u256, offset, length) catch return null;
    if (sum > std.math.maxInt(u64) - 31) return null;
    return @intCast(sum);
}

fn memoryCost(previous_bytes: usize, size: u64) ?u64 {
    if (size == 0 or size <= previous_bytes) return 0;
    // The reference's checked memory-gas domain precedes host memory limits.
    if (size > 0x1fffffffe0) return null;
    const words = (size + 31) / 32;
    const previous = previous_bytes / 32;
    return words * 3 + words * words / 512 - (previous * 3 + previous * previous / 512);
}

fn empty(tx: anytype, address: u160) bool {
    return if (tx.world.findAccount(address)) |account| account.isEmpty() else true;
}

pub const StorageSnapshot = struct { gas: u64, original: u256, current: u256, value: u256, warm: bool };

/// Value-only SSTORE classification, independent of the journal/map reader.
pub fn storage(snapshot: StorageSnapshot) Quote {
    var q: Quote = .{};
    if (snapshot.gas <= 2300) return q;
    const cold: u64 = if (snapshot.warm) 0 else 2100;
    const write: u64 = if (snapshot.current != snapshot.value and snapshot.current == snapshot.original) (if (snapshot.original == 0) 20000 else 2900) else 100;
    if (cold + write <= snapshot.gas) {
        q.other[3] = cold;
        if (write != 100) q.other[if (snapshot.original == 0) @as(usize, 5) else 4] = write;
    }
    return q;
}

/// Quotes only non-computation gas, including charges that survive an opcode
/// fault. Arithmetic and ordinary stack/memory execution are not duplicated.
pub fn instruction(vm: anytype, comptime opcode: u8, comptime with_transaction: bool) Quote {
    var q: Quote = .{};
    const info = opcodes.table[opcode];
    if (!vm.config.fork.enablesOpcode(opcode) or vm.stack_len < info.inputs or vm.stack_len - info.inputs + info.outputs > 1024) return q;
    if (comptime info.kind == .invalid) return q;
    const gas = vm.gas;
    switch (opcode) {
        0x31, 0x3b, 0x3f => if (with_transaction) {
            if (!vm.transaction.?.isWarmAccount(@truncate(back(vm, 0))) and gas >= 2600) q.other[3] = 2500;
        },
        0x3c => if (with_transaction) {
            const size = end(back(vm, 1), back(vm, 3)) orelse return q;
            const memory = memoryCost(vm.memory.items.len, size) orelse return q;
            const words = (back(vm, 3) + 31) / 32;
            const cold: u64 = if (vm.transaction.?.isWarmAccount(@truncate(back(vm, 0)))) 0 else 2500;
            const read = words * 3 + cold;
            if (read + memory + 100 <= gas) q.other[3] = @intCast(read);
        },
        0x54 => {
            const key = back(vm, 0);
            const warm = if (with_transaction) vm.transaction.?.isWarmStorage(@truncate(vm.config.address), key) else vm.warm.contains(key);
            if (!warm and gas >= 2100) q.other[3] = 2000;
        },
        0x55 => {
            if (gas <= 2300) return q;
            const key = back(vm, 0);
            const value = back(vm, 1);
            const address: u160 = @truncate(vm.config.address);
            const tx = if (with_transaction) vm.transaction.? else null;
            const current = if (with_transaction) tx.world.getStorage(address, key) else vm.storage.get(key) orelse 0;
            const original = if (with_transaction) tx.knownOriginalStorage(.{ .address = address, .slot = key }) orelse current else vm.original_storage.get(key) orelse current;
            const warm = if (with_transaction) tx.isWarmStorage(address, key) else vm.warm.contains(key);
            return storage(.{ .gas = gas, .original = original, .current = current, .value = value, .warm = warm });
        },
        0xa0...0xa4 => {
            const size = end(back(vm, 0), back(vm, 1)) orelse return q;
            const memory = memoryCost(vm.memory.items.len, size) orelse return q;
            const data = std.math.mul(u256, back(vm, 1), 8) catch return q;
            const topics = opcode - 0xa0;
            if (data + memory + 375 + 375 * @as(u256, topics) <= gas) q.other[2] = @intCast(data + 256 * @as(u256, topics));
        },
        0xf1, 0xf2, 0xf4, 0xfa => if (with_transaction) {
            if (gas < 100) return q;
            const tx = vm.transaction.?;
            const value = if (opcode == 0xf1 or opcode == 0xf2) back(vm, 2) else 0;
            const args: usize = if (opcode == 0xf1 or opcode == 0xf2) 3 else 2;
            const input = end(back(vm, args), back(vm, args + 1)) orelse return q;
            const output = end(back(vm, args + 2), back(vm, args + 3)) orelse return q;
            const address: u160 = @truncate(back(vm, 1));
            const cold: u64 = if (tx.isWarmAccount(address)) 0 else 2500;
            if (gas - 100 < cold) return q;
            q.other[3] = cold;
            const memory = memoryCost(vm.memory.items.len, @max(input, output)) orelse return q;
            var delegation: u64 = 0;
            if (@import("authorization.zig").target(tx.world.getCode(address))) |target| {
                delegation = if (target == address or tx.isWarmAccount(target)) 100 else 2600;
                if (gas - 100 - cold < delegation) return q;
                q.other[3] += delegation;
            }
            const growth: u64 = if (opcode == 0xf1 and value != 0 and empty(tx, address)) 25000 else 0;
            if (@as(u128, 100) + cold + delegation + memory + growth + @as(u128, if (value != 0) @as(u64, 9000) else 0) <= gas) {
                q.other[5] = growth;
            } else {
                // The pre-Amsterdam calculator restores the early charges
                // before returning its combined cost. If that cost cannot be
                // paid, retained gas cancels the earlier read attribution.
                q.other[3] = 0;
            }
        },
        0xff => if (with_transaction) {
            if (gas < 5000) return q;
            q.other[4] = 4900;
            const tx = vm.transaction.?;
            const address: u160 = @truncate(back(vm, 0));
            const cold: u64 = if (tx.isWarmAccount(address)) 0 else 2600;
            const growth: u64 = if (empty(tx, address) and tx.world.getBalance(@truncate(vm.config.address)) != 0) 25000 else 0;
            if (5000 + cold + growth <= gas) {
                q.other[3] = cold;
                q.other[5] = growth;
            }
        },
        else => {},
    }
    return q;
}
