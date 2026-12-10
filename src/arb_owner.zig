// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Arbitrum One owner administration, with the production access wrapper.
const std = @import("std");
const abi = @import("arb_abi.zig");
const native = @import("arb_native.zig");
const sets = @import("arb_address_set.zig");
const gas = @import("arb_gas_info.zig");
const Transaction = @import("transaction.zig").Transaction;
pub const address: u160 = 0x70;
const programs = native.root.child(&.{8});
const cache_managers = programs.child(&.{4});
pub const Method = enum(u32) {
    add_chain_owner = 0x481f8dbf,
    add_native_token_owner = 0xaeb3a464,
    add_transaction_filterer = 0x59c87acc,
    add_wasm_cache_manager = 0xffdca515,
    get_all_chain_owners = 0x516b4e0f,
    get_all_native_token_owners = 0x3f8601e4,
    get_all_transaction_filterers = 0x595fbb5a,
    get_filtered_funds_recipient = 0x3caa5f12,
    get_infra_fee_account = 0xee95a824,
    get_network_fee_account = 0x2d9125e9,
    is_chain_owner = 0x26ef7f68,
    is_native_token_owner = 0xc686f4db,
    is_transaction_filterer = 0xb32352c3,
    release_l1_pricer_surplus_funds = 0x314bcf05,
    remove_chain_owner = 0x8792701a,
    remove_native_token_owner = 0x96a3751d,
    remove_transaction_filterer = 0x67ada089,
    remove_wasm_cache_manager = 0xbf197322,
    schedule_arbos_upgrade = 0xe388b381,
    set_amortized_cost_cap_bips = 0x56191cc3,
    set_brotli_compression_level = 0x5399126f,
    set_calldata_price_increase = 0x8eb911d9,
    set_chain_config = 0xeda73212,
    set_collect_tips = 0xa858dbe2,
    set_filtered_funds_recipient = 0xb79da0e9,
    set_gas_backlog = 0x68fc808a,
    set_gas_pricing_constraints = 0xcc0d556a,
    set_infra_fee_account = 0x57f585db,
    set_ink_price = 0x8c1d4fda,
    set_l1_base_fee_estimate_inertia = 0x718f7805,
    set_l1_price_per_unit = 0x2b352fae,
    set_l1_pricing_equilibration_units = 0x152db696,
    set_l1_pricing_inertia = 0x775a82e9,
    set_l1_pricing_reward_rate = 0xf6739500,
    set_l1_pricing_reward_recipient = 0x934be07d,
    set_l2_base_fee = 0xd99bc80e,
    set_l2_gas_backlog_tolerance = 0x198e7157,
    set_l2_gas_pricing_inertia = 0x3fd62a29,
    set_max_block_gas_limit = 0xae105c80,
    set_max_stylus_contract_fragments = 0xf1fe1a70,
    set_max_tx_gas_limit = 0x39673611,
    set_minimum_l2_base_fee = 0xa0188cdb,
    set_multi_gas_pricing_constraints = 0x2b05bb39,
    set_native_token_management_from = 0xbdb8f707,
    set_network_fee_account = 0xfcdde2b4,
    set_parent_gas_floor_per_token = 0x3a930b0b,
    set_per_batch_gas_charge = 0xfad7f20b,
    set_speed_limit = 0x4d7a060d,
    set_transaction_filtering_from = 0x46066e45,
    set_wasm_activation_gas = 0xa0a32497,
    set_wasm_block_cache_size = 0x380f1457,
    set_wasm_expiry_days = 0xaac68018,
    set_wasm_free_pages = 0x3f37a846,
    set_wasm_init_cost_scalar = 0x67e0718f,
    set_wasm_keepalive_days = 0x2a9cbe3e,
    set_wasm_max_size = 0x455ec2eb,
    set_wasm_max_stack_depth = 0x4567cc8e,
    set_wasm_min_init_gas = 0x8293405e,
    set_wasm_page_gas = 0xaaa619e0,
    set_wasm_page_limit = 0x6595381a,
};

pub fn writes(method: Method) bool {
    return switch (method) {
        .get_all_chain_owners, .get_all_native_token_owners, .get_all_transaction_filterers, .get_filtered_funds_recipient, .get_infra_fee_account, .get_network_fee_account, .is_chain_owner, .is_native_token_owner, .is_transaction_filterer => false,
        else => true,
    };
}

fn event(host: *native.Host, signature: []const u8, account: u160) !void {
    try host.meter.charge(.history_growth, 1125);
    try host.tx.appendLog(address, &.{ native.hash(signature), account }, &.{});
}

fn featureTime(host: *native.Host, field: u64, now: u64, timestamp: u64) !void {
    if (timestamp != 0) {
        const stored = try host.get64(native.root, field);
        const threshold = now +% 604800;
        if ((stored == 0 or stored > threshold) and timestamp < threshold) return error.ArbitrumNativeRevert;
        if (stored > now and stored <= threshold and timestamp < stored) return error.ArbitrumNativeRevert;
    }
    try host.put(native.root, field, timestamp);
}

fn setBytes(host: *native.Host, value: []const u8) !void {
    const space = native.root.child(&.{7});
    const old: u64 = @truncate(try host.get(space, 0));
    const chunks = (@as(u128, old) + 31) / 32;
    var index: u64 = 0;
    while (index < chunks) : (index += 1) try host.put(space, index + 1, 0);
    try host.put(space, 0, 0);
    try host.put(space, 0, value.len);
    var offset: usize = 0;
    while (value.len - offset >= 32) : (offset += 32) try host.put(space, 1 + offset / 32, std.mem.readInt(u256, value[offset..][0..32], .big));
    var last: [32]u8 = @splat(0);
    @memcpy(last[32 - (value.len - offset) ..], value[offset..]);
    // Storage.SetBytes always writes its final, left-padded partial word,
    // including a zero word when the length is a multiple of 32.
    try host.put(space, 1 + offset / 32, std.mem.readInt(u256, &last, .big));
}

fn programField(host: *native.Host, offset: u8, width: u8, value: u256) !void {
    try host.meter.charge(.computation, 100);
    const space = programs.child(&.{0});
    const old = host.tx.world.getStorage(native.state_address, space.slot(0));
    const shift: u8 = @intCast(256 - (@as(u16, offset) + width) * 8);
    const bits: u9 = @as(u9, width) * 8;
    const mask = ((@as(u256, 1) << @as(u8, @intCast(bits))) - 1) << shift;
    const updated = ((old & ~mask) | (value << shift)) & ~@as(u256, 65535);
    try host.put(space, 0, updated);
}

fn rounded(value: u64, unit: u64) u256 {
    return @min((@as(u128, value) + unit - 1) / unit, 255);
}

pub fn apply(host: *native.Host, method: Method, call: abi.Call, environment: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !void {
    switch (method) {
        .get_all_chain_owners, .get_all_native_token_owners, .get_all_transaction_filterers, .get_filtered_funds_recipient, .get_infra_fee_account, .get_network_fee_account, .is_chain_owner, .is_native_token_owner, .is_transaction_filterer => {
            const public = @import("arb_owner_public.zig");
            return public.apply(host, std.enums.fromInt(public.Method, @backingInt(method)).?, call, environment, data, allocator, output);
        },
        .add_chain_owner, .add_native_token_owner, .add_transaction_filterer, .remove_chain_owner, .remove_native_token_owner, .remove_transaction_filterer, .add_wasm_cache_manager, .remove_wasm_cache_manager => {
            const account: u160 = @truncate(try abi.argument(data, 0));
            const space = switch (method) {
                .add_chain_owner, .remove_chain_owner => sets.owners,
                .add_native_token_owner, .remove_native_token_owner => sets.native_owners,
                .add_transaction_filterer, .remove_transaction_filterer => sets.filterers,
                else => cache_managers,
            };
            const adding = method == .add_chain_owner or method == .add_native_token_owner or method == .add_transaction_filterer or method == .add_wasm_cache_manager;
            if (adding) {
                if (method == .add_native_token_owner or method == .add_transaction_filterer) {
                    const enabled = try host.get64(native.root, if (method == .add_native_token_owner) @as(u64, 8) else 9);
                    if (enabled == 0 or enabled > environment.timestamp) return error.ArbitrumNativeRevert;
                }
                try sets.add(host, space, account);
            } else {
                if (!try sets.contains(host, space, account)) return error.ArbitrumNativeRevert;
                try sets.remove(host, space, account);
            }
            const signature: ?[]const u8 = switch (method) {
                .add_chain_owner => "ChainOwnerAdded(address)",
                .remove_chain_owner => "ChainOwnerRemoved(address)",
                .add_native_token_owner => "NativeTokenOwnerAdded(address)",
                .remove_native_token_owner => "NativeTokenOwnerRemoved(address)",
                .add_transaction_filterer => "TransactionFiltererAdded(address)",
                .remove_transaction_filterer => "TransactionFiltererRemoved(address)",
                else => null,
            };
            if (signature) |name| try event(host, name, account);
        },
        .set_native_token_management_from, .set_transaction_filtering_from => try featureTime(host, if (method == .set_native_token_management_from) @as(u64, 8) else 9, environment.timestamp, try abi.integer(u64, data, 0)),
        .set_filtered_funds_recipient => {
            const account: u160 = @truncate(try abi.argument(data, 0));
            try host.put(native.root, 10, account);
            try event(host, "FilteredFundsRecipientSet(address)", account);
        },
        .set_network_fee_account, .set_infra_fee_account => try host.put(native.root, if (method == .set_network_fee_account) @as(u64, 3) else 6, @as(u160, @truncate(try abi.argument(data, 0)))),
        .set_l1_base_fee_estimate_inertia, .set_l1_pricing_inertia => try host.put(gas.l1, 2, try abi.integer(u64, data, 0)),
        .set_l1_price_per_unit => try host.put(gas.l1, 7, try abi.argument(data, 0)),
        .set_l1_pricing_equilibration_units => try host.put(gas.l1, 1, try abi.argument(data, 0)),
        .set_l1_pricing_reward_rate => try host.put(gas.l1, 3, try abi.integer(u64, data, 0)),
        .set_l1_pricing_reward_recipient => try host.put(gas.l1, 0, @as(u160, @truncate(try abi.argument(data, 0)))),
        .set_parent_gas_floor_per_token => try host.put(gas.l1, 12, try abi.integer(u64, data, 0)),
        .set_per_batch_gas_charge => try host.put(gas.l1, 9, @as(u64, @bitCast(try abi.integer(i64, data, 0)))),
        .set_amortized_cost_cap_bips => try host.put(gas.l1, 10, try abi.integer(u64, data, 0)),
        .set_l2_base_fee => try host.put(gas.l2, 2, try abi.argument(data, 0)),
        .set_minimum_l2_base_fee => try host.put(gas.l2, 3, try abi.argument(data, 0)),
        .set_gas_backlog => try host.put(gas.l2, 4, try abi.integer(u64, data, 0)),
        .set_l2_gas_backlog_tolerance => try host.put(gas.l2, 6, try abi.integer(u64, data, 0)),
        .set_speed_limit, .set_l2_gas_pricing_inertia => {
            const value = try abi.integer(u64, data, 0);
            if (value == 0) return error.ArbitrumNativeRevert;
            try host.put(gas.l2, if (method == .set_speed_limit) @as(u64, 0) else 5, value);
        },
        .set_max_tx_gas_limit, .set_max_block_gas_limit => try host.put(gas.l2, if (method == .set_max_tx_gas_limit) @as(u64, 7) else 1, try abi.integer(u64, data, 0)),
        .set_brotli_compression_level => {
            const value = try abi.integer(u64, data, 0);
            if (value > 11) return error.ArbitrumNativeRevert;
            try host.put(native.root, 7, value);
        },
        .schedule_arbos_upgrade => {
            const version = try abi.integer(u64, data, 0);
            const timestamp = try abi.integer(u64, data, 1);
            try host.put(native.root, 1, version);
            try host.put(native.root, 2, timestamp);
        },
        .set_calldata_price_increase => {
            const enabled = try abi.integer(u1, data, 0);
            const features = native.root.child(&.{9});
            const value = try host.get(features, 0);
            try host.put(features, 0, (value & ~@as(u256, 1)) | enabled);
        },
        .set_collect_tips => try host.put(native.root, 11, try abi.integer(u1, data, 0)),
        .set_chain_config => try setBytes(host, try abi.dynamic(data, 0)),
        .release_l1_pricer_surplus_funds => {
            const limit = try abi.argument(data, 0);
            const balance = host.tx.world.getBalance(0xa4b00000000000000000000000000000000000f6);
            const recognized = try host.get(gas.l1, 11);
            if (balance < recognized) return abi.word(allocator, output, 0);
            const released = @min(balance - recognized, limit);
            const old = try host.get(gas.l1, 11);
            try host.put(gas.l1, 11, old + released);
            try abi.word(allocator, output, released);
        },
        .set_ink_price => {
            const value = try abi.integer(u32, data, 0);
            if (value == 0 or value > std.math.maxInt(u24)) {
                try host.meter.charge(.computation, 100);
                return error.ArbitrumNativeRevert;
            }
            try programField(host, 2, 3, value);
        },
        .set_wasm_max_stack_depth => try programField(host, 5, 4, try abi.integer(u32, data, 0)),
        .set_wasm_free_pages => try programField(host, 9, 2, try abi.integer(u16, data, 0)),
        .set_wasm_page_gas => try programField(host, 11, 2, try abi.integer(u16, data, 0)),
        .set_wasm_page_limit => try programField(host, 13, 2, try abi.integer(u16, data, 0)),
        .set_wasm_min_init_gas => {
            const ordinary = try abi.integer(u8, data, 0);
            const cached = try abi.integer(u16, data, 1);
            // Both packed fields are saved in one word and charged once.
            try host.meter.charge(.computation, 100);
            const space = programs.child(&.{0});
            const old = host.tx.world.getStorage(native.state_address, space.slot(0));
            const mask = (@as(u256, 65535) << 120) | @as(u256, 65535);
            try host.put(space, 0, (old & ~mask) | (rounded(ordinary, 128) << 128) | (rounded(cached, 32) << 120));
        },
        .set_wasm_init_cost_scalar => try programField(host, 17, 1, rounded(try abi.integer(u64, data, 0), 2)),
        .set_wasm_expiry_days => try programField(host, 19, 2, try abi.integer(u16, data, 0)),
        .set_wasm_keepalive_days => try programField(host, 21, 2, try abi.integer(u16, data, 0)),
        .set_wasm_block_cache_size => try programField(host, 23, 2, try abi.integer(u16, data, 0)),
        .set_wasm_max_size => try programField(host, 25, 4, try abi.integer(u32, data, 0)),
        .set_max_stylus_contract_fragments => try programField(host, 29, 1, try abi.integer(u8, data, 0)),
        .set_wasm_activation_gas => try host.put(programs.child(&.{5}), 0, try abi.integer(u64, data, 0)),
        .set_gas_pricing_constraints => try @import("arb_pricing_config.zig").single(host, data),
        .set_multi_gas_pricing_constraints => try @import("arb_pricing_config.zig").multi(host, data),
    }
}

pub fn run(tx: *Transaction, call: abi.Call, environment: abi.Environment, data: []const u8, allocator: std.mem.Allocator, output: *std.ArrayList(u8)) !abi.Result {
    return @import("arb_access.zig").run(@This(), .owner, tx, call, environment, data, allocator, output);
}
