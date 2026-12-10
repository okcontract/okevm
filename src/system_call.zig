// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const engine = @import("vm.zig");
const rules = @import("tx_rules.zig");

pub const sender: u160 = 0xfffffffffffffffffffffffffffffffffffffffe;
pub const gas_limit: u64 = 30_000_000;
pub const history_address: u160 = 0x0000f90827f1c53a10cb7a02335b175320002935;

pub fn config(block: rules.Block, host: engine.Config) engine.Config {
    var result = host;
    result.fork = block.fork;
    result.chain_id = block.chain_id;
    result.block_number = block.number;
    result.timestamp = block.timestamp;
    result.coinbase = block.coinbase;
    result.block_gas_limit = block.gas_limit;
    result.base_fee = block.base_fee;
    result.blob_base_fee = block.blob_base_fee;
    result.prev_randao = block.prev_randao;
    result.block_hashes = block.block_hashes;
    result.blob_hashes = &.{};
    result.gas_price = 0;
    return result;
}
