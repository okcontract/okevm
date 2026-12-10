// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const rlp = @import("rlp.zig");
const keccak = @import("keccak.zig");
const Spec = @import("fork.zig").Spec;

pub const Hash = [32]u8;
pub const empty_ommers: Hash = hash: {
    var bytes: Hash = undefined;
    _ = std.fmt.hexToBytes(&bytes, "1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347") catch unreachable;
    break :hash bytes;
};
pub const Cancun = struct { blob_gas_used: u64, excess_blob_gas: u64, parent_beacon_block_root: Hash };

pub const Header = struct {
    parent_hash: Hash,
    ommers_hash: Hash = empty_ommers,
    coinbase: u160 = 0,
    state_root: Hash,
    transactions_root: Hash,
    receipts_root: Hash,
    bloom: [256]u8 = @splat(0),
    difficulty: u256 = 0,
    number: u64,
    gas_limit: u64,
    gas_used: u64,
    timestamp: u64,
    /// Borrowed from the caller or the canonical wire input.
    extra_data: []const u8 = &.{},
    prev_randao: u256 = 0,
    nonce: [8]u8 = @splat(0),
    base_fee: u256,
    withdrawals_root: Hash,
    cancun: ?Cancun = null,
    requests_hash: ?Hash = null,

    pub fn hash(self: Header) EncodeError!Hash {
        const encoded = try encode(self);
        var result: Hash = undefined;
        keccak.hash(encoded.bytes[0..encoded.len], &result);
        return result;
    }
};

pub fn blobBaseFeeAt(excess: u64, fork: Spec) error{BlobPriceOverflow}!u256 {
    const denominator: u512 = fork.blobUpdateFraction();
    const overflow_at = (@as(u512, std.math.maxInt(u256)) + 1) * denominator;
    var output: u512 = 0;
    var accum: u512 = denominator;
    var i: u64 = 1;
    while (accum != 0) : (i += 1) {
        output += accum;
        if (output >= overflow_at) return error.BlobPriceOverflow;
        // After the guard accum <= output < 2^280. Multiplication by a
        // u64 numerator and addition of the next term fit comfortably in u512.
        accum = accum * excess / (denominator * i);
    }
    return @intCast(output / denominator);
}

pub const Encoded = struct { bytes: [1024]u8, len: usize };
pub const EncodeError = error{ ExtraDataTooLong, MissingBlobFields };

fn integer(writer: *std.Io.Writer, value: u256) void {
    var bytes: [33]u8 = undefined;
    writer.writeAll(rlp.encodeInteger(value, &bytes)) catch unreachable;
}

/// Bounded stack serialization. The maximum 21-field encoding with 32 extra
/// bytes, u256 fee/difficulty and u64 integer fields is smaller than 1024 bytes.
pub fn encode(header: Header) EncodeError!Encoded {
    if (header.extra_data.len > 32) return error.ExtraDataTooLong;
    if (header.requests_hash != null and header.cancun == null) return error.MissingBlobFields;
    var payload: [1024]u8 = undefined;
    var writer: std.Io.Writer = .fixed(&payload);
    for ([_]Hash{ header.parent_hash, header.ommers_hash }) |value| rlp.writeBytes(&writer, &value) catch unreachable;
    var address: [20]u8 = undefined;
    std.mem.writeInt(u160, &address, header.coinbase, .big);
    rlp.writeBytes(&writer, &address) catch unreachable;
    for ([_]Hash{ header.state_root, header.transactions_root, header.receipts_root }) |value| rlp.writeBytes(&writer, &value) catch unreachable;
    rlp.writeBytes(&writer, &header.bloom) catch unreachable;
    integer(&writer, header.difficulty);
    for ([_]u64{ header.number, header.gas_limit, header.gas_used, header.timestamp }) |value| integer(&writer, value);
    rlp.writeBytes(&writer, header.extra_data) catch unreachable;
    var randao: [32]u8 = undefined;
    std.mem.writeInt(u256, &randao, header.prev_randao, .big);
    rlp.writeBytes(&writer, &randao) catch unreachable;
    rlp.writeBytes(&writer, &header.nonce) catch unreachable;
    integer(&writer, header.base_fee);
    rlp.writeBytes(&writer, &header.withdrawals_root) catch unreachable;
    if (header.cancun) |extension| {
        integer(&writer, extension.blob_gas_used);
        integer(&writer, extension.excess_blob_gas);
        rlp.writeBytes(&writer, &extension.parent_beacon_block_root) catch unreachable;
    }
    if (header.requests_hash) |value| rlp.writeBytes(&writer, &value) catch unreachable;
    var encoded: Encoded = undefined;
    var result: std.Io.Writer = .fixed(&encoded.bytes);
    rlp.writeList(&result, writer.buffered()) catch unreachable;
    encoded.len = result.buffered().len;
    return encoded;
}
