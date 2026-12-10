// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const json = @import("rpc_json.zig");
const rpc = @import("rpc_client.zig");
const rlp = @import("rlp.zig");
const keccak = @import("keccak.zig");
const trie = @import("trie.zig");
const state = @import("state.zig");
const header = @import("header.zig");
const A = std.mem.Allocator;
const Hash = [32]u8;

fn digest(bytes: []const u8) Hash {
    var h: Hash = undefined;
    keccak.hash(bytes, &h);
    return h;
}
fn same(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}
fn hashBytes(bytes: []const u8) !Hash {
    if (bytes.len != 32) return error.InvalidProof;
    return bytes[0..32].*;
}

fn headerBytes(comptime size: usize, a: A, value: json.Value) ![size]u8 {
    const bytes = try json.bytes(a, value);
    if (bytes.len != size) return error.InvalidHeader;
    return bytes[0..size].*;
}

const HeaderView = struct {
    parent_hash: Hash,
    state_root: Hash,
    coinbase: u160,
    number: u64,
    timestamp: u64,
    gas_limit: u64,
    gas_used: u64,
    blob_gas_used: u64,
    excess_blob_gas: u64,
    base_fee: u256,
    prev_randao: u256,
};
const VerifiedHeader = struct { value: HeaderView, hash: Hash };

fn optionalField(value: json.Value, name: []const u8) ?json.Value {
    const found = value.object.get(name) orelse return null;
    return if (found == .null) null else found;
}

/// Reconstruct the canonical wire header before trusting its claimed hash.
/// The anchor remains supplied by the configured RPC, while every ancestor is
/// cryptographically linked to that anchor through parentHash.
fn verifiedHeader(a: A, value: json.Value) !VerifiedHeader {
    return verifyHeader(a, value, null);
}

fn verifyHeader(a: A, value: json.Value, wire: ?*[]const u8) !VerifiedHeader {
    if (value != .object) return error.InvalidHeader;
    const base_fee = optionalField(value, "baseFeePerGas");
    const withdrawals_root = optionalField(value, "withdrawalsRoot");
    const blob_gas = optionalField(value, "blobGasUsed");
    const excess_blob_gas = optionalField(value, "excessBlobGas");
    const parent_beacon_root = optionalField(value, "parentBeaconBlockRoot");
    if ((blob_gas != null) != (excess_blob_gas != null) or (blob_gas != null) != (parent_beacon_root != null))
        return error.InvalidHeader;
    const requests = optionalField(value, "requestsHash");
    const block_access_list = optionalField(value, "blockAccessListHash");
    const slot = optionalField(value, "slotNumber");
    if ((withdrawals_root != null and base_fee == null) or (blob_gas != null and withdrawals_root == null) or
        (requests != null and blob_gas == null) or
        ((block_access_list != null or slot != null) and requests == null)) return error.InvalidHeader;

    const parsed: HeaderView = .{
        .parent_hash = try headerBytes(32, a, try json.field(value, "parentHash")),
        .state_root = try headerBytes(32, a, try json.field(value, "stateRoot")),
        .coinbase = try json.fixed(u160, try json.field(value, "miner")),
        .number = try json.number(u64, try json.field(value, "number")),
        .timestamp = try json.number(u64, try json.field(value, "timestamp")),
        .gas_limit = try json.number(u64, try json.field(value, "gasLimit")),
        .gas_used = try json.number(u64, try json.field(value, "gasUsed")),
        .blob_gas_used = if (blob_gas) |field| try json.number(u64, field) else 0,
        .excess_blob_gas = if (excess_blob_gas) |field| try json.number(u64, field) else 0,
        .base_fee = if (base_fee) |field| try json.number(u256, field) else 0,
        .prev_randao = try json.fixed(u256, try json.field(value, "mixHash")),
    };
    const ommers_hash = try headerBytes(32, a, try json.field(value, "sha3Uncles"));
    const transactions_root = try headerBytes(32, a, try json.field(value, "transactionsRoot"));
    const receipts_root = try headerBytes(32, a, try json.field(value, "receiptsRoot"));
    const bloom = try headerBytes(256, a, try json.field(value, "logsBloom"));
    const extra_data = try json.bytes(a, try json.field(value, "extraData"));
    if (extra_data.len > 32) return error.InvalidHeader;
    var randao: [32]u8 = undefined;
    std.mem.writeInt(u256, &randao, parsed.prev_randao, .big);
    const nonce = try headerBytes(8, a, try json.field(value, "nonce"));
    var payload = rlp.Buffer.init(a);
    defer payload.deinit();
    inline for (.{ &parsed.parent_hash, &ommers_hash }) |field| try payload.bytes(field);
    const miner = try headerBytes(20, a, try json.field(value, "miner"));
    try payload.bytes(&miner);
    inline for (.{ &parsed.state_root, &transactions_root, &receipts_root, &bloom }) |field| try payload.bytes(field);
    try payload.integer(try json.number(u256, try json.field(value, "difficulty")));
    inline for (.{ parsed.number, parsed.gas_limit, parsed.gas_used, parsed.timestamp }) |field| try payload.integer(field);
    try payload.bytes(extra_data);
    try payload.bytes(&randao);
    try payload.bytes(&nonce);
    if (base_fee != null) try payload.integer(parsed.base_fee);
    if (withdrawals_root) |field| try payload.bytes(&(try headerBytes(32, a, field)));
    if (blob_gas != null) {
        try payload.integer(parsed.blob_gas_used);
        try payload.integer(parsed.excess_blob_gas);
        try payload.bytes(&(try headerBytes(32, a, parent_beacon_root.?)));
    }
    if (requests) |field| try payload.bytes(&(try headerBytes(32, a, field)));
    if (block_access_list) |field| {
        try payload.bytes(&(try headerBytes(32, a, field)));
    } else if (slot != null) {
        // An optional RLP field before a present field keeps its position.
        try payload.bytes(&.{});
    }
    if (slot) |field| try payload.integer(try json.number(u64, field));
    var encoded = rlp.Buffer.init(a);
    defer encoded.deinit();
    try encoded.list(payload.data.items);
    const calculated = digest(encoded.data.items);
    const claimed = try headerBytes(32, a, try json.field(value, "hash"));
    if (!same(&calculated, &claimed)) return error.AnchorMismatch;
    if (wire) |out| out.* = try encoded.data.toOwnedSlice(a);
    return .{ .value = parsed, .hash = calculated };
}

fn nibble(key: []const u8, index: usize) u4 {
    return @truncate(if (index % 2 == 0) key[index / 2] >> 4 else key[index / 2]);
}

const NodeCache = struct {
    nodes: std.AutoHashMapUnmanaged(Hash, []const u8) = .empty,
    byte_count: usize = 0,

    fn remember(self: *NodeCache, a: A, hash: Hash, bytes: []const u8) !void {
        if (self.nodes.count() >= 8192 or bytes.len > 4 * 1024 * 1024 - self.byte_count or self.nodes.contains(hash)) return;
        const owned = try a.dupe(u8, bytes);
        errdefer a.free(owned);
        try self.nodes.putNoClobber(a, hash, owned);
        self.byte_count += bytes.len;
    }

    fn deinit(self: *NodeCache, a: A) void {
        var nodes = self.nodes.valueIterator();
        while (nodes.next()) |bytes| a.free(bytes.*);
        self.nodes.deinit(a);
    }
};

const Witness = union(enum) {
    cached: *const NodeCache,
    received: struct {
        proof: json.Value,
        save: ?struct { cache: *NodeCache, allocator: A } = null,
    },
};

/// Walk authenticated hash references and embedded children. A divergent path
/// or empty branch proves absence; an omitted hash reference is an error.
fn lookup(a: A, root: Hash, key: Hash, witness: Witness) !?[]const u8 {
    if (witness == .received and (witness.received.proof != .array or witness.received.proof.array.items.len > 65)) return error.InvalidProof;
    if (same(&root, &trie.emptyRoot())) {
        if (witness == .cached) return null;
        const proof = witness.received.proof;
        if (proof.array.items.len == 0) return null;
        if (proof.array.items.len == 1 and same(try json.bytes(a, proof.array.items[0]), &.{0x80})) return null;
        return error.InvalidProof;
    }
    var expected: []const u8 = &root;
    var embedded = false;
    var index: usize = 0;
    var depth: usize = 0;
    while (depth <= 64) {
        var bytes = expected;
        if (!embedded) {
            const hash = try hashBytes(expected);
            switch (witness) {
                .cached => |cache| bytes = cache.nodes.get(hash) orelse return error.IncompleteProof,
                .received => |input| {
                    if (index == input.proof.array.items.len) return error.IncompleteProof;
                    bytes = try json.bytes(a, input.proof.array.items[index]);
                    index += 1;
                    if (!same(&digest(bytes), &hash)) return error.InvalidProof;
                    if (input.save) |save| try save.cache.remember(save.allocator, hash, bytes);
                },
            }
        }
        var cursor = try (try rlp.one(bytes)).list();
        var items: [17]rlp.Item = undefined;
        var n: usize = 0;
        while (try cursor.next()) |v| {
            if (n == items.len) return error.InvalidProof;
            items[n] = v;
            n += 1;
        }
        const child = child: {
            if (n == 17) {
                if (depth == 64) {
                    const value = try items[16].bytes();
                    return if (value.len == 0) null else value;
                }
                const i = nibble(&key, depth);
                depth += 1;
                break :child items[i];
            }
            if (n != 2) return error.InvalidProof;
            const path = try items[0].bytes();
            if (path.len == 0 or path.len > 33 or path[0] >> 4 > 3) return error.InvalidProof;
            const skip: usize = if (path[0] & 0x10 != 0) 1 else 2;
            if (skip == 2 and path[0] & 15 != 0) return error.InvalidProof;
            const len = path.len * 2 - skip;
            if (len > 64 - depth) return error.InvalidProof;
            for (0..len) |i| if (nibble(path, i + skip) != nibble(&key, depth + i)) return null;
            depth += len;
            if (path[0] & 0x20 != 0) return if (depth == 64) try items[1].bytes() else null;
            if (len == 0) return error.InvalidProof;
            break :child items[1];
        };
        embedded = child.is_list;
        if (embedded) {
            if (child.encoded.len >= 32) return error.InvalidProof;
            expected = child.encoded;
        } else {
            expected = try child.bytes();
            if (expected.len == 0) return null;
            if (expected.len != 32) return error.InvalidProof;
        }
    }
    return error.InvalidProof;
}

pub const StateAccess = enum { proofs, trusted_rpc };

fn copyAccount(a: A, record: ?state.RemoteAccount) !?state.RemoteAccount {
    var owned = record orelse return null;
    owned.code = try a.dupe(u8, owned.code);
    return owned;
}

pub const Fork = struct {
    client: *std.http.Client,
    url: []const u8,
    number: u64,
    hash: Hash,
    root: Hash,
    chain_id: u256,
    state_access: StateAccess,
    timestamp: u64,
    gas_limit: u64,
    gas_used: u64,
    blob_gas_used: u64,
    excess_blob_gas: u64,
    coinbase: u160,
    base_fee: u256,
    randao: u256,
    header_rlp: []const u8,
    parent: Hash,
    cache_mutex: std.Io.Mutex = .init,
    single_rpc_only: std.atomic.Value(bool) = .init(false),
    ancestors: std.ArrayList(Hash) = .empty,
    storage_nodes: NodeCache = .{},
    // Worlds can roll back, but reads from their shared fork always refer to
    // the same base block. Keep only original RPC values here.
    trusted_accounts: std.AutoHashMapUnmanaged(u160, ?state.RemoteAccount) = .empty,
    trusted_code_bytes: usize = 0,
    trusted_slots: std.AutoHashMapUnmanaged(state.StorageKey, u256) = .empty,

    pub fn initWithStateAccess(a: A, io: std.Io, url: []const u8, block: ?u64, state_access: StateAccess) !Fork {
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const s = arena.allocator();
        // Pooled connections retain their creating Client's address.
        const client = try a.create(std.http.Client);
        errdefer a.destroy(client);
        client.* = .{ .allocator = a, .io = io };
        errdefer client.deinit();
        const id = try rpc.read(client, s, url, "eth_chainId", .{});
        const h = try rpc.read(client, s, url, "eth_getBlockByNumber", .{ if (block) |n| try json.quantity(s, n) else "latest", false });
        if (h == .null) return error.UnknownBlock;
        var wire: []const u8 = undefined;
        const anchor = try verifyHeader(s, h, &wire);
        const n = anchor.value.number;
        if (block != null and block.? != n) return error.AnchorMismatch;
        const owned = try a.dupe(u8, url);
        errdefer a.free(owned);
        const header_rlp = try a.dupe(u8, wire);
        errdefer a.free(header_rlp);
        return .{
            .parent = anchor.value.parent_hash,
            .url = owned,
            .client = client,
            .number = n,
            .hash = anchor.hash,
            .root = anchor.value.state_root,
            .chain_id = try json.number(u256, id),
            .state_access = state_access,
            .timestamp = anchor.value.timestamp,
            .gas_limit = anchor.value.gas_limit,
            .gas_used = anchor.value.gas_used,
            .blob_gas_used = anchor.value.blob_gas_used,
            .excess_blob_gas = anchor.value.excess_blob_gas,
            .coinbase = anchor.value.coinbase,
            .base_fee = anchor.value.base_fee,
            .randao = anchor.value.prev_randao,
            .header_rlp = header_rlp,
        };
    }
    pub fn deinit(self: *Fork) void {
        const a = self.client.allocator;
        self.client.deinit();
        a.destroy(self.client);
        a.free(self.url);
        a.free(self.header_rlp);
        self.ancestors.deinit(a);
        self.storage_nodes.deinit(a);
        var accounts = self.trusted_accounts.valueIterator();
        while (accounts.next()) |entry| if (entry.*) |record| a.free(record.code);
        self.trusted_accounts.deinit(a);
        self.trusted_slots.deinit(a);
    }

    pub fn source(self: *Fork) state.RemoteSource {
        return .{
            .context = self,
            .account = account,
            .slot = slot,
            .block_hash = blockHash,
            .block_number = self.number,
            .has_storage_commitments = self.state_access == .proofs,
        };
    }

    fn requireCanonicalPin(self: *const Fork) !void {
        var scratch = std.heap.ArenaAllocator.init(self.client.allocator);
        defer scratch.deinit();
        const a = scratch.allocator();
        const block = try rpc.read(self.client, a, self.url, "eth_getBlockByNumber", .{ try json.quantity(a, self.number), false });
        if (block == .null or try json.number(u64, try json.field(block, "number")) != self.number or
            try json.fixed(u256, try json.field(block, "hash")) != std.mem.readInt(u256, &self.hash, .big)) return error.ForkReorganized;
    }

    /// Number-based RPC methods follow the archive's current canonical chain.
    /// Check the pin on both sides of the request, including range queries.
    fn readCanonicalHistory(self: *const Fork, a: A, method: []const u8, params: anytype) !json.Value {
        try self.requireCanonicalPin();
        const value = try rpc.read(self.client, a, self.url, method, params);
        try self.requireCanonicalPin();
        return value;
    }

    /// Return an owned RLP header. For the pinned block and its BLOCKHASH
    /// window, the returned bytes are authenticated against the fork.
    pub fn rawHeader(self: *Fork, a: A, number: u64) ![]u8 {
        if (number == self.number) return a.dupe(u8, self.header_rlp);
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const scratch = arena.allocator();
        const in_history = number < self.number and self.number - number <= 256;
        const block = if (in_history) block: {
            var hash: Hash = undefined;
            std.mem.writeInt(u256, &hash, try blockHash(self, number), .big);
            const value = try rpc.read(self.client, scratch, self.url, "eth_getBlockByHash", .{ try json.data(scratch, &hash), false });
            break :block .{ value, @as(?Hash, hash) };
        } else block: {
            const params = .{ try json.quantity(scratch, number), false };
            const value = if (number < self.number) try self.readCanonicalHistory(scratch, "eth_getBlockByNumber", params) else try rpc.read(self.client, scratch, self.url, "eth_getBlockByNumber", params);
            break :block .{ value, @as(?Hash, null) };
        };
        if (block[0] == .null) return error.UnknownBlock;
        var wire: []const u8 = undefined;
        const received = try verifyHeader(scratch, block[0], &wire);
        if (received.value.number != number) return error.AnchorMismatch;
        if (block[1]) |expected| if (!same(&received.hash, &expected)) return error.AnchorMismatch;
        return a.dupe(u8, wire);
    }

    fn blockHash(ctx: *anyopaque, number: u256) anyerror!u256 {
        const self: *Fork = @ptrCast(@alignCast(ctx));
        if (number == self.number) return std.mem.readInt(u256, &self.hash, .big);
        if (number > self.number or self.number - number > 256) return error.MissingBlockHash;
        const depth: usize = @intCast(self.number - number);
        try self.cache_mutex.lock(self.client.io);
        defer self.cache_mutex.unlock(self.client.io);
        if (self.ancestors.items.len == 0) try self.ancestors.append(self.client.allocator, self.parent);
        while (self.ancestors.items.len < depth) {
            var arena = std.heap.ArenaAllocator.init(self.client.allocator);
            defer arena.deinit();
            const a = arena.allocator();
            const hash = self.ancestors.last().?;
            const h = try rpc.read(self.client, a, self.url, "eth_getBlockByHash", .{ try json.data(a, &hash), false });
            const ancestor = try verifiedHeader(a, h);
            if (ancestor.value.number != self.number - self.ancestors.items.len or !same(&hash, &ancestor.hash))
                return error.AnchorMismatch;
            try self.ancestors.append(self.client.allocator, ancestor.value.parent_hash);
        }
        return std.mem.readInt(u256, &self.ancestors.items[depth - 1], .big);
    }
    fn account(ctx: *anyopaque, a: A, owner: u160) anyerror!?state.RemoteAccount {
        const self: *Fork = @ptrCast(@alignCast(ctx));
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const s = arena.allocator();
        const address = try json.address(s, owner);
        if (self.state_access == .trusted_rpc) {
            {
                try self.cache_mutex.lock(self.client.io);
                defer self.cache_mutex.unlock(self.client.io);
                if (self.trusted_accounts.get(owner)) |record| return copyAccount(a, record);
            }
            const block = .{ .blockHash = try json.data(s, &self.hash) };
            const fields = try rpc.readMethods(self.client, s, self.url, &.{ "eth_getTransactionCount", "eth_getBalance", "eth_getCode" }, .{ address, block }, &self.single_rpc_only);
            const nonce = try json.number(u64, fields[0]);
            const balance = try json.number(u256, fields[1]);
            const code = try json.bytes(s, fields[2]);
            // No storage commitment is known in this mode. Keep storage reads
            // enabled even for accounts whose first slot returns zero.
            const record: ?state.RemoteAccount = if (nonce == 0 and balance == 0 and code.len == 0) null else .{ .nonce = nonce, .balance = balance, .storage_root = @splat(0), .code = code };
            try self.cache_mutex.lock(self.client.io);
            defer self.cache_mutex.unlock(self.client.io);
            if (self.trusted_accounts.get(owner)) |cached| return copyAccount(a, cached);
            if (self.trusted_accounts.count() < 4096 and code.len <= 4 * 1024 * 1024 - self.trusted_code_bytes) {
                const backing = self.client.allocator;
                try self.trusted_accounts.ensureUnusedCapacity(backing, 1);
                self.trusted_accounts.putAssumeCapacityNoClobber(owner, try copyAccount(backing, record));
                self.trusted_code_bytes += code.len;
            }
            return copyAccount(a, record);
        }
        const height = try json.quantity(s, self.number);
        const p = try rpc.read(self.client, s, self.url, "eth_getProof", .{ address, .{}, height });
        var key: [20]u8 = undefined;
        std.mem.writeInt(u160, &key, owner, .big);
        const value = (try lookup(s, self.root, digest(&key), .{ .received = .{ .proof = try json.field(p, "accountProof") } })) orelse return null;
        var fields = try (try rlp.one(value)).list();
        const nonce = try (try fields.next() orelse return error.InvalidProof).integer(u64);
        const balance = try (try fields.next() orelse return error.InvalidProof).integer(u256);
        const root = try hashBytes(try (try fields.next() orelse return error.InvalidProof).bytes());
        const code_hash = try hashBytes(try (try fields.next() orelse return error.InvalidProof).bytes());
        try fields.end();
        const code = if (same(&code_hash, &digest(""))) "" else try json.bytes(s, try rpc.read(self.client, s, self.url, "eth_getCode", .{ address, height }));
        if (!same(&code_hash, &digest(code))) return error.CodeHashMismatch;
        return .{ .nonce = nonce, .balance = balance, .storage_root = root, .code = try a.dupe(u8, code) };
    }
    fn slot(ctx: *anyopaque, a: A, owner: u160, index: u256, root: Hash) anyerror!u256 {
        const self: *Fork = @ptrCast(@alignCast(ctx));
        if (self.state_access == .trusted_rpc) {
            const key: state.StorageKey = .{ .address = owner, .slot = index };
            {
                try self.cache_mutex.lock(self.client.io);
                defer self.cache_mutex.unlock(self.client.io);
                if (self.trusted_slots.get(key)) |value| return value;
            }
            var arena = std.heap.ArenaAllocator.init(a);
            defer arena.deinit();
            const s = arena.allocator();
            const value = try rpc.read(self.client, s, self.url, "eth_getStorageAt", .{
                try json.address(s, owner),
                try json.quantity(s, index),
                .{ .blockHash = try json.data(s, &self.hash) },
            });
            const word = try json.fixed(u256, value);
            try self.cache_mutex.lock(self.client.io);
            defer self.cache_mutex.unlock(self.client.io);
            if (self.trusted_slots.get(key)) |cached| return cached;
            if (self.trusted_slots.count() < 16 * 1024)
                try self.trusted_slots.putNoClobber(self.client.allocator, key, word);
            return word;
        }
        var key: Hash = undefined;
        std.mem.writeInt(u256, &key, index, .big);
        const path = digest(&key);
        // Independently owned worlds can share this pinned source.
        {
            try self.cache_mutex.lock(self.client.io);
            defer self.cache_mutex.unlock(self.client.io);
            if (lookup(a, root, path, .{ .cached = &self.storage_nodes })) |value| {
                return if (value) |v| (try rlp.one(v)).integer(u256) else 0;
            } else |err| switch (err) {
                error.IncompleteProof => {},
                else => return err,
            }
        }
        var arena = std.heap.ArenaAllocator.init(a);
        defer arena.deinit();
        const s = arena.allocator();
        const p = try rpc.read(self.client, s, self.url, "eth_getProof", .{ try json.address(s, owner), .{try s.print("0x{x:0>64}", .{index})}, try json.quantity(s, self.number) });
        const slots = try json.field(p, "storageProof");
        if (slots != .array or slots.array.items.len != 1) return error.InvalidProof;
        try self.cache_mutex.lock(self.client.io);
        defer self.cache_mutex.unlock(self.client.io);
        const value = (try lookup(s, root, path, .{ .received = .{
            .proof = try json.field(slots.array.items[0], "proof"),
            .save = .{ .cache = &self.storage_nodes, .allocator = self.client.allocator },
        } })) orelse return 0;
        return (try rlp.one(value)).integer(u256);
    }
};

test "fork headers verify the claimed hash before extending ancestry" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var candidate: header.Header = .{
        .parent_hash = @splat(1),
        .state_root = @splat(2),
        .transactions_root = @splat(3),
        .receipts_root = @splat(4),
        .bloom = @splat(5),
        .number = 7,
        .gas_limit = 30_000_000,
        .gas_used = 21_000,
        .timestamp = 1_700_000_000,
        .extra_data = "verified fork",
        .prev_randao = 6,
        .base_fee = 7,
        .withdrawals_root = @splat(8),
        .cancun = .{ .blob_gas_used = 0, .excess_blob_gas = 0, .parent_beacon_block_root = @splat(9) },
    };
    const expected = try candidate.hash();
    var randao: [32]u8 = undefined;
    std.mem.writeInt(u256, &randao, candidate.prev_randao, .big);
    const encoded = try json.encode(a, .{
        .parentHash = try json.data(a, &candidate.parent_hash),
        .sha3Uncles = try json.data(a, &candidate.ommers_hash),
        .miner = try json.address(a, candidate.coinbase),
        .stateRoot = try json.data(a, &candidate.state_root),
        .transactionsRoot = try json.data(a, &candidate.transactions_root),
        .receiptsRoot = try json.data(a, &candidate.receipts_root),
        .logsBloom = try json.data(a, &candidate.bloom),
        .difficulty = try json.quantity(a, candidate.difficulty),
        .number = try json.quantity(a, candidate.number),
        .gasLimit = try json.quantity(a, candidate.gas_limit),
        .gasUsed = try json.quantity(a, candidate.gas_used),
        .timestamp = try json.quantity(a, candidate.timestamp),
        .extraData = try json.data(a, candidate.extra_data),
        .mixHash = try json.data(a, &randao),
        .nonce = try json.data(a, &candidate.nonce),
        .baseFeePerGas = try json.quantity(a, candidate.base_fee),
        .withdrawalsRoot = try json.data(a, &candidate.withdrawals_root),
        .blobGasUsed = try json.quantity(a, candidate.cancun.?.blob_gas_used),
        .excessBlobGas = try json.quantity(a, candidate.cancun.?.excess_blob_gas),
        .parentBeaconBlockRoot = try json.data(a, &candidate.cancun.?.parent_beacon_block_root),
        .hash = try json.data(a, &expected),
    }, .{});
    const value = try std.json.parseFromSliceLeaky(json.Value, a, encoded, .{});
    var wire: []const u8 = undefined;
    try std.testing.expectEqual(expected, (try verifyHeader(a, value, &wire)).hash);
    const expected_wire = try header.encode(candidate);
    try std.testing.expectEqualSlices(u8, expected_wire.bytes[0..expected_wire.len], wire);

    const list_commitment: Hash = @splat(11);
    candidate.requests_hash = @splat(12);
    const prague = try header.encode(candidate);
    const fields = try rlp.one(prague.bytes[0..prague.len]);
    var payload: rlp.Buffer = .init(a);
    try payload.raw(fields.payload);
    try payload.bytes(&list_commitment);
    try payload.integer(256);
    var amsterdam: rlp.Buffer = .init(a);
    try amsterdam.list(payload.data.items);
    const upgraded_hash = digest(amsterdam.data.items);
    var upgraded = value;
    try upgraded.object.put(a, "requestsHash", .{ .string = try json.data(a, &candidate.requests_hash.?) });
    try upgraded.object.put(a, "blockAccessListHash", .{ .string = try json.data(a, &list_commitment) });
    try upgraded.object.put(a, "slotNumber", .{ .string = "0x100" });
    upgraded.object.getPtr("hash").?.* = .{ .string = try json.data(a, &upgraded_hash) };
    try std.testing.expectEqual(upgraded_hash, (try verifiedHeader(a, upgraded)).hash);
    upgraded.object.getPtr("slotNumber").?.* = .{ .string = "0x101" };
    try std.testing.expectError(error.AnchorMismatch, verifiedHeader(a, upgraded));

    const forged_parent: [32]u8 = @splat(10);
    upgraded.object.getPtr("slotNumber").?.* = .{ .string = "0x100" };
    upgraded.object.getPtr("parentHash").?.* = .{ .string = try json.data(a, &forged_parent) };
    try std.testing.expectError(error.AnchorMismatch, verifiedHeader(a, upgraded));
}

test "verify generated inclusion and absence proofs against the pinned root" {
    const allocator = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const keys = [_]Hash{ digest("first"), digest("second"), digest("absent") };
    const entries = [_]trie.Entry{
        .{ .key = &keys[0], .value = "first account" },
        .{ .key = &keys[1], .value = "second account" },
    };
    var cache: NodeCache = .{};
    defer cache.deinit(allocator);
    for (keys, 0..) |key, i| {
        var proof: trie.Proof = .{ .allocator = allocator, .key = key };
        defer proof.deinit();
        const root = try trie.rootWithProof(allocator, &entries, &proof);
        const hashes = try a.alloc([]const u8, proof.nodes.items.len);
        for (hashes, 0..) |*item, j| item.* = try json.data(a, proof.nodes.items[hashes.len - 1 - j]);
        const path = try std.json.parseFromSliceLeaky(json.Value, a, try json.encode(a, hashes, .{}), .{});
        if (i < entries.len) {
            try std.testing.expectError(error.IncompleteProof, lookup(a, root, key, .{ .cached = &cache }));
        } else {
            // Both branches have been authenticated. This new key needs no RPC.
            try std.testing.expect(try lookup(a, root, key, .{ .cached = &cache }) == null);
        }
        const found = try lookup(a, root, key, .{ .received = .{ .proof = path, .save = .{ .cache = &cache, .allocator = allocator } } });
        const cached = try lookup(a, root, key, .{ .cached = &cache });
        if (i < entries.len) {
            try std.testing.expectEqualStrings(entries[i].value, found.?);
            try std.testing.expectEqualStrings(found.?, cached.?);
        } else try std.testing.expect(found == null and cached == null);
        var wrong = root;
        wrong[0] ^= 1;
        try std.testing.expectError(error.InvalidProof, lookup(a, wrong, key, .{ .received = .{ .proof = path, .save = .{ .cache = &cache, .allocator = allocator } } }));
        try std.testing.expectError(error.IncompleteProof, lookup(a, wrong, key, .{ .cached = &cache }));
        try std.testing.expectError(error.InvalidProof, lookup(a, trie.emptyRoot(), key, .{ .received = .{ .proof = path } }));
        const empty = try std.json.parseFromSliceLeaky(json.Value, a, "[]", .{});
        try std.testing.expectError(error.IncompleteProof, lookup(a, root, key, .{ .received = .{ .proof = empty } }));
    }
}
