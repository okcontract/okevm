// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const rlp = @import("rlp.zig");
const keccak = @import("keccak.zig");

pub const Hash = [32]u8;
/// Borrowed raw trie keys/values. Keys are at most 32 bytes; values are nonempty.
/// State/storage callers hash keys first; indexed transaction/receipt keys do not.
pub const Entry = struct { key: []const u8, value: []const u8 };
const Node = struct { hash: Hash, reference: [33]u8, length: u6 };
const Frame = struct {
    first: usize,
    end: usize,
    depth: usize,
    phase: enum { enter, extension, branch } = .enter,
    payload: rlp.Buffer,
    cursor: usize = 0,
    next: u5 = 0,
    terminal: ?usize = null,
};

pub fn emptyRoot() Hash {
    var hash: Hash = undefined;
    keccak.hash(&.{0x80}, &hash);
    return hash;
}

fn nibble(key: []const u8, index: usize) u4 {
    return @truncate(if (index % 2 == 0) key[index / 2] >> 4 else key[index / 2]);
}

fn compact(key: []const u8, start: usize, end: usize, leaf: bool, buffer: *[33]u8) []const u8 {
    const odd = (end - start) % 2 != 0;
    const flag: u8 = @as(u8, @intFromBool(leaf)) * 2 + @intFromBool(odd);
    buffer[0] = flag << 4;
    var index = start;
    if (odd) {
        buffer[0] |= nibble(key, index);
        index += 1;
    }
    var written: usize = 1;
    while (index < end) : (index += 2) {
        buffer[written] = @as(u8, nibble(key, index)) << 4 | nibble(key, index + 1);
        written += 1;
    }
    return buffer[0..written];
}

/// Collect hashed nodes on a single path in child-to-parent construction order.
/// The caller owns the encodings and can reverse them for eth_getProof.
pub const Proof = struct {
    allocator: std.mem.Allocator,
    key: Hash,
    nodes: std.ArrayList([]const u8) = .empty,

    pub fn deinit(self: *Proof) void {
        for (self.nodes.items) |encoded| self.allocator.free(encoded);
        self.nodes.deinit(self.allocator);
    }
};

fn node(allocator: std.mem.Allocator, payload: []const u8, proof: ?*Proof, representative: []const u8, depth: usize) !Node {
    var encoded: rlp.Buffer = .init(allocator);
    defer encoded.deinit();
    try encoded.list(payload);
    if (proof) |p| if (depth == 0 or encoded.data.items.len >= 32) {
        for (0..depth) |i| {
            if (nibble(representative, i) != nibble(&p.key, i)) break;
        } else {
            const owned = try p.allocator.dupe(u8, encoded.data.items);
            errdefer p.allocator.free(owned);
            try p.nodes.append(p.allocator, owned);
        }
    };
    return nodeReference(encoded.data.items);
}

fn nodeReference(encoded: []const u8) Node {
    var result: Node = .{ .hash = undefined, .reference = undefined, .length = undefined };
    keccak.hash(encoded, &result.hash);
    if (encoded.len < 32) {
        result.length = @intCast(encoded.len);
        @memcpy(result.reference[0..result.length], encoded);
    } else {
        result.length = 33;
        result.reference[0] = 0xa0;
        @memcpy(result.reference[1..], &result.hash);
    }
    return result;
}

/// Incremental trie for nonzero storage words. Branches hold their split depth
/// and a representative key, which also describes their extension path.
/// Updating a slot only re-encodes its path and any branch created by a split.
pub const StorageTrie = struct {
    const Index = u32;
    const absent = std.math.maxInt(Index);
    const Branch = struct { depth: u6, children: [16]Index = @splat(absent) };
    const StorageNode = struct {
        key: Hash,
        start: u7,
        contents: union(enum) { leaf: u256, branch: Branch },
        reference: Node = undefined,

        fn depth(self: *const StorageNode) u7 {
            return switch (self.contents) {
                .leaf => 64,
                .branch => |branch| branch.depth,
            };
        }
    };

    nodes: std.ArrayList(StorageNode) = .empty,
    top: Index = absent,

    pub fn deinit(self: *StorageTrie, allocator: std.mem.Allocator) void {
        self.nodes.deinit(allocator);
    }

    pub fn clear(self: *StorageTrie) void {
        self.nodes.clearRetainingCapacity();
        self.top = absent;
    }

    pub fn rootHash(self: *const StorageTrie) Hash {
        return if (self.top == absent) emptyRoot() else self.nodes.items[self.top].reference.hash;
    }

    pub fn put(self: *StorageTrie, allocator: std.mem.Allocator, key: Hash, value: u256) !void {
        std.debug.assert(value != 0);
        if (self.nodes.items.len > absent - 2) return error.TrieTooLarge;
        try self.nodes.ensureUnusedCapacity(allocator, 2);
        var link = &self.top;
        var start: u7 = 0;
        var path: [64]Index = undefined;
        var path_len: usize = 0;
        while (link.* != absent) {
            const index = link.*;
            const current = &self.nodes.items[index];
            const diff = std.mem.readInt(u256, &current.key, .big) ^ std.mem.readInt(u256, &key, .big);
            const common: u7 = @intCast(@clz(diff) / 4);
            if (common < current.depth()) {
                var branch: Branch = .{ .depth = @intCast(common) };
                current.start = common + 1;
                self.refresh(index);
                branch.children[nibble(&current.key, common)] = index;
                branch.children[nibble(&key, common)] = self.append(.{
                    .key = key,
                    .start = common + 1,
                    .contents = .{ .leaf = value },
                });
                link.* = self.append(.{ .key = key, .start = start, .contents = .{ .branch = branch } });
                break;
            }
            switch (current.contents) {
                .leaf => |*previous| {
                    previous.* = value;
                    self.refresh(index);
                    break;
                },
                .branch => |*branch| {
                    path[path_len] = index;
                    path_len += 1;
                    link = &branch.children[nibble(&key, branch.depth)];
                    start = @as(u7, branch.depth) + 1;
                },
            }
        } else {
            link.* = self.append(.{ .key = key, .start = start, .contents = .{ .leaf = value } });
        }
        while (path_len != 0) {
            path_len -= 1;
            self.refresh(path[path_len]);
        }
    }

    fn append(self: *StorageTrie, entry: StorageNode) Index {
        const index: Index = @intCast(self.nodes.items.len);
        self.nodes.appendAssumeCapacity(entry);
        self.refresh(index);
        return index;
    }

    fn refresh(self: *StorageTrie, index: Index) void {
        const current = &self.nodes.items[index];
        var payload: [16 * 33 + 1]u8 = undefined;
        var writer: std.Io.Writer = .fixed(&payload);
        var key_path: [33]u8 = undefined;
        switch (current.contents) {
            .leaf => |value| {
                var integer: [33]u8 = undefined;
                rlp.writeBytes(&writer, compact(&current.key, current.start, 64, true, &key_path)) catch unreachable;
                rlp.writeBytes(&writer, rlp.encodeInteger(value, &integer)) catch unreachable;
            },
            .branch => |*branch| {
                for (branch.children) |child| {
                    if (child == absent) {
                        writer.writeByte(0x80) catch unreachable;
                    } else {
                        const reference = &self.nodes.items[child].reference;
                        writer.writeAll(reference.reference[0..reference.length]) catch unreachable;
                    }
                }
                writer.writeByte(0x80) catch unreachable;
            },
        }
        var encoded: [payload.len + 3]u8 = undefined;
        var list: std.Io.Writer = .fixed(&encoded);
        rlp.writeList(&list, writer.buffered()) catch unreachable;
        const reference = nodeReference(list.buffered());
        const depth = current.depth();
        if (current.contents == .branch and current.start < depth) {
            writer.end = 0;
            rlp.writeBytes(&writer, compact(&current.key, current.start, depth, false, &key_path)) catch unreachable;
            writer.writeAll(reference.reference[0..reference.length]) catch unreachable;
            list.end = 0;
            rlp.writeList(&list, writer.buffered()) catch unreachable;
            current.reference = nodeReference(list.buffered());
        } else current.reference = reference;
    }
};

/// Canonical hexary Merkle-Patricia root, with no recursive native call graph.
/// Every descent consumes at least one of at most 64 key nibbles; the explicit
/// stack has 65 frames. Children shorter than 32 encoded bytes are embedded.
/// Input is unchanged; only the temporary entry ordering and encodings are owned.
pub fn root(allocator: std.mem.Allocator, entries: []const Entry) !Hash {
    return rootWithProof(allocator, entries, null);
}

pub fn rootWithProof(allocator: std.mem.Allocator, entries: []const Entry, proof: ?*Proof) !Hash {
    if (entries.len == 0) return emptyRoot();
    const sorted = try allocator.dupe(Entry, entries);
    defer allocator.free(sorted);
    for (sorted) |entry| {
        if (entry.key.len > 32) return error.TrieKeyTooLong;
        if (entry.value.len == 0) return error.EmptyTrieValue;
    }
    std.mem.sort(Entry, sorted, {}, struct {
        fn less(_: void, a: Entry, b: Entry) bool {
            return std.mem.order(u8, a.key, b.key) == .lt;
        }
    }.less);
    for (sorted[1..], sorted[0 .. sorted.len - 1]) |entry, previous| {
        if (std.mem.eql(u8, entry.key, previous.key)) return error.DuplicateTrieKey;
    }
    var frames: [65]Frame = undefined;
    frames[0] = .{ .first = 0, .end = sorted.len, .depth = 0, .payload = .init(allocator) };
    var height: usize = 1;
    defer for (frames[0..height]) |*frame| frame.payload.deinit();
    var completed: ?Node = null;
    while (height != 0) {
        const frame = &frames[height - 1];
        if (completed) |child| {
            try frame.payload.raw(child.reference[0..child.length]);
            completed = null;
            if (frame.phase == .extension) {
                completed = try node(allocator, frame.payload.data.items, proof, sorted[frame.first].key, frame.depth);
                frame.payload.deinit();
                height -= 1;
                continue;
            }
            std.debug.assert(frame.phase == .branch);
        }
        if (frame.phase == .enter) {
            const first = sorted[frame.first];
            var path: [33]u8 = undefined;
            if (frame.end - frame.first == 1) {
                try frame.payload.bytes(compact(first.key, frame.depth, first.key.len * 2, true, &path));
                try frame.payload.bytes(first.value);
                completed = try node(allocator, frame.payload.data.items, proof, sorted[frame.first].key, frame.depth);
                frame.payload.deinit();
                height -= 1;
                continue;
            }
            const last = sorted[frame.end - 1];
            var common = frame.depth;
            while (common < @min(first.key.len, last.key.len) * 2 and nibble(first.key, common) == nibble(last.key, common)) common += 1;
            if (common > frame.depth) {
                try frame.payload.bytes(compact(first.key, frame.depth, common, false, &path));
                frame.phase = .extension;
                std.debug.assert(height < frames.len);
                frames[height] = .{ .first = frame.first, .end = frame.end, .depth = common, .payload = .init(allocator) };
                height += 1;
                continue;
            }
            frame.phase = .branch;
            frame.cursor = frame.first;
            if (first.key.len * 2 == frame.depth) {
                frame.terminal = frame.cursor;
                frame.cursor += 1;
            }
        }
        std.debug.assert(frame.phase == .branch);
        if (frame.next < 16) {
            const next = frame.next;
            frame.next += 1;
            const start = frame.cursor;
            while (frame.cursor < frame.end and nibble(sorted[frame.cursor].key, frame.depth) == next) frame.cursor += 1;
            if (start == frame.cursor) {
                try frame.payload.bytes(&.{});
            } else {
                std.debug.assert(height < frames.len);
                frames[height] = .{ .first = start, .end = frame.cursor, .depth = frame.depth + 1, .payload = .init(allocator) };
                height += 1;
            }
        } else {
            try frame.payload.bytes(if (frame.terminal) |index| sorted[index].value else &.{});
            completed = try node(allocator, frame.payload.data.items, proof, sorted[frame.first].key, frame.depth);
            frame.payload.deinit();
            height -= 1;
        }
    }
    return completed.?.hash;
}

test "incremental storage commitments match rebuilt tries after splits and overwrites" {
    const allocator = std.testing.allocator;
    var incremental: StorageTrie = .{};
    defer incremental.deinit(allocator);
    try std.testing.expectEqual(emptyRoot(), incremental.rootHash());

    var keys: [40]Hash = undefined;
    var values: [keys.len][33]u8 = undefined;
    var entries: [keys.len]Entry = undefined;
    // The shared 63-nibble prefix exercises embedded leaves and a branch
    // beneath a long extension, followed by a split of that extension.
    keys[0] = @splat(0);
    keys[1] = @splat(0);
    keys[1][31] = 1;
    for (keys[2..], 2..) |*key, i| {
        const input = [_]u8{@intCast(i)};
        keccak.hash(&input, key);
    }
    for (&keys, &values, &entries, 1..) |*key, *integer, *entry, count| {
        const value = @as(u256, count) << @as(u8, @intCast(count * 5));
        entry.* = .{ .key = key, .value = rlp.encodeInteger(value, integer) };
        try incremental.put(allocator, key.*, value);
        try std.testing.expectEqual(try root(allocator, entries[0..count]), incremental.rootHash());
    }
    for (0..keys.len) |i| {
        entries[i].value = rlp.encodeInteger(i + 1, &values[i]);
        try incremental.put(allocator, keys[i], i + 1);
        try std.testing.expectEqual(try root(allocator, &entries), incremental.rootHash());
    }
    incremental.clear();
    try std.testing.expectEqual(emptyRoot(), incremental.rootHash());
}
