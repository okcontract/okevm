// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Base Denim policy registry (V3). ABI data is borrowed, gas is local, and all
//! observable effects use the existing transaction journal.
const std = @import("std");
const native = @import("base_native.zig");
const activation = @import("base_activation.zig");
const keccak = @import("keccak.zig");
const Transaction = @import("transaction.zig").Transaction;

pub const address: u160 = 0x8453000000000000000000000000000000000002;
pub const namespace: u256 = 0x00503aeb06982fa1fe3151dc68f90b3946c55c449dfd447e49dcaece71ba4a00;
pub const counter_slot: u256 = namespace + 3;
pub const counter_mask: u64 = (1 << 56) - 1;
pub const inverted_bit: u64 = 1 << 63;
pub const always_allow: u64 = 0;
pub const always_block: u64 = (1 << 56) | 1;
pub const exists_bit: u256 = @as(u256, 1) << 255;
pub const Call = native.Call;
pub const Result = native.Result;

pub const Method = enum(u32) {
    create = native.selector("createPolicy(address,uint8)"),
    create_with_accounts = native.selector("createPolicyWithAccounts(address,uint8,address[])"),
    create_composite = native.selector("createCompositePolicy(address,uint8,uint64[])"),
    update_composite = native.selector("updateComposite(uint64,uint64[])"),
    stage_admin = native.selector("stageUpdateAdmin(uint64,address)"),
    finalize_admin = native.selector("finalizeUpdateAdmin(uint64)"),
    renounce_admin = native.selector("renounceAdmin(uint64)"),
    update_allowlist = native.selector("updateAllowlist(uint64,bool,address[])"),
    update_blocklist = native.selector("updateBlocklist(uint64,bool,address[])"),
    is_authorized = native.selector("isAuthorized(uint64,address)"),
    min_children = native.selector("MIN_COMPOSITE_CHILD_POLICIES()"),
    max_children = native.selector("MAX_COMPOSITE_CHILD_POLICIES()"),
    exists = native.selector("policyExists(uint64)"),
    admin = native.selector("policyAdmin(uint64)"),
    pending_admin = native.selector("pendingPolicyAdmin(uint64)"),
    children = native.selector("compositePolicyChildIds(uint64)"),
    invert = native.selector("invertedPolicyId(uint64)"),

    pub fn isView(self: Method) bool {
        return switch (self) {
            .is_authorized, .min_children, .max_children, .exists, .admin, .pending_admin, .children, .invert => true,
            else => false,
        };
    }
};

/// A validated, immutable ABI array. Reading an element never allocates.
pub const Items = struct {
    bytes: []const u8 = &.{},

    pub fn len(self: Items) usize {
        return self.bytes.len / 32;
    }

    pub fn get(self: Items, index: usize) u256 {
        return std.mem.readInt(u256, self.bytes[index * 32 ..][0..32], .big);
    }
};
pub const Request = struct {
    method: Method,
    id: u64 = 0,
    account: u160 = 0,
    policy_type: u8 = 0,
    flag: bool = false,
    items: Items = .{},
};

fn abiWord(data: []const u8, index: usize) ?u256 {
    if (index >= data.len / 32) return null;
    return std.mem.readInt(u256, data[index * 32 ..][0..32], .big);
}

fn abiItems(data: []const u8, index: usize, width: u16) ?Items {
    const raw_offset = abiWord(data, index) orelse return null;
    if (raw_offset > data.len or data.len - @as(usize, @intCast(raw_offset)) < 32) return null;
    const offset: usize = @intCast(raw_offset);
    const count = std.mem.readInt(u256, data[offset..][0..32], .big);
    if (count > (data.len - offset - 32) / 32) return null;
    const result: Items = .{ .bytes = data[offset + 32 ..][0 .. @as(usize, @intCast(count)) * 32] };
    for (0..result.len()) |i| if (result.get(i) >> @as(u8, @intCast(width)) != 0) return null;
    return result;
}

/// Current wire surface only. Bounds and canonical scalar padding are checked
/// before activation or storage access. Trailing input remains accepted.
pub fn decode(calldata: []const u8) ?Request {
    if (calldata.len < 4) return null;
    const method = std.enums.fromInt(Method, std.mem.readInt(u32, calldata[0..4], .big)) orelse return null;
    var request: Request = .{ .method = method };
    const data = calldata[4..];
    if (method == .min_children or method == .max_children) return request;
    const first = abiWord(data, 0) orelse return null;
    switch (method) {
        .create, .create_with_accounts, .create_composite => {
            if (first > std.math.maxInt(u160)) return null;
            request.account = @intCast(first);
            const kind = abiWord(data, 1) orelse return null;
            if (kind > 3) return null;
            request.policy_type = @intCast(kind);
            if (method != .create) request.items = abiItems(data, 2, if (method == .create_composite) 64 else 160) orelse return null;
        },
        else => {
            if (first > std.math.maxInt(u64)) return null;
            request.id = @intCast(first);
            switch (method) {
                .stage_admin, .is_authorized => {
                    const account = abiWord(data, 1) orelse return null;
                    if (account > std.math.maxInt(u160)) return null;
                    request.account = @intCast(account);
                },
                .update_composite => request.items = abiItems(data, 1, 64) orelse return null,
                .update_allowlist, .update_blocklist => {
                    const flag = abiWord(data, 1) orelse return null;
                    if (flag > 1) return null;
                    request.flag = flag == 1;
                    request.items = abiItems(data, 2, 160) orelse return null;
                },
                else => {},
            }
        },
    }
    return request;
}

pub fn policySlot(id: u64) u256 {
    return native.mappingSlot(id, namespace);
}
pub fn memberSlot(id: u64, account: u160) u256 {
    return native.mappingSlot(account, native.mappingSlot(id, namespace + 1));
}
pub fn pendingSlot(id: u64) u256 {
    return native.mappingSlot(id, namespace + 2);
}
pub fn childrenSlot(id: u64) u256 {
    return native.mappingSlot(id, namespace + 4);
}
pub fn childrenDataSlot(id: u64) u256 {
    var input: [32]u8 = undefined;
    var digest: [32]u8 = undefined;
    std.mem.writeInt(u256, &input, childrenSlot(id), .big);
    keccak.hash(&input, &digest);
    return std.mem.readInt(u256, &digest, .big);
}
pub fn baseId(id: u64) u64 {
    return id & ~inverted_bit;
}
pub fn policyType(id: u64) u8 {
    return @intCast(id >> 56);
}
pub fn makeId(kind: u8, counter: u64) u64 {
    return (@as(u64, kind) << 56) | (counter & counter_mask);
}
fn composite(id: u64) bool {
    return policyType(id) == 2 or policyType(id) == 3;
}
fn builtin(id: u64) bool {
    return id == always_allow or id == always_block;
}

const Engine = struct {
    host: native.Host,
    caller: u160,
    failure: native.Output = .none,

    fn fail(self: *Engine, comptime signature: []const u8) error{NativeRevert} {
        self.failure = .{ .selector = comptime native.selector(signature) };
        return error.NativeRevert;
    }

    fn failWord(self: *Engine, comptime signature: []const u8, argument: u256) error{NativeRevert} {
        self.failure = .{ .error_word = .{ .selector = comptime native.selector(signature), .argument = argument } };
        return error.NativeRevert;
    }

    fn requireExisting(self: *Engine, id: u64) !u256 {
        const word = try self.host.sload(address, policySlot(id));
        if (word & exists_bit == 0) return self.fail("PolicyNotFound()");
        return word;
    }

    fn requireAdmin(self: *Engine, id: u64) !u256 {
        const word = try self.requireExisting(id);
        if (@as(u160, @truncate(word)) != self.caller) return self.fail("Unauthorized()");
        return word;
    }

    fn checkedLength(self: *Engine, key: u256) !u32 {
        const value = try self.host.sload(address, key);
        if (value > std.math.maxInt(u32)) return self.failWord("Panic(uint256)", 0x11);
        return @intCast(value);
    }

    fn readChildren(self: *Engine, id: u64) !std.ArrayList(u64) {
        const length = try self.checkedLength(childrenSlot(id));
        var result: std.ArrayList(u64) = .empty;
        errdefer result.deinit(self.host.tx.allocator);
        if (length == 0) return result;
        const start = childrenDataSlot(id);
        var offset: u64 = 0;
        while (result.items.len < length) : (offset += 1) {
            const key = std.math.add(u256, start, offset) catch return error.StorageSlotOverflow;
            const packed_word = try self.host.sload(address, key);
            for (0..@min(4, length - result.items.len)) |lane| {
                try result.append(self.host.tx.allocator, @truncate(packed_word >> @as(u8, @intCast(lane * 64))));
            }
        }
        return result;
    }

    fn writeChildren(self: *Engine, id: u64, items: Items) !void {
        if (self.host.is_static) return error.NativeStaticViolation;
        const old_len = try self.checkedLength(childrenSlot(id));
        const start = childrenDataSlot(id);
        const first_tail = (items.len() + 3) / 4;
        const old_slots = (@as(u64, old_len) + 3) / 4;
        var index: u64 = first_tail;
        while (index < old_slots) : (index += 1) {
            try self.host.sstore(address, std.math.add(u256, start, index) catch return error.StorageSlotOverflow, 0);
        }
        try self.host.sstore(address, childrenSlot(id), items.len());
        index = 0;
        while (index < first_tail) : (index += 1) {
            var packed_word: u256 = 0;
            const begin = @as(usize, @intCast(index)) * 4;
            for (begin..@min(items.len(), begin + 4)) |i| packed_word |= items.get(i) << @as(u8, @intCast((i - begin) * 64));
            try self.host.sstore(address, std.math.add(u256, start, index) catch return error.StorageSlotOverflow, packed_word);
        }
    }

    fn exists(self: *Engine, raw_id: u64) !bool {
        const id = baseId(raw_id);
        if (builtin(id)) return true;
        if (policyType(id) > 3) return false;
        return (try self.host.sload(address, policySlot(id))) & exists_bit != 0;
    }

    fn authorized(self: *Engine, id: u64, account: u160) !bool {
        const Evaluation = struct { children: std.ArrayList(u64), next: usize = 1, kind: u8, inverted: bool };
        var frames: std.ArrayList(Evaluation) = .empty;
        defer {
            for (frames.items) |*frame| frame.children.deinit(self.host.tx.allocator);
            frames.deinit(self.host.tx.allocator);
        }
        var pending = id;
        // Native creation admits only simple children. Use an explicit stack
        // nevertheless: imported/corrupted storage cannot exhaust the host's
        // call stack. Every composite descent pays for its length and data.
        walk: while (true) {
            var current = pending;
            var inverted = false;
            var resolved = false;
            var evaluate = true;
            if (current & inverted_bit != 0) {
                current = baseId(current);
                if (try self.exists(current)) inverted = true else evaluate = false;
            }
            if (evaluate) {
                const kind = policyType(current);
                if (current == always_allow) {
                    resolved = true;
                } else if (current == always_block or kind > 3) {
                    resolved = false;
                } else if (kind < 2) {
                    const member = try self.host.sload(address, memberSlot(current, account));
                    if (member > 1) return self.failWord("Panic(uint256)", 0x21);
                    resolved = if (kind == 1) member == 1 else member == 0;
                } else {
                    var children = try self.readChildren(current);
                    if (children.items.len != 0) {
                        pending = children.items[0];
                        frames.append(self.host.tx.allocator, .{ .children = children, .kind = kind, .inverted = inverted }) catch |err| {
                            children.deinit(self.host.tx.allocator);
                            return err;
                        };
                        continue :walk;
                    }
                    children.deinit(self.host.tx.allocator);
                    resolved = kind == 3;
                }
                resolved = resolved != inverted;
            }
            while (frames.items.len != 0) {
                const frame = &frames.items[frames.items.len - 1];
                const short_circuit = if (frame.kind == 2) resolved else !resolved;
                if (short_circuit or frame.next == frame.children.items.len) {
                    if (!short_circuit) resolved = frame.kind == 3;
                    resolved = resolved != frame.inverted;
                    frame.children.deinit(self.host.tx.allocator);
                    frames.items.len -= 1;
                } else {
                    pending = frame.children.items[frame.next];
                    frame.next += 1;
                    continue :walk;
                }
            }
            return resolved;
        }
    }

    fn validateChildren(self: *Engine, items: Items) !void {
        if (items.len() < 2 or items.len() > 4) return self.fail("ChildPoliciesOutsideOfRange()");
        // Two passes preserve PolicyNotFound before InvalidChildPolicy over
        // the whole set. Stored words, including built-ins, must exist here.
        for (0..items.len()) |i| _ = try self.requireExisting(baseId(@intCast(items.get(i))));
        for (0..items.len()) |i| {
            const child: u64 = @intCast(items.get(i));
            if (builtin(baseId(child)) or composite(baseId(child))) return self.failWord("InvalidChildPolicy(uint64)", child);
        }
    }

    fn ensureInitialized(self: *Engine) !u64 {
        const value = try self.host.sload(address, counter_slot);
        if (value > std.math.maxInt(u64)) return self.failWord("Panic(uint256)", 0x11);
        const counter: u64 = @intCast(value);
        if (counter >= 2) return counter;
        try self.host.setCode(address, &.{0xef});
        try self.host.sstore(address, policySlot(always_allow), exists_bit);
        try self.host.sstore(address, policySlot(always_block), exists_bit);
        try self.host.sstore(address, counter_slot, 2);
        return 2;
    }

    fn createInner(self: *Engine, admin: u160, kind: u8) !u64 {
        const counter = try self.ensureInitialized();
        if (counter >= counter_mask) return self.failWord("Panic(uint256)", 0x11);
        try self.host.sstore(address, counter_slot, counter + 1);
        const id = makeId(kind, counter);
        try self.host.sstore(address, policySlot(id), exists_bit | @as(u256, admin));
        var data: [32]u8 = undefined;
        std.mem.writeInt(u256, &data, kind, .big);
        try self.host.log(address, &.{ comptime native.topic("PolicyCreated(uint64,address,uint8)"), id, self.caller }, &data);
        try self.host.log(address, &.{ comptime native.topic("PolicyAdminUpdated(uint64,address,address)"), id, 0, admin }, &.{});
        return id;
    }

    fn listEvent(self: *Engine, comptime signature: []const u8, id: u64, flag: ?bool, items: Items) !void {
        // Mutation guards cap membership batches at 64 and child sets at 4.
        std.debug.assert(items.len() <= 64);
        var data: [2144]u8 = undefined;
        var offset: usize = 0;
        if (flag) |value| {
            std.mem.writeInt(u256, data[0..32], @intFromBool(value), .big);
            offset = 32;
        }
        std.mem.writeInt(u256, data[offset..][0..32], offset + 32, .big);
        std.mem.writeInt(u256, data[offset + 32 ..][0..32], items.len(), .big);
        @memcpy(data[offset + 64 ..][0..items.bytes.len], items.bytes);
        try self.host.log(address, &.{ comptime native.topic(signature), id, self.caller }, data[0 .. offset + 64 + items.bytes.len]);
    }

    fn mutate(self: *Engine, request: Request) !native.Output {
        switch (request.method) {
            .create, .create_with_accounts, .create_composite => {
                if (request.account == 0) return self.fail("ZeroAddress()");
                const is_composite = request.method == .create_composite;
                if ((request.policy_type >= 2) != is_composite) return self.fail("IncompatiblePolicyType()");
                if (is_composite) {
                    try self.validateChildren(request.items);
                } else if (request.items.len() > 64) return self.failWord("BatchSizeTooLarge(uint256)", 64);
                const id = try self.createInner(request.account, request.policy_type);
                if (is_composite) {
                    try self.writeChildren(id, request.items);
                    try self.listEvent("CompositePolicyUpdated(uint64,address,uint64[])", id, null, request.items);
                } else if (request.method == .create_with_accounts) {
                    for (0..request.items.len()) |i| try self.host.sstore(address, memberSlot(id, @intCast(request.items.get(i))), 1);
                    if (request.policy_type == 1) {
                        try self.listEvent("AllowlistUpdated(uint64,address,bool,address[])", id, true, request.items);
                    } else try self.listEvent("BlocklistUpdated(uint64,address,bool,address[])", id, true, request.items);
                }
                return .{ .word = id };
            },
            .stage_admin => {
                _ = try self.requireAdmin(request.id);
                try self.host.sstore(address, pendingSlot(request.id), request.account);
                try self.host.log(address, &.{ comptime native.topic("PolicyAdminStaged(uint64,address,address)"), request.id, self.caller, request.account }, &.{});
            },
            .finalize_admin => {
                const policy = try self.requireExisting(request.id);
                const pending: u160 = @truncate(try self.host.sload(address, pendingSlot(request.id)));
                if (pending == 0) return self.fail("NoPendingAdmin()");
                if (pending != self.caller) return self.fail("Unauthorized()");
                try self.host.sstore(address, policySlot(request.id), exists_bit | @as(u256, self.caller));
                try self.host.sstore(address, pendingSlot(request.id), 0);
                try self.host.log(address, &.{ comptime native.topic("PolicyAdminUpdated(uint64,address,address)"), request.id, @as(u160, @truncate(policy)), self.caller }, &.{});
            },
            .renounce_admin => {
                _ = try self.requireAdmin(request.id);
                try self.host.sstore(address, policySlot(request.id), exists_bit);
                try self.host.sstore(address, pendingSlot(request.id), 0);
                try self.host.log(address, &.{ comptime native.topic("PolicyAdminUpdated(uint64,address,address)"), request.id, self.caller, 0 }, &.{});
            },
            .update_composite, .update_allowlist, .update_blocklist => {
                const policy = try self.requireExisting(request.id);
                const matches = switch (request.method) {
                    .update_composite => composite(request.id),
                    .update_allowlist => policyType(request.id) == 1,
                    .update_blocklist => policyType(request.id) == 0,
                    else => unreachable,
                };
                if (!matches) return self.fail("IncompatiblePolicyType()");
                if (@as(u160, @truncate(policy)) != self.caller) return self.fail("Unauthorized()");
                if (request.method == .update_composite) {
                    try self.validateChildren(request.items);
                    try self.writeChildren(request.id, request.items);
                    try self.listEvent("CompositePolicyUpdated(uint64,address,uint64[])", request.id, null, request.items);
                } else {
                    if (request.items.len() > 64) return self.failWord("BatchSizeTooLarge(uint256)", 64);
                    for (0..request.items.len()) |i| try self.host.sstore(address, memberSlot(request.id, @intCast(request.items.get(i))), @intFromBool(request.flag));
                    if (request.method == .update_allowlist) {
                        try self.listEvent("AllowlistUpdated(uint64,address,bool,address[])", request.id, request.flag, request.items);
                    } else try self.listEvent("BlocklistUpdated(uint64,address,bool,address[])", request.id, request.flag, request.items);
                }
            },
            else => unreachable,
        }
        return .none;
    }

    fn view(self: *Engine, request: Request, output: *std.ArrayList(u8)) !native.Output {
        const id = baseId(request.id);
        switch (request.method) {
            .is_authorized => return .{ .word = @intFromBool(try self.authorized(request.id, request.account)) },
            .min_children => return .{ .word = 2 },
            .max_children => return .{ .word = 4 },
            .invert => return .{ .word = request.id ^ inverted_bit },
            .exists => return .{ .word = @intFromBool(try self.exists(request.id)) },
            .admin => {
                if (policyType(id) > 3) return .{ .word = 0 };
                const policy = try self.host.sload(address, policySlot(id));
                return .{ .word = if (policy & exists_bit == 0) 0 else @as(u160, @truncate(policy)) };
            },
            .pending_admin => return .{ .word = if (policyType(id) > 3 or builtin(id)) 0 else @as(u160, @truncate(try self.host.sload(address, pendingSlot(id)))) },
            .children => {
                var children: std.ArrayList(u64) = if (composite(id)) try self.readChildren(id) else .empty;
                defer children.deinit(self.host.tx.allocator);
                const start = output.items.len;
                try output.resize(self.host.tx.allocator, start + 64 + children.items.len * 32);
                std.mem.writeInt(u256, output.items[start..][0..32], 32, .big);
                std.mem.writeInt(u256, output.items[start + 32 ..][0..32], children.items.len, .big);
                for (children.items, 0..) |child, i| std.mem.writeInt(u256, output.items[start + 64 + i * 32 ..][0..32], child, .big);
                return .{ .bytes = output.items[start..] };
            },
            else => unreachable,
        }
    }

    fn dispatch(self: *Engine, call: Call, calldata: []const u8, output: *std.ArrayList(u8)) !native.Output {
        if (!call.direct_call) return self.fail("DelegateCallNotAllowed()");
        if (call.call_value != 0) return self.fail("NonPayable()");
        try self.host.meter.charge(native.calldataCost(@intCast(calldata.len)));
        const request = decode(calldata) orelse {
            self.failure = .{ .selector = if (calldata.len < 4) 0 else std.mem.readInt(u32, calldata[0..4], .big) };
            return error.NativeRevert;
        };
        if (request.method.isView()) return self.view(request, output);
        const active = try self.host.sload(activation.address, activation.featureSlot(activation.Feature.policy_registry.id()));
        if (active > 1) return self.failWord("Panic(uint256)", 0x21);
        if (active == 0) return self.failWord("FeatureNotActivated(bytes32)", activation.Feature.policy_registry.id());
        return self.mutate(request);
    }
};

/// Appends ABI bytes to caller-owned output allocated with tx.allocator.
/// Native failure leaves completed
/// journal operations for enclosing-frame rollback; host errors restore the
/// whole invocation and the prior output length. Successful refunds publish
/// once to the transaction. The returned byte slice borrows the output buffer.
pub fn run(tx: *Transaction, call: Call, calldata: []const u8, output: *std.ArrayList(u8)) !Result {
    if (tx.finished) return error.TransactionFinished;
    const start = output.items.len;
    errdefer output.items.len = start;
    const checkpoint = try tx.checkpoint();
    errdefer tx.revertCheckpoint(checkpoint) catch unreachable;
    var engine: Engine = .{ .host = .init(tx, call), .caller = call.caller };
    var reverted = false;
    const payload = engine.dispatch(call, calldata, output) catch |err| switch (err) {
        error.NativeOutOfGas => {
            output.items.len = start;
            try tx.commitCheckpoint(checkpoint);
            return .{ .status = .exception, .gas_used = 0, .output = .none };
        },
        error.NativeRevert, error.NativeStaticViolation => value: {
            reverted = true;
            break :value if (err == error.NativeStaticViolation) native.Output.none else engine.failure;
        },
        else => return err,
    };
    switch (payload) {
        .bytes => {},
        else => {
            var buffer: [36]u8 = undefined;
            try output.appendSlice(tx.allocator, payload.encode(&buffer));
        },
    }
    const result = engine.host.meter.result(.{ .reverted = reverted, .output = .{ .bytes = output.items[start..] } });
    if (result.status == .success) try tx.addRefund(result.gas_refund);
    try tx.commitCheckpoint(checkpoint);
    return result;
}

/// In-process token policy calls share the caller's meter/journal, without ABI
/// dispatch charges or a second refund publication. Policy panics remain typed
/// native reverts for the calling token to forward.
pub fn authorize(host: *native.Host, id: u64, account: u160) !native.Outcome {
    var engine: Engine = .{ .host = host.*, .caller = 0 };
    defer host.* = engine.host;
    const allowed = engine.authorized(id, account) catch |err| switch (err) {
        error.NativeRevert => return .revert(engine.failure),
        else => return err,
    };
    return .{ .output = .{ .word = @intFromBool(allowed) } };
}

pub fn policyExists(host: *native.Host, id: u64) !bool {
    var engine: Engine = .{ .host = host.*, .caller = 0 };
    defer host.* = engine.host;
    return engine.exists(id);
}
