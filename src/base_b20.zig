// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! Shared Denim B-20 logic. The pinned asset/stablecoin common operations are
//! identical; variant extensions share this meter, journal and caller output.
const std = @import("std");
const abi = @import("base_abi.zig");
const wire = @import("base_b20_abi.zig");
const native = @import("base_native.zig");
const storage = @import("base_storage.zig");
const policy = @import("base_policy.zig");
const Transaction = @import("transaction.zig").Transaction;
const recovery = @import("crypto/recovery.zig");

pub const namespace: u256 = 0xc78b71fee795ddd74aff64ea9b2474194c938c3196430e10bb5f01ed48434000;
pub const stablecoin_namespace: u256 = 0x35827975a06ca0e9367ea3129b19441d45d0ca58e30b7693f09e73d0943d6200;
pub const asset_namespace: u256 = 0xfdc6d4552d1286ade4d9facdbf0fb50d2ec9b89a90e104f26fd277585e374b00;
pub const factory_address: u160 = 0xb20f000000000000000000000000000000000000;
pub const max_supply_cap: u256 = std.math.maxInt(u128);
pub const Variant = enum { asset, stablecoin };
pub const Environment = struct { chain_id: u64 = 8453, timestamp: u256 = 0 };
pub const Method = wire.Method;
pub const Call = native.Call;
pub const Result = native.Result;

pub const Role = enum(u256) {
    default_admin = 0,
    mint = native.topic("MINT_ROLE"),
    burn = native.topic("BURN_ROLE"),
    burn_blocked = native.topic("BURN_BLOCKED_ROLE"),
    seize = native.topic("SEIZE_ROLE"),
    pause = native.topic("PAUSE_ROLE"),
    unpause = native.topic("UNPAUSE_ROLE"),
    metadata = native.topic("METADATA_ROLE"),

    pub fn id(self: Role) u256 {
        return @backingInt(self);
    }
};
pub const Scope = enum(u256) {
    transfer_sender = native.topic("TRANSFER_SENDER_POLICY"),
    transfer_receiver = native.topic("TRANSFER_RECEIVER_POLICY"),
    transfer_executor = native.topic("TRANSFER_EXECUTOR_POLICY"),
    mint_receiver = native.topic("MINT_RECEIVER_POLICY"),
    seize_exempt = native.topic("SEIZE_EXEMPT_POLICY"),
    seize_receiver = native.topic("SEIZE_RECEIVER_POLICY"),

    pub fn id(self: Scope) u256 {
        return @backingInt(self);
    }

    pub fn location(self: Scope) struct { slot: u256, shift: u8 } {
        return switch (self) {
            .transfer_sender => .{ .slot = namespace + 9, .shift = 0 },
            .transfer_receiver => .{ .slot = namespace + 9, .shift = 64 },
            .transfer_executor => .{ .slot = namespace + 9, .shift = 128 },
            .mint_receiver => .{ .slot = namespace + 10, .shift = 0 },
            .seize_exempt => .{ .slot = namespace + 14, .shift = 0 },
            .seize_receiver => .{ .slot = namespace + 14, .shift = 64 },
        };
    }
};

pub fn balanceSlot(account: u160) u256 {
    return native.mappingSlot(account, namespace + 4);
}
pub fn allowanceSlot(owner: u160, spender: u160) u256 {
    return native.mappingSlot(spender, native.mappingSlot(owner, namespace + 5));
}
pub fn roleSlot(role: u256, account: u160) u256 {
    return native.mappingSlot(account, native.mappingSlot(role, namespace + 6));
}
pub fn roleAdminSlot(role: u256) u256 {
    return native.mappingSlot(role, namespace + 7);
}
pub fn nonceSlot(account: u160) u256 {
    return native.mappingSlot(account, namespace + 13);
}

/// The factory creates this adapter with privileged=true and its own caller;
/// ordinary native dispatch always uses privileged=false. No EVM frame is
/// synthesized for factory init calls, and the same gas/refund meter is shared.
pub const Token = struct {
    host: *native.Host,
    owner: u160,
    variant: Variant,
    environment: Environment,
    caller: u160,
    privileged: bool = false,
    output: *std.ArrayList(u8),
    output_start: usize,

    pub fn fail(self: *Token, comptime signature: []const u8, arguments: []const u256) error{ NativeRevert, OutOfMemory } {
        self.encodeError(comptime native.selector(signature), arguments) catch return error.OutOfMemory;
        return error.NativeRevert;
    }

    pub fn panic(self: *Token, code: u8) error{ NativePanic, OutOfMemory } {
        self.encodeError(comptime native.selector("Panic(uint256)"), &.{code}) catch return error.OutOfMemory;
        return error.NativePanic;
    }

    pub fn failBytes(self: *Token, comptime signature: []const u8, bytes: []const u8) !void {
        self.output.items.len = self.output_start;
        var selector: [4]u8 = undefined;
        std.mem.writeInt(u32, &selector, comptime native.selector(signature), .big);
        try self.output.appendSlice(self.host.tx.allocator, &selector);
        const encoder = try abi.Encoder.init(self.host.tx.allocator, self.output, 1);
        try encoder.dynamicBytes(0, bytes);
        return error.NativeRevert;
    }

    pub fn failSelector(self: *Token, selector: u32, arguments: []const u256) error{ NativeAbiFailure, OutOfMemory } {
        self.encodeError(selector, arguments) catch return error.OutOfMemory;
        return error.NativeAbiFailure;
    }

    fn encodeError(self: *Token, selector: u32, arguments: []const u256) error{OutOfMemory}!void {
        self.output.items.len = self.output_start;
        const words_size = std.math.mul(usize, arguments.len, 32) catch return error.OutOfMemory;
        const body_size = std.math.add(usize, 4, words_size) catch return error.OutOfMemory;
        const length = std.math.add(usize, self.output_start, body_size) catch return error.OutOfMemory;
        self.output.resize(self.host.tx.allocator, length) catch return error.OutOfMemory;
        std.mem.writeInt(u32, self.output.items[self.output_start..][0..4], selector, .big);
        for (arguments, 0..) |argument, i| std.mem.writeInt(u256, self.output.items[self.output_start + 4 + i * 32 ..][0..32], argument, .big);
    }

    fn forward(self: *Token, output: native.Output) error{ NativeRevert, NativePanic, OutOfMemory } {
        self.output.items.len = self.output_start;
        var bytes: [36]u8 = undefined;
        self.output.appendSlice(self.host.tx.allocator, output.encode(&bytes)) catch return error.OutOfMemory;
        if (output == .error_word and output.error_word.selector == comptime native.selector("Panic(uint256)")) return error.NativePanic;
        return error.NativeRevert;
    }

    pub fn get(self: *Token, slot: u256) !u256 {
        return self.host.sload(self.owner, slot);
    }
    pub fn set(self: *Token, slot: u256, value: u256) !void {
        return self.host.sstore(self.owner, slot, value);
    }
    pub fn getBool(self: *Token, slot: u256) !bool {
        const value = try self.get(slot);
        if (value > 1) return self.panic(0x21);
        return value == 1;
    }
    pub fn ensureRole(self: *Token, role: u256) !void {
        if (!try self.getBool(roleSlot(role, self.caller))) return self.fail("AccessControlUnauthorizedAccount(address,bytes32)", &.{ self.caller, role });
    }
    pub fn ensureNotPaused(self: *Token, feature: u8) !void {
        if ((try self.get(namespace + 11)) & (@as(u256, 1) << @as(u8, feature)) != 0) return self.fail("ContractPaused(uint8)", &.{feature});
    }
    fn ensureRecipient(self: *Token, account: u160) !void {
        if (account == 0 or account == self.owner) return self.fail("InvalidReceiver(address)", &.{account});
    }

    fn scope(self: *Token, id: u256) !Scope {
        return std.enums.fromInt(Scope, id) orelse return self.fail("UnsupportedPolicyType(bytes32)", &.{id});
    }
    fn policyId(self: *Token, selected: Scope) !u64 {
        const at = selected.location();
        return @truncate((try self.get(at.slot)) >> at.shift);
    }
    fn setPolicyId(self: *Token, selected: Scope, id: u64) !void {
        const at = selected.location();
        const previous = try self.get(at.slot);
        const mask = @as(u256, std.math.maxInt(u64)) << at.shift;
        try self.set(at.slot, (previous & ~mask) | (@as(u256, id) << at.shift));
    }
    fn authorized(self: *Token, id: u64, account: u160) !bool {
        const outcome = try policy.authorize(self.host, id, account);
        if (outcome.reverted) return self.forward(outcome.output);
        return outcome.output.word != 0;
    }
    fn ensurePolicyId(self: *Token, selected: Scope, id: u64, account: u160) !void {
        if (!try self.authorized(id, account)) return self.fail("PolicyForbids(bytes32,uint64)", &.{ selected.id(), id });
    }
    fn ensurePolicy(self: *Token, selected: Scope, account: u160) !void {
        try self.ensurePolicyId(selected, try self.policyId(selected), account);
    }

    pub fn emit(self: *Token, comptime signature: []const u8, indexed: []const u256, words: []const u256) !void {
        std.debug.assert(indexed.len <= 3 and words.len <= 3);
        var topics: [4]u256 = undefined;
        topics[0] = comptime native.topic(signature);
        @memcpy(topics[1..][0..indexed.len], indexed);
        var data: [96]u8 = undefined;
        for (words, 0..) |value, i| std.mem.writeInt(u256, data[i * 32 ..][0..32], value, .big);
        try self.host.log(self.owner, topics[0 .. indexed.len + 1], data[0 .. words.len * 32]);
    }
    fn memo(self: *Token, value: u256) !void {
        try self.emit("Memo(address,bytes32)", &.{ self.caller, value }, &.{});
    }
    fn moveBalance(self: *Token, from: u160, to: u160, amount: u256) !void {
        const before = try self.get(balanceSlot(from));
        if (before < amount) return self.fail("InsufficientBalance(address,uint256,uint256)", &.{ from, before, amount });
        try self.set(balanceSlot(from), before - amount);
        const received = std.math.add(u256, try self.get(balanceSlot(to)), amount) catch return error.NativeIntegerOverflow;
        try self.set(balanceSlot(to), received);
        try self.emit("Transfer(address,address,uint256)", &.{ from, to }, &.{amount});
    }
    fn transferInner(self: *Token, from: u160, to: u160, amount: u256) !void {
        if (!self.privileged) {
            const packed_policies = try self.get(namespace + 9);
            const sender: u64 = @truncate(packed_policies);
            const receiver: u64 = @truncate(packed_policies >> 64);
            const executor: u64 = @truncate(packed_policies >> 128);
            try self.ensurePolicyId(.transfer_executor, executor, self.caller);
            if (self.caller != from or executor != sender) try self.ensurePolicyId(.transfer_sender, sender, from);
            try self.ensurePolicyId(.transfer_receiver, receiver, to);
        }
        try self.moveBalance(from, to, amount);
    }
    fn transfer(self: *Token, to: u160, amount: u256) !void {
        try self.ensureNotPaused(0);
        try self.ensureRecipient(to);
        if (self.caller == 0) return self.fail("InvalidSender(address)", &.{self.caller});
        try self.transferInner(self.caller, to, amount);
    }
    fn transferFrom(self: *Token, from: u160, to: u160, amount: u256) !void {
        try self.ensureNotPaused(0);
        try self.ensureRecipient(to);
        if (from == 0) return self.fail("InvalidSender(address)", &.{from});
        const allowed = try self.get(allowanceSlot(from, self.caller));
        if (allowed != std.math.maxInt(u256) and allowed < amount) return self.fail("InsufficientAllowance(address,uint256,uint256)", &.{ self.caller, allowed, amount });
        try self.transferInner(from, to, amount);
        if (allowed != std.math.maxInt(u256)) try self.set(allowanceSlot(from, self.caller), allowed - amount);
    }
    fn approve(self: *Token, owner: u160, spender: u160, amount: u256) !void {
        if (owner == 0) return self.fail("InvalidApprover(address)", &.{owner});
        if (spender == 0) return self.fail("InvalidSpender(address)", &.{spender});
        try self.set(allowanceSlot(owner, spender), amount);
        try self.emit("Approval(address,address,uint256)", &.{ owner, spender }, &.{amount});
    }
    pub fn mint(self: *Token, to: u160, amount: u256) !void {
        try self.ensureNotPaused(1);
        if (!self.privileged) try self.ensureRole(Role.mint.id());
        try self.ensureRecipient(to);
        try self.ensurePolicy(.mint_receiver, to);
        const supply = try self.get(namespace + 3);
        const cap = try self.get(namespace + 12);
        const next = std.math.add(u256, supply, amount) catch return error.NativeIntegerOverflow;
        if (next > cap) return self.fail("SupplyCapExceeded(uint256,uint256)", &.{ cap, next });
        try self.set(namespace + 3, next);
        const balance = std.math.add(u256, try self.get(balanceSlot(to)), amount) catch return error.NativeIntegerOverflow;
        try self.set(balanceSlot(to), balance);
        try self.emit("Transfer(address,address,uint256)", &.{ 0, to }, &.{amount});
    }
    fn burnInner(self: *Token, from: u160, amount: u256) !void {
        const balance = try self.get(balanceSlot(from));
        if (balance < amount) return self.fail("InsufficientBalance(address,uint256,uint256)", &.{ from, balance, amount });
        try self.set(balanceSlot(from), balance - amount);
        const supply = try self.get(namespace + 3);
        if (supply < amount) return error.NativeIntegerOverflow;
        try self.set(namespace + 3, supply - amount);
        try self.emit("Transfer(address,address,uint256)", &.{ from, 0 }, &.{amount});
    }
    fn burn(self: *Token, amount: u256) !void {
        try self.ensureNotPaused(2);
        try self.ensureRole(Role.burn.id());
        try self.burnInner(self.caller, amount);
    }
    fn burnBlocked(self: *Token, from: u160, amount: u256) !void {
        try self.ensureNotPaused(2);
        if (!self.privileged) try self.ensureRole(Role.burn_blocked.id());
        if (try self.authorized(try self.policyId(.transfer_sender), from)) return self.fail("AccountNotBlocked(address)", &.{from});
        try self.burnInner(from, amount);
        try self.emit("BurnedBlocked(address,address,uint256)", &.{ self.caller, from }, &.{amount});
    }
    fn seize(self: *Token, from: u160, to: u160, amount: u256, value: u256) !void {
        try self.ensureNotPaused(3);
        try self.ensureRole(Role.seize.id());
        try self.ensureRecipient(to);
        if (from == 0) return self.fail("InvalidSender(address)", &.{from});
        if (from == to) return self.fail("InvalidReceiver(address)", &.{to});
        if (try self.authorized(try self.policyId(.seize_exempt), from)) return self.fail("AccountNotSeizable(address)", &.{from});
        try self.ensurePolicy(.seize_receiver, to);
        try self.moveBalance(from, to, amount);
        try self.memo(value);
        try self.emit("Seized(address,address,address,uint256)", &.{ self.caller, from, to }, &.{amount});
    }

    fn pause(self: *Token, features: abi.Words, paused: bool) !void {
        if (!self.privileged) try self.ensureRole(if (paused) Role.pause.id() else Role.unpause.id());
        if (features.len() == 0) return self.fail("EmptyFeatureSet()", &.{});
        var next = try self.get(namespace + 11);
        for (0..features.len()) |i| {
            const mask = @as(u256, 1) << @as(u8, @intCast(features.get(i)));
            if (paused) next |= mask else next &= ~mask;
        }
        try self.set(namespace + 11, next);
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(self.host.tx.allocator);
        const encoder = try abi.Encoder.init(self.host.tx.allocator, &data, 1);
        encoder.set(0, 32);
        try abi.appendWord(self.host.tx.allocator, &data, features.len());
        try data.appendSlice(self.host.tx.allocator, features.bytes);
        const event = if (paused) comptime native.topic("Paused(address,uint8[])") else comptime native.topic("Unpaused(address,uint8[])");
        try self.host.log(self.owner, &.{ event, self.caller }, data.items);
    }

    fn ensureAdminMutations(self: *Token) !void {
        if (try self.get(namespace + 8) == 0) return self.fail("AccessControlUnauthorizedAccount(address,bytes32)", &.{ self.caller, 0 });
    }
    pub fn grantUnchecked(self: *Token, role: u256, account: u160, sender: u160) !void {
        if (try self.getBool(roleSlot(role, account))) return;
        try self.set(roleSlot(role, account), 1);
        if (role == 0) {
            const count = std.math.add(u256, try self.get(namespace + 8), 1) catch return error.NativeIntegerOverflow;
            try self.set(namespace + 8, count);
        }
        try self.emit("RoleGranted(bytes32,address,address)", &.{ role, account, sender }, &.{});
    }
    fn revokeUnchecked(self: *Token, role: u256, account: u160) !void {
        if (!try self.getBool(roleSlot(role, account))) return;
        try self.set(roleSlot(role, account), 0);
        if (role == 0) {
            const count = try self.get(namespace + 8);
            if (count == 0) return error.NativeIntegerOverflow;
            try self.set(namespace + 8, count - 1);
        }
        try self.emit("RoleRevoked(bytes32,address,address)", &.{ role, account, self.caller }, &.{});
    }
    fn grant(self: *Token, role: u256, account: u160) !void {
        if (role == 0 or !self.privileged) try self.ensureAdminMutations();
        if (!self.privileged) try self.ensureRole(try self.get(roleAdminSlot(role)));
        try self.grantUnchecked(role, account, self.caller);
    }
    fn revoke(self: *Token, role: u256, account: u160) !void {
        if (!self.privileged) {
            try self.ensureAdminMutations();
            try self.ensureRole(try self.get(roleAdminSlot(role)));
        }
        if (role == 0 and try self.getBool(roleSlot(role, account)) and try self.get(namespace + 8) == 1) return self.fail("LastAdminCannotRenounce()", &.{});
        try self.revokeUnchecked(role, account);
    }
    fn renounce(self: *Token, role: u256, confirmation: u160) !void {
        if (confirmation != self.caller) return self.fail("AccessControlBadConfirmation()", &.{});
        if (role == 0 and try self.getBool(roleSlot(role, self.caller)) and try self.get(namespace + 8) == 1) return self.fail("LastAdminCannotRenounce()", &.{});
        try self.revokeUnchecked(role, self.caller);
    }
    fn renounceLast(self: *Token) !void {
        try self.ensureRole(0);
        if (try self.get(namespace + 8) != 1) return self.fail("NotSoleAdmin()", &.{});
        try self.revokeUnchecked(0, self.caller);
        try self.emit("LastAdminRenounced(address)", &.{self.caller}, &.{});
    }
    fn setRoleAdmin(self: *Token, role: u256, new_admin: u256) !void {
        const previous = try self.get(roleAdminSlot(role));
        if (!self.privileged) {
            try self.ensureAdminMutations();
            try self.ensureRole(previous);
        }
        try self.set(roleAdminSlot(role), new_admin);
        try self.emit("RoleAdminChanged(bytes32,bytes32,bytes32)", &.{ role, previous, new_admin }, &.{});
    }
    fn updatePolicy(self: *Token, raw_scope: u256, id: u64) !void {
        if (!self.privileged) try self.ensureRole(0);
        const selected = try self.scope(raw_scope);
        if (!try policy.policyExists(self.host, id)) return self.fail("PolicyNotFound(uint64)", &.{id});
        const previous = try self.policyId(selected);
        try self.setPolicyId(selected, id);
        try self.emit("PolicyUpdated(bytes32,uint64,uint64)", &.{raw_scope}, &.{ previous, id });
    }
    fn updateCap(self: *Token, cap: u256) !void {
        if (!self.privileged) try self.ensureRole(0);
        const supply = try self.get(namespace + 3);
        if (cap < supply or cap > max_supply_cap) return self.fail("InvalidSupplyCap(uint256,uint256)", &.{ supply, cap });
        const previous = try self.get(namespace + 12);
        try self.set(namespace + 12, cap);
        try self.emit("SupplyCapUpdated(address,uint256,uint256)", &.{self.caller}, &.{ previous, cap });
    }
    fn updateText(self: *Token, slot: u256, value: []const u8, method: Method) !void {
        if (!self.privileged) try self.ensureRole(Role.metadata.id());
        try storage.writeBytes(self.host, self.owner, slot, value);
        if (method == .updateContractURI) return self.emit("ContractURIUpdated()", &.{}, &.{});
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(self.host.tx.allocator);
        const encoder = try abi.Encoder.init(self.host.tx.allocator, &data, 1);
        try encoder.dynamicBytes(0, value);
        const event = if (method == .updateName) comptime native.topic("NameUpdated(address,string)") else comptime native.topic("SymbolUpdated(address,string)");
        try self.host.log(self.owner, &.{ event, self.caller }, data.items);
        if (method == .updateName) try self.emit("EIP712DomainChanged()", &.{}, &.{});
    }
    fn domainSeparator(self: *Token) !u256 {
        var name = try storage.readString(self.host, self.owner, namespace);
        defer name.deinit(self.host.tx.allocator);
        const name_hash = try self.host.meteredHash(name.items);
        const version_hash = try self.host.meteredHash("1");
        var encoded: [160]u8 = undefined;
        std.mem.writeInt(u256, encoded[0..32], comptime native.topic("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"), .big);
        std.mem.writeInt(u256, encoded[32..64], name_hash, .big);
        std.mem.writeInt(u256, encoded[64..96], version_hash, .big);
        std.mem.writeInt(u256, encoded[96..128], self.environment.chain_id, .big);
        std.mem.writeInt(u256, encoded[128..160], self.owner, .big);
        return self.host.meteredHash(&encoded);
    }
    fn permit(self: *Token, request: wire.Request) !void {
        const args = request.words;
        if (self.environment.timestamp > args[3]) return self.fail("ExpiredSignature(uint256)", &.{args[3]});
        const domain = try self.domainSeparator();
        const nonce = try self.get(nonceSlot(request.account(0)));
        var encoded: [192]u8 = undefined;
        std.mem.writeInt(u256, encoded[0..32], comptime native.topic("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"), .big);
        for ([_]u256{ args[0], args[1], args[2], nonce, args[3] }, 1..) |value, index| std.mem.writeInt(u256, encoded[index * 32 ..][0..32], value, .big);
        const struct_hash = try self.host.meteredHash(&encoded);
        var message: [66]u8 = undefined;
        message[0..2].* = .{ 0x19, 0x01 };
        std.mem.writeInt(u256, message[2..34], domain, .big);
        std.mem.writeInt(u256, message[34..66], struct_hash, .big);
        var digest: [32]u8 = undefined;
        std.mem.writeInt(u256, &digest, try self.host.meteredHash(&message), .big);
        try self.host.meter.charge(3000);
        const signer: u160 = if (args[4] == 27 or args[4] == 28) recovery.recover(digest, @intCast(args[4] - 27), args[5], args[6]) orelse 0 else 0;
        if (signer == 0 or signer != args[0]) return self.fail("InvalidSigner(address,address)", &.{ signer, args[0] });
        const current = try self.get(nonceSlot(request.account(0)));
        try self.set(nonceSlot(request.account(0)), std.math.add(u256, current, 1) catch return error.NativeIntegerOverflow);
        try self.approve(request.account(0), request.account(1), args[2]);
    }

    pub fn returnWord(self: *Token, value: u256) !void {
        try abi.appendWord(self.host.tx.allocator, self.output, value);
    }
    pub fn returnString(self: *Token, slot: u256) !void {
        var value = try storage.readString(self.host, self.owner, slot);
        defer value.deinit(self.host.tx.allocator);
        const encoder = try abi.Encoder.init(self.host.tx.allocator, self.output, 1);
        try encoder.dynamicBytes(0, value.items);
    }
    fn returnDomain(self: *Token) !void {
        var name = try storage.readString(self.host, self.owner, namespace);
        defer name.deinit(self.host.tx.allocator);
        const encoder = try abi.Encoder.init(self.host.tx.allocator, self.output, 7);
        encoder.set(0, @as(u256, 15) << 248);
        try encoder.dynamicBytes(1, name.items);
        try encoder.dynamicBytes(2, "1");
        encoder.set(3, self.environment.chain_id);
        encoder.set(4, self.owner);
        try encoder.dynamicWords(6, &.{});
    }
    fn returnPaused(self: *Token) !void {
        const value = try self.get(namespace + 11);
        var features: [4]u256 = undefined;
        var length: usize = 0;
        for (0..4) |feature| if (value & (@as(u256, 1) << @as(u8, @intCast(feature))) != 0) {
            features[length] = feature;
            length += 1;
        };
        const encoder = try abi.Encoder.init(self.host.tx.allocator, self.output, 1);
        try encoder.dynamicWords(0, features[0..length]);
    }

    /// Factory init calls enter here directly and share its checkpoint/meter.
    pub fn route(self: *Token, calldata: []const u8) !void {
        const request = try self.decode(calldata);
        if (request.method == .announce) return @import("base_asset.zig").announce(self, request);
        return self.routeDecoded(request);
    }

    fn decode(self: *Token, calldata: []const u8) !wire.Request {
        return wire.decode(calldata, if (self.variant == .asset) .asset else .stablecoin) orelse return self.failSelector(if (calldata.len < 4) 0 else std.mem.readInt(u32, calldata[0..4], .big), &.{});
    }

    /// Announcement recursion is excluded before any nested ABI dispatch.
    pub fn routeNested(self: *Token, calldata: []const u8) !void {
        const request = try self.decode(calldata);
        if (request.method == .announce) return self.fail("AnnouncementInProgress()", &.{});
        return self.routeDecoded(request);
    }

    fn routeDecoded(self: *Token, request: wire.Request) !void {
        if (request.method.surface() == .asset) return @import("base_asset.zig").execute(self, request);
        const args = request.words;
        switch (request.method) {
            .DEFAULT_ADMIN_ROLE => try self.returnWord(0),
            .MINT_ROLE => try self.returnWord(Role.mint.id()),
            .BURN_ROLE => try self.returnWord(Role.burn.id()),
            .BURN_BLOCKED_ROLE => try self.returnWord(Role.burn_blocked.id()),
            .SEIZE_ROLE => try self.returnWord(Role.seize.id()),
            .PAUSE_ROLE => try self.returnWord(Role.pause.id()),
            .UNPAUSE_ROLE => try self.returnWord(Role.unpause.id()),
            .METADATA_ROLE => try self.returnWord(Role.metadata.id()),
            .TRANSFER_SENDER_POLICY => try self.returnWord(Scope.transfer_sender.id()),
            .TRANSFER_RECEIVER_POLICY => try self.returnWord(Scope.transfer_receiver.id()),
            .TRANSFER_EXECUTOR_POLICY => try self.returnWord(Scope.transfer_executor.id()),
            .MINT_RECEIVER_POLICY => try self.returnWord(Scope.mint_receiver.id()),
            .SEIZE_EXEMPT_POLICY => try self.returnWord(Scope.seize_exempt.id()),
            .SEIZE_RECEIVER_POLICY => try self.returnWord(Scope.seize_receiver.id()),
            .name => try self.returnString(namespace),
            .symbol => try self.returnString(namespace + 1),
            .contractURI => try self.returnString(namespace + 2),
            .currency => {
                if (self.variant != .stablecoin) return self.failSelector(@backingInt(request.method), &.{});
                try self.returnString(stablecoin_namespace);
            },
            .decimals => {
                var value: u256 = 6;
                if (self.variant == .asset) {
                    value = try self.get(asset_namespace);
                    if (value > 255) return error.NativeIntegerOverflow;
                    if (value == 0) value = 6;
                }
                try self.returnWord(value);
            },
            .totalSupply => try self.returnWord(try self.get(namespace + 3)),
            .balanceOf => try self.returnWord(try self.get(balanceSlot(request.account(0)))),
            .allowance => try self.returnWord(try self.get(allowanceSlot(request.account(0), request.account(1)))),
            .supplyCap => try self.returnWord(try self.get(namespace + 12)),
            .nonces => try self.returnWord(try self.get(nonceSlot(request.account(0)))),
            .hasRole => try self.returnWord(@intFromBool(try self.getBool(roleSlot(args[0], request.account(1))))),
            .getRoleAdmin => try self.returnWord(try self.get(roleAdminSlot(args[0]))),
            .isPaused => try self.returnWord(@intFromBool((try self.get(namespace + 11)) & (@as(u256, 1) << @as(u8, @intCast(args[0]))) != 0)),
            .pausedFeatures => try self.returnPaused(),
            .policyId => try self.returnWord(try self.policyId(try self.scope(args[0]))),
            .DOMAIN_SEPARATOR => try self.returnWord(try self.domainSeparator()),
            .eip712Domain => try self.returnDomain(),
            .transfer, .transferWithMemo => {
                try self.transfer(request.account(0), args[1]);
                if (request.method == .transferWithMemo) try self.memo(args[2]);
                try self.returnWord(1);
            },
            .transferFrom, .transferFromWithMemo => {
                try self.transferFrom(request.account(0), request.account(1), args[2]);
                if (request.method == .transferFromWithMemo) try self.memo(args[3]);
                try self.returnWord(1);
            },
            .approve => {
                try self.approve(self.caller, request.account(0), args[1]);
                try self.returnWord(1);
            },
            .mint, .mintWithMemo => {
                try self.mint(request.account(0), args[1]);
                if (request.method == .mintWithMemo) try self.memo(args[2]);
            },
            .burn, .burnWithMemo => {
                try self.burn(args[0]);
                if (request.method == .burnWithMemo) try self.memo(args[1]);
            },
            .burnBlocked => try self.burnBlocked(request.account(0), args[1]),
            .seizeWithMemo => try self.seize(request.account(0), request.account(1), args[2], args[3]),
            .pause, .unpause => try self.pause(request.features(0), request.method == .pause),
            .updateName => try self.updateText(namespace, request.text(0), request.method),
            .updateSymbol => try self.updateText(namespace + 1, request.text(0), request.method),
            .updateContractURI => try self.updateText(namespace + 2, request.text(0), request.method),
            .grantRole => try self.grant(args[0], request.account(1)),
            .revokeRole => try self.revoke(args[0], request.account(1)),
            .renounceRole => try self.renounce(args[0], request.account(1)),
            .renounceLastAdmin => try self.renounceLast(),
            .setRoleAdmin => try self.setRoleAdmin(args[0], args[1]),
            .updatePolicy => try self.updatePolicy(args[0], @intCast(args[1])),
            .updateSupplyCap => try self.updateCap(args[0]),
            .permit => try self.permit(request),
            else => unreachable,
        }
    }

    fn dispatch(self: *Token, call: Call, calldata: []const u8) !void {
        if (!call.direct_call) return self.fail("DelegateCallNotAllowed()", &.{});
        if (call.call_value != 0) return self.fail("NonPayable()", &.{});
        try self.host.meter.charge(native.calldataCost(@intCast(calldata.len)));
        const code_hash = try self.host.accountCodeHash(self.owner);
        if (code_hash == 0 or code_hash == 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470) {
            self.output.items.len = self.output_start;
            return error.NativeRevert;
        }
        try self.route(calldata);
    }
};

/// Native-component boundary. Output uses tx.allocator and borrows the caller's
/// buffer. Completed native effects await enclosing EVM frame rollback on
/// revert/OOG; host errors roll this invocation and its output back atomically.
pub fn run(tx: *Transaction, owner: u160, variant: Variant, call: Call, environment: Environment, calldata: []const u8, output: *std.ArrayList(u8)) !Result {
    if (tx.finished) return error.TransactionFinished;
    const start = output.items.len;
    errdefer output.items.len = start;
    const checkpoint = try tx.checkpoint();
    errdefer tx.revertCheckpoint(checkpoint) catch unreachable;
    var host = native.Host.init(tx, call);
    var token: Token = .{ .host = &host, .owner = owner, .variant = variant, .environment = environment, .caller = call.caller, .output = output, .output_start = start };
    var reverted = false;
    token.dispatch(call, calldata) catch |err| switch (err) {
        error.NativeOutOfGas => {
            output.items.len = start;
            try tx.commitCheckpoint(checkpoint);
            return .{ .status = .exception, .gas_used = 0, .output = .none };
        },
        error.NativeRevert, error.NativeAbiFailure, error.NativePanic => reverted = true,
        error.NativeIntegerOverflow => {
            const encoded = token.fail("Panic(uint256)", &.{0x11});
            if (encoded != error.NativeRevert) return encoded;
            reverted = true;
        },
        error.NativeStaticViolation => {
            output.items.len = start;
            reverted = true;
        },
        else => return err,
    };
    const result = host.meter.result(.{ .reverted = reverted, .output = .{ .bytes = output.items[start..] } });
    if (result.status == .success) try tx.addRefund(result.gas_refund);
    try tx.commitCheckpoint(checkpoint);
    return result;
}
