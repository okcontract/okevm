// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
// Selectors from the Base v1.5.5 B-20 ABI.
const std = @import("std");
const native = @import("base_native.zig");
const abi = @import("base_abi.zig");
pub const Surface = enum { common, stablecoin, asset };
pub const Method = enum(u32) {
    DEFAULT_ADMIN_ROLE = native.selector("DEFAULT_ADMIN_ROLE()"),
    MINT_ROLE = native.selector("MINT_ROLE()"),
    BURN_ROLE = native.selector("BURN_ROLE()"),
    BURN_BLOCKED_ROLE = native.selector("BURN_BLOCKED_ROLE()"),
    SEIZE_ROLE = native.selector("SEIZE_ROLE()"),
    PAUSE_ROLE = native.selector("PAUSE_ROLE()"),
    UNPAUSE_ROLE = native.selector("UNPAUSE_ROLE()"),
    METADATA_ROLE = native.selector("METADATA_ROLE()"),
    TRANSFER_SENDER_POLICY = native.selector("TRANSFER_SENDER_POLICY()"),
    TRANSFER_RECEIVER_POLICY = native.selector("TRANSFER_RECEIVER_POLICY()"),
    TRANSFER_EXECUTOR_POLICY = native.selector("TRANSFER_EXECUTOR_POLICY()"),
    MINT_RECEIVER_POLICY = native.selector("MINT_RECEIVER_POLICY()"),
    SEIZE_EXEMPT_POLICY = native.selector("SEIZE_EXEMPT_POLICY()"),
    SEIZE_RECEIVER_POLICY = native.selector("SEIZE_RECEIVER_POLICY()"),
    name = native.selector("name()"),
    symbol = native.selector("symbol()"),
    decimals = native.selector("decimals()"),
    totalSupply = native.selector("totalSupply()"),
    balanceOf = native.selector("balanceOf(address)"),
    allowance = native.selector("allowance(address,address)"),
    transfer = native.selector("transfer(address,uint256)"),
    transferFrom = native.selector("transferFrom(address,address,uint256)"),
    approve = native.selector("approve(address,uint256)"),
    updateName = native.selector("updateName(string)"),
    updateSymbol = native.selector("updateSymbol(string)"),
    transferWithMemo = native.selector("transferWithMemo(address,uint256,bytes32)"),
    transferFromWithMemo = native.selector("transferFromWithMemo(address,address,uint256,bytes32)"),
    mint = native.selector("mint(address,uint256)"),
    mintWithMemo = native.selector("mintWithMemo(address,uint256,bytes32)"),
    burn = native.selector("burn(uint256)"),
    burnWithMemo = native.selector("burnWithMemo(uint256,bytes32)"),
    burnBlocked = native.selector("burnBlocked(address,uint256)"),
    seizeWithMemo = native.selector("seizeWithMemo(address,address,uint256,bytes32)"),
    hasRole = native.selector("hasRole(bytes32,address)"),
    getRoleAdmin = native.selector("getRoleAdmin(bytes32)"),
    grantRole = native.selector("grantRole(bytes32,address)"),
    revokeRole = native.selector("revokeRole(bytes32,address)"),
    renounceRole = native.selector("renounceRole(bytes32,address)"),
    renounceLastAdmin = native.selector("renounceLastAdmin()"),
    setRoleAdmin = native.selector("setRoleAdmin(bytes32,bytes32)"),
    pausedFeatures = native.selector("pausedFeatures()"),
    isPaused = native.selector("isPaused(uint8)"),
    pause = native.selector("pause(uint8[])"),
    unpause = native.selector("unpause(uint8[])"),
    policyId = native.selector("policyId(bytes32)"),
    updatePolicy = native.selector("updatePolicy(bytes32,uint64)"),
    supplyCap = native.selector("supplyCap()"),
    updateSupplyCap = native.selector("updateSupplyCap(uint256)"),
    DOMAIN_SEPARATOR = native.selector("DOMAIN_SEPARATOR()"),
    nonces = native.selector("nonces(address)"),
    permit = native.selector("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)"),
    eip712Domain = native.selector("eip712Domain()"),
    contractURI = native.selector("contractURI()"),
    updateContractURI = native.selector("updateContractURI(string)"),
    currency = native.selector("currency()"),
    OPERATOR_ROLE = native.selector("OPERATOR_ROLE()"),
    WAD_PRECISION = native.selector("WAD_PRECISION()"),
    MAX_UI_MULTIPLIER = native.selector("MAX_UI_MULTIPLIER()"),
    announce = native.selector("announce(bytes[],string,string,string)"),
    isAnnouncementIdUsed = native.selector("isAnnouncementIdUsed(string)"),
    multiplier = native.selector("multiplier()"),
    uiMultiplier = native.selector("uiMultiplier()"),
    newUIMultiplier = native.selector("newUIMultiplier()"),
    effectiveAt = native.selector("effectiveAt()"),
    toScaledBalance = native.selector("toScaledBalance(uint256)"),
    toRawBalance = native.selector("toRawBalance(uint256)"),
    toUIAmount = native.selector("toUIAmount(uint256)"),
    fromUIAmount = native.selector("fromUIAmount(uint256)"),
    scaledBalanceOf = native.selector("scaledBalanceOf(address)"),
    balanceOfUI = native.selector("balanceOfUI(address)"),
    totalSupplyUI = native.selector("totalSupplyUI()"),
    updateUIMultiplier = native.selector("updateUIMultiplier(uint256,uint256)"),
    cancelUIMultiplierUpdate = native.selector("cancelUIMultiplierUpdate()"),
    updateMultiplier = native.selector("updateMultiplier(uint256)"),
    supportsInterface = native.selector("supportsInterface(bytes4)"),
    batchMint = native.selector("batchMint(address[],uint256[])"),
    extraMetadata = native.selector("extraMetadata(string)"),
    updateExtraMetadata = native.selector("updateExtraMetadata(string,string)"),

    pub fn surface(self: Method) Surface {
        return switch (self) {
            .DEFAULT_ADMIN_ROLE, .MINT_ROLE, .BURN_ROLE, .BURN_BLOCKED_ROLE, .SEIZE_ROLE, .PAUSE_ROLE, .UNPAUSE_ROLE, .METADATA_ROLE, .TRANSFER_SENDER_POLICY, .TRANSFER_RECEIVER_POLICY, .TRANSFER_EXECUTOR_POLICY, .MINT_RECEIVER_POLICY, .SEIZE_EXEMPT_POLICY, .SEIZE_RECEIVER_POLICY, .name, .symbol, .decimals, .totalSupply, .balanceOf, .allowance, .transfer, .transferFrom, .approve, .updateName, .updateSymbol, .transferWithMemo, .transferFromWithMemo, .mint, .mintWithMemo, .burn, .burnWithMemo, .burnBlocked, .seizeWithMemo, .hasRole, .getRoleAdmin, .grantRole, .revokeRole, .renounceRole, .renounceLastAdmin, .setRoleAdmin, .pausedFeatures, .isPaused, .pause, .unpause, .policyId, .updatePolicy, .supplyCap, .updateSupplyCap, .DOMAIN_SEPARATOR, .nonces, .permit, .eip712Domain, .contractURI, .updateContractURI => .common,
            .currency => .stablecoin,
            .OPERATOR_ROLE, .WAD_PRECISION, .MAX_UI_MULTIPLIER, .announce, .isAnnouncementIdUsed, .multiplier, .uiMultiplier, .newUIMultiplier, .effectiveAt, .toScaledBalance, .toRawBalance, .toUIAmount, .fromUIAmount, .scaledBalanceOf, .balanceOfUI, .totalSupplyUI, .updateUIMultiplier, .cancelUIMultiplierUpdate, .updateMultiplier, .supportsInterface, .batchMint, .extraMetadata, .updateExtraMetadata => .asset,
        };
    }
};
const Kind = enum { word, address, byte, uint64, feature, features, text, interface_id, addresses, uints, blobs };
fn parameters(method: Method) []const Kind {
    return switch (method) {
        .DEFAULT_ADMIN_ROLE => &.{},
        .MINT_ROLE => &.{},
        .BURN_ROLE => &.{},
        .BURN_BLOCKED_ROLE => &.{},
        .SEIZE_ROLE => &.{},
        .PAUSE_ROLE => &.{},
        .UNPAUSE_ROLE => &.{},
        .METADATA_ROLE => &.{},
        .TRANSFER_SENDER_POLICY => &.{},
        .TRANSFER_RECEIVER_POLICY => &.{},
        .TRANSFER_EXECUTOR_POLICY => &.{},
        .MINT_RECEIVER_POLICY => &.{},
        .SEIZE_EXEMPT_POLICY => &.{},
        .SEIZE_RECEIVER_POLICY => &.{},
        .name => &.{},
        .symbol => &.{},
        .decimals => &.{},
        .totalSupply => &.{},
        .balanceOf => &.{.address},
        .allowance => &.{ .address, .address },
        .transfer => &.{ .address, .word },
        .transferFrom => &.{ .address, .address, .word },
        .approve => &.{ .address, .word },
        .updateName => &.{.text},
        .updateSymbol => &.{.text},
        .transferWithMemo => &.{ .address, .word, .word },
        .transferFromWithMemo => &.{ .address, .address, .word, .word },
        .mint => &.{ .address, .word },
        .mintWithMemo => &.{ .address, .word, .word },
        .burn => &.{.word},
        .burnWithMemo => &.{ .word, .word },
        .burnBlocked => &.{ .address, .word },
        .seizeWithMemo => &.{ .address, .address, .word, .word },
        .hasRole => &.{ .word, .address },
        .getRoleAdmin => &.{.word},
        .grantRole => &.{ .word, .address },
        .revokeRole => &.{ .word, .address },
        .renounceRole => &.{ .word, .address },
        .renounceLastAdmin => &.{},
        .setRoleAdmin => &.{ .word, .word },
        .pausedFeatures => &.{},
        .isPaused => &.{.feature},
        .pause => &.{.features},
        .unpause => &.{.features},
        .policyId => &.{.word},
        .updatePolicy => &.{ .word, .uint64 },
        .supplyCap => &.{},
        .updateSupplyCap => &.{.word},
        .DOMAIN_SEPARATOR => &.{},
        .nonces => &.{.address},
        .permit => &.{ .address, .address, .word, .word, .byte, .word, .word },
        .eip712Domain => &.{},
        .contractURI => &.{},
        .updateContractURI => &.{.text},
        .currency => &.{},
        .OPERATOR_ROLE => &.{},
        .WAD_PRECISION => &.{},
        .MAX_UI_MULTIPLIER => &.{},
        .announce => &.{ .blobs, .text, .text, .text },
        .isAnnouncementIdUsed => &.{.text},
        .multiplier => &.{},
        .uiMultiplier => &.{},
        .newUIMultiplier => &.{},
        .effectiveAt => &.{},
        .toScaledBalance => &.{.word},
        .toRawBalance => &.{.word},
        .toUIAmount => &.{.word},
        .fromUIAmount => &.{.word},
        .scaledBalanceOf => &.{.address},
        .balanceOfUI => &.{.address},
        .totalSupplyUI => &.{},
        .updateUIMultiplier => &.{ .word, .word },
        .cancelUIMultiplierUpdate => &.{},
        .updateMultiplier => &.{.word},
        .supportsInterface => &.{.interface_id},
        .batchMint => &.{ .addresses, .uints },
        .extraMetadata => &.{.text},
        .updateExtraMetadata => &.{ .text, .text },
    };
}
pub const Request = struct {
    method: Method,
    input: []const u8,
    words: [7]u256 = @splat(0),

    pub fn account(self: Request, index: usize) u160 {
        return @intCast(self.words[index]);
    }
    pub fn text(self: Request, index: usize) []const u8 {
        return abi.bytes(self.input, index).?;
    }
    pub fn features(self: Request, index: usize) abi.Words {
        return abi.words(self.input, index).?;
    }
    pub fn array(self: Request, index: usize) abi.Words {
        return abi.words(self.input, index).?;
    }
    pub fn calls(self: Request, index: usize) abi.ByteArrays {
        return abi.byteArrays(self.input, index).?;
    }
};
pub fn decode(calldata: []const u8, selected: Surface) ?Request {
    if (calldata.len < 4) return null;
    const method = std.enums.fromInt(Method, std.mem.readInt(u32, calldata[0..4], .big)) orelse return null;
    if (method.surface() != .common and method.surface() != selected) return null;
    var result: Request = .{ .method = method, .input = calldata[4..] };
    for (parameters(method), 0..) |kind, index| {
        const value = abi.word(result.input, index) orelse return null;
        result.words[index] = value;
        switch (kind) {
            .word => {},
            .address => if (value > std.math.maxInt(u160)) {
                return null;
            },
            .byte => if (value > 255) {
                return null;
            },
            .uint64 => if (value > std.math.maxInt(u64)) {
                return null;
            },
            .feature => if (value > 3) {
                return null;
            },
            .interface_id => if (@as(u224, @truncate(value)) != 0) {
                return null;
            },
            .addresses => {
                const items = abi.words(result.input, index) orelse return null;
                for (0..items.len()) |i| if (items.get(i) > std.math.maxInt(u160)) {
                    return null;
                };
            },
            .uints => {
                _ = abi.words(result.input, index) orelse return null;
            },
            .blobs => {
                _ = abi.byteArrays(result.input, index) orelse return null;
            },
            .features => {
                const items = abi.words(result.input, index) orelse return null;
                for (0..items.len()) |i| if (items.get(i) > 3) {
                    return null;
                };
            },
            .text => {
                const value_bytes = abi.bytes(result.input, index) orelse return null;
                if (!std.unicode.utf8ValidateSlice(value_bytes)) return null;
            },
        }
    }
    return result;
}
