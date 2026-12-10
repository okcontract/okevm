// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
pub const Value = std.json.Value;
pub const Allocator = std.mem.Allocator;
pub const encode = std.json.Stringify.valueAlloc;

pub fn text(v: Value) ![]const u8 {
    return if (v == .string) v.string else error.InvalidParams;
}

pub fn field(v: Value, name: []const u8) !Value {
    if (v != .object) return error.InvalidParams;
    return v.object.get(name) orelse error.InvalidParams;
}

pub fn number(comptime T: type, v: Value) !T {
    const s = try text(v);
    if (!std.mem.startsWith(u8, s, "0x") or s.len == 2) return error.InvalidParams;
    for (s[2..]) |c| if (!std.ascii.isHex(c)) return error.InvalidParams;
    return std.fmt.parseInt(T, s[2..], 16) catch error.InvalidParams;
}

pub fn fixed(comptime T: type, v: Value) !T {
    if ((try text(v)).len != 2 + @bitSizeOf(T) / 4) return error.InvalidParams;
    return number(T, v);
}

pub fn bytes(a: Allocator, v: Value) ![]u8 {
    const s = try text(v);
    if (!std.mem.startsWith(u8, s, "0x") or s.len % 2 != 0) return error.InvalidParams;
    const result = try a.alloc(u8, s.len / 2 - 1);
    errdefer a.free(result);
    return std.fmt.hexToBytes(result, s[2..]) catch error.InvalidParams;
}

pub fn quantity(a: Allocator, n: anytype) ![]const u8 {
    return a.print("0x{x}", .{n});
}
pub fn address(a: Allocator, n: u160) ![]const u8 {
    return a.print("0x{x:0>40}", .{n});
}
pub fn data(a: Allocator, b: []const u8) ![]const u8 {
    return a.print("0x{x}", .{b});
}
