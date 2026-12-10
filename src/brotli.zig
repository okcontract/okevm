// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
//! The encoder revision and parameters pinned by Arbitrum One. All encoder
//! allocations use the caller's allocator and have the same fallible lifetime.
const std = @import("std");
const State = opaque {};
const Allocate = *const fn (?*anyopaque, usize) callconv(.c) ?*anyopaque;
const Free = *const fn (?*anyopaque, ?*anyopaque) callconv(.c) void;
extern fn BrotliEncoderCreateInstance(Allocate, Free, ?*anyopaque) ?*State;
extern fn BrotliEncoderDestroyInstance(*State) void;
extern fn BrotliEncoderSetParameter(*State, c_int, u32) c_int;
extern fn BrotliEncoderCompressStream(*State, c_int, *usize, *[*]const u8, *usize, *[*]u8, *usize) c_int;
extern fn BrotliEncoderIsFinished(*State) c_int;

const Allocator = struct {
    allocator: std.mem.Allocator,
    failed: bool = false,

    fn alloc(opaque_context: ?*anyopaque, size: usize) callconv(.c) ?*anyopaque {
        const self: *Allocator = @ptrCast(@alignCast(opaque_context.?));
        const total = std.math.add(usize, size, 16) catch {
            self.failed = true;
            return null;
        };
        const bytes = self.allocator.alignedAlloc(u8, .@"16", total) catch {
            self.failed = true;
            return null;
        };
        const length: *usize = @ptrCast(bytes.ptr);
        length.* = total;
        return bytes.ptr + 16;
    }

    fn free(opaque_context: ?*anyopaque, pointer: ?*anyopaque) callconv(.c) void {
        const self: *Allocator = @ptrCast(@alignCast(opaque_context.?));
        const address: [*]u8 = @ptrCast(pointer orelse return);
        const bytes: [*]align(16) u8 = @alignCast(address - 16);
        const length: *const usize = @ptrCast(bytes);
        self.allocator.free(bytes[0..length.*]);
    }
};

pub fn compressedSize(allocator: std.mem.Allocator, input: []const u8, level: u64) !u64 {
    var context: Allocator = .{ .allocator = allocator };
    const state = BrotliEncoderCreateInstance(Allocator.alloc, Allocator.free, &context) orelse return error.OutOfMemory;
    defer BrotliEncoderDestroyInstance(state);
    if (BrotliEncoderSetParameter(state, 1, @truncate(level)) == 0 or BrotliEncoderSetParameter(state, 2, 22) == 0) return error.InvalidBrotliParameters;
    const maximum = std.math.add(usize, input.len, (input.len >> 10) * 8 + 64) catch return error.OutOfMemory;
    const buffer = try allocator.alloc(u8, maximum);
    defer allocator.free(buffer);
    var in_left = input.len;
    var in_ptr = input.ptr;
    var out_left = buffer.len;
    var out_ptr = buffer.ptr;
    var written: usize = buffer.len;
    const success = BrotliEncoderCompressStream(state, 2, &in_left, &in_ptr, &out_left, &out_ptr, &written);
    if (context.failed) return error.OutOfMemory;
    if (success == 0 or BrotliEncoderIsFinished(state) == 0 or in_left != 0) return error.BrotliCompressionFailed;
    return @intCast(written);
}
