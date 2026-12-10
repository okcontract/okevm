// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const json = @import("rpc_json.zig");

pub fn read(client: *std.http.Client, arena: std.mem.Allocator, url: []const u8, method: []const u8, params: anytype) !json.Value {
    const payload = try json.encode(arena, .{ .jsonrpc = "2.0", .id = @as(u32, 1), .method = method, .params = params }, .{});
    const doc = try postRead(client, arena, url, payload, false);
    if (try responseId(doc) != 1) return error.InvalidRpcResponse;
    return result(doc);
}

/// Some gateways support individual methods but reject JSON-RPC batches.
/// Remember that capability on the pinned connection's owner.
pub fn readMethods(client: *std.http.Client, arena: std.mem.Allocator, url: []const u8, comptime methods: []const []const u8, params: anytype, single_only: *std.atomic.Value(bool)) ![methods.len]json.Value {
    if (!single_only.load(.monotonic)) batch: {
        const Request = struct { jsonrpc: []const u8 = "2.0", id: usize, method: []const u8, params: @TypeOf(params) };
        var requests: [methods.len]Request = undefined;
        for (methods, 0..) |method, i| requests[i] = .{ .id = i + 1, .method = method, .params = params };
        const payload = try json.encode(arena, requests, .{});
        const doc = postRead(client, arena, url, payload, true) catch |err| switch (err) {
            error.BatchUnsupported => break :batch,
            else => return err,
        };
        return batchResults(methods.len, doc) catch |err| switch (err) {
            error.BatchUnsupported => break :batch,
            else => return err,
        };
    }
    var values: [methods.len]json.Value = undefined;
    for (methods, &values) |method, *value| value.* = try read(client, arena, url, method, params);
    single_only.store(true, .monotonic);
    return values;
}

fn batchResults(comptime count: usize, doc: json.Value) ![count]json.Value {
    if (doc == .object and doc.object.contains("error")) return error.BatchUnsupported;
    if (doc != .array or doc.array.items.len != count) return error.InvalidRpcResponse;
    var values: [count]json.Value = undefined;
    var seen: [count]bool = @splat(false);
    for (doc.array.items) |item| {
        const id = try responseId(item);
        if (id <= 0 or id > count) return error.InvalidRpcResponse;
        const i: usize = @intCast(id - 1);
        if (seen[i]) return error.InvalidRpcResponse;
        seen[i] = true;
        values[i] = try result(item);
    }
    return values;
}

fn responseId(doc: json.Value) !i64 {
    const id = try json.field(doc, "id");
    if (id != .integer or !std.mem.eql(u8, try json.text(try json.field(doc, "jsonrpc")), "2.0")) return error.InvalidRpcResponse;
    return id.integer;
}

fn result(doc: json.Value) !json.Value {
    if (doc.object.contains("error")) return error.UpstreamRpcError;
    return json.field(doc, "result");
}

fn postRead(client: *std.http.Client, arena: std.mem.Allocator, url: []const u8, payload: []u8, batch: bool) !json.Value {
    for (0..3) |attempt| {
        return post(client, arena, url, payload, batch) catch |err| switch (err) {
            error.HttpConnectionClosing, error.ReadFailed, error.WriteFailed, error.UpstreamBusy => {
                if (attempt == 2) return err;
                try client.io.sleep(.fromMilliseconds(if (attempt == 0) 150 else 600), .awake);
                continue;
            },
            else => return err,
        };
    }
    unreachable;
}

fn post(client: *std.http.Client, arena: std.mem.Allocator, url: []const u8, payload: []u8, batch: bool) !json.Value {
    var req = try client.request(.POST, try std.Uri.parse(url), .{
        .redirect_behavior = .unhandled,
        .headers = .{
            .content_type = .{ .override = "application/json" },
            .accept_encoding = .{ .override = "identity" },
        },
    });
    defer req.deinit();
    try req.sendBodyComplete(payload);
    var response = try req.receiveHead(&.{});
    if (batch) switch (response.head.status) {
        .bad_request, .payload_too_large, .unsupported_media_type => return error.BatchUnsupported,
        else => {},
    };
    switch (response.head.status) {
        .ok => {},
        .too_many_requests, .bad_gateway, .service_unavailable, .gateway_timeout => return error.UpstreamBusy,
        else => return error.UpstreamHttpError,
    }
    var buffer: [4096]u8 = undefined;
    const body = try response.reader(&buffer).allocRemaining(arena, .limited(8 * 1024 * 1024));
    return std.json.parseFromSliceLeaky(json.Value, arena, body, .{});
}

test "batch associates responses by ID and rejects duplicate or missing results" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const doc = try std.json.parseFromSliceLeaky(json.Value, arena.allocator(),
        \\[{"id":2,"jsonrpc":"2.0","result":12},{"id":1,"jsonrpc":"2.0","result":11}]
    , .{});
    const values = try batchResults(2, doc);
    try std.testing.expectEqual(@as(i64, 11), values[0].integer);
    try std.testing.expectEqual(@as(i64, 12), values[1].integer);
    try std.testing.expectError(error.InvalidRpcResponse, batchResults(3, doc));
    doc.array.items[0] = doc.array.items[1];
    try std.testing.expectError(error.InvalidRpcResponse, batchResults(2, doc));
}

test "a pooled archive read retries EOF before response headers" {
    const io = std.testing.io;
    const ip: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try ip.listen(io, .{});
    defer listener.deinit(io);
    const Peer = struct {
        fn serve(server: *std.Io.net.Server) !void {
            for (0..2) |connection| {
                const stream = try server.accept(std.testing.io);
                defer stream.close(std.testing.io);
                var in: [2048]u8 = undefined;
                var out: [2048]u8 = undefined;
                var reader = stream.reader(std.testing.io, &in);
                var writer = stream.writer(std.testing.io, &out);
                var http = std.http.Server.init(&reader.interface, &writer.interface);
                var req = try http.receiveHead();
                try req.respond("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":7}", .{ .keep_alive = connection == 0 });
                if (connection == 0) {
                    // The next pooled write succeeds, then this peer closes before its response.
                    var second = try http.receiveHead();
                    var buf: [256]u8 = undefined;
                    _ = try (try second.readerExpectContinue(&buf)).discardRemaining();
                }
            }
        }
    };
    var peer = try io.concurrent(Peer.serve, .{&listener});
    defer peer.cancel(io) catch {};
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var client: std.http.Client = .{ .io = io, .allocator = std.testing.allocator };
    defer client.deinit();
    const url = try a.print("http://127.0.0.1:{d}", .{listener.socket.address.getPort()});
    _ = try read(&client, a, url, "eth_chainId", .{});
    try std.testing.expectEqual(@as(i64, 7), (try read(&client, a, url, "eth_chainId", .{})).integer);
    try peer.await(io);
}
