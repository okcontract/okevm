//! Shared opcode metadata; the immutable fork gates activation. Gas excludes
//! dynamic charges.
pub const Kind = enum { implemented, host, invalid };
pub const Info = struct { gas: u16 = 0, inputs: u8 = 0, outputs: u8 = 0, kind: Kind = .invalid };
pub const table: [256]Info = makeTable();
fn op(gas: u16, inputs: u8, outputs: u8) Info {
    return .{ .gas = gas, .inputs = inputs, .outputs = outputs, .kind = .implemented };
}
fn host(gas: u16, inputs: u8, outputs: u8) Info {
    return .{ .gas = gas, .inputs = inputs, .outputs = outputs, .kind = .host };
}
fn makeTable() [256]Info {
    var t: [256]Info = @splat(.{});
    t[0x00] = op(0, 0, 0);
    for ([_]u8{ 0x01, 0x03, 0x10, 0x11, 0x12, 0x13, 0x14, 0x16, 0x17, 0x18, 0x1a, 0x1b, 0x1c, 0x1d }) |i| t[i] = op(3, 2, 1);
    for ([_]u8{ 0x02, 0x04, 0x05, 0x06, 0x07, 0x0b }) |i| t[i] = op(5, 2, 1);
    t[0x08] = op(8, 3, 1);
    t[0x09] = op(8, 3, 1);
    t[0x0a] = op(10, 2, 1);
    t[0x15] = op(3, 1, 1);
    t[0x19] = op(3, 1, 1);
    t[0x1e] = op(5, 1, 1);
    t[0x20] = op(30, 2, 1);
    for ([_]u8{ 0x30, 0x32, 0x33, 0x34, 0x36, 0x38, 0x3a, 0x3d, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x48, 0x4a }) |i| t[i] = op(2, 0, 1);
    t[0x35] = op(3, 1, 1);
    for ([_]u8{ 0x37, 0x39, 0x3e }) |i| t[i] = op(3, 3, 0);
    t[0x47] = op(5, 0, 1);
    t[0x50] = op(2, 1, 0);
    t[0x51] = op(3, 1, 1);
    t[0x52] = op(3, 2, 0);
    t[0x53] = op(3, 2, 0);
    t[0x54] = op(0, 1, 1);
    t[0x55] = op(0, 2, 0);
    t[0x56] = op(8, 1, 0);
    t[0x57] = op(10, 2, 0);
    for (0x58..0x5b) |i| t[i] = op(2, 0, 1);
    t[0x5b] = op(1, 0, 0);
    t[0x5c] = op(100, 1, 1);
    t[0x5d] = op(100, 2, 0);
    t[0x5e] = op(3, 3, 0);
    t[0x5f] = op(2, 0, 1);
    for (0x60..0x80) |i| t[i] = op(3, 0, 1);
    for (0x80..0x90) |i| t[i] = op(3, @intCast(i - 0x7f), @intCast(i - 0x7e));
    for (0x90..0xa0) |i| t[i] = op(3, @intCast(i - 0x8e), @intCast(i - 0x8e));
    for (0xa0..0xa5) |i| t[i] = op(@intCast(375 * (i - 0x9f)), @intCast(2 + i - 0xa0), 0);
    t[0xf3] = op(0, 2, 0);
    t[0xfd] = op(0, 2, 0);
    for ([_]u8{ 0x31, 0x3b, 0x3f }) |i| t[i] = host(0, 1, 1);
    t[0x3c] = host(0, 4, 0);
    t[0x40] = host(20, 1, 1);
    t[0x49] = host(3, 1, 1);
    t[0xf0] = host(32000, 3, 1);
    t[0xf5] = host(32000, 4, 1);
    for ([_]u8{ 0xf1, 0xf2 }) |i| t[i] = host(0, 7, 1);
    for ([_]u8{ 0xf4, 0xfa }) |i| t[i] = host(0, 6, 1);
    t[0xff] = host(5000, 1, 0);
    return t;
}
