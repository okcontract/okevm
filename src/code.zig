//! Immutable, owned legacy EVM bytecode with reusable jump-destination analysis.
const std = @import("std");

pub const View = struct { bytes: []const u8, jumpdests: []const bool };

/// Owns both the exact input bytes and their jump-destination bitmap. Copying
/// this struct does not duplicate ownership; call deinit exactly once. The
/// const slices may be shared across independent VMs while this object lives.
pub const AnalyzedCode = struct {
    allocator: std.mem.Allocator,
    bytes: []const u8,
    jumpdests: []const bool,

    pub fn init(allocator: std.mem.Allocator, bytes: []const u8) !AnalyzedCode {
        const owned = try allocator.dupe(u8, bytes);
        errdefer allocator.free(owned);
        const jumpdests = try allocator.alloc(bool, bytes.len);
        analyzeJumpdests(owned, jumpdests);
        return .{ .allocator = allocator, .bytes = owned, .jumpdests = jumpdests };
    }

    pub fn deinit(self: *AnalyzedCode) void {
        self.allocator.free(self.bytes);
        self.allocator.free(self.jumpdests);
        self.* = undefined;
    }
};

/// Mark only JUMPDEST opcodes, excluding every PUSH immediate byte. Truncated
/// PUSH data is skipped exactly as it is during execution.
pub fn analyzeJumpdests(bytes: []const u8, jumpdests: []bool) void {
    std.debug.assert(bytes.len == jumpdests.len);
    @memset(jumpdests, false);
    var cursor: usize = 0;
    while (cursor < bytes.len) {
        const opcode = bytes[cursor];
        if (opcode == 0x5b) jumpdests[cursor] = true;
        cursor += 1;
        if (opcode >= 0x60 and opcode <= 0x7f) {
            const width: usize = opcode - 0x5f;
            if (width > bytes.len - cursor) break;
            cursor += width;
        }
    }
}
