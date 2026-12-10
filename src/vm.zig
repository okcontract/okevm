const std = @import("std");
const word = @import("word.zig");
const opcodes = @import("opcodes.zig");
const code_analysis = @import("code.zig");
const memory_ops = @import("memory.zig");
const keccak = @import("keccak.zig");
const hot = @import("hot.zig");
const frame_ops = @import("frame_ops.zig");
const transaction_state = @import("transaction.zig");
const account_state = @import("state.zig");
const frame = @import("frame.zig");
const addresses = @import("address.zig");
const arb_resources = @import("arb_resources.zig");
pub const Control = frame.Control;

pub const Status = enum { success, revert, exception };
pub const Fault = enum { out_of_gas, stack_underflow, stack_overflow, invalid_jump, invalid_opcode, static_violation, return_data_out_of_bounds, invalid_code_prefix, address_collision, invalid_precompile_input, failed_deposit, unsupported_blob_base_fee, invalid_block_hash };
pub const TraceEvent = struct { pc: usize, opcode: u8, gas_before: u64, gas_after: u64, stack: []const u256, memory_size: usize, address: account_state.Address = 0, depth: u16 = 0 };
pub const TraceFn = *const fn (?*anyopaque, TraceEvent) void;
/// Borrowed immutable L2 context for one Arbitrum message and its descendants.
/// Config.block_number is L1; scheduled L1 hashes come from ArbOS storage.
pub const ArbitrumContext = struct {
    block_number: u64,
    block_hashes: []const BlockHash = &.{},
    transaction_type: ?u8 = null,
    poster_fee: u256 = 0,
    block_base_fee: ?u256 = null,
    current_retryable: ?u256 = null,
    current_refund_to: ?u160 = null,
};
pub const Config = struct {
    gas_limit: u64 = 1_000_000,
    calldata: []const u8 = &.{},
    address: u256 = 0x100,
    caller: u256 = 0,
    origin: u256 = 0,
    value: u256 = 0,
    chain_id: u256 = 1,
    gas_price: u256 = 0,
    block_number: u256 = 0,
    timestamp: u256 = 0,
    coinbase: u256 = 0,
    prev_randao: u256 = 0,
    block_gas_limit: u256 = 30_000_000,
    base_fee: u256 = 0,
    blob_base_fee: u256 = 0,
    self_balance: u256 = 0,
    static: bool = false,
    max_memory: usize = 64 * 1024 * 1024,
    warm_storage: []const u256 = &.{},
    trace: ?TraceFn = null,
    trace_context: ?*anyopaque = null,
    block_hashes: []const BlockHash = &.{},
    blob_hashes: []const u256 = &.{},
    fork: @import("fork.zig").Spec = .cancun,
    profile: @import("profile.zig").Profile = .ethereum,
    require_block_hashes: bool = false,
    arbitrum: ?*const ArbitrumContext = null,
};
pub const BlockHash = struct { number: u256, hash: u256 };
pub const TestBlockHashes = struct {
    context: ?*anyopaque,
    get: *const fn (?*anyopaque, u256) ?u256,
};
pub const Log = struct { topics: [4]u256 = .{ 0, 0, 0, 0 }, topic_count: u8 = 0, data: []const u8 };
pub const Result = struct { status: Status, reason: ?Fault, gas_used: u64, gas_remaining: u64, gas_refund: i64, output: []const u8, stack: []const u256 };

pub const Vm = struct {
    allocator: std.mem.Allocator,
    config: Config,
    storage: std.AutoHashMap(u256, u256),
    logs: std.ArrayList(Log),
    memory: std.ArrayList(u8),
    // Pre-frame values of slots changed by standalone execution.
    recording_storage: bool = false,
    original_storage: std.AutoHashMap(u256, u256),
    transient: std.AutoHashMap(u256, u256),
    warm: std.AutoHashMap(u256, void),
    jumpdests: std.ArrayList(bool),
    // Borrowed only while a frame runs. Raw execution points into jumpdests;
    // analyzed execution points into the caller's immutable AnalyzedCode.
    active_jumpdests: []const bool = &.{},
    output: std.ArrayList(u8),
    return_data: std.ArrayList(u8) = .empty,
    stack_buf: [1024]u256 = undefined,
    stack_len: usize = 0,
    pc: usize = 0,
    gas: u64 = 0,
    refund: i64 = 0,
    last_pc: usize = 0,
    last_opcode: u8 = 0,
    transaction: ?*transaction_state.Transaction = null,
    storage_address: account_state.HashedAddress = .init(0),
    scheduled: bool = false,
    frame_depth: u16 = 0,
    initcode_size_limit: usize = 49152,
    test_visible_gas: ?u64 = null,
    test_block_hashes: ?TestBlockHashes = null,
    test_etched_delegations: bool = false,
    pending: ?frame.Action = null,
    suspended_gas_before: u64 = 0,
    last_fault: ?Fault = null,
    /// ArbOS resource gas for the active frame, including completed children.
    resources: arb_resources.Resources = @splat(0),
    short_hashes: keccak.ShortHashCache = .{},

    pub fn init(allocator: std.mem.Allocator, config: Config) !Vm {
        if (@bitSizeOf(usize) < 64) @compileError("okevm requires a 64-bit target");
        if (!config.profile.acceptsFork(config.fork) or !config.profile.acceptsChainId(config.chain_id)) return error.InvalidExecutionProfile;
        if (config.profile == .arbitrum_elara) {
            const l2 = config.arbitrum orelse return error.MissingArbitrumContext;
            if (l2.block_number < 22207817 or config.block_number > std.math.maxInt(u64) or config.timestamp > std.math.maxInt(u64)) return error.InvalidArbitrumContext;
        }
        return .{
            .allocator = allocator,
            .config = config,
            .storage = std.AutoHashMap(u256, u256).init(allocator),
            .logs = .empty,
            .memory = .empty,
            .original_storage = std.AutoHashMap(u256, u256).init(allocator),
            .transient = std.AutoHashMap(u256, u256).init(allocator),
            .warm = std.AutoHashMap(u256, void).init(allocator),
            .jumpdests = .empty,
            .output = .empty,
        };
    }
    pub fn deinit(self: *Vm) void {
        self.clearLogs();
        self.logs.deinit(self.allocator);
        self.storage.deinit();
        self.original_storage.deinit();
        self.transient.deinit();
        self.warm.deinit();
        self.memory.deinit(self.allocator);
        self.jumpdests.deinit(self.allocator);
        self.output.deinit(self.allocator);
        self.return_data.deinit(self.allocator);
        self.* = undefined;
    }
    pub fn setStorage(self: *Vm, key: u256, value: u256) !void {
        if (self.transaction != null) return self.setStorageContext(key, value, true);
        return self.setStorageContext(key, value, false);
    }
    pub fn blobBaseFee(self: *const Vm) error{UnsupportedBlobBaseFee}!u256 {
        if (self.config.profile == .arbitrum_elara) return error.UnsupportedBlobBaseFee;
        return self.config.profile.blobBaseFee(self.config.blob_base_fee);
    }
    pub fn gasPrice(self: *const Vm) !u256 {
        if (self.config.profile != .arbitrum_elara) return self.config.gas_price;
        const tx = self.transaction orelse return error.ArbitrumJournalRequired;
        return if (try @import("arb_tx_rules.zig").collectTips(tx.world, @truncate(self.config.coinbase))) self.config.gas_price else self.config.base_fee;
    }
    fn frameContext(self: *const Vm, comptime with_transaction: bool) ?*transaction_state.Transaction {
        return if (with_transaction) self.transaction else null;
    }
    fn setStorageContext(self: *Vm, key: u256, value: u256, comptime with_transaction: bool) !void {
        if (self.frameContext(with_transaction)) |tx| return tx.setStorage(@truncate(self.config.address), key, value);
        if (self.recording_storage) {
            const previous = self.storage.get(key) orelse 0;
            if (previous == value) return;
            const entry = try self.original_storage.getOrPut(key);
            if (!entry.found_existing) entry.value_ptr.* = previous;
        }
        if (value == 0) {
            _ = self.storage.remove(key);
        } else {
            try self.storage.put(key, value);
        }
    }
    pub fn getStorage(self: *const Vm, key: u256) u256 {
        if (self.transaction != null) return self.getStorageContext(key, true);
        return self.getStorageContext(key, false);
    }
    fn getStorageContext(self: *const Vm, key: u256, comptime with_transaction: bool) u256 {
        if (self.frameContext(with_transaction)) |tx| return tx.world.getStorage(@truncate(self.config.address), key);
        return self.storage.get(key) orelse 0;
    }
    fn hashedStorageAddress(self: *Vm, address: account_state.Address) account_state.HashedAddress {
        // Cache only the address hash. The account map can move during a call.
        if (self.storage_address.address != address)
            self.storage_address = .init(address);
        return self.storage_address;
    }

    fn clearLogs(self: *Vm) void {
        for (self.logs.items) |log| self.allocator.free(log.data);
        self.logs.clearRetainingCapacity();
    }
    fn rollback(self: *Vm) void {
        // Remove new slots first. The map can then hold every original slot
        // without allocating, even when an allocation failure caused rollback.
        var changes = self.original_storage.iterator();
        while (changes.next()) |entry| {
            if (entry.value_ptr.* == 0) _ = self.storage.remove(entry.key_ptr.*);
        }
        changes = self.original_storage.iterator();
        while (changes.next()) |entry| {
            if (entry.value_ptr.* != 0) self.storage.putAssumeCapacity(entry.key_ptr.*, entry.value_ptr.*);
        }
        self.clearLogs();
        self.transient.clearRetainingCapacity();
        self.warm.clearRetainingCapacity();
        self.refund = 0;
    }
    pub fn run(self: *Vm, code: []const u8) !Result {
        // Choose once per frame so an untraced dispatch loop contains no
        // callback branch or callback-induced alias barrier on every opcode.
        if (self.config.trace != null) return self.runInner(code, null, true, false);
        return self.runInner(code, null, false, false);
    }
    /// Execute previously analyzed, owned bytecode. The code must remain alive
    /// throughout this call. Frame state, gas and result lifetimes match run().
    pub fn runAnalyzed(self: *Vm, code: *const code_analysis.AnalyzedCode) !Result {
        if (self.config.trace != null) return self.runInner(code.bytes, code.jumpdests, true, false);
        return self.runInner(code.bytes, code.jumpdests, false, false);
    }
    /// Execute one frame against shared transaction state. Child frames use
    /// separate VMs and the same context; each entry owns a nested checkpoint.
    /// World/log/refund effects survive only a successful frame. This entry
    /// does not begin or finalize the enclosing transaction.
    pub fn runTransactionFrame(self: *Vm, context: *transaction_state.Transaction, code: []const u8) !Result {
        if (self.transaction != null) return error.FrameAlreadyRunning;
        if (self.config.fork != context.fork or self.config.profile != context.profile) return error.ForkMismatch;
        const ripemd_touched = context.ripemd_touched;
        errdefer context.ripemd_touched = ripemd_touched;
        const checkpoint = try context.checkpoint();
        self.transaction = context;
        defer self.transaction = null;
        errdefer context.revertCheckpoint(checkpoint) catch context.abort();
        var result = if (self.config.trace != null) try self.runInner(code, null, true, true) else try self.runInner(code, null, false, true);
        if (result.status == .success) try context.commitCheckpoint(checkpoint) else try context.revertCheckpoint(checkpoint);
        result.gas_refund = context.refund;
        return result;
    }
    fn runInner(self: *Vm, code: []const u8, cached_jumpdests: ?[]const bool, comptime with_trace: bool, comptime with_transaction: bool) !Result {
        @setEvalBranchQuota(100_000);
        self.active_jumpdests = &.{};
        defer self.active_jumpdests = &.{};
        self.stack_len = 0;
        self.pc = 0;
        self.last_pc = 0;
        self.last_opcode = 0;
        self.gas = self.config.gas_limit;
        if (self.config.profile == .arbitrum_elara) self.resources = @splat(0);
        self.refund = 0;
        self.memory.clearRetainingCapacity();
        self.output.clearRetainingCapacity();
        self.return_data.clearRetainingCapacity();
        self.last_fault = null;
        self.clearLogs();
        if (!with_transaction) {
            self.transient.clearRetainingCapacity();
            self.warm.clearRetainingCapacity();
            self.recording_storage = true;
        }
        defer if (!with_transaction) {
            self.recording_storage = false;
            if (self.original_storage.count() != 0) self.original_storage.clearRetainingCapacity();
        };
        errdefer if (!with_transaction) self.rollback();
        if (!with_transaction) for (self.config.warm_storage) |key| try self.warm.put(key, {});
        if (cached_jumpdests) |jumpdests| {
            self.active_jumpdests = jumpdests;
        } else {
            try self.jumpdests.resize(self.allocator, code.len);
            code_analysis.analyzeJumpdests(code, self.jumpdests.items);
            self.active_jumpdests = self.jumpdests.items;
        }
        const control = try self.dispatch(code, with_trace, with_transaction);
        const status: Status = switch (control) {
            .success => .success,
            .revert => .revert,
            .exception => .exception,
            .yielded => return error.UnsupportedOpcode,
        };
        if (status != .success and !with_transaction) self.rollback();
        if (status == .exception) self.output.clearRetainingCapacity();
        self.transient.clearRetainingCapacity();
        return self.frameResult(status);
    }

    fn dispatch(self: *Vm, code: []const u8, comptime with_trace: bool, comptime with_transaction: bool) !Control {
        if (self.config.profile == .arbitrum_elara) return self.dispatchResources(code, with_trace, with_transaction, true);
        return self.dispatchResources(code, with_trace, with_transaction, false);
    }

    fn dispatchResources(self: *Vm, code: []const u8, comptime with_trace: bool, comptime with_transaction: bool, comptime with_resources: bool) !Control {
        @setEvalBranchQuota(100_000);
        var status: Control = .success;
        if (!with_trace) {
            status = hot.executeResources(self, code, with_transaction, with_resources) catch |err| failed: {
                if (faultFromError(err)) |fault| {
                    self.last_fault = fault;
                    if (with_resources) arb_resources.computation(&self.resources, self.gas);
                    self.gas = 0;
                    break :failed .exception;
                }
                return err;
            };
        } else if (self.pc < code.len) dispatch_loop: switch (code[self.pc]) {
            // Each opcode has its own dispatch site and compile-time metadata.
            // This removes table loads and allows the branch predictor to learn
            // successor opcodes independently for each instruction handler.
            inline 0...255 => |opcode| {
                self.last_pc = self.pc;
                self.last_opcode = opcode;
                self.pc += 1;
                // A paused frame starts each opcode with the same budget. Each
                // instruction still enforces its own gas and memory limits.
                if (with_transaction) {
                    if (self.test_visible_gas) |paused| self.gas = paused;
                }
                const gas_before = self.gas;
                const halt = (if (with_resources) self.stepResourceContext(code, @intCast(opcode), with_transaction) else self.stepContext(code, @intCast(opcode), with_transaction)) catch |err| {
                    if (faultFromError(err)) |fault| {
                        status = .exception;
                        self.last_fault = fault;
                        self.gas = 0;
                        if (with_trace) self.emitTrace(gas_before);
                        break :dispatch_loop;
                    }
                    return err;
                };
                if (halt == .yielded) {
                    self.suspended_gas_before = gas_before;
                } else if (with_trace) self.emitTrace(gas_before);
                if (halt) |halt_status| {
                    status = halt_status;
                    break :dispatch_loop;
                }
                if (self.pc >= code.len) break :dispatch_loop;
                continue :dispatch_loop code[self.pc];
            },
        };
        return status;
    }

    pub fn frameResult(self: *const Vm, status: Status) Result {
        return .{ .status = status, .reason = self.last_fault, .gas_used = self.config.gas_limit - self.gas, .gas_remaining = self.gas, .gas_refund = self.refund, .output = self.output.items, .stack = self.stack_buf[0..self.stack_len] };
    }

    /// Scheduler-only lifecycle. Code and transaction remain borrowed until
    /// releaseScheduledFrame; resumption preserves stack, memory and PC.
    pub fn beginScheduledFrame(self: *Vm, context: *transaction_state.Transaction, code: []const u8, depth: u16, cached_jumpdests: ?[]const bool) !void {
        std.debug.assert(self.transaction == null);
        if (self.config.fork != context.fork or self.config.profile != context.profile) return error.ForkMismatch;
        self.transaction = context;
        self.scheduled = true;
        errdefer self.releaseScheduledFrame();
        self.frame_depth = depth;
        self.pending = null;
        self.last_fault = null;
        self.stack_len = 0;
        self.pc = 0;
        self.last_pc = 0;
        self.last_opcode = 0;
        self.gas = self.config.gas_limit;
        if (self.config.profile == .arbitrum_elara) self.resources = @splat(0);
        self.refund = 0;
        self.memory.clearRetainingCapacity();
        self.output.clearRetainingCapacity();
        self.return_data.clearRetainingCapacity();
        self.clearLogs();
        if (cached_jumpdests) |jumpdests| {
            std.debug.assert(jumpdests.len == code.len);
            self.active_jumpdests = jumpdests;
        } else {
            try self.jumpdests.resize(self.allocator, code.len);
            code_analysis.analyzeJumpdests(code, self.jumpdests.items);
            self.active_jumpdests = self.jumpdests.items;
        }
    }

    pub fn resumeScheduledFrame(self: *Vm, code: []const u8) !Control {
        std.debug.assert(self.scheduled and self.transaction != null and self.pending == null);
        const paused = self.test_visible_gas != null;
        const context = self.transaction.?;
        const initial_refund = context.refund;
        defer if (paused) {
            context.refund = initial_refund;
        };
        const control = if (paused or self.config.trace != null) try self.dispatch(code, true, true) else try self.dispatch(code, false, true);
        if (control == .exception) self.output.clearRetainingCapacity();
        return control;
    }

    pub fn releaseScheduledFrame(self: *Vm) void {
        self.transaction = null;
        self.scheduled = false;
        self.test_visible_gas = null;
        self.pending = null;
        self.active_jumpdests = &.{};
    }

    pub fn resumeCall(self: *Vm, child: *Vm, call: frame.Call, status: Status) void {
        // Transfer ownership instead of copying the complete return buffer.
        std.mem.swap(std.ArrayList(u8), &self.return_data, &child.output);
        child.output.clearRetainingCapacity();
        self.completeCall(call, child.gas, status);
    }

    pub fn completeCall(self: *Vm, call: frame.Call, gas_remaining: u64, status: Status) void {
        self.gas += gas_remaining;
        const count = @min(call.output_size, self.return_data.items.len);
        if (count != 0) @memcpy(self.memory.items[call.output_offset..][0..count], self.return_data.items[0..count]);
        self.completeChild(@intFromBool(status == .success));
    }

    pub fn resumeCreate(self: *Vm, child: *Vm, creation: frame.Create, status: Status) void {
        if (status != .success) std.mem.swap(std.ArrayList(u8), &self.return_data, &child.output);
        child.output.clearRetainingCapacity();
        self.completeCreate(creation, child.gas, status);
    }

    pub fn completeCreate(self: *Vm, creation: frame.Create, gas_remaining: u64, status: Status) void {
        self.gas += gas_remaining;
        if (status == .success) self.return_data.clearRetainingCapacity();
        self.completeChild(if (status == .success) creation.address else 0);
    }

    fn completeChild(self: *Vm, value: u256) void {
        self.push(value);
        self.pending = null;
        if (self.config.trace != null) self.emitTrace(self.suspended_gas_before);
    }
    fn emitTrace(self: *Vm, gas_before: u64) void {
        if (self.config.trace) |callback| callback(self.config.trace_context, .{ .pc = self.last_pc, .opcode = self.last_opcode, .gas_before = gas_before, .gas_after = self.gas, .stack = self.stack_buf[0..self.stack_len], .memory_size = self.memory.items.len, .address = @truncate(self.config.address), .depth = self.frame_depth });
    }
    inline fn pop(self: *Vm) u256 {
        self.stack_len -= 1;
        return self.stack_buf[self.stack_len];
    }
    inline fn push(self: *Vm, value: u256) void {
        self.stack_buf[self.stack_len] = value;
        self.stack_len += 1;
    }
    fn charge(self: *Vm, amount: u64) !void {
        if (amount > self.gas) return error.OutOfGas;
        self.gas -= amount;
    }
    fn chargeWords(self: *Vm, size: u256, per_word: u64) !void {
        const words = size / 32 + @intFromBool(size % 32 != 0);
        if (words > self.gas / per_word) return error.OutOfGas;
        try self.charge(@as(u64, @intCast(words)) * per_word);
    }
    fn memoryCost(words: u128) u128 {
        return 3 * words + words * words / 512;
    }
    inline fn memoryRange(self: *Vm, offset: u256, size: u256) ![]u8 {
        if (size == 0) return self.memory.items[0..0];
        // EVM operands remain 256-bit, but any host-addressable nonempty range
        // has zero high limbs. Check these before narrowing and detect addition
        // overflow explicitly. Already-expanded ranges need no gas arithmetic.
        if (offset > std.math.maxInt(u64) or size > std.math.maxInt(u64)) return error.OutOfGas;
        const sum = @addWithOverflow(@as(u64, @intCast(offset)), @as(u64, @intCast(size)));
        if (sum[1] != 0) return error.OutOfGas;
        const end: u128 = sum[0];
        if (end > self.memory.items.len) try self.expandMemory((end + 31) / 32);
        return self.memory.items[@intCast(offset)..@intCast(end)];
    }
    // Existing ranges stay inline. Allocation and quadratic expansion gas are
    // uncommon once a frame has established its working memory.
    noinline fn expandMemory(self: *Vm, words: u128) !void {
        const old_words: u128 = self.memory.items.len / 32;
        const cost = memoryCost(words) - memoryCost(old_words);
        if (cost > self.gas) return error.OutOfGas;
        try self.charge(@intCast(cost));
        const new_len: usize = @intCast(words * 32);
        if (new_len > self.config.max_memory) return error.MemoryLimitExceeded;
        const old_len = self.memory.items.len;
        try self.memory.resize(self.allocator, new_len);
        @memset(self.memory.items[old_len..], 0);
    }
    fn copyPadded(self: *Vm, data: []const u8, dest: u256, source: u256, size: u256) !void {
        try self.chargeWords(size, 3);
        const target = try self.memoryRange(dest, size);
        if (target.len == 0) return;
        if (source >= data.len) {
            @memset(target, 0);
            return;
        }
        const source_index: usize = @intCast(source);
        const count = @min(target.len, data.len - source_index);
        @memcpy(target[0..count], data[source_index..][0..count]);
        @memset(target[count..], 0);
    }
    fn jump(self: *Vm, dest: u256) !void {
        if (dest >= self.active_jumpdests.len) return error.InvalidJump;
        const index: usize = @intCast(dest);
        if (!self.active_jumpdests[index]) return error.InvalidJump;
        self.pc = index;
    }
    fn chargeAccountAccess(self: *Vm, address: account_state.Address) !void {
        const context = self.transaction.?;
        if (context.isWarmAccount(address)) {
            try self.charge(100);
        } else {
            try self.charge(2600);
            _ = try context.warmAccount(address);
        }
    }
    pub fn delegationTarget(self: *const Vm, context: *const transaction_state.Transaction, address: account_state.Address) ?account_state.Address {
        if (!self.config.fork.atLeast(.prague) and !self.test_etched_delegations) return null;
        return @import("authorization.zig").target(context.world.getCode(address));
    }

    fn prepareCall(self: *Vm, kind: frame.CallKind) !void {
        const requested = self.pop();
        const target: account_state.Address = @truncate(self.pop());
        const has_value = kind == .call or kind == .callcode;
        const value = if (has_value) self.pop() else 0;
        const input_offset = self.pop();
        const input_size = self.pop();
        const output_offset = self.pop();
        const output_size = self.pop();
        if (kind == .call and self.config.static and value != 0) return error.StaticViolation;
        try self.chargeAccountAccess(target);
        if (value != 0) {
            try self.charge(9000);
            const account = self.transaction.?.world.findAccount(target);
            if (kind == .call and (account == null or account.?.isEmpty())) try self.charge(25000);
        }
        _ = try self.memoryRange(input_offset, input_size);
        _ = try self.memoryRange(output_offset, output_size);
        if (self.delegationTarget(self.transaction.?, target)) |delegated| {
            try self.chargeAccountAccess(delegated);
        }
        self.return_data.clearRetainingCapacity();
        const available = self.gas - self.gas / 64;
        const forwarded: u64 = @intCast(@min(requested, available));
        try self.charge(forwarded);
        const address: account_state.Address = @truncate(self.config.address);
        self.pending = .{ .call = .{
            .kind = kind,
            .code_address = target,
            .address = if (kind == .call or kind == .staticcall) target else address,
            .caller = if (kind == .delegatecall) @truncate(self.config.caller) else address,
            .value = if (kind == .delegatecall) self.config.value else value,
            .gas = forwarded + @as(u64, if (value != 0) 2300 else 0),
            .input_offset = if (input_size == 0) 0 else @intCast(input_offset),
            .input_size = @intCast(input_size),
            .output_offset = if (output_size == 0) 0 else @intCast(output_offset),
            .output_size = @intCast(output_size),
            .static = self.config.static or kind == .staticcall,
        } };
    }
    fn prepareCreate(self: *Vm, comptime create2: bool) !void {
        if (self.config.static) return error.StaticViolation;
        const value = self.pop();
        const offset = self.pop();
        const size = self.pop();
        const salt = if (create2) self.pop() else 0;
        if (size > self.initcode_size_limit) return error.OutOfGas;
        try self.chargeWords(size, if (create2) 8 else 2);
        const init_code = try self.memoryRange(offset, size);
        const caller: account_state.Address = @truncate(self.config.address);
        const address = if (create2) addresses.create2(caller, salt, init_code) else addresses.create(caller, self.transaction.?.world.getNonce(caller));
        self.return_data.clearRetainingCapacity();
        const gas = self.gas - self.gas / 64;
        self.gas -= gas;
        self.pending = .{ .create = .{
            .address = address,
            .caller = caller,
            .value = value,
            .gas = gas,
            .init_offset = if (size == 0) 0 else @intCast(offset),
            .init_size = @intCast(size),
            .salt = if (create2) salt else null,
        } };
    }

    fn selfdestruct(self: *Vm) !void {
        if (self.config.static) return error.StaticViolation;
        const beneficiary: account_state.Address = @truncate(self.pop());
        const context = self.transaction.?;
        if (!context.isWarmAccount(beneficiary)) {
            try self.charge(2600);
            _ = try context.warmAccount(beneficiary);
        }
        const originator: account_state.Address = @truncate(self.config.address);
        const balance = context.world.getBalance(originator);
        const account = context.world.findAccount(beneficiary);
        if (balance != 0 and (account == null or account.?.isEmpty())) try self.charge(25000);
        try context.touch(beneficiary);
        context.noteExecutionTouch(beneficiary);
        try context.transfer(originator, beneficiary, balance);
        if (context.fork == .shanghai or context.created.contains(originator)) {
            try context.setBalance(originator, 0);
            try context.markSelfdestructed(originator);
        }
    }
    fn sstore(self: *Vm, key: u256, value: u256, comptime with_transaction: bool) !void {
        if (self.config.static) return error.StaticViolation;
        if (self.gas <= 2300) return error.OutOfGas;
        const context = self.frameContext(with_transaction);
        const address: account_state.Address = @truncate(self.config.address);
        const warm = if (context) |tx| tx.isWarmStorage(address, key) else self.warm.contains(key);
        if (!warm) {
            try self.charge(2100);
            if (context) |tx| {
                _ = try tx.warmStorage(address, key);
            } else try self.warm.put(key, {});
        }
        const write = if (context) |tx| try tx.prepareStorageWrite(address, key, value) else null;
        const current = if (write) |slot| slot.read.value else self.storage.get(key) orelse 0;
        const original = if (write) |slot| slot.original else self.original_storage.get(key) orelse current;
        var cost: u64 = 100;
        var refund_delta: i64 = 0;
        if (current != value) {
            if (original == current) {
                if (original == 0) {
                    cost = 20000;
                } else {
                    cost = 2900;
                    if (value == 0) refund_delta += 4800;
                }
            } else {
                if (original != 0) {
                    if (current == 0) refund_delta -= 4800;
                    if (value == 0) refund_delta += 4800;
                }
                if (original == value) refund_delta += if (original == 0) @as(i64, 19900) else 2800;
            }
        }
        try self.charge(cost);
        if (context) |tx| {
            try tx.addRefund(refund_delta);
            try tx.applyStorageWrite(write.?);
        } else {
            self.refund = std.math.add(i64, self.refund, refund_delta) catch return error.RefundOverflow;
            try self.setStorageContext(key, value, false);
        }
    }
    // Keep opcode dispatch inside each specialized execution loop. Without
    // this, multiple trace variants can make LLVM outline one call per opcode.
    inline fn decodePush(code: []const u8, pc: usize, comptime count: usize) u256 {
        const available = @min(count, code.len - pc);
        return if (available == count) switch (count) {
            1 => code[pc],
            2 => std.mem.bigToNative(u16, std.mem.bytesAsValue(u16, code[pc..][0..2]).*),
            4 => std.mem.bigToNative(u32, std.mem.bytesAsValue(u32, code[pc..][0..4]).*),
            8 => std.mem.bigToNative(u64, std.mem.bytesAsValue(u64, code[pc..][0..8]).*),
            32 => word.fromBigEndian(code[pc..][0..32]),
            else => if (code.len - pc >= 32)
                word.fromBigEndian(code[pc..][0..32]) >> @as(u8, @intCast((32 - count) * 8))
            else
                word.fromBigEndian(code[pc..][0..count]),
        } else word.shl((count - available) * 8, word.fromBigEndian(code[pc..][0..available]));
    }

    /// Internal checked instruction primitive shared with optimized execution.
    pub inline fn step(self: *Vm, code: []const u8, comptime opcode: u8) !?Control {
        if (self.transaction != null) return self.stepContext(code, opcode, true);
        return self.stepContext(code, opcode, false);
    }
    pub inline fn stepResourceContext(self: *Vm, code: []const u8, comptime opcode: u8, comptime with_transaction: bool) !?Control {
        const quote = arb_resources.instruction(self, opcode, with_transaction);
        const before = self.gas;
        const control = self.stepContext(code, opcode, with_transaction) catch |err| {
            if (faultFromError(err) != null) {
                quote.record(&self.resources, before);
                self.gas = 0;
            }
            return err;
        };
        var used = before - self.gas;
        if (control == .yielded) used -= switch (self.pending.?) {
            .call => |call| call.gas,
            .create => |creation| creation.gas,
        };
        quote.record(&self.resources, used);
        return control;
    }

    pub inline fn stepContext(self: *Vm, code: []const u8, comptime opcode: u8, comptime with_transaction: bool) !?Control {
        if (!self.config.fork.enablesOpcode(opcode)) return error.InvalidOpcode;
        const info = opcodes.table[opcode];
        switch (info.kind) {
            .host => switch (opcode) {
                0x31, 0x3b, 0x3c, 0x3f, 0x40, 0x49 => if (!with_transaction) return error.UnsupportedOpcode,
                0xf0, 0xf1, 0xf2, 0xf4, 0xf5, 0xfa => if (!with_transaction or !self.scheduled) return error.UnsupportedOpcode,
                0xff => if (!with_transaction) return error.UnsupportedOpcode,
                else => return error.UnsupportedOpcode,
            },
            .invalid => return error.InvalidOpcode,
            .implemented => {},
        }
        if (comptime opcode == 0x5f) {
            comptime std.debug.assert(info.gas == 2 and info.inputs == 0 and info.outputs == 1);
            switch (frame_ops.pushZero(&self.stack_buf, &self.stack_len, &self.gas)) {
                0 => return null,
                1 => return error.StackOverflow,
                2 => return error.OutOfGas,
                else => unreachable,
            }
        }
        if (self.stack_len < info.inputs) return error.StackUnderflow;
        if (self.stack_len - info.inputs + info.outputs > 1024) return error.StackOverflow;
        try self.charge(info.gas);
        switch (opcode) {
            0x00 => return .success,
            0x01 => {
                const a = self.pop();
                const b = self.pop();
                self.push(a +% b);
            },
            0x02 => {
                const a = self.pop();
                const b = self.pop();
                self.push(word.mul(a, b));
            },
            0x03 => {
                const a = self.pop();
                const b = self.pop();
                self.push(a -% b);
            },
            0x04 => {
                const a = self.pop();
                const b = self.pop();
                self.push(word.div(a, b));
            },
            0x05 => {
                const a = self.pop();
                const b = self.pop();
                self.push(word.sdiv(a, b));
            },
            0x06 => {
                const a = self.pop();
                const b = self.pop();
                self.push(word.mod(a, b));
            },
            0x07 => {
                const a = self.pop();
                const b = self.pop();
                self.push(word.smod(a, b));
            },
            0x08 => {
                const a = self.pop();
                const b = self.pop();
                const m = self.pop();
                self.push(word.addmod(a, b, m));
            },
            0x09 => {
                const a = self.pop();
                const b = self.pop();
                const m = self.pop();
                self.push(word.mulmod(a, b, m));
            },
            0x0a => {
                const base = self.pop();
                const exponent = self.pop();
                const bytes: u64 = (256 - @as(u64, @clz(exponent)) + 7) / 8;
                try self.charge(50 * bytes);
                self.push(word.exp(base, exponent));
            },
            0x0b => {
                const index = self.pop();
                const value = self.pop();
                self.push(word.signextend(index, value));
            },
            0x10 => {
                const a = self.pop();
                const b = self.pop();
                self.push(@intFromBool(a < b));
            },
            0x11 => {
                const a = self.pop();
                const b = self.pop();
                self.push(@intFromBool(a > b));
            },
            0x12 => {
                const a = self.pop();
                const b = self.pop();
                self.push(@intFromBool(word.signedLt(a, b)));
            },
            0x13 => {
                const a = self.pop();
                const b = self.pop();
                self.push(@intFromBool(word.signedGt(a, b)));
            },
            0x14 => {
                const a = self.pop();
                const b = self.pop();
                self.push(@intFromBool(a == b));
            },
            0x15 => self.push(@intFromBool(self.pop() == 0)),
            0x16 => {
                const a = self.pop();
                const b = self.pop();
                self.push(a & b);
            },
            0x17 => {
                const a = self.pop();
                const b = self.pop();
                self.push(a | b);
            },
            0x18 => {
                const a = self.pop();
                const b = self.pop();
                self.push(a ^ b);
            },
            0x19 => self.push(~self.pop()),
            0x1a => {
                const index = self.pop();
                const value = self.pop();
                self.push(word.byte(index, value));
            },
            0x1b => {
                const shift = self.pop();
                const value = self.pop();
                self.push(word.shl(shift, value));
            },
            0x1c => {
                const shift = self.pop();
                const value = self.pop();
                self.push(word.shr(shift, value));
            },
            0x1d => {
                const shift = self.pop();
                const value = self.pop();
                self.push(word.sar(shift, value));
            },
            0x1e => self.push(@import("clz.zig").calculate(self.pop())),
            0x20 => {
                const offset = self.pop();
                const size = self.pop();
                try self.chargeWords(size, 6);
                const data = try self.memoryRange(offset, size);
                self.push(self.short_hashes.hashWord(data));
            },
            0x30 => self.push(self.config.address & std.math.maxInt(u160)),
            0x31 => {
                const address: account_state.Address = @truncate(self.pop());
                try self.chargeAccountAccess(address);
                self.push(self.transaction.?.world.getBalance(address));
            },
            0x32 => self.push(self.config.origin & std.math.maxInt(u160)),
            0x33 => self.push(self.config.caller & std.math.maxInt(u160)),
            0x34 => self.push(self.config.value),
            0x35 => {
                const offset = self.pop();
                if (offset < self.config.calldata.len) {
                    const start: usize = @intCast(offset);
                    if (self.config.calldata.len - start >= 32) {
                        self.push(word.fromBigEndian(self.config.calldata[start..][0..32]));
                    } else {
                        var bytes: [32]u8 = @splat(0);
                        const count = self.config.calldata.len - start;
                        @memcpy(bytes[0..count], self.config.calldata[start..]);
                        self.push(word.fromBigEndian(&bytes));
                    }
                } else {
                    self.push(0);
                }
            },
            0x36 => self.push(self.config.calldata.len),
            0x37 => {
                const dest = self.pop();
                const source = self.pop();
                const size = self.pop();
                try self.copyPadded(self.config.calldata, dest, source, size);
            },
            0x38 => self.push(code.len),
            0x39 => {
                const dest = self.pop();
                const source = self.pop();
                const size = self.pop();
                try self.copyPadded(code, dest, source, size);
            },
            0x3a => self.push(try self.gasPrice()),
            0x3b => {
                const address: account_state.Address = @truncate(self.pop());
                try self.chargeAccountAccess(address);
                self.push(self.transaction.?.world.getCode(address).len);
            },
            0x3c => {
                const address: account_state.Address = @truncate(self.pop());
                const dest = self.pop();
                const source = self.pop();
                const size = self.pop();
                try self.chargeAccountAccess(address);
                try self.copyPadded(self.transaction.?.world.getCode(address), dest, source, size);
            },
            0x3d => self.push(self.return_data.items.len),
            0x3e => {
                const dest = self.pop();
                const source = self.pop();
                const size = self.pop();
                if (source > self.return_data.items.len or size > self.return_data.items.len - source) return error.ReturnDataOutOfBounds;
                try self.copyPadded(self.return_data.items, dest, source, size);
            },
            0x3f => {
                const address: account_state.Address = @truncate(self.pop());
                try self.chargeAccountAccess(address);
                self.push(try self.transaction.?.world.getCodeHash(address));
            },
            0x40 => {
                const number = self.pop();
                var hash: u256 = 0;
                if (number < self.config.block_number and self.config.block_number - number <= 256) {
                    if (with_transaction and self.config.profile == .arbitrum_elara) {
                        const requested: u64 = @intCast(number);
                        if (requested +% 256 < @as(u64, @intCast(self.config.block_number))) return error.InvalidBlockHash;
                        hash = @import("arb_native.zig").l1Hash(self.transaction.?, requested);
                    } else hash = try self.blockHash(number);
                }
                self.push(hash);
            },
            0x41 => self.push(self.config.coinbase & std.math.maxInt(u160)),
            0x42 => self.push(self.config.timestamp),
            0x43 => self.push(self.config.block_number),
            0x44 => self.push(self.config.prev_randao),
            0x45 => self.push(self.config.block_gas_limit),
            0x46 => self.push(self.config.chain_id),
            0x47 => self.push(if (self.frameContext(with_transaction)) |tx| tx.world.getBalance(@truncate(self.config.address)) else self.config.self_balance),
            0x48 => self.push(self.config.base_fee),
            0x49 => {
                const index = self.pop();
                self.push(if (self.config.profile == .ethereum and index < self.config.blob_hashes.len) self.config.blob_hashes[@intCast(index)] else 0);
            },
            0x4a => self.push(try self.blobBaseFee()),
            0x50 => _ = self.pop(),
            0x51 => {
                const offset = self.pop();
                const bytes = try self.memoryRange(offset, 32);
                self.push(word.fromBigEndian(bytes));
            },
            0x52 => {
                const offset = self.pop();
                const value = self.pop();
                const target = try self.memoryRange(offset, 32);
                const bytes = word.toBigEndian(value);
                @memcpy(target, &bytes);
            },
            0x53 => {
                const offset = self.pop();
                const value = self.pop();
                const target = try self.memoryRange(offset, 1);
                target[0] = @truncate(value);
            },
            0x54 => {
                const key = self.pop();
                const context = self.frameContext(with_transaction);
                const address: account_state.Address = @truncate(self.config.address);
                const warm = if (context) |tx| tx.isWarmStorage(address, key) else self.warm.contains(key);
                if (warm) {
                    try self.charge(100);
                } else {
                    try self.charge(2100);
                    if (context) |tx| {
                        _ = try tx.warmStorage(address, key);
                    } else try self.warm.put(key, {});
                }
                if (context) |tx| {
                    self.push(tx.world.getStorageHashed(self.hashedStorageAddress(address), key));
                    try tx.world.requireAvailable();
                    try tx.observeStorage(address, key, false);
                } else {
                    self.push(self.storage.get(key) orelse 0);
                }
            },
            0x55 => {
                const key = self.pop();
                const value = self.pop();
                try self.sstore(key, value, with_transaction);
                if (self.frameContext(with_transaction)) |tx|
                    try tx.observeStorage(@truncate(self.config.address), key, true);
            },
            0x56 => try self.jump(self.pop()),
            0x57 => {
                const dest = self.pop();
                const condition = self.pop();
                if (condition != 0) try self.jump(dest);
            },
            0x58 => self.push(self.last_pc),
            0x59 => self.push(self.memory.items.len),
            0x5a => self.push(self.gas),
            0x5b => {},
            0x5c => {
                const key = self.pop();
                self.push(if (self.frameContext(with_transaction)) |tx| tx.getTransient(@truncate(self.config.address), key) else self.transient.get(key) orelse 0);
            },
            0x5d => {
                if (self.config.static) return error.StaticViolation;
                const key = self.pop();
                const value = self.pop();
                if (self.frameContext(with_transaction)) |tx| {
                    try tx.setTransient(@truncate(self.config.address), key, value);
                } else try self.transient.put(key, value);
            },
            0x5e => {
                const dest = self.pop();
                const source = self.pop();
                const size = self.pop();
                try self.chargeWords(size, 3);
                _ = try self.memoryRange(@max(dest, source), size);
                if (size != 0) {
                    const d: usize = @intCast(dest);
                    const s: usize = @intCast(source);
                    const n: usize = @intCast(size);
                    memory_ops.move(self.memory.items[d..][0..n], self.memory.items[s..][0..n]);
                }
            },
            inline 0x60...0x7f => |push_opcode| {
                const count: usize = push_opcode - 0x5f;
                const value = decodePush(code, self.pc, count);
                self.pc += count;
                self.push(value);
            },
            0x80...0x8f => self.push(self.stack_buf[self.stack_len - (opcode - 0x7f)]),
            0x90...0x9f => {
                const other = self.stack_len - (opcode - 0x8e);
                std.mem.swap(u256, &self.stack_buf[self.stack_len - 1], &self.stack_buf[other]);
            },
            0xa0...0xa4 => {
                if (self.config.static) return error.StaticViolation;
                const offset = self.pop();
                const size = self.pop();
                if (size > self.gas / 8) return error.OutOfGas;
                try self.charge(@as(u64, @intCast(size)) * 8);
                const data = try self.memoryRange(offset, size);
                const count = opcode - 0xa0;
                var topics: [4]u256 = @splat(0);
                for (0..count) |i| topics[i] = self.pop();
                if (self.frameContext(with_transaction)) |tx| {
                    try tx.appendLog(@truncate(self.config.address), topics[0..count], data);
                } else {
                    const owned = try self.allocator.dupe(u8, data);
                    errdefer self.allocator.free(owned);
                    try self.logs.append(self.allocator, .{ .data = owned, .topics = topics, .topic_count = count });
                }
            },
            0xf1, 0xf2, 0xf4, 0xfa => {
                try self.prepareCall(switch (opcode) {
                    0xf1 => .call,
                    0xf2 => .callcode,
                    0xf4 => .delegatecall,
                    0xfa => .staticcall,
                    else => unreachable,
                });
                return .yielded;
            },
            0xf0, 0xf5 => {
                try self.prepareCreate(opcode == 0xf5);
                return .yielded;
            },
            0xff => {
                try self.selfdestruct();
                return .success;
            },
            0xf3, 0xfd => {
                const offset = self.pop();
                const size = self.pop();
                const data = try self.memoryRange(offset, size);
                try self.output.appendSlice(self.allocator, data);
                return if (opcode == 0xf3) .success else .revert;
            },
            else => unreachable,
        }
        return null;
    }

    fn blockHash(self: *const Vm, number: u256) !u256 {
        if (self.test_block_hashes) |source| {
            if (source.get(source.context, number)) |hash| return hash;
        }
        for (self.config.block_hashes) |entry| {
            if (entry.number == number) return entry.hash;
        }
        if (self.transaction) |tx| if (tx.world.remote) |*remote| return remote.source.block_hash(remote.source.context, number);
        if (self.config.require_block_hashes) return error.MissingBlockHash;
        return 0;
    }
};
fn faultFromError(err: anyerror) ?Fault {
    return switch (err) {
        error.OutOfGas => .out_of_gas,
        error.StackUnderflow => .stack_underflow,
        error.StackOverflow => .stack_overflow,
        error.InvalidJump => .invalid_jump,
        error.InvalidOpcode => .invalid_opcode,
        error.StaticViolation => .static_violation,
        error.ReturnDataOutOfBounds => .return_data_out_of_bounds,
        error.UnsupportedBlobBaseFee => .unsupported_blob_base_fee,
        error.InvalidBlockHash => .invalid_block_hash,
        else => null,
    };
}
