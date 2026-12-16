// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const engine = @import("vm.zig");
const frame = @import("frame.zig");
const transaction = @import("transaction.zig");
const precompile = @import("precompile.zig");
const addresses = @import("address.zig");
const base = @import("base_dispatch.zig");
const arb = @import("arb_dispatch.zig");
const arb_sys = @import("arb_sys.zig");
const arb_resources = @import("arb_resources.zig");
const tx_rules = @import("tx_rules.zig");

pub const DeploymentResult = struct { address: transaction.Address, execution: engine.Result };

/// Optional native calls for an isolated test world. A handler runs inside the
/// call's checkpoint and writes to the frame-owned output buffer. Unsupported
/// calls return host errors so a test cannot accidentally accept an empty call.
/// A handler can return error.TestHostReverted to expose its output as EVM
/// revert data instead.
pub const TestHost = struct {
    addresses: []const transaction.Address,
    context: ?*anyopaque = null,
    environment: ?*const Environment = null,
    code_size_limit: ?usize = null,
    pause_gas: ?*const bool = null,
    /// Optional block hash overrides for the visible EVM history window.
    block_hashes: ?engine.TestBlockHashes = null,
    /// Permit test fixtures to install delegation code on pre-Prague forks.
    etched_delegations: bool = false,
    /// Execute direct CALL and CREATE from the test harness with transaction-local state.
    isolate: bool = false,
    /// Host calls normally bypass isolation. These addresses use the ordinary
    /// CALL and STATICCALL boundaries while retaining native dispatch.
    isolated_addresses: []const transaction.Address = &.{},
    call: *const fn (?*anyopaque, *transaction.Transaction, Request, std.mem.Allocator, *std.ArrayList(u8)) anyerror!void,
    before_call: ?*const fn (?*anyopaque, CallEntry) anyerror!CallerOverride = null,
    /// Notify a test host after creation checks and any caller override, so
    /// constructor code can inherit the creator's test permissions.
    enter_creation: ?*const fn (?*anyopaque, CreationEntry) anyerror!void = null,
    /// Observe an ordinary child attempt before its caller resumes, including
    /// failures before frame entry. Entered frames have finalized their journal
    /// checkpoint using the real EVM status.
    after_call: ?*const fn (?*anyopaque, Completion, std.mem.Allocator, *std.ArrayList(u8)) anyerror!engine.Status = null,

    pub const Request = struct {
        address: transaction.Address,
        data: []const u8,
        static: bool,
        depth: u16,
        caller: transaction.Address,
        origin: transaction.Address = 0,
        /// Gas visible to the caller on return from this host call, including
        /// unused forwarded gas. Direct host requests have no caller frame.
        caller_gas_left: ?u64 = null,
        /// Code executing the host call, distinct from the storage account
        /// during delegation. Direct requests have no caller frame.
        caller_code: ?transaction.Address = null,
    };

    pub const CreationEntry = struct {
        depth: u16,
        creator: transaction.Address,
        creator_code: transaction.Address,
        address: transaction.Address,
    };

    pub const CallEntry = struct {
        depth: u16,
        caller: transaction.Address,
        /// Creation has no CALL opcode.
        kind: ?frame.CallKind,
        target: ?transaction.Address = null,
        value: u256 = 0,
        static: bool = false,
        data: []const u8 = &.{},
        /// Logs visible to the parent before the child begins.
        logs: []const transaction.Log = &.{},
    };

    pub const CallerOverride = struct {
        sender: ?transaction.Address = null,
        origin: ?transaction.Address = null,
        response: ?CallResponse = null,
        increment_nonce: bool = false,
    };

    pub const CallResponse = struct {
        data: []const u8,
        reverted: bool = false,
    };

    pub const Completion = struct {
        status: engine.Status,
        depth: u16,
        creation: bool,
        static: bool = false,
        gas: Gas = .{},
        /// Logs committed by this child, including successful descendants.
        logs: []const transaction.Log = &.{},
    };

    pub const Gas = struct { limit: u64 = 0, remaining: u64 = 0, refund: i64 = 0 };

    /// Mutable block and transaction fields for test worlds. Frames read the
    /// current values on resumption, including after an intercepted host call.
    pub const Environment = struct {
        chain_id: u256 = 1,
        block_gas_limit: u256 = 30_000_000,
        gas_price: u256 = 0,
        block_number: u256 = 0,
        timestamp: u256 = 0,
        coinbase: u256 = 0,
        prev_randao: u256 = 0,
        base_fee: u256 = 0,
        blob_base_fee: u256 = 0,
        // Only explicit opcode overrides carry into signed test transactions.
        base_fee_overridden: bool = false,
        gas_price_overridden: bool = false,
        rules: ?@import("profile.zig").Rules = null,
        arbitrum: ?engine.ArbitrumContext = null,

        const block_fields = .{ "chain_id", "block_gas_limit", "gas_price", "block_number", "timestamp", "coinbase", "prev_randao", "base_fee", "blob_base_fee" };

        pub fn init(config: engine.Config) Environment {
            var result: Environment = .{};
            inline for (block_fields) |field|
                @field(result, field) = @field(config, field);
            result.rules = .{ .fork = config.fork, .profile = config.profile };
            if (config.arbitrum) |l2| result.arbitrum = l2.*;
            return result;
        }

        fn apply(self: *const Environment, base_config: engine.Config, config: *engine.Config) void {
            inline for (block_fields) |field|
                @field(config, field) = @field(self, field);
            const rules: @import("profile.zig").Rules = self.rules orelse .{ .fork = base_config.fork, .profile = base_config.profile };
            config.fork = rules.fork;
            config.profile = rules.profile;
            config.arbitrum = if (self.arbitrum) |*l2| l2 else base_config.arbitrum;
        }
    };

    fn isolates(self: TestHost, address: transaction.Address) bool {
        return self.isolate and (!self.handles(address) or
            std.mem.findScalar(transaction.Address, self.isolated_addresses, address) != null);
    }

    fn handles(self: TestHost, address: transaction.Address) bool {
        return std.mem.findScalar(transaction.Address, self.addresses, address) != null;
    }
};

const Frame = struct {
    vm: engine.Vm,
    code: []const u8 = &.{},
    native_address: ?transaction.Address = null,
    code_address: transaction.Address = 0,
    checkpoint: transaction.Checkpoint = undefined,
    is_creation: bool = false,
    forced_control: ?frame.Control = null,
    first_log: usize = 0,
    initial_refund: i64 = 0,
    isolation: ?*@import("journal.zig").TestTransaction = null,
    intrinsic: tx_rules.Intrinsic = undefined,
};

fn isolatedRemaining(limit: u64, remaining: u64, quote: tx_rules.Intrinsic, fork: @import("fork.zig").Spec) u64 {
    const charged = remaining -| @as(u64, @intCast(quote.gas));
    if (!fork.atLeast(.prague)) return charged;
    return @min(charged, limit -| @as(u64, @intCast(quote.calldata_floor)));
}

/// Reusable, iterative message executor. VMs live in an owned pool, so parent
/// memory/calldata and result slices never move when the frame stack grows.
/// A suspended parent owns its continuation; every child owns one checkpoint.
/// The transaction and world remain caller-owned and outlive run().
pub const Executor = struct {
    allocator: std.mem.Allocator,
    config: engine.Config,
    test_host: ?TestHost = null,
    crypto: precompile.Context = .{},
    borrowed_crypto: ?*precompile.Context = null,
    frames: std.ArrayList(*Frame) = .empty,
    depth: usize = 0,
    running: bool = false,
    /// Resource gas from the last completed Arbitrum entry. Host errors retain
    /// the previous completed observation; other profiles do not update it.
    resources: arb_resources.Resources = @splat(0),

    pub fn init(allocator: std.mem.Allocator, config: engine.Config) Executor {
        return .{ .allocator = allocator, .config = config };
    }

    /// The caller seeds any code markers needed by its Solidity interfaces and
    /// keeps the host addresses and callback context alive for this executor.
    pub fn initWithTestHost(allocator: std.mem.Allocator, config: engine.Config, host: TestHost) Executor {
        return .{ .allocator = allocator, .config = config, .test_host = host };
    }

    /// Reuse caller-owned immutable crypto data across sequential executors.
    /// The context outlives this executor and must not be used concurrently;
    /// lazy setup mutation is derived data outside EVM state/rollback.
    pub fn initWithCrypto(allocator: std.mem.Allocator, config: engine.Config, crypto: *precompile.Context) Executor {
        return .{ .allocator = allocator, .config = config, .borrowed_crypto = crypto };
    }

    pub fn deinit(self: *Executor) void {
        std.debug.assert(!self.running);
        for (self.frames.items) |item| {
            item.vm.deinit();
            self.allocator.destroy(item);
        }
        self.frames.deinit(self.allocator);
        self.crypto.deinit();
        self.* = undefined;
    }

    fn slot(self: *Executor, index: usize) !*Frame {
        if (index < self.frames.items.len) return self.frames.items[index];
        std.debug.assert(index == self.frames.items.len);
        const item = try self.allocator.create(Frame);
        errdefer self.allocator.destroy(item);
        item.* = .{ .vm = try engine.Vm.init(self.allocator, self.config) };
        errdefer item.vm.deinit();
        try self.frames.append(self.allocator, item);
        return item;
    }

    // Forge exposes ArbSys.arbBlockNumber on local Arbitrum test chains.
    // A real Arbitrum execution profile has its own complete ArbOS dispatcher.
    fn localArbitrumTest(self: *const Executor, config: engine.Config) bool {
        return self.test_host != null and config.profile == .ethereum and switch (config.chain_id) {
            42161, 42170, 421611, 421613, 421614, 4663, 46630 => true,
            else => false,
        };
    }

    fn isNative(self: *const Executor, config: engine.Config, address: transaction.Address) bool {
        if (precompile.isPrecompileAt(config.fork, address)) return true;
        if (config.profile == .base_denim and base.lookup(address) != null) return true;
        if (config.profile == .arbitrum_elara and arb.isPrecompile(address)) return true;
        if (address == arb_sys.address and config.address == address and self.localArbitrumTest(config) and
            arb_sys.decode(config.calldata).method == .block_number) return true;
        return if (self.test_host) |host| host.handles(address) else false;
    }

    fn enter(self: *Executor, context: *transaction.Transaction, config: engine.Config, code_address: transaction.Address, init_code: ?[]const u8) !void {
        const item = try self.slot(self.depth);
        item.checkpoint = try context.checkpoint();
        if (self.test_host != null) {
            item.first_log = context.logs.items.len;
            item.initial_refund = context.refund;
        }
        self.depth += 1;
        item.vm.config = config;
        item.vm.test_block_hashes = if (self.test_host) |host| host.block_hashes else null;
        item.vm.test_etched_delegations = if (self.test_host) |host| host.etched_delegations else false;
        item.vm.initcode_size_limit = if (self.test_host) |host|
            if (host.code_size_limit) |limit| limit *| 2 else 49152
        else
            49152;
        item.is_creation = init_code != null;
        item.isolation = null;
        item.forced_control = null;
        item.native_address = if (init_code == null and self.isNative(config, code_address)) code_address else null;
        // Native dispatch uses the original address. Delegation resolves one
        // code hop only, preserving the frame's execution/storage identity.
        const resolved = item.vm.delegationTarget(context, code_address) orelse code_address;
        item.code_address = if (init_code == null) resolved else code_address;
        if (init_code == null and config.profile.requiresSystemCode(resolved) and context.world.getCode(resolved).len == 0) return error.MissingSystemContract;
        const analyzed = if (init_code == null and item.native_address == null) try context.world.getAnalyzedCode(resolved) else null;
        item.code = init_code orelse if (analyzed) |code| code.bytes else &.{};
        const jumpdests: ?[]const bool = if (init_code != null) null else if (analyzed) |code| code.jumpdests else &.{};
        try item.vm.beginScheduledFrame(context, item.code, @intCast(self.depth - 1), jumpdests);
        if (item.is_creation) {
            try context.clearStorage(code_address);
            try context.markCreated(code_address);
            try context.setNonce(code_address, 1);
        }
    }

    fn unwind(self: *Executor, context: *transaction.Transaction) void {
        while (self.depth != 0) {
            self.depth -= 1;
            const item = self.frames.items[self.depth];
            context.revertCheckpoint(item.checkpoint) catch context.abort();
            item.vm.releaseScheduledFrame();
        }
    }

    fn gasMeteringPaused(self: *const Executor) bool {
        const host = self.test_host orelse return false;
        const paused = host.pause_gas orelse return false;
        return paused.*;
    }

    fn restorePausedGas(self: *const Executor, item: *Frame) void {
        if (item.vm.test_visible_gas) |gas| {
            // A child can resume metering. Its caller then retains the actual
            // CALL cost and the gas spent after resumption.
            if (self.gasMeteringPaused()) item.vm.gas = gas;
        }
    }

    fn advance(self: *Executor, item: *Frame) !frame.Control {
        self.updateTestEnvironment(item.vm.transaction.?, &item.vm.config);
        if (item.native_address) |address| {
            if (self.test_host) |host| {
                if (host.handles(address)) {
                    const config = item.vm.config;
                    if (config.address != address or config.value != 0) return error.InvalidTestHostCall;
                    host.call(host.context, item.vm.transaction.?, .{
                        .address = address,
                        .data = config.calldata,
                        .static = config.static,
                        .depth = item.vm.frame_depth,
                        .caller = @truncate(config.caller),
                        .origin = @truncate(config.origin),
                        .caller_code = if (self.depth > 1) self.frames.items[self.depth - 2].code_address else null,
                        .caller_gas_left = if (self.depth > 1) gas: {
                            const caller = &self.frames.items[self.depth - 2].vm;
                            break :gas caller.test_visible_gas orelse caller.gas + item.vm.gas;
                        } else null,
                    }, item.vm.allocator, &item.vm.output) catch |err| {
                        if (err == error.TestHostReverted) return .revert;
                        return err;
                    };
                    return .success;
                }
            }
            if (address == arb_sys.address and self.localArbitrumTest(item.vm.config)) {
                // Opening ArbOS state costs 800 and copying the result costs 3.
                if (item.vm.gas < 803) {
                    item.vm.gas = 0;
                    item.vm.last_fault = .out_of_gas;
                    return .exception;
                }
                item.vm.gas -= 803;
                const pinned = if (item.vm.transaction.?.world.remote) |remote| remote.source.block_number else null;
                const height = pinned orelse std.math.lossyCast(u64, item.vm.config.block_number);
                try item.vm.output.appendSlice(item.vm.allocator, &@import("word.zig").toBigEndian(height));
                return .success;
            }
            if (item.vm.config.profile == .arbitrum_elara and arb.isPrecompile(address)) {
                const config = item.vm.config;
                const l2 = config.arbitrum orelse return error.MissingArbitrumContext;
                const request = @import("arb_sys.zig").decode(config.calldata);
                var block_hash: ?u256 = null;
                if (address == 0x64 and request.method == .block_hash) {
                    for (l2.block_hashes) |entry| if (entry.number == request.argument) {
                        block_hash = entry.hash;
                        break;
                    };
                    if (self.test_host != null and block_hash == null and request.argument < l2.block_number and
                        l2.block_number - request.argument <= 256)
                    {
                        if (item.vm.transaction.?.world.remote) |remote|
                            block_hash = try remote.source.block_hash(remote.source.context, request.argument);
                    }
                }
                const result = try arb.execute(item.vm.transaction.?, address, .{
                    .gas_limit = item.vm.gas,
                    .caller = @truncate(config.caller),
                    .value = config.value,
                    .direct = config.address == address,
                    .is_static = config.static,
                }, .{ .context = .{
                    .gas_limit = item.vm.gas,
                    .l2_block_number = l2.block_number,
                    .chain_id = @intCast(config.chain_id),
                    .depth = self.depth,
                    .origin = @truncate(config.origin),
                    .callers_caller = if (self.depth > 1) @truncate(self.frames.items[self.depth - 2].vm.config.caller) else 0,
                    .top_transaction_type = l2.transaction_type,
                    .requested_block_hash = block_hash,
                }, .l1_block_number = @intCast(config.block_number), .timestamp = @intCast(config.timestamp), .base_fee = l2.block_base_fee orelse config.base_fee, .poster_fee = l2.poster_fee, .transaction_base_fee = config.base_fee, .current_retryable = l2.current_retryable, .current_refund_to = l2.current_refund_to }, config.calldata, item.vm.allocator, &item.vm.output);
                item.vm.gas -= result.gas_used;
                arb_resources.add(&item.vm.resources, result.resources);
                if (result.status == .exception) {
                    item.vm.last_fault = .out_of_gas;
                    return .exception;
                }
                return if (result.status == .success) .success else .revert;
            }
            if (item.vm.config.profile == .base_denim and base.lookup(address) != null) {
                const result = try base.execute(item.vm.transaction.?, address, .{
                    .gas_limit = item.vm.gas,
                    .caller = @truncate(item.vm.config.caller),
                    .call_value = item.vm.config.value,
                    .direct_call = item.vm.config.address == address,
                    .is_static = item.vm.config.static,
                }, .{ .chain_id = @intCast(item.vm.config.chain_id), .timestamp = item.vm.config.timestamp }, item.vm.config.calldata, item.vm.allocator, &item.vm.output);
                if (result.status == .exception) {
                    item.vm.gas = 0;
                    item.vm.last_fault = .out_of_gas;
                    item.vm.output.clearRetainingCapacity();
                    return .exception;
                }
                item.vm.gas -= result.gas_used;
                return if (result.status == .success) .success else .revert;
            }
            const before = item.vm.gas;
            precompile.executeInProfile(item.vm.config.profile, item.vm.config.fork, self.borrowed_crypto orelse &self.crypto, item.vm.allocator, address, item.vm.config.calldata, &item.vm.gas, &item.vm.output) catch |err| {
                if (err != error.OutOfGas and err != error.InvalidPrecompileInput) return err;
                item.vm.gas = 0;
                if (item.vm.config.profile == .arbitrum_elara) arb_resources.computation(&item.vm.resources, before);
                item.vm.last_fault = if (err == error.OutOfGas) .out_of_gas else .invalid_precompile_input;
                item.vm.output.clearRetainingCapacity();
                return .exception;
            };
            if (item.vm.config.profile == .arbitrum_elara) arb_resources.computation(&item.vm.resources, before - item.vm.gas);
            return .success;
        }
        return item.vm.resumeScheduledFrame(item.code);
    }

    fn collision(context: *const transaction.Transaction, address: transaction.Address) bool {
        return context.world.creationCollision(address);
    }

    fn testCaller(self: *const Executor, entry: TestHost.CallEntry, target: ?transaction.Address) !TestHost.CallerOverride {
        const host = self.test_host orelse return .{};
        const before = host.before_call orelse return .{};
        if (target) |address| if (host.handles(address)) return .{};
        return before(host.context, entry);
    }

    fn observeCompletion(self: *const Executor, target: ?transaction.Address, completion: TestHost.Completion, output: *std.ArrayList(u8)) !engine.Status {
        const host = self.test_host orelse return completion.status;
        const observe = host.after_call orelse return completion.status;
        if (target) |address| if (host.handles(address)) return completion.status;
        return observe(host.context, completion, self.allocator, output);
    }

    fn rejectChild(self: *const Executor, parent: *Frame, gas_remaining: u64) !void {
        const action = parent.vm.pending.?;
        const status = try self.observeCompletion(if (action == .call) action.call.code_address else null, .{
            .status = .exception,
            .depth = @intCast(self.depth),
            .creation = action == .create,
            .static = action == .call and action.call.static,
            .gas = .{ .limit = switch (action) {
                inline else => |attempt| attempt.gas,
            }, .remaining = gas_remaining },
        }, &parent.vm.return_data);
        switch (action) {
            .call => |call| parent.vm.completeCall(call, gas_remaining, status),
            .create => |creation| {
                // A rejected CREATE has no address, even if its failure was expected.
                if (status == .success) parent.vm.return_data.clearRetainingCapacity();
                parent.vm.completeCreate(creation, gas_remaining, .exception);
            },
        }
        self.restorePausedGas(parent);
    }

    fn deposit(context: *transaction.Transaction, item: *Frame, size_limit: usize) !frame.Control {
        const code = item.vm.output.items;
        const invalid_prefix = code.len != 0 and code[0] == 0xef;
        if (invalid_prefix or code.len > size_limit or code.len > item.vm.gas / 200) {
            item.vm.last_fault = if (invalid_prefix) .invalid_code_prefix else .out_of_gas;
            if (item.vm.config.profile == .arbitrum_elara) arb_resources.computation(&item.vm.resources, item.vm.gas);
            item.vm.gas = 0;
            item.vm.output.clearRetainingCapacity();
            return .exception;
        }
        item.vm.gas -= @as(u64, @intCast(code.len)) * 200;
        if (item.vm.config.profile == .arbitrum_elara) item.vm.resources[5] +|= @as(u64, @intCast(code.len)) * 200;
        try context.setCode(@truncate(item.vm.config.address), code);
        return .success;
    }

    /// Deploy root initcode. Address uses the caller's previous nonce; a normal
    /// EVM failure retains its increment, while a host error restores it. The
    /// returned address is the attempted address, even on failure. Intrinsic
    /// base/calldata charges and fees are excluded; initcode metering is included.
    pub fn deploy(self: *Executor, context: *transaction.Transaction, deployment: frame.Deployment) !DeploymentResult {
        return self.deployRoot(context, deployment, .transaction);
    }

    /// Rollup deposits bypass user initcode-size validation. This distinct entry
    /// cannot disable Ethereum's limit or the limit on nested CREATE opcodes.
    pub fn deployDeposit(self: *Executor, context: *transaction.Transaction, deployment: frame.Deployment) !DeploymentResult {
        if ((self.config.profile != .optimism_karst and self.config.profile != .base_denim) or self.config.profile != context.profile) return error.InvalidExecutionProfile;
        return self.deployRoot(context, deployment, .rollup_deposit);
    }

    /// A Solidity test harness can exceed the protocol code size limits. The
    /// exception applies to this root deployment and retains gas charging.
    pub fn deployTestSuite(self: *Executor, context: *transaction.Transaction, deployment: frame.Deployment) !DeploymentResult {
        if (self.test_host == null) return error.MissingTestHost;
        return self.deployRoot(context, deployment, .test_suite);
    }

    const DeploymentKind = enum { transaction, rollup_deposit, test_suite };

    fn deployRoot(self: *Executor, context: *transaction.Transaction, deployment: frame.Deployment, comptime kind: DeploymentKind) !DeploymentResult {
        if (self.running) return error.ExecutorAlreadyRunning;
        if (context.finished) return error.TransactionFinished;
        if (kind == .transaction and deployment.init_code.len > 49152) return error.InitCodeTooLarge;
        const nonce = context.world.getNonce(deployment.caller);
        if (nonce == std.math.maxInt(u64)) return error.NonceOverflow;
        if (context.world.getBalance(deployment.caller) < deployment.value) return error.InsufficientBalance;
        const address = addresses.create(deployment.caller, nonce);
        const checkpoint = try context.checkpoint();
        errdefer context.revertCheckpoint(checkpoint) catch context.abort();
        try context.incrementNonce(deployment.caller);
        _ = try context.warmAccount(address);
        const result = try self.runEntry(context, .{
            .caller = deployment.caller,
            .to = address,
            .value = deployment.value,
            .gas_limit = deployment.gas_limit,
        }, deployment.init_code, kind == .test_suite);
        try context.commitCheckpoint(checkpoint);
        return .{ .address = address, .execution = result };
    }

    /// Execute a root message and all descendants. Result slices borrow this
    /// executor until its next run/deinit; addressed logs borrow the transaction.
    /// Success commits the root checkpoint, leaving the enclosing transaction
    /// open. Revert/exception restore it. Host errors unwind every active frame.
    /// Initialize the transaction with the matching sender, recipient, coinbase
    /// and access list. Intrinsic gas, fees and sender nonce are not charged here.
    pub fn run(self: *Executor, context: *transaction.Transaction, message: frame.Message) !engine.Result {
        return self.runEntry(context, message, null, false);
    }

    fn updateTestEnvironment(self: *const Executor, tx: *transaction.Transaction, config: *engine.Config) void {
        const host = self.test_host orelse return;
        const environment = host.environment orelse return;
        environment.apply(self.config, config);
        tx.fork = config.fork;
        tx.profile = config.profile;
        tx.coinbase = @truncate(config.coinbase);
    }

    fn runEntry(self: *Executor, context: *transaction.Transaction, message: frame.Message, init_code: ?[]const u8, large_suite: bool) !engine.Result {
        if (self.running) return error.ExecutorAlreadyRunning;
        if (context.finished) return error.TransactionFinished;
        var config = self.config;
        self.updateTestEnvironment(context, &config);
        if (config.fork != context.fork or config.profile != context.profile) return error.ForkMismatch;
        if (!config.profile.acceptsFork(config.fork) or !config.profile.acceptsChainId(config.chain_id)) return error.InvalidExecutionProfile;
        if (config.profile == .arbitrum_elara) {
            @import("arb_native.zig").checkState(context) catch |err| {
                try context.world.requireAvailable();
                return err;
            };
            const l2 = config.arbitrum orelse return error.MissingArbitrumContext;
            if (l2.block_number < 22207817 or config.block_number > std.math.maxInt(u64) or config.timestamp > std.math.maxInt(u64)) return error.InvalidArbitrumContext;
            // Fork creation validates the pinned origin. Tests may subsequently
            // override NUMBER without rewriting the underlying ArbOS ring.
            if (self.test_host == null) {
                const native = @import("arb_native.zig");
                const l1_number = context.world.getStorage(native.state_address, native.l1_number_slot);
                try context.world.requireAvailable();
                if (l1_number != config.block_number) return error.InvalidArbitrumContext;
            }
        }
        if (context.world.getBalance(message.caller) < message.value) return error.InsufficientBalance;
        const ripemd_touched = context.ripemd_touched;
        errdefer context.ripemd_touched = ripemd_touched;
        const tracking = context.track_test_access;
        // A signed test transaction can merge accesses in either isolation mode.
        context.track_test_access = self.test_host != null;
        defer context.track_test_access = tracking;
        self.running = true;
        defer self.running = false;
        std.debug.assert(self.depth == 0);
        errdefer self.unwind(context);
        if (init_code != null and collision(context, message.to)) {
            if (config.profile == .arbitrum_elara) self.resources = @import("arb_native.zig").computation(message.gas_limit);
            return .{
                .status = .exception,
                .reason = .address_collision,
                .gas_used = message.gas_limit,
                .gas_remaining = 0,
                .gas_refund = context.refund,
                .output = &.{},
                .stack = &.{},
            };
        }
        config.address = message.to;
        config.caller = message.caller;
        config.origin = context.sender;
        config.value = message.value;
        config.calldata = message.data;
        config.gas_limit = message.gas_limit;
        config.static = message.static;
        if (message.static and message.value != 0) return error.StaticValueTransfer;
        if (init_code == null and config.profile.requiresSystemCode(message.to) and context.world.getCode(message.to).len == 0) return error.MissingSystemContract;
        if (init_code == null and !self.isNative(config, message.to) and context.world.getCode(message.to).len == 0) {
            if (context.world.remote != null) try context.world.requireAvailable();
            // An empty root has no instructions, frame memory or code analysis
            // to prepare. Preserve the same checkpoint/touch/value effects and
            // host-error rollback as a scheduled frame. Creation/precompiles
            // have their own entry semantics and continue below.
            const checkpoint = try context.checkpoint();
            errdefer context.revertCheckpoint(checkpoint) catch context.abort();
            try context.touch(message.to);
            context.noteExecutionTouch(message.to);
            try context.transfer(message.caller, message.to, message.value);
            try context.commitCheckpoint(checkpoint);
            if (config.profile == .arbitrum_elara) self.resources = @splat(0);
            return .{ .status = .success, .reason = null, .gas_used = 0, .gas_remaining = message.gas_limit, .gas_refund = context.refund, .output = &.{}, .stack = &.{} };
        }
        if (self.localArbitrumTest(config)) _ = try context.warmAccount(arb_sys.address);
        try self.enter(context, config, message.to, init_code);
        try context.touch(message.to);
        if (init_code == null) context.noteExecutionTouch(message.to);
        try context.transfer(message.caller, message.to, message.value);
        if (init_code) |code| {
            const cost: u64 = @intCast((code.len / 32 + @intFromBool(code.len % 32 != 0)) * 2);
            const item = self.frames.items[0];
            if (cost > item.vm.gas) {
                if (config.profile == .arbitrum_elara) arb_resources.computation(&item.vm.resources, item.vm.gas);
                item.vm.gas = 0;
                item.vm.last_fault = .out_of_gas;
                item.forced_control = .exception;
            } else {
                item.vm.gas -= cost;
                if (self.config.profile == .arbitrum_elara) arb_resources.computation(&item.vm.resources, cost);
            }
        }

        while (self.depth != 0) {
            const item = self.frames.items[self.depth - 1];
            item.vm.test_visible_gas = if (self.gasMeteringPaused()) item.vm.gas else null;
            var control = item.forced_control orelse try self.advance(item);
            item.forced_control = null;
            // A provisional read can steer the next CALL or REVERT. Surface
            // its error before a fork switch or rollback drops the overlay.
            if (context.world.remote != null) {
                @branchHint(.unlikely);
                try context.world.requireAvailable();
            }
            if (control != .exception and control != .yielded) self.restorePausedGas(item);
            if (control == .yielded) {
                switch (item.vm.pending.?) {
                    .call => |call| {
                        const checks_balance = call.kind == .call or call.kind == .callcode;
                        const calling_address: transaction.Address = @truncate(item.vm.config.address);
                        const data = item.vm.memory.items[call.input_offset..][0..call.input_size];
                        const caller_override = try self.testCaller(.{
                            .depth = @intCast(self.depth),
                            .caller = calling_address,
                            .kind = call.kind,
                            .target = call.code_address,
                            .value = call.value,
                            .static = call.static,
                            .data = data,
                            .logs = context.logs.items,
                        }, call.code_address);
                        const payer = caller_override.sender orelse calling_address;
                        const isolate = self.depth == 1 and caller_override.response == null and
                            (if (self.test_host) |host| host.isolates(call.code_address) else false);
                        if (isolate and call.kind == .staticcall) try context.coolTestAccesses();
                        const isolated_call = isolate and call.kind == .call;
                        if (isolated_call) {
                            if (context.world.getNonce(payer) == std.math.maxInt(u64)) {
                                try self.rejectChild(item, call.gas);
                                continue;
                            }
                            try context.incrementNonce(payer);
                        }
                        if (item.vm.frame_depth == 1024 or (checks_balance and context.world.getBalance(payer) < call.value)) {
                            const remaining = if (isolated_call and !self.gasMeteringPaused())
                                isolatedRemaining(call.gas, call.gas, tx_rules.messageIntrinsic(false, data), context.fork)
                            else
                                call.gas;
                            try self.rejectChild(item, remaining);
                            continue;
                        }
                        if (caller_override.increment_nonce and !isolated_call) try context.incrementNonce(payer);
                        var child_config = item.vm.config;
                        child_config.address = call.address;
                        child_config.caller = caller_override.sender orelse call.caller;
                        if (caller_override.origin) |origin| child_config.origin = origin;
                        child_config.value = call.value;
                        child_config.gas_limit = call.gas;
                        child_config.static = call.static;
                        child_config.calldata = data;
                        const saved = if (isolated_call) try context.beginTestTransaction(payer, call.address) else null;
                        if (isolated_call) {
                            try @import("authorization.zig").warmDestination(context, call.code_address);
                            if (self.localArbitrumTest(child_config)) _ = try context.warmAccount(arb_sys.address);
                        }
                        try self.enter(context, child_config, call.code_address, null);
                        if (saved) |boundary| {
                            const child = self.frames.items[self.depth - 1];
                            child.isolation = boundary;
                            child.intrinsic = tx_rules.messageIntrinsic(false, data);
                        }
                        if (call.kind != .delegatecall) {
                            try context.touch(call.address);
                            context.noteExecutionTouch(call.address);
                        }
                        if (checks_balance) try context.transfer(payer, call.address, call.value);
                        if (caller_override.response) |response| {
                            const child = self.frames.items[self.depth - 1];
                            try child.vm.output.appendSlice(child.vm.allocator, response.data);
                            child.forced_control = if (response.reverted) .revert else .success;
                        }
                    },
                    .create => |scheduled| {
                        var creation = scheduled;
                        const caller_override = try self.testCaller(.{
                            .depth = @intCast(self.depth),
                            .caller = creation.caller,
                            .kind = null,
                            .logs = context.logs.items,
                        }, null);
                        const code = item.vm.memory.items[creation.init_offset..][0..creation.init_size];
                        if (caller_override.sender) |caller| {
                            creation.caller = caller;
                            creation.address = if (creation.salt) |salt|
                                addresses.create2(caller, salt, code)
                            else
                                addresses.create(caller, context.world.getNonce(caller));
                            item.vm.pending = .{ .create = creation };
                        }
                        const isolate = self.depth == 1 and creation.salt == null and
                            (if (self.test_host) |host| host.isolate else false);
                        const underfunded = context.world.getBalance(creation.caller) < creation.value;
                        if (item.vm.frame_depth == 1024 or underfunded or context.world.getNonce(creation.caller) == std.math.maxInt(u64)) {
                            const remaining = if (isolate and underfunded and !self.gasMeteringPaused())
                                isolatedRemaining(creation.gas, creation.gas, tx_rules.messageIntrinsic(true, code), context.fork)
                            else
                                creation.gas;
                            try self.rejectChild(item, remaining);
                            continue;
                        }
                        _ = try context.warmAccount(creation.address);
                        try context.incrementNonce(creation.caller);
                        if (collision(context, creation.address)) {
                            if (item.vm.config.profile == .arbitrum_elara) arb_resources.computation(&item.vm.resources, creation.gas);
                            try self.rejectChild(item, 0);
                            continue;
                        }
                        var child_config = item.vm.config;
                        child_config.address = creation.address;
                        child_config.caller = creation.caller;
                        if (caller_override.origin) |origin| child_config.origin = origin;
                        child_config.value = creation.value;
                        child_config.gas_limit = creation.gas;
                        child_config.static = false;
                        child_config.calldata = &.{};
                        const saved = if (isolate) try context.beginTestTransaction(creation.caller, creation.address) else null;
                        if (isolate and self.localArbitrumTest(child_config)) _ = try context.warmAccount(arb_sys.address);
                        try self.enter(context, child_config, creation.address, code);
                        if (saved) |boundary| {
                            const child = self.frames.items[self.depth - 1];
                            child.isolation = boundary;
                            child.intrinsic = tx_rules.messageIntrinsic(true, code);
                        }
                        if (self.test_host) |host| if (host.enter_creation) |notify| {
                            try notify(host.context, .{
                                .depth = @intCast(self.depth - 1),
                                .creator = @truncate(item.vm.config.address),
                                .creator_code = item.code_address,
                                .address = creation.address,
                            });
                        };
                        try context.touch(creation.address);
                        try context.transfer(creation.caller, creation.address, creation.value);
                    },
                }
                continue;
            }
            if (control == .success and item.is_creation) {
                const size_limit: usize = if (large_suite and self.depth == 1)
                    std.math.maxInt(usize)
                else if (self.test_host) |host|
                    host.code_size_limit orelse 24576
                else
                    24576;
                control = try deposit(context, item, size_limit);
            }
            const status: engine.Status = switch (control) {
                .success => .success,
                .revert => .revert,
                .exception => .exception,
                .yielded => unreachable,
            };
            if (status == .success) {
                try context.commitCheckpoint(item.checkpoint);
            } else {
                try context.revertCheckpoint(item.checkpoint);
                self.updateTestEnvironment(context, &item.vm.config);
            }
            self.depth -= 1;
            item.vm.releaseScheduledFrame();
            if (self.depth == 0) {
                var result = item.vm.frameResult(status);
                result.gas_refund = context.refund;
                if (item.vm.config.profile == .arbitrum_elara) self.resources = item.vm.resources;
                return result;
            }
            const parent = self.frames.items[self.depth - 1];
            var refund = if (status == .success) context.refund -| item.initial_refund else 0;
            if (item.isolation) |boundary| {
                try context.endTestTransaction(boundary);
                // The callee receives the forwarded gas. Transaction overhead is
                // charged when returning unused gas to the harness, even for REVERT.
                if (!self.gasMeteringPaused()) {
                    const spent = item.vm.config.gas_limit - item.vm.gas +| @as(u64, @intCast(item.intrinsic.gas));
                    const floor: u64 = if (item.vm.config.fork.atLeast(.prague)) @intCast(item.intrinsic.calldata_floor) else 0;
                    // Each isolated transaction settles its own refund. The
                    // harness receives that credit without increasing GASLEFT.
                    refund = @intCast(@min(@as(u64, @intCast(@max(refund, 0))), spent / 5, spent -| floor));
                    try context.addRefund(refund);
                    item.vm.gas = isolatedRemaining(item.vm.config.gas_limit, item.vm.gas, item.intrinsic, item.vm.config.fork);
                }
            }
            if (item.vm.config.profile == .arbitrum_elara) arb_resources.add(&parent.vm.resources, item.vm.resources);
            const resumed = if (self.test_host != null) try self.observeCompletion(item.native_address, .{
                .status = status,
                .depth = item.vm.frame_depth,
                .creation = item.is_creation,
                .static = item.vm.config.static,
                .gas = .{
                    .limit = item.vm.config.gas_limit,
                    .remaining = item.vm.gas,
                    .refund = refund,
                },
                .logs = context.logs.items[item.first_log..],
            }, &item.vm.output) else status;
            switch (parent.vm.pending.?) {
                .call => |call| parent.vm.resumeCall(&item.vm, call, resumed),
                .create => |creation| parent.vm.resumeCreate(&item.vm, creation, resumed),
            }
            self.restorePausedGas(parent);
        }
        unreachable;
    }
};
