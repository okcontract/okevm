// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");
const state = @import("state.zig");
const transaction = @import("transaction.zig");
const engine = @import("vm.zig");
const Executor = @import("executor.zig").Executor;
const TestHost = @import("executor.zig").TestHost;
const rules = @import("tx_rules.zig");
const op_fees = @import("op_fees.zig");
pub const Receipt = @import("receipt.zig").Receipt;
pub const Outcome = union(enum) { invalid: rules.Invalid, executed: Receipt };

/// Reuses journal and frame/crypto buffers for transactions on one world. The
/// world and its allocator outlive this processor. Callers own and destroy
/// executed receipts. Sender authentication and block/header
/// validation are explicit input contracts at this decoded-transaction entry.
pub const Processor = struct {
    pub const TestOutcome = union(enum) { invalid: rules.Invalid, executed: engine.Result };
    const Execution = struct { result: engine.Result, created: ?state.Address };
    const OpCache = struct { number: u64, parameters: op_fees.Parameters };

    world: *state.World,
    executor: Executor,
    context: ?transaction.Transaction = null,
    running: bool = false,
    op_cache: ?*OpCache = null,

    pub fn init(world: *state.World, config: engine.Config) Processor {
        return .{ .world = world, .executor = .init(world.allocator, config) };
    }

    /// The caller owns crypto and keeps it alive across sequential processors.
    /// It contains no world state and must not be accessed concurrently.
    pub fn initWithCrypto(world: *state.World, config: engine.Config, crypto: *@import("precompile.zig").Context) Processor {
        return .{ .world = world, .executor = .initWithCrypto(world.allocator, config, crypto) };
    }

    pub fn deinit(self: *Processor) void {
        std.debug.assert(!self.running);
        if (self.context) |*context| context.deinit();
        self.executor.deinit();
        if (self.op_cache) |cache| self.world.allocator.destroy(cache);
        self.* = undefined;
    }

    fn credit(context: *transaction.Transaction, address: state.Address, amount: u256) !void {
        const balance = std.math.add(u256, context.world.getBalance(address), amount) catch return error.BalanceOverflow;
        try context.touch(address);
        try context.setBalance(address, balance);
    }

    /// Invalid transactions do not mutate world/usage. EVM failure keeps nonce
    /// and fees; a host error aborts all transaction effects, including them.
    /// Usage changes only after a receipt is owned and the world is committed.
    pub inline fn execute(self: *Processor, tx: rules.Decoded, block: rules.Block, usage: *rules.Usage) !Outcome {
        return self.executeWithMetadata(tx, null, block, usage);
    }

    /// Rollup metadata is immutable and borrowed only for this call. It stays
    /// out of the shared Decoded ABI; signed decoding owns the sidecar separately.
    pub inline fn executeWithMetadata(self: *Processor, tx: rules.Decoded, extra: ?*const rules.Op, block: rules.Block, usage: *rules.Usage) !Outcome {
        if (self.world.source_guard != null or self.world.remote != null) {
            @branchHint(.unlikely);
            return self.executeCovered(tx, extra, block, usage);
        }
        return self.executeProfile(tx, extra, block, usage);
    }

    // Keep the ordinary owned-world entry's direct return. Materializing the
    // large receipt union to inspect a guard adds avoidable settlement copies.
    inline fn executeProfile(self: *Processor, tx: rules.Decoded, extra: ?*const rules.Op, block: rules.Block, usage: *rules.Usage) !Outcome {
        if (block.profile != .arbitrum_elara and extra != null and extra.?.arbitrum != null) return .{ .invalid = .unexpected_arbitrum_metadata };
        return switch (block.profile) {
            .ethereum => if (extra != null and extra.?.deposit != null) .{ .invalid = .unexpected_deposit } else self.executeForProfile(.ethereum, tx, {}, block, usage),
            .optimism_karst => self.executeForProfile(.optimism_karst, tx, extra, block, usage),
            .base_denim => self.executeForProfile(.base_denim, tx, extra, block, usage),
            .arbitrum_elara => @import("arb_processor.zig").execute(self, tx, extra, block, usage),
        };
    }

    fn executeCovered(self: *Processor, tx: rules.Decoded, extra: ?*const rules.Op, block: rules.Block, usage: *rules.Usage) !Outcome {
        @branchHint(.cold);
        try self.world.requireAvailable();
        // An incomplete fee snapshot must never survive a host retry.
        errdefer if (self.world.remote != null or self.world.source_guard.?.missing != null) {
            if (self.op_cache) |cache| {
                self.world.allocator.destroy(cache);
                self.op_cache = null;
            }
        };
        const outcome = self.executeProfile(tx, extra, block, usage) catch |err| {
            if (err == error.OutOfMemory) return err;
            try self.world.requireAvailable();
            return err;
        };
        // Validation can reject before opening a journal. Unknown sender state
        // must be requested rather than reported as an invalid transaction.
        try self.world.requireAvailable();
        return outcome;
    }

    /// Admit a signed test transaction with zero base fee and
    /// no fee transfers. Gas metering and nonce/authorization effects still
    /// apply. The result and context logs borrow the processor until its next
    /// execution or deinit. No consensus receipt or block usage is produced.
    pub fn executeTest(self: *Processor, tx: rules.Decoded, env: *const TestHost.Environment, hashes: []const engine.BlockHash) !TestOutcome {
        const spec: @import("profile.zig").Rules = env.rules orelse .{ .fork = self.executor.config.fork, .profile = self.executor.config.profile };
        var block: rules.Block = .{
            .chain_id = env.chain_id,
            .number = std.math.cast(u64, env.block_number) orelse return error.InvalidBlockEnvironment,
            .timestamp = std.math.cast(u64, env.timestamp) orelse return error.InvalidBlockEnvironment,
            .coinbase = @truncate(env.coinbase),
            .gas_limit = std.math.cast(u64, env.block_gas_limit) orelse return error.InvalidBlockEnvironment,
            .base_fee = 0,
            .blob_base_fee = env.blob_base_fee,
            .prev_randao = env.prev_randao,
            .block_hashes = hashes,
            .fork = spec.fork,
            .profile = spec.profile,
        };
        try self.checkEnvironment(block, .{});
        const validation = rules.validateTest(self.world, tx, block);
        try self.world.requireAvailable();
        var charge = switch (validation) {
            .invalid => |reason| return .{ .invalid = reason },
            .ready => |charge| charge,
        };
        self.running = true;
        defer self.running = false;
        // vm.fee and vm.txGasPrice affect opcode reads, never admission.
        if (env.base_fee_overridden) block.base_fee = env.base_fee;
        if (env.gas_price_overridden) charge.effective_gas_price = env.gas_price;
        const execution = self.runAdmitted(tx, block, charge) catch |err| {
            if (err != error.OutOfMemory) try self.world.requireAvailable();
            return err;
        };
        const context = &self.context.?;
        errdefer context.abort();
        try context.commit();
        return .{ .executed = execution.result };
    }

    inline fn checkEnvironment(self: *const Processor, block: rules.Block, usage: rules.Usage) !void {
        if (self.running) return error.ProcessorAlreadyRunning;
        if (self.world.transaction_active) return error.WorldInUse;
        if (!block.profile.acceptsFork(block.fork) or !block.profile.acceptsChainId(block.chain_id)) return error.InvalidExecutionProfile;
        if (usage.unreserved_gas != 0 or block.gas_limit > std.math.maxInt(i64) or (block.profile == .ethereum and block.fork.atLeast(.cancun) and block.blob_base_fee == 0) or usage.gas > block.gas_limit or usage.blob_gas > block.profile.maxBlobGas(block.fork) or (block.profile != .ethereum and usage.da_footprint > block.gas_limit)) return error.InvalidBlockEnvironment;
    }

    // Admission chooses the upfront cost. Both entries run the same EVM
    // message, leaving the journal open for settlement or a test commit.
    inline fn runAdmitted(self: *Processor, tx: rules.Decoded, block: rules.Block, charge: rules.Charge) !Execution {
        const options: transaction.Options = .{ .sender = tx.sender, .recipient = tx.to, .coinbase = block.coinbase, .access_list = tx.access_list, .fork = block.fork, .profile = block.profile };
        if (self.context) |*context| try context.restart(options) else self.context = try .init(self.world, options);
        const context = &self.context.?;
        errdefer context.abort();
        const old_config = self.executor.config;
        defer self.executor.config = old_config;
        self.executor.config.chain_id = block.chain_id;
        self.executor.config.fork = block.fork;
        self.executor.config.profile = block.profile;
        self.executor.config.block_number = block.number;
        self.executor.config.timestamp = block.timestamp;
        self.executor.config.coinbase = block.coinbase;
        self.executor.config.block_gas_limit = block.gas_limit;
        self.executor.config.base_fee = block.base_fee;
        self.executor.config.blob_base_fee = block.blob_base_fee;
        self.executor.config.prev_randao = block.prev_randao;
        self.executor.config.block_hashes = block.block_hashes;
        self.executor.config.blob_hashes = if (tx.blob) |blob| blob.hashes else &.{};
        self.executor.config.gas_price = charge.effective_gas_price;
        try context.touch(tx.sender);
        try context.setBalance(tx.sender, self.world.getBalance(tx.sender) - charge.upfront_fee);
        // Root deployment already increments its caller's nonce and meters
        // EIP-3860 words. Pass those words through once, after validating the
        // complete intrinsic requirement above.
        const frame_gas = tx.gas_limit - (charge.intrinsic_gas - charge.initcode_gas);
        var result: engine.Result = undefined;
        var created: ?state.Address = null;
        if (tx.to) |to| {
            try context.incrementNonce(tx.sender);
            if (tx.kind == .authorization) _ = try @import("authorization.zig").apply(context, block.chain_id, tx.authorizations);
            // The final root delegation is warmed after all authorizations,
            // without a CALL-resolution charge and before the EVM checkpoint.
            try @import("authorization.zig").warmDestination(context, to);
            result = try self.executor.run(context, .{ .caller = tx.sender, .to = to, .value = tx.value, .gas_limit = frame_gas, .data = tx.data });
        } else {
            const deployment = try self.executor.deploy(context, .{ .caller = tx.sender, .init_code = tx.data, .value = tx.value, .gas_limit = frame_gas });
            result = deployment.execution;
            if (result.status == .success) created = deployment.address;
        }
        if (result.gas_refund < 0) return error.NegativeTransactionRefund;
        return .{ .result = result, .created = created };
    }

    /// Select the finite chain policy once at transaction entry. Compile-time
    /// specialization keeps rollup fee snapshots/metadata off Ethereum's
    /// ordinary settlement stack and removes repeated optional-OP branches.
    fn executeForProfile(self: *Processor, comptime profile: @import("profile.zig").Profile, tx: rules.Decoded, metadata: if (profile == .ethereum) void else ?*const rules.Op, block: rules.Block, usage: *rules.Usage) !Outcome {
        try self.checkEnvironment(block, usage.*);
        if (tx.kind.isArbitrum()) return .{ .invalid = .unsupported_transaction_type };
        if (tx.kind == .deposit) {
            if (profile != .ethereum) {
                if (metadata == null or metadata.?.deposit == null) return .{ .invalid = .missing_deposit };
                self.running = true;
                defer self.running = false;
                return self.executeDeposit(tx, metadata.?.deposit.?, block, usage);
            } else return .{ .invalid = .unsupported_transaction_type };
        }
        var rollup: ?op_fees.Charge = null;
        var additional_cost: u256 = 0;
        if (profile != .ethereum) {
            if (tx.kind == .blob) return .{ .invalid = .unsupported_transaction_type };
            const extra = metadata orelse return .{ .invalid = .missing_enveloped_transaction };
            if (extra.deposit != null) return .{ .invalid = .unexpected_deposit };
            const envelope = extra.envelope orelse return .{ .invalid = .missing_enveloped_transaction };
            if (self.op_cache == null) {
                const cache = try self.world.allocator.create(OpCache);
                cache.* = .{ .number = block.number, .parameters = op_fees.Parameters.read(self.world) };
                self.op_cache = cache;
            } else if (self.op_cache.?.number != block.number) self.op_cache.?.* = .{ .number = block.number, .parameters = op_fees.Parameters.read(self.world) };
            rollup = try op_fees.quote(self.op_cache.?.parameters, envelope, tx.gas_limit);
            if (rollup.?.da_footprint > block.gas_limit - usage.da_footprint) return .{ .invalid = .block_da_limit };
            additional_cost = rollup.?.l1_fee + rollup.?.operator_upfront;
        }
        const charge = switch (if (profile == .ethereum) rules.validate(self.world, tx, block, usage.*) else rules.validateWithAdditionalCost(self.world, tx, block, usage.*, additional_cost)) {
            .invalid => |reason| return .{ .invalid = reason },
            .ready => |charge| charge,
        };
        self.running = true;
        defer self.running = false;
        const execution = try self.runAdmitted(tx, block, charge);
        const context = &self.context.?;
        errdefer context.abort();
        const result = execution.result;
        const fees = rules.settleWithFloor(tx.gas_limit, result.gas_remaining, @intCast(result.gas_refund), charge.effective_gas_price, charge.priority_fee, charge.calldata_floor);
        try credit(context, tx.sender, fees.sender_refund);
        // Even a zero tip touches a preexisting empty beneficiary for EIP-161.
        try credit(context, block.coinbase, fees.beneficiary_tip);
        var op_receipt: ?@import("receipt.zig").Op = null;
        if (rollup) |extra| {
            const operator_fee = if (extra.operator_upfront == 0) 0 else op_fees.operatorFee(extra.parameters, fees.gas_used);
            try credit(context, tx.sender, extra.operator_upfront - operator_fee);
            const base_fee = block.base_fee * fees.gas_used;
            try credit(context, op_fees.base_fee_vault, base_fee);
            try credit(context, op_fees.l1_fee_vault, extra.l1_fee);
            try credit(context, op_fees.operator_fee_vault, operator_fee);
            op_receipt = .{ .l1_fee = extra.l1_fee, .operator_fee = operator_fee, .base_fee = base_fee, .da_footprint = extra.da_footprint, .da_footprint_scalar = extra.parameters.da_footprint_scalar };
        }
        const cumulative = usage.gas + fees.gas_used; // bounded by validation
        var receipt = try Receipt.clone(self.world.allocator, tx, result, context.logs.items, fees, charge, cumulative, execution.created, block.blob_base_fee);
        errdefer receipt.deinit();
        if (op_receipt) |extra| {
            const owned = try self.world.allocator.create(@import("receipt.zig").Op);
            owned.* = extra;
            receipt.op = owned;
        }
        try context.commit();
        usage.gas = cumulative;
        usage.blob_gas += charge.blob_gas;
        if (rollup) |extra| usage.da_footprint += extra.da_footprint;
        return .{ .executed = receipt };
    }

    fn executeDeposit(self: *Processor, tx: rules.Decoded, deposit: rules.Deposit, block: rules.Block, usage: *rules.Usage) !Outcome {
        const balance = self.world.getBalance(tx.sender);
        const nonce = self.world.getNonce(tx.sender);
        const options: transaction.Options = .{ .sender = tx.sender, .recipient = tx.to, .coinbase = block.coinbase, .fork = block.fork, .profile = block.profile };
        if (self.context) |*context| try context.restart(options) else self.context = try .init(self.world, options);
        const context = &self.context.?;
        errdefer context.abort();
        const old_config = self.executor.config;
        defer self.executor.config = old_config;
        self.executor.config.fork = block.fork;
        self.executor.config.profile = block.profile;
        self.executor.config.chain_id = block.chain_id;
        self.executor.config.block_number = block.number;
        self.executor.config.timestamp = block.timestamp;
        self.executor.config.coinbase = block.coinbase;
        self.executor.config.block_gas_limit = block.gas_limit;
        self.executor.config.base_fee = block.base_fee;
        self.executor.config.blob_base_fee = block.blob_base_fee;
        self.executor.config.prev_randao = block.prev_randao;
        self.executor.config.block_hashes = block.block_hashes;
        self.executor.config.blob_hashes = &.{};
        self.executor.config.gas_price = 0;
        const quotation = @import("op_deposit.zig").quote(tx, deposit, balance);
        var result: engine.Result = .{ .status = .exception, .reason = .failed_deposit, .gas_used = tx.gas_limit, .gas_remaining = 0, .gas_refund = 0, .output = &.{}, .stack = &.{} };
        var created: ?state.Address = null;
        if (quotation) |cost| {
            try context.touch(tx.sender);
            try context.setBalance(tx.sender, balance +| deposit.mint);
            const gas = tx.gas_limit - (cost.intrinsic_gas - cost.initcode_gas);
            if (tx.to) |to| {
                try context.setNonce(tx.sender, nonce +| 1);
                try @import("authorization.zig").warmDestination(context, to);
                result = try self.executor.run(context, .{ .caller = tx.sender, .to = to, .value = tx.value, .gas_limit = gas, .data = tx.data });
            } else if (nonce == std.math.maxInt(u64)) {
                // OP skips user nonce validation. The client's root CREATE
                // returns successfully without deploying when bumping the
                // caller nonce fails; only intrinsic gas and mint remain.
                result = .{ .status = .success, .reason = null, .gas_used = cost.intrinsic_gas, .gas_remaining = tx.gas_limit - cost.intrinsic_gas, .gas_refund = 0, .output = &.{}, .stack = &.{} };
            } else {
                const deployment = try self.executor.deployDeposit(context, .{ .caller = tx.sender, .init_code = tx.data, .value = tx.value, .gas_limit = gas });
                result = deployment.execution;
                if (result.status == .success) created = deployment.address;
            }
        }
        if (result.status == .exception) {
            // Failed deposits discard every tentative effect before replaying
            // only their checked mint and saturating nonce increment. Host
            // errors still reach the outer abort and retain neither phase.
            context.abort();
            try context.restart(options);
            try context.touch(tx.sender);
            try context.setBalance(tx.sender, @import("op_deposit.zig").failedBalance(balance, deposit.mint));
            try context.setNonce(tx.sender, nonce +| 1);
            result = .{ .status = .exception, .reason = .failed_deposit, .gas_used = tx.gas_limit, .gas_remaining = 0, .gas_refund = 0, .output = &.{}, .stack = &.{} };
            created = null;
        }
        if (result.gas_refund < 0) return error.NegativeTransactionRefund;
        const floor = if (quotation) |cost| cost.calldata_floor else 0;
        const fees = rules.settleWithFloor(tx.gas_limit, result.gas_remaining, @intCast(result.gas_refund), 0, 0, floor);
        if (fees.gas_used > block.gas_limit - usage.gas) {
            context.abort();
            return .{ .invalid = .block_gas_limit };
        }
        const cumulative = usage.gas + fees.gas_used;
        const charge: rules.Charge = .{ .intrinsic_gas = if (quotation) |cost| cost.intrinsic_gas else 0, .initcode_gas = if (quotation) |cost| cost.initcode_gas else 0, .calldata_floor = floor, .effective_gas_price = 0, .priority_fee = 0, .upfront_fee = 0, .blob_gas = 0, .blob_fee = 0 };
        var receipt = try Receipt.clone(self.world.allocator, tx, result, context.logs.items, fees, charge, cumulative, created, 0);
        errdefer receipt.deinit();
        const extra = try self.world.allocator.create(@import("receipt.zig").Op);
        extra.* = .{ .deposit_nonce = nonce, .deposit_receipt_version = 1 };
        receipt.op = extra;
        try context.commit();
        usage.gas = cumulative;
        return .{ .executed = receipt };
    }
};
