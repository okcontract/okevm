// Copyright (C) 2026 OKcontract Pte. Ltd.
// SPDX-License-Identifier: Apache-2.0
const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const evm = b.addModule("evm", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    addCrypto(b, evm, target, optimize);
    addBrotli(b, evm);

    if (!b.isRoot()) return;
    const tests = b.addTest(.{
        .root_module = evm,
        .use_llvm = if (target.result.cpu.arch.isAARCH64()) true else null,
    });
    const unit = b.step("test", "Run the EVM and fork reader unit tests");
    unit.dependOn(&b.addRunArtifact(tests).step);
    b.default_step = unit;

    if (b.option([]const u8, "oksolc-bin", "Path to the engine-enabled oksolc executable")) |path| {
        const compiler = b.graph.cwdRelativePath(path);
        const smoke = b.addSystemCommand(&.{ "python3", "-B" });
        smoke.addFileArg(b.path("tests/check_oksolc.py"));
        smoke.addFileArg(compiler);
        smoke.addDirectoryArg2(b.path("tests/oksolc"), .{});
        b.step("oksolc-test", "Run the Solidity integration suites").dependOn(&smoke.step);

        const forks = b.addSystemCommand(&.{ "python3", "-B" });
        forks.addFileArg(b.path("tests/check_forks.py"));
        forks.addFileArg(compiler);
        forks.addDirectoryArg2(b.path("tests/rpc"), .{});
        b.step("test-forks", "Run fork cheatcodes against a local Anvil chain").dependOn(&forks.step);
    }
}

fn addCrypto(b: *std.Build, evm: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize) void {
    evm.link_libc = true;
    evm.addIncludePath(b.path("third_party/secp256k1/include"));
    evm.addCSourceFiles(.{
        .files = &.{
            "src/crypto/secp_bridge.c",
            "third_party/secp256k1/src/secp256k1.c",
            "third_party/secp256k1/src/precomputed_ecmult.c",
            "third_party/secp256k1/src/precomputed_ecmult_gen.c",
        },
        .flags = &.{ "-O3", "-std=c99", "-DENABLE_MODULE_RECOVERY=1" },
    });
    evm.link_libcpp = true;
    evm.addIncludePath(b.path("third_party/mcl/include"));
    evm.addCSourceFiles(.{
        .files = &.{ "src/crypto/bn_bridge.cpp", "src/crypto/mcl_impl.cpp" },
        .flags = &.{
            "-O3",              "-std=c++11",       "-fno-exceptions",                   "-fno-rtti",                 "-DNDEBUG",
            "-DMCL_FP_BIT=384", "-DMCL_FR_BIT=256", "-DMCL_STANDALONE",                  "-DMCL_DONT_USE_XBYAK",      "-DMCL_BINT_ASM_X64=0",
            "-DMCL_USE_LLVM=1", "-DMCL_MSM=0",      "-DCYBOZU_USE_APPLE_COMMONCRYPTO=0", "-Wno-shift-count-overflow",
        },
    });
    evm.addCSourceFiles(.{
        .files = &.{ "third_party/mcl/src/base64.ll", "third_party/mcl/src/bint64.ll" },
        .flags = &.{ "-O3", "-x", "ir" },
    });
    evm.addImport("trusted_setup", trustedSetup(b, target, optimize));
    evm.addIncludePath(b.path("third_party/c-kzg/src"));
    evm.addIncludePath(b.path("third_party/blst/bindings"));
    const use_asm = target.result.cpu.arch == .aarch64 or target.result.cpu.arch == .x86_64;
    evm.addCSourceFiles(.{
        .files = &.{ "src/crypto/kzg_bridge.c", "src/crypto/bls_bridge.c", "third_party/c-kzg/src/ckzg.c", "third_party/blst/src/server.c" },
        .flags = if (use_asm) &.{ "-O3", "-ffreestanding", "-D__BLST_PORTABLE__" } else &.{ "-O3", "-ffreestanding", "-D__BLST_PORTABLE__", "-D__BLST_NO_ASM__" },
    });
    if (use_asm) evm.addCSourceFile(.{
        .file = b.path("third_party/blst/build/assembly.S"),
        .flags = &.{ "-D__BLST_PORTABLE__", "-x", "assembler-with-cpp" },
    });
}

// Adapted to the project module graph from C-KZG v2.1.8's official Zig build.
// Pin the complete setup identity before decoding its three binary point sets.
fn trustedSetup(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize) *std.Build.Module {
    const sub_path = "third_party/c-kzg/src/trusted_setup.txt";
    b.dependOnFileContents(b.path(sub_path));
    const path = b.root.joinString(b.allocator, sub_path) catch @panic("OOM");
    const text = std.Io.Dir.cwd().readFileAlloc(b.graph.io, path, b.allocator, .unlimited) catch |err|
        std.debug.panic("cannot read trusted setup: {s}", .{@errorName(err)});
    const expected_hex = "d39b9f2d047cc9dca2de58f264b6a09448ccd34db967881a6713eacacf0f26b7";
    var actual: [32]u8 = undefined;
    var expected: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(text, &actual, .{});
    _ = std.fmt.hexToBytes(&expected, expected_hex) catch unreachable;
    if (!std.mem.eql(u8, &expected, &actual)) @panic("trusted setup identity changed");
    var tokens = std.mem.tokenizeAny(u8, text, " \t\r\n");
    if (!std.mem.eql(u8, tokens.next() orelse "", "4096") or
        !std.mem.eql(u8, tokens.next() orelse "", "65")) @panic("unexpected trusted setup point counts");
    const generated = b.addWriteFiles();
    _ = generated.add("g1_lagrange.bin", decodePoints(b, &tokens, 4096, 48));
    _ = generated.add("g2_monomial.bin", decodePoints(b, &tokens, 65, 96));
    _ = generated.add("g1_monomial.bin", decodePoints(b, &tokens, 4096, 48));
    if (tokens.next() != null) @panic("trailing trusted setup data");
    const source = generated.add("trusted_setup.zig", b.fmt(
        \\pub const sha256 = "{s}";
        \\pub const g1_lagrange = @embedFile("g1_lagrange.bin");
        \\pub const g2_monomial = @embedFile("g2_monomial.bin");
        \\pub const g1_monomial = @embedFile("g1_monomial.bin");
        \\
    , .{expected_hex}));
    return b.createModule(.{ .root_source_file = source, .target = target, .optimize = optimize });
}

fn decodePoints(b: *std.Build, tokens: *std.mem.TokenIterator(u8, .any), count: usize, point_size: usize) []const u8 {
    const output = b.allocator.alloc(u8, count * point_size) catch @panic("OOM");
    for (0..count) |i| {
        const token = tokens.next() orelse @panic("truncated trusted setup");
        if (token.len != point_size * 2) @panic("invalid trusted setup point length");
        _ = std.fmt.hexToBytes(output[i * point_size ..][0..point_size], token) catch @panic("invalid trusted setup hex");
    }
    return output;
}

fn addBrotli(b: *std.Build, module: *std.Build.Module) void {
    module.link_libc = true;
    module.linkSystemLibrary("m", .{});
    module.addIncludePath(b.path("third_party/brotli/c/include"));
    module.addCSourceFiles(.{ .files = &.{
        "third_party/brotli/c/common/constants.c",
        "third_party/brotli/c/common/context.c",
        "third_party/brotli/c/common/dictionary.c",
        "third_party/brotli/c/common/platform.c",
        "third_party/brotli/c/common/shared_dictionary.c",
        "third_party/brotli/c/common/transform.c",
        "third_party/brotli/c/enc/backward_references.c",
        "third_party/brotli/c/enc/backward_references_hq.c",
        "third_party/brotli/c/enc/bit_cost.c",
        "third_party/brotli/c/enc/block_splitter.c",
        "third_party/brotli/c/enc/brotli_bit_stream.c",
        "third_party/brotli/c/enc/cluster.c",
        "third_party/brotli/c/enc/command.c",
        "third_party/brotli/c/enc/compound_dictionary.c",
        "third_party/brotli/c/enc/compress_fragment.c",
        "third_party/brotli/c/enc/compress_fragment_two_pass.c",
        "third_party/brotli/c/enc/dictionary_hash.c",
        "third_party/brotli/c/enc/encode.c",
        "third_party/brotli/c/enc/encoder_dict.c",
        "third_party/brotli/c/enc/entropy_encode.c",
        "third_party/brotli/c/enc/fast_log.c",
        "third_party/brotli/c/enc/histogram.c",
        "third_party/brotli/c/enc/literal_cost.c",
        "third_party/brotli/c/enc/memory.c",
        "third_party/brotli/c/enc/metablock.c",
        "third_party/brotli/c/enc/static_dict.c",
        "third_party/brotli/c/enc/utf8_util.c",
    }, .flags = &.{ "-O3", "-std=c99", "-DBROTLI_BUILD_PORTABLE=1", "-DBROTLI_ENCODER_CLEANUP_ON_OOM" } });
}
