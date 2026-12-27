const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const sanitize_thread = b.option(bool, "sanitize-thread", "Build with ThreadSanitizer, Mbed TLS included") orelse false;

    const mbedtls = buildMbedtls(b, target, optimize, sanitize_thread);
    const rtc = b.addModule("rtc", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .sanitize_thread = sanitize_thread,
    });
    rtc.addImport("mbedtls", mbedtls.bindings);
    rtc.linkLibrary(mbedtls.library);
    rtc.linkLibrary(mbedtls.crypto);
    if (mbedtls.gcm_fast) |library| rtc.linkLibrary(library);

    const test_step = b.step("test", "Run unit and integration tests");
    const filters: []const []const u8 = if (b.option([]const u8, "test-filter", "Run tests whose names contain this text")) |filter| &.{filter} else &.{};
    const unit_step = b.step("unit-test", "Run unit tests");
    test_step.dependOn(unit_step);
    unit_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = rtc, .filters = filters })).step);
    unit_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = mbedtls.crypto_tests, .filters = filters })).step);

    const integration = b.createModule(.{
        .root_source_file = b.path("tests/root.zig"),
        .target = target,
        .optimize = optimize,
        .sanitize_thread = sanitize_thread,
    });
    integration.addImport("rtc", rtc);
    const options = b.addOptions();
    options.addOption(usize, "fuzz_iterations", b.option(usize, "fuzz-iterations", "Inputs per fuzz target") orelse 5000);
    integration.addOptions("options", options);
    const integration_tests = b.addRunArtifact(b.addTest(.{ .root_module = integration, .filters = filters }));
    test_step.dependOn(&integration_tests.step);
    // `zig build fuzz -Doptimize=ReleaseSafe --fuzz[=limit]` explores the
    // coverage-guided targets. Debug builds carry no coverage instrumentation.
    b.step("fuzz", "Run the integration tests, which hold the fuzz targets").dependOn(&integration_tests.step);

    const driver = b.addExecutable(.{ .name = "interop", .root_module = executable(b, "interop/driver.zig", rtc, target, optimize) });
    const interop = b.addRunArtifact(driver);
    if (b.option([]const u8, "interop-peer", "Echo peer command to test against instead of Pion")) |command| {
        var words = std.mem.tokenizeScalar(u8, command, ' ');
        while (words.next()) |word| interop.addArg(word);
    } else {
        const pion = b.addSystemCommand(&.{ "go", "build", "-o" });
        pion.setCwd(b.path("interop/pion"));
        interop.addFileArg(pion.addOutputFileArg(if (target.result.os.tag == .windows) "pion-peer.exe" else "pion-peer"));
        pion.addArg(".");
    }
    b.step("interop", "Check interoperability with an echo peer, Pion by default (needs Go)").dependOn(&interop.step);

    for ([_][]const u8{ "server", "client" }) |name| {
        const exe = b.addExecutable(.{ .name = name, .root_module = executable(b, b.fmt("examples/{s}.zig", .{name}), rtc, target, optimize) });
        const run = b.addRunArtifact(exe);
        run.addPassthruArgs();
        b.step(b.fmt("example-{s}", .{name}), b.fmt("Run the echo {s} example", .{name})).dependOn(&run.step);
    }

    const bench = b.addExecutable(.{ .name = "rtc-bench", .root_module = executable(b, "benchmarks/rtc.zig", rtc, target, optimize) });
    const bench_step = b.step("bench", "Build the transport benchmark (run zig-out/bin/rtc-bench)");
    bench_step.dependOn(&b.addInstallArtifact(bench, .{}).step);
    const micro = b.addExecutable(.{ .name = "rtc-micro", .root_module = executable(b, "benchmarks/micro.zig", rtc, target, optimize) });
    bench_step.dependOn(&b.addInstallArtifact(micro, .{}).step);
}

fn executable(
    b: *std.Build,
    path: []const u8,
    rtc: *std.Build.Module,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
) *std.Build.Module {
    const module = b.createModule(.{
        .root_source_file = b.path(path),
        .target = target,
        .optimize = optimize,
        .sanitize_thread = rtc.sanitize_thread,
    });
    module.addImport("rtc", rtc);
    return module;
}

const Mbedtls = struct {
    library: *std.Build.Step.Compile,
    crypto: *std.Build.Step.Compile,
    gcm_fast: ?*std.Build.Step.Compile,
    bindings: *std.Build.Module,
    crypto_tests: *std.Build.Module,
};

/// Which AES-GCM Mbed TLS uses. Zig's is only fast with hardware AES and
/// carry-less multiplication, and on x86_64 its AES-NI code also needs AVX.
/// x86_64 targets without them pick at run time between Zig's, built for
/// them, and Mbed TLS's, which detects AES-NI by itself.
const Gcm = enum { mbedtls, zig, dispatch };

const fast_gcm_features: []const std.Target.x86.Feature = &.{ .aes, .pclmul, .avx };

fn gcmFor(target: std.Target) Gcm {
    return switch (target.cpu.arch) {
        .x86_64 => for (fast_gcm_features) |feature| {
            if (!target.cpu.has(.x86, feature)) break .dispatch;
        } else .zig,
        .aarch64 => if (target.cpu.has(.aarch64, .aes)) .zig else .mbedtls,
        else => .mbedtls,
    };
}

fn buildMbedtls(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
    sanitize_thread: bool,
) Mbedtls {
    const upstream = b.dependency("mbedtls", .{});
    const config = b.path("src/dtls");

    // Crypto stays optimized in Debug builds so handshakes in tests are not needlessly slow.
    const crypto_optimize: std.builtin.OptimizeMode = if (optimize == .debug) .safe else optimize;
    const module = b.createModule(.{
        .target = target,
        .optimize = crypto_optimize,
        .link_libc = true,
        .sanitize_thread = sanitize_thread,
    });
    const gcm = gcmFor(target.result);
    module.addIncludePath(upstream.path("include"));
    module.addIncludePath(config);
    module.addCMacro("MBEDTLS_CONFIG_FILE", "\"rtc_mbedtls_config.h\"");
    if (gcm != .mbedtls) module.addCMacro("RTC_FAST_GCM", "1");
    if (gcm == .dispatch) {
        module.addIncludePath(upstream.path("library"));
        module.addCSourceFile(.{ .file = b.path("src/dtls/gcm_fallback.c"), .flags = &.{ "-std=c11", "-fno-sanitize=undefined" } });
    }
    module.addCSourceFiles(.{
        .root = upstream.path("library"),
        .files = &mbedtls_sources,
        .flags = &.{ "-std=c99", "-fno-sanitize=undefined" },
    });
    if (target.result.os.tag == .windows) module.linkSystemLibrary("ws2_32", .{});

    const library = b.addLibrary(.{
        .name = "mbedtls",
        .root_module = module,
        .linkage = .static,
    });

    const translate = b.addTranslateC(.{
        .root_source_file = b.path("src/dtls/mbedtls.h"),
        .target = target,
        .optimize = optimize,
    });
    translate.addIncludePath(upstream.path("include"));
    translate.addIncludePath(config);
    translate.defineCMacro("MBEDTLS_CONFIG_FILE", "\"rtc_mbedtls_config.h\"");
    if (gcm != .mbedtls) translate.defineCMacro("RTC_FAST_GCM", "1");

    const bindings = translate.createModule();
    const options = b.addOptions();
    options.addOption(bool, "fast_gcm", gcm == .zig);
    options.addOption(bool, "gcm_dispatch", gcm == .dispatch);

    var gcm_fast: ?*std.Build.Step.Compile = null;
    if (gcm == .dispatch) {
        var query = target.query;
        query.cpu_features_add.addFeatureSet(std.Target.x86.featureSet(fast_gcm_features));
        const fast_target = b.resolveTargetQuery(query);
        const fast = b.createModule(.{
            .root_source_file = b.path("src/dtls/gcm_fast.zig"),
            .target = fast_target,
            .optimize = crypto_optimize,
            .link_libc = true,
            .sanitize_thread = sanitize_thread,
        });
        fast.addImport("mbedtls", b.createModule(.{ .root_source_file = translate.getOutput(), .target = fast_target, .optimize = optimize }));
        // compiler_rt stays out, so the final link never takes AVX code from here for the whole program.
        gcm_fast = b.addLibrary(.{ .name = "rtc-gcm-fast", .root_module = fast, .linkage = .static });
        gcm_fast.?.bundle_compiler_rt = false;
    }

    // What the config's *_ALT macros take out of Mbed TLS.
    const crypto = b.createModule(.{
        .root_source_file = b.path("src/dtls/crypto.zig"),
        .target = target,
        .optimize = crypto_optimize,
        .link_libc = true,
        .sanitize_thread = sanitize_thread,
    });
    crypto.addImport("mbedtls", bindings);
    crypto.addOptions("options", options);
    const crypto_library = b.addLibrary(.{ .name = "rtc-crypto", .root_module = crypto, .linkage = .static });

    const crypto_tests = b.createModule(.{
        .root_source_file = b.path("src/dtls/crypto.zig"),
        .target = target,
        .optimize = crypto_optimize,
        .link_libc = true,
        .sanitize_thread = sanitize_thread,
    });
    crypto_tests.addImport("mbedtls", bindings);
    crypto_tests.addOptions("options", options);
    crypto_tests.linkLibrary(library);
    if (gcm_fast) |fast| crypto_tests.linkLibrary(fast);

    return .{ .library = library, .crypto = crypto_library, .gcm_fast = gcm_fast, .bindings = bindings, .crypto_tests = crypto_tests };
}

const mbedtls_sources = [_][]const u8{
    "aes.c",
    "aesce.c",
    "aesni.c",
    "asn1parse.c",
    "asn1write.c",
    "bignum.c",
    "bignum_core.c",
    "chacha20.c",
    "chachapoly.c",
    "cipher.c",
    "cipher_wrap.c",
    "constant_time.c",
    "ecdh.c",
    "ecdsa.c",
    "ecp.c",
    "ecp_curves.c",
    "gcm.c",
    "hmac_drbg.c",
    "md.c",
    "oid.c",
    "pk.c",
    "pk_ecc.c",
    "pk_wrap.c",
    "pkparse.c",
    "pkwrite.c",
    "platform.c",
    "platform_util.c",
    "poly1305.c",
    "rsa.c",
    "rsa_alt_helpers.c",
    "sha256.c",
    "sha512.c",
    "ssl_ciphersuites.c",
    "ssl_client.c",
    "ssl_msg.c",
    "ssl_tls.c",
    "ssl_tls12_client.c",
    "ssl_tls12_server.c",
    "x509.c",
    "x509_create.c",
    "x509_crt.c",
    "x509write.c",
    "x509write_crt.c",
};
