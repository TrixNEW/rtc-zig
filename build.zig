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
    rtc.linkLibrary(mbedtls.ecc);

    const test_step = b.step("test", "Run unit and integration tests");
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = rtc })).step);
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = mbedtls.ecc_tests })).step);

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
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = integration })).step);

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
    const module = b.createModule(.{ .root_source_file = b.path(path), .target = target, .optimize = optimize });
    module.addImport("rtc", rtc);
    return module;
}

const Mbedtls = struct {
    library: *std.Build.Step.Compile,
    ecc: *std.Build.Step.Compile,
    bindings: *std.Build.Module,
    ecc_tests: *std.Build.Module,
};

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
    module.addIncludePath(upstream.path("include"));
    module.addIncludePath(config);
    module.addCMacro("MBEDTLS_CONFIG_FILE", "\"rtc_mbedtls_config.h\"");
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

    const bindings = translate.createModule();

    // The ECDH and ECDSA that the config's *_ALT macros take out of Mbed TLS.
    const ecc = b.createModule(.{
        .root_source_file = b.path("src/dtls/ecc.zig"),
        .target = target,
        .optimize = crypto_optimize,
        .link_libc = true,
        .sanitize_thread = sanitize_thread,
    });
    ecc.addImport("mbedtls", bindings);
    const ecc_library = b.addLibrary(.{ .name = "rtc-ecc", .root_module = ecc, .linkage = .static });

    const ecc_tests = b.createModule(.{
        .root_source_file = b.path("src/dtls/ecc.zig"),
        .target = target,
        .optimize = crypto_optimize,
        .link_libc = true,
        .sanitize_thread = sanitize_thread,
    });
    ecc_tests.addImport("mbedtls", bindings);
    ecc_tests.linkLibrary(library);

    return .{ .library = library, .ecc = ecc_library, .bindings = bindings, .ecc_tests = ecc_tests };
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
