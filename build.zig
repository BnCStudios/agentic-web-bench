const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const core_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const run_unit_tests = b.addRunArtifact(b.addTest(.{ .root_module = core_mod }));

    const server_mod = b.createModule(.{
        .root_source_file = b.path("src/dev_server.zig"),
        .target = target,
        .optimize = optimize,
    });
    const run_server_tests = b.addRunArtifact(b.addTest(.{ .root_module = server_mod }));

    const sluice_mod = b.createModule(.{
        .root_source_file = b.path("src/sluice_server.zig"),
        .target = target,
        .optimize = optimize,
    });
    const run_sluice_tests = b.addRunArtifact(b.addTest(.{ .root_module = sluice_mod }));

    const cdp_mod = b.createModule(.{
        .root_source_file = b.path("src/cdp_verify.zig"),
        .target = target,
        .optimize = optimize,
    });
    const run_cdp_tests = b.addRunArtifact(b.addTest(.{ .root_module = cdp_mod }));

    const mcp_mod = b.createModule(.{
        .root_source_file = b.path("src/mcp_server.zig"),
        .target = target,
        .optimize = optimize,
    });
    const run_mcp_tests = b.addRunArtifact(b.addTest(.{ .root_module = mcp_mod }));

    const burin_dep = b.dependency("burin", .{
        .target = target,
        .optimize = optimize,
        .sluice = false,
    });

    // The page controller, played against a fake browser host.
    const contract_mod = b.createModule(.{
        .root_source_file = b.path("src/oaw_contract.zig"),
        .target = target,
        .optimize = optimize,
    });
    contract_mod.addImport("burin", burin_dep.module("burin"));
    const run_contract_tests = b.addRunArtifact(b.addTest(.{ .root_module = contract_mod }));

    const test_step = b.step("test", "Run Agentic Web Bench unit tests");
    test_step.dependOn(&run_unit_tests.step);
    test_step.dependOn(&run_server_tests.step);
    test_step.dependOn(&run_sluice_tests.step);
    test_step.dependOn(&run_cdp_tests.step);
    test_step.dependOn(&run_mcp_tests.step);
    test_step.dependOn(&run_contract_tests.step);
    const cli_test_mod = b.createModule(.{
        .root_source_file = b.path("src/audit_cli.zig"),
        .target = target,
        .optimize = optimize,
    });
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = cli_test_mod })).step);

    // Real wasm32-freestanding binary with exported ABI 1 entrypoints.
    const wasm_target = b.resolveTargetQuery(.{
        .cpu_arch = .wasm32,
        .os_tag = .freestanding,
    });
    const wasm_mod = b.createModule(.{
        .root_source_file = b.path("src/wasm_exports.zig"),
        .target = wasm_target,
        .optimize = .ReleaseSmall,
    });
    const burin_wasm_dep = b.dependency("burin", .{
        .target = wasm_target,
        .optimize = std.builtin.OptimizeMode.ReleaseSmall,
        .sluice = false,
    });
    wasm_mod.addImport("burin", burin_wasm_dep.module("burin"));
    const wasm_exe = b.addExecutable(.{
        .name = "awb",
        .root_module = wasm_mod,
    });
    wasm_exe.entry = .disabled;
    wasm_exe.rdynamic = true;

    const wasm_step = b.step("wasm-check", "Build awb.wasm (wasm32-freestanding)");
    wasm_step.dependOn(&wasm_exe.step);

    // Generate static index.html and _burin/components.css purely from Zig via Burin.
    const gen_web_mod = b.createModule(.{
        .root_source_file = b.path("src/gen_web.zig"),
        .target = target,
        .optimize = optimize,
    });
    gen_web_mod.addImport("burin", burin_dep.module("burin"));
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = gen_web_mod })).step);
    const gen_web_exe = b.addExecutable(.{
        .name = "awb-gen-web",
        .root_module = gen_web_mod,
    });
    const run_gen_web = b.addRunArtifact(gen_web_exe);
    const gen_web_dir = run_gen_web.addOutputDirectoryArg("web");
    const install_gen_web = b.addInstallDirectory(.{
        .source_dir = gen_web_dir,
        .install_dir = .{ .custom = "web" },
        .install_subdir = "",
    });

    // Install static web bundle (Burin-generated HTML/CSS + awb.wasm + OAW data files)
    const install_wasm = b.addInstallArtifact(wasm_exe, .{
        .dest_dir = .{ .override = .{ .custom = "web" } },
    });
    const web_assets = b.addInstallDirectory(.{
        .source_dir = b.path("web"),
        .install_dir = .{ .custom = "web" },
        .install_subdir = "",
    });

    const web_step = b.step("web", "Generate Burin HTML/CSS and build awb.wasm into zig-out/web");
    // Burin's browser host. This repository has no script of its own.
    inline for (.{ "burin_effects.mjs", "burin_dom_effects.mjs" }) |file| {
        const install_host = b.addInstallFileWithDir(burin_dep.path("hosts/web/" ++ file), .{ .custom = "web/_burin" }, file);
        web_step.dependOn(&install_host.step);
    }
    web_step.dependOn(&install_wasm.step);
    web_step.dependOn(&web_assets.step);
    web_step.dependOn(&install_gen_web.step);

    // Local CORS + mock-router dev server
    const serve_exe = b.addExecutable(.{
        .name = "awb-serve",
        .root_module = server_mod,
    });
    const install_serve = b.addInstallArtifact(serve_exe, .{});
    const run_serve = b.addRunArtifact(serve_exe);
    run_serve.step.dependOn(web_step);
    run_serve.addArg("--dir");
    run_serve.addArg("zig-out/web");
    const serve_step = b.step("serve", "Build web bundle and serve zig-out/web locally with CORS");
    serve_step.dependOn(&install_serve.step);
    serve_step.dependOn(&run_serve.step);

    // Native CLI runner for live-site fixture auditing + fuzz/shrink proof output
    const cli_mod = b.createModule(.{
        .root_source_file = b.path("src/audit_cli.zig"),
        .target = target,
        .optimize = optimize,
    });
    const cli_exe = b.addExecutable(.{
        .name = "awb-audit",
        .root_module = cli_mod,
    });
    const audit_cli_step = b.step("audit-live", "Build awb-audit CLI");
    audit_cli_step.dependOn(&b.addInstallArtifact(cli_exe, .{}).step);

    // Pure-Zig CDP headless verifier
    const cdp_exe = b.addExecutable(.{
        .name = "awb-cdp",
        .root_module = cdp_mod,
    });
    const cdp_step = b.step("cdp", "Build awb-cdp pure-Zig headless browser verifier");
    cdp_step.dependOn(&b.addInstallArtifact(cdp_exe, .{}).step);

    // 3-tool read-only MCP stdio pre-flight server
    const mcp_exe = b.addExecutable(.{
        .name = "awb-mcp",
        .root_module = mcp_mod,
    });
    const mcp_step = b.step("mcp", "Build awb-mcp 3-tool read-only MCP pre-flight server");
    mcp_step.dependOn(&b.addInstallArtifact(mcp_exe, .{}).step);

    // Standard deterministic audit gate
    const fmt_check = b.addFmt(.{
        .paths = &.{ b.path("build.zig"), b.path("src") },
        .check = true,
    });
    const audit_step = b.step("audit", "Run zig fmt --check, unit tests, and wasm32-freestanding check");
    audit_step.dependOn(&fmt_check.step);
    audit_step.dependOn(test_step);
    audit_step.dependOn(wasm_step);
}
