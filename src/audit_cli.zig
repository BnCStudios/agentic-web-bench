//! Native CLI for Agentic Web Bench.
//!
//! Subcommands:
//!   awb-audit check --dir <folder> [--url <site_url>] [--policy <file>] [--json]
//!   awb-audit check --bundle <file.json> [--policy <file>] [--json]
//!   awb-audit simulate --fault <fault_kind> [--seed <n>] [--json]
//!   awb-audit [<fixtures-root>]          (legacy maintainer fixture + suite runner)
//!
//! Exit codes: 0 = pass, 1 = audit FAIL or policy FAIL, 2 = usage/IO error.

const std = @import("std");
const model = @import("model.zig");
const auditor = @import("auditor.zig");
const prover = @import("prover.zig");
const policy = @import("policy_script.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const max_file_bytes = 8 * 1024 * 1024;

const LiveSite = struct {
    name: []const u8,
    url: []const u8,
    dir: []const u8,
};

fn readOptional(io: std.Io, alloc: Allocator, dir: []const u8, file: []const u8) []const u8 {
    const path = std.fs.path.join(alloc, &.{ dir, file }) catch return "";
    return std.Io.Dir.cwd().readFileAlloc(io, path, alloc, .limited(max_file_bytes)) catch "";
}

fn readRequired(io: std.Io, alloc: Allocator, path: []const u8) ![]const u8 {
    return std.Io.Dir.cwd().readFileAlloc(io, path, alloc, .limited(max_file_bytes));
}

/// Resolve a relative or site-root hocon path inside `dir`, rejecting traversal or URL schemes.
fn resolveLocalPath(alloc: Allocator, dir: []const u8, raw: []const u8) ?[]const u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    if (trimmed.len == 0) return null;
    if (std.mem.find(u8, trimmed, "://") != null) return null;
    if (std.mem.startsWith(u8, trimmed, "//")) return null;
    const stripped = if (std.mem.startsWith(u8, trimmed, "/")) trimmed[1..] else trimmed;
    const no_query = stripped[0 .. std.mem.findAny(u8, stripped, "?#") orelse stripped.len];
    var parts = std.mem.splitScalar(u8, no_query, '/');
    var clean: std.ArrayList([]const u8) = .empty;
    while (parts.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".")) continue;
        if (std.mem.eql(u8, seg, "..")) return null;
        if (std.mem.findScalar(u8, seg, '\\') != null) return null;
        clean.append(alloc, seg) catch return null;
    }
    if (clean.items.len == 0) return null;
    const joined = std.mem.join(alloc, std.fs.path.sep_str, clean.items) catch return null;
    return std.fs.path.join(alloc, &.{ dir, joined }) catch return null;
}

fn firstNetworkPath(alloc: Allocator, manifest_json: []const u8) ?[]const u8 {
    const parsed = std.json.parseFromSliceLeaky(Value, alloc, manifest_json, .{}) catch return null;
    if (parsed != .object) return null;
    const nets = parsed.object.get("networks") orelse return null;
    if (nets != .array) return null;
    for (nets.array.items) |entry| {
        if (entry != .object) continue;
        const hocon = entry.object.get("hocon") orelse continue;
        if (hocon == .string and std.mem.trim(u8, hocon.string, " \t\r\n").len > 0) return hocon.string;
    }
    return null;
}

fn parseBundleJson(alloc: Allocator, text: []const u8) !model.SiteBundle {
    return std.json.parseFromSliceLeaky(model.SiteBundle, alloc, text, .{
        .ignore_unknown_fields = true,
    });
}

fn loadDirBundle(io: std.Io, alloc: Allocator, dir: []const u8, site_url: []const u8) !model.SiteBundle {
    const manifest_path = try std.fs.path.join(alloc, &.{ dir, "agent-manifest.json" });
    const manifest_json = readRequired(io, alloc, manifest_path) catch return error.ManifestMissing;
    const links_json = readOptional(io, alloc, dir, "links.json");

    var network_json: []const u8 = "";
    var network_url: []const u8 = "";
    var network_status: u16 = 0;
    if (firstNetworkPath(alloc, manifest_json)) |raw_hocon| {
        if (resolveLocalPath(alloc, dir, raw_hocon)) |net_path| {
            network_url = raw_hocon;
            if (std.Io.Dir.cwd().readFileAlloc(io, net_path, alloc, .limited(max_file_bytes))) |bytes| {
                network_json = bytes;
                network_status = 200;
            } else |_| {
                network_status = 404;
            }
        }
    }

    return .{
        .site_url = site_url,
        .address_known = site_url.len > 0,
        .manifest_url = "agent-manifest.json",
        .manifest_status = 200,
        .manifest_cors = "",
        .manifest_json = manifest_json,
        .links_status = if (links_json.len > 0) 200 else 0,
        .links_cors = "",
        .links_json = links_json,
        .network_url = network_url,
        .network_status = network_status,
        .network_cors = "",
        .network_json = network_json,
        .cors_probed_with_origin = false,
    };
}

fn faultByName(name: []const u8) ?model.FaultKind {
    const f = std.meta.stringToEnum(model.FaultKind, name) orelse return null;
    return if (f == .none) null else f;
}

fn runCheck(io: std.Io, alloc: Allocator, args: []const [:0]const u8, w: *std.Io.Writer) !u8 {
    var dir: ?[]const u8 = null;
    var bundle_file: ?[]const u8 = null;
    var site_url: []const u8 = "";
    var policy_file: ?[]const u8 = null;
    var json_out = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--json")) {
            json_out = true;
        } else if (std.mem.eql(u8, arg, "--dir") and i + 1 < args.len) {
            i += 1;
            dir = args[i];
        } else if (std.mem.eql(u8, arg, "--bundle") and i + 1 < args.len) {
            i += 1;
            bundle_file = args[i];
        } else if (std.mem.eql(u8, arg, "--url") and i + 1 < args.len) {
            i += 1;
            site_url = args[i];
        } else if (std.mem.eql(u8, arg, "--policy") and i + 1 < args.len) {
            i += 1;
            policy_file = args[i];
        } else {
            try w.print("Unknown or incomplete argument: {s}\n", .{arg});
            return 2;
        }
    }

    if ((dir == null and bundle_file == null) or (dir != null and bundle_file != null)) {
        try w.writeAll("Usage: awb-audit check (--dir <folder> [--url <site_url>] | --bundle <file.json>) [--policy <file>] [--json]\n");
        return 2;
    }

    const bundle = if (dir) |d|
        loadDirBundle(io, alloc, d, site_url) catch {
            try w.print("Could not read agent-manifest.json in {s}\n", .{d});
            return 2;
        }
    else blk: {
        const text = readRequired(io, alloc, bundle_file.?) catch {
            try w.print("Could not read bundle file: {s}\n", .{bundle_file.?});
            return 2;
        };
        break :blk parseBundleJson(alloc, text) catch {
            try w.print("Invalid bundle JSON: {s}\n", .{bundle_file.?});
            return 2;
        };
    };

    var report = try auditor.auditSite(alloc, bundle);
    defer report.deinit(alloc);

    var policy_res: ?policy.PolicyResult = null;
    var policy_ok = true;
    if (policy_file) |pf| {
        const src = readRequired(io, alloc, pf) catch {
            try w.print("Could not read policy file: {s}\n", .{pf});
            return 2;
        };
        const res = try policy.evalPolicy(alloc, src, &report, .{}, &.{});
        policy_ok = res.passed;
        policy_res = res;
    }

    const failed = report.summary.fail_count > 0 or !policy_ok;
    if (json_out) {
        const report_json = try auditor.auditReportToJson(alloc, &report);
        try w.print("{{\"schema\":\"awb.check/1\",\"passed\":{},\"report\":{s},\"policy\":", .{ !failed, report_json });
        if (policy_res) |*pr| {
            try w.writeAll(try policy.policyResultToJson(alloc, pr));
        } else {
            try w.writeAll("null");
        }
        try w.writeAll("}\n");
    } else {
        try w.print("AWB check: {s} (PASS={d} WARN={d} FAIL={d} INFO={d})\n", .{
            if (failed) "FAIL" else "PASS",
            report.summary.pass_count,
            report.summary.warn_count,
            report.summary.fail_count,
            report.summary.info_count,
        });
        for (report.findings) |f| {
            if (f.severity == .fail or f.severity == .warn) {
                try w.print("  {s} {s}: {s}\n", .{ f.severity.label(), f.code, f.summary });
            }
        }
        if (policy_res) |pr| {
            try w.print("Policy: {s} ({d} rules)\n", .{ if (pr.passed) "PASS" else "FAIL", pr.verdicts.len });
            if (pr.error_message.len > 0) try w.print("  policy error: {s}\n", .{pr.error_message});
            for (pr.verdicts) |v| {
                if (!v.passed) try w.print("  line {d}: {s} — {s}\n", .{ v.line, v.rule, v.message });
            }
        }
    }
    return if (failed) 1 else 0;
}

fn runSimulate(alloc: Allocator, args: []const [:0]const u8, w: *std.Io.Writer) !u8 {
    var fault_name: ?[]const u8 = null;
    var seed: u64 = 42;
    var json_out = false;

    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--json")) {
            json_out = true;
        } else if (std.mem.eql(u8, arg, "--fault") and i + 1 < args.len) {
            i += 1;
            fault_name = args[i];
        } else if (std.mem.eql(u8, arg, "--seed") and i + 1 < args.len) {
            i += 1;
            seed = std.fmt.parseInt(u64, args[i], 10) catch {
                try w.print("Invalid seed: {s}\n", .{args[i]});
                return 2;
            };
        } else {
            try w.print("Unknown or incomplete argument: {s}\n", .{arg});
            return 2;
        }
    }

    const fault = faultByName(fault_name orelse "") orelse {
        try w.writeAll("Usage: awb-audit simulate --fault <fault_kind> [--seed <n>] [--json]\n");
        return 2;
    };

    const plan = try prover.generateFuzzPlan(alloc, seed, fault, prover.suite_step_count);
    const witness = (try prover.shrinkFailure(alloc, seed, .{}, plan)) orelse {
        if (json_out) try w.writeAll("{\"schema\":\"awb.sim/1\",\"witness\":null,\"rows\":[]}\n") else try w.writeAll("No failure reproduced.\n");
        return 0;
    };
    const repro = try prover.parseRepro(alloc, witness.repro_json);
    const rows = try prover.diffWithGuard(alloc, seed, repro.value.steps, .{}, .stage2Hardened());

    if (json_out) {
        try w.print("{s}\n", .{try prover.diffToJson(alloc, witness, rows)});
    } else {
        try w.print("Reference runtime simulation: {s} (seed={d})\n", .{ fault.label(), seed });
        try w.print("Steps: {d} -> {d} ({s})\n", .{ witness.original_step_count, witness.shrunk_step_count, witness.invariant_broken });
        for (rows) |r| {
            try w.print("  [{d}] unguarded={s} guarded={s}\n", .{ r.step_index + 1, r.before_outcome, r.after_outcome });
        }
    }
    return 0;
}

fn runLegacy(io: std.Io, alloc: Allocator, fixtures_root: []const u8, w: *std.Io.Writer) !u8 {
    const sites = [_]LiveSite{
        .{ .name = "agent-atlas", .url = "https://agent-atlas-phi.vercel.app", .dir = "agent-atlas" },
        .{ .name = "agent-customs", .url = "https://montbaga.github.io/agent-customs", .dir = "agent-customs" },
        .{ .name = "nanda-seal", .url = "https://cocvn157.github.io/nanda-seal", .dir = "nanda-seal" },
        .{ .name = "agent-crash-test", .url = "https://d3c7h3snp0n4hj.cloudfront.net", .dir = "agent-crash-test" },
        .{ .name = "scopegate-studio", .url = "https://cocvn157.github.io/scopegate-studio", .dir = "scopegate-studio" },
    };

    try w.writeAll("=== Agentic Web Bench Real-Site Audit (5 live sites from docs/agentic_websites.md) ===\n");
    for (sites) |s| {
        const sdir = try std.fs.path.join(alloc, &.{ fixtures_root, s.dir });
        const manifest = readOptional(io, alloc, sdir, "agent-manifest.json");
        const links = readOptional(io, alloc, sdir, "links.json");
        const network = readOptional(io, alloc, sdir, "network.json");

        const bundle: model.SiteBundle = .{
            .site_url = s.url,
            .manifest_url = try std.fmt.allocPrint(alloc, "{s}/agent-manifest.json", .{s.url}),
            .manifest_status = if (manifest.len > 0) 200 else 0,
            .manifest_cors = "",
            .manifest_json = manifest,
            .links_status = if (links.len > 0) 200 else 0,
            .links_cors = "",
            .links_json = links,
            .network_url = try std.fmt.allocPrint(alloc, "{s}/network.json", .{s.url}),
            .network_status = if (network.len > 0) 200 else 0,
            .network_cors = "",
            .network_json = network,
            .cors_probed_with_origin = false,
        };

        var report = try auditor.auditSite(alloc, bundle);
        defer report.deinit(alloc);

        try w.print("\n[{s}] {s}\n", .{ s.name, s.url });
        try w.print("  network={s} front_agent={s} agents={d} peer_policy={}\n", .{
            report.network_name, report.front_agent, report.agents.len, report.has_peer_policy,
        });
        try w.print("  summary: PASS={d} WARN={d} FAIL={d} INFO={d} (blindspot WARN={d} FAIL={d})\n", .{
            report.summary.pass_count,
            report.summary.warn_count,
            report.summary.fail_count,
            report.summary.info_count,
            report.summary.blindspot_warn_count,
            report.summary.blindspot_fail_count,
        });
        for (report.findings) |f| {
            if (f.severity == .fail or f.severity == .warn) {
                try w.print("    {s} {s}: {s}\n", .{ f.severity.label(), f.code, f.summary });
            }
        }
    }

    try w.writeAll("\n=== Agentic Web Bench Deterministic Fuzz -> Shrink -> Guard Trace Diff Suite (seed=42) ===\n");
    const suite = try prover.runSuite(alloc, 42);
    try w.print("  total={d} failed_unhardened={d} guarded={d} all_guarded={}\n", .{
        suite.total, suite.failed_unhardened, suite.guarded, suite.allGuarded(),
    });
    return 0;
}

pub fn main(init: std.process.Init) !void {
    const alloc = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(alloc);

    var out_buf: [65536]u8 = undefined;
    var fw = std.Io.File.stdout().writer(io, &out_buf);
    const w = &fw.interface;

    const code: u8 = if (args.len > 1 and std.mem.eql(u8, args[1], "check"))
        try runCheck(io, alloc, args[2..], w)
    else if (args.len > 1 and std.mem.eql(u8, args[1], "simulate"))
        try runSimulate(alloc, args[2..], w)
    else
        try runLegacy(io, alloc, if (args.len > 1) args[1] else "fixtures/real-sites", w);

    try w.flush();
    if (code != 0) std.process.exit(code);
}

test "resolveLocalPath allows nested and site-root paths and rejects traversal and schemes" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectEqualStrings(try std.fs.path.join(a, &.{ "pub", "sub", "net.json" }), resolveLocalPath(a, "pub", "./sub/net.json").?);
    try std.testing.expectEqualStrings(try std.fs.path.join(a, &.{ "pub", "net.json" }), resolveLocalPath(a, "pub", "/net.json?v=1").?);
    try std.testing.expectEqual(null, resolveLocalPath(a, "pub", "../secret.json"));
    try std.testing.expectEqual(null, resolveLocalPath(a, "pub", "https://evil.example/n.json"));
    try std.testing.expectEqual(null, resolveLocalPath(a, "pub", "//evil.example/n.json"));
}

test "runSimulate produces deterministic JSON with shrunk steps" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var out: std.Io.Writer.Allocating = .init(arena.allocator());
    const args = [_][:0]const u8{ "--fault", "agent_cycle", "--seed", "42", "--json" };
    const code = try runSimulate(arena.allocator(), &args, &out.writer);
    try std.testing.expectEqual(@as(u8, 0), code);
    try std.testing.expect(std.mem.find(u8, out.written(), "\"guarded\": true") != null);
}
