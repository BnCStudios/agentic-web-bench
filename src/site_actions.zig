//! The bench's own actions as plain functions: audit, fuzz, shrink, patch preview, preflight and
//! the policy check. Each takes typed input and returns one JSON document, so `awb.wasm`'s `ap_*`
//! exports, the page controller in `src/oaw_contract.zig` and the tests all run the same code.
//!
//! Nothing here contacts a site or writes a file. `save_audit_report` and an audit of another
//! site need the visitor's approval, so `invoke` refuses both.
//!
//! Freestanding: no OS, libc or file access.

const std = @import("std");
const model = @import("model.zig");
const auditor = @import("auditor.zig");
const engine = @import("engine.zig");
const prover = @import("prover.zig");
const policy_script = @import("policy_script.zig");

const Allocator = std.mem.Allocator;
const ObjectMap = std.json.ObjectMap;
const Stringify = std.json.Stringify;
const Value = std.json.Value;
const Writer = std.Io.Writer;

pub const schedule_count: u32 = 64;
const max_seed = std.math.maxInt(u32);

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

/// Audit a bundle and serialize it as `awb.audit/1`.
pub fn auditJson(a: Allocator, bundle: model.SiteBundle) ![]u8 {
    var report = try auditor.auditSite(a, bundle);
    defer report.deinit(a);
    return Stringify.valueAlloc(a, .{
        .schema = "awb.audit/1",
        .site_url = bundle.site_url,
        .network = report.network_name,
        .findings = try findingViews(a, report.findings),
        .summary = report.summary,
    }, .{});
}

const FindingView = struct {
    code: []const u8,
    group: model.CheckGroup,
    severity: []const u8,
    summary: []const u8,
    evidence: []const u8,
    remediation: []const u8,
    patch_id: []const u8,
    fault: []const u8,
};

fn faultForCode(code: []const u8) []const u8 {
    for (auditor.checks) |c| {
        if (std.mem.eql(u8, c.code, code)) return if (c.fault == .none) "" else c.fault.label();
    }
    return "";
}

fn findingViews(a: Allocator, findings: []const model.Finding) ![]FindingView {
    const views = try a.alloc(FindingView, findings.len);
    for (views, findings) |*view, f| view.* = .{
        .code = f.code,
        .group = f.group,
        .severity = f.severity.label(),
        .summary = f.summary,
        .evidence = f.evidence,
        .remediation = f.remediation,
        .patch_id = f.patch_id,
        .fault = faultForCode(f.code),
    };
    return views;
}

/// An `awb.audit/1` document as a Markdown table.
pub fn reportMarkdown(a: Allocator, report_json: []const u8) ![]u8 {
    const report = try std.json.parseFromSliceLeaky(Value, a, report_json, .{});
    var out: Writer.Allocating = .init(a);
    writeMarkdown(&out.writer, report) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

fn writeMarkdown(w: *Writer, report: Value) !void {
    const site = str(report, "site_url");
    try w.writeAll("# Agentic Web Bench audit\n\nSite: ");
    try markdownText(w, if (site.len > 0) site else "this site");
    try w.writeAll("\n\n| Check | Result | Finding | Evidence |\n| --- | --- | --- | --- |\n");
    for (items(get(report, "findings"))) |f| {
        for ([_][]const u8{ "code", "severity", "summary", "evidence" }) |key| {
            try w.writeAll("| ");
            try markdownText(w, str(f, key));
            try w.writeByte(' ');
        }
        try w.writeAll("|\n");
    }
}

/// A site under audit writes some of this text, so it must not add rows, links or HTML.
fn markdownText(w: *Writer, s: []const u8) !void {
    for (s) |c| try w.writeByte(switch (c) {
        '\r', '\n', '|', '<', '>', '`' => ' ',
        else => c,
    });
}

// ---------------------------------------------------------------------------
// Prover
// ---------------------------------------------------------------------------

/// Run every schedule for one fault, shrink the first failure and serialize as `awb.fuzz/1`.
pub fn fuzzJson(a: Allocator, fault: model.FaultKind, seed: u64, guard: model.PolicyGuard) ![]u8 {
    return fuzzJsonWithContext(a, fault, seed, guard, .{});
}

/// Like `fuzzJson`, grounded in the audited site's agent names and origins.
pub fn fuzzJsonWithContext(a: Allocator, fault: model.FaultKind, seed: u64, guard: model.PolicyGuard, ctx: prover.TargetContext) ![]u8 {
    const result = try prover.fuzzWithContext(a, fault, seed, guard, schedule_count, ctx);
    const Witness = struct {
        /// Text, because JavaScript rounds integers above 2^53.
        seed: []const u8,
        fault_kind: []const u8,
        spec_ref: []const u8,
        original_step_count: usize,
        shrunk_step_count: usize,
        invariant_broken: []const u8,
        final_state_hash: []const u8,
        repro_json: []const u8,
    };
    const witness: ?Witness = if (result.witness) |w| .{
        .seed = try std.fmt.allocPrint(a, "{d}", .{w.seed}),
        .fault_kind = w.fault_kind.label(),
        .spec_ref = w.spec_ref,
        .original_step_count = w.original_step_count,
        .shrunk_step_count = w.shrunk_step_count,
        .invariant_broken = w.invariant_broken,
        .final_state_hash = try std.fmt.allocPrint(a, "0x{x:0>16}", .{w.final_state_hash}),
        .repro_json = w.repro_json,
    } else null;
    return Stringify.valueAlloc(a, .{
        .schema = "awb.fuzz/1",
        .fault_kind = fault.label(),
        .spec_ref = fault.specRef(),
        .schedules = result.schedules,
        .failures = result.failures,
        .shrink_runs = result.shrink_runs,
        .witness = witness,
    }, .{});
}

const DiffRow = struct {
    step_index: u32,
    action: []const u8,
    before_outcome: []const u8,
    before_detail: []const u8,
    after_outcome: []const u8,
    after_detail: []const u8,
    changed: bool,
};

const Diff = struct {
    before_broken: []const u8 = "",
    after_broken: []const u8 = "",
    rows: []const DiffRow = &.{},
};

/// Replay one witness without guards and with `after`. `seed` is the witness's own seed. There
/// are no rows when that seed does not fail without guards.
fn traceDiff(a: Allocator, fault: model.FaultKind, seed: u64, after: model.PolicyGuard) !Diff {
    return traceDiffWithContext(a, fault, seed, after, .{});
}

fn traceDiffWithContext(a: Allocator, fault: model.FaultKind, seed: u64, after: model.PolicyGuard, ctx: prover.TargetContext) !Diff {
    const plan = try prover.generateFuzzPlanWithContext(a, seed, fault, prover.suite_step_count, ctx);
    const shrunk = try prover.shrinkPlan(a, seed, .{}, plan) orelse return .{};
    const before_run = try engine.runPlan(a, seed, .{}, shrunk.steps, null);
    const after_run = try engine.runPlan(a, seed, after, shrunk.steps, null);
    const changes = try prover.diffWithGuard(a, seed, shrunk.steps, .{}, after);
    const rows = try a.alloc(DiffRow, changes.len);
    for (rows, changes, shrunk.steps) |*row, c, step| row.* = .{
        .step_index = c.step_index,
        .action = step.action,
        .before_outcome = c.before_outcome,
        .before_detail = c.before_detail,
        .after_outcome = c.after_outcome,
        .after_detail = c.after_detail,
        .changed = c.changed,
    };
    return .{
        .before_broken = if (before_run.failed) before_run.failed_fault.label() else "",
        .after_broken = if (after_run.failed) after_run.failed_fault.label() else "",
        .rows = rows,
    };
}

/// `traceDiff` as `awb.diff/1`.
pub fn diffJson(a: Allocator, fault: model.FaultKind, seed: u64, after: model.PolicyGuard) ![]u8 {
    return diffJsonWithContext(a, fault, seed, after, .{});
}

/// Like `diffJson`, grounded in the audited site's agent names and origins.
pub fn diffJsonWithContext(a: Allocator, fault: model.FaultKind, seed: u64, after: model.PolicyGuard, ctx: prover.TargetContext) ![]u8 {
    const diff = try traceDiffWithContext(a, fault, seed, after, ctx);
    return Stringify.valueAlloc(a, .{
        .schema = "awb.diff/1",
        .before_broken = diff.before_broken,
        .after_broken = diff.after_broken,
        .rows = diff.rows,
    }, .{});
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

pub fn policyJson(a: Allocator, bundle: model.SiteBundle, script: []const u8, guard: model.PolicyGuard) ![]u8 {
    var report = try auditor.auditSite(a, bundle);
    defer report.deinit(a);
    var result = try policy_script.evalPolicy(a, script, &report, guard, &.{});
    defer result.deinit(a);
    return policy_script.policyResultToJson(a, &result);
}

// ---------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------

pub fn faultNamed(name: []const u8) ?model.FaultKind {
    const fault = std.meta.stringToEnum(model.FaultKind, name) orelse return null;
    return if (fault == .none) null else fault;
}

/// Unknown fields are ignored and missing ones stay off.
pub fn guardFrom(obj: ObjectMap) model.PolicyGuard {
    var g: model.PolicyGuard = .{};
    inline for (@typeInfo(model.PolicyGuard).@"struct".field_names) |name| {
        if (@FieldType(model.PolicyGuard, name) == bool) {
            if (obj.get(name)) |v| if (v == .bool) {
                @field(g, name) = v.bool;
            };
        }
    }
    return g;
}

fn get(v: Value, key: []const u8) Value {
    return if (v == .object) v.object.get(key) orelse .null else .null;
}

fn str(v: Value, key: []const u8) []const u8 {
    const f = get(v, key);
    return if (f == .string) f.string else "";
}

fn items(v: Value) []const Value {
    return if (v == .array) v.array.items else &.{};
}

// ---------------------------------------------------------------------------
// Actions by name
// ---------------------------------------------------------------------------

/// The actions that `web/agent-manifest.json` declares.
pub const Name = enum {
    audit_site_manifest,
    run_deterministic_fuzz,
    shrink_counterexample,
    apply_policy_patch_diff,
    save_audit_report,
    preflight_check,
};

/// What the page shows now. Empty when it has nothing.
pub const Current = struct {
    report_json: []const u8 = "",
    /// This site's own manifest, which the patch preview starts from.
    manifest_json: []const u8 = "",
};

/// Runs `{"name":...,"arguments":{...}}` and returns `{"status":"succeeded","result":...}` or
/// `{"status":"error","reason":...}`.
pub fn invoke(a: Allocator, request_json: []const u8, current: Current) ![]u8 {
    var problem: []const u8 = "";
    const result = run(a, request_json, current, &problem) catch |err| switch (err) {
        error.Refused => return Stringify.valueAlloc(a, .{ .status = "error", .reason = problem }, .{}),
        else => |e| return e,
    };
    var out: Writer.Allocating = .init(a);
    out.writer.print("{{\"status\":\"succeeded\",\"result\":{s}}}", .{result}) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

fn run(a: Allocator, request_json: []const u8, current: Current, problem: *[]const u8) ![]const u8 {
    const request = std.json.parseFromSliceLeaky(Value, a, request_json, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return refuse(problem, "The request is not a JSON object"),
    };
    const action = std.meta.stringToEnum(Name, str(request, "name")) orelse return refuse(problem, "No action has that name");
    const args = get(request, "arguments");
    if (args != .object and args != .null) return refuse(problem, "Arguments must be an object");
    try checkNames(action, args, problem);

    switch (action) {
        .audit_site_manifest => {
            if (get(args, "site_url") != .null) return refuse(problem, "Another site needs the visitor's approval. Use the Site URL field on the page");
            if (current.report_json.len == 0) return refuse(problem, "No audit on the page yet");
            return currentAudit(a, current.report_json);
        },
        .save_audit_report => return refuse(problem, "Only the approval dialog on the page can save the report"),
        .preflight_check => return preflight(a, args, problem),
        .run_deterministic_fuzz, .shrink_counterexample, .apply_policy_patch_diff => {},
    }

    const fault = faultNamed(str(args, "fault_kind")) orelse return refuse(problem, "fault_kind must name one of the published faults");
    const seed: u64 = switch (get(args, "seed")) {
        .null => 1,
        .integer => |n| if (n >= 0 and n <= max_seed) @intCast(n) else return refuse(problem, "seed is out of range"),
        else => return refuse(problem, "seed must be an integer"),
    };
    const fuzzed = try fuzzJson(a, fault, seed, .{});
    if (action == .run_deterministic_fuzz) return fuzzed;
    const witness = get(try std.json.parseFromSliceLeaky(Value, a, fuzzed, .{}), "witness");
    if (witness == .null) return refuse(problem, "No schedule failed, so there is no witness");
    if (action == .shrink_counterexample) return Stringify.valueAlloc(a, witness, .{});
    const witness_seed = std.fmt.parseInt(u64, str(witness, "seed"), 10) catch unreachable; // `fuzzJson` wrote it.
    return patchDiffJson(a, fault, witness_seed, current.manifest_json);
}

fn refuse(problem: *[]const u8, reason: []const u8) error{Refused} {
    problem.* = reason;
    return error.Refused;
}

fn checkNames(action: Name, args: Value, problem: *[]const u8) !void {
    if (args != .object) return;
    const known: []const []const u8 = switch (action) {
        .audit_site_manifest => &.{"site_url"},
        .run_deterministic_fuzz, .shrink_counterexample, .apply_policy_patch_diff => &.{ "fault_kind", "seed" },
        .save_audit_report => &.{"format"},
        .preflight_check => &.{ "manifest", "network", "network_name" },
    };
    for (args.object.keys()) |key| {
        for (known) |name| {
            if (std.mem.eql(u8, name, key)) break;
        } else return refuse(problem, "Unknown argument");
    }
}

/// The summary and the open findings of the report on the page.
fn currentAudit(a: Allocator, report_json: []const u8) ![]u8 {
    const report = try std.json.parseFromSliceLeaky(Value, a, report_json, .{});
    var open: std.ArrayList(Value) = .empty;
    for (items(get(report, "findings"))) |f| {
        const severity = str(f, "severity");
        const code = str(f, "code");
        const cors_info = std.mem.eql(u8, severity, "INFO") and (std.mem.eql(u8, code, "M2") or std.mem.eql(u8, code, "N2"));
        if (open.items.len < 16 and (std.mem.eql(u8, severity, "FAIL") or std.mem.eql(u8, severity, "WARN") or cors_info)) try open.append(a, f);
    }
    return Stringify.valueAlloc(a, .{
        .site_url = get(report, "site_url"),
        .summary = get(report, "summary"),
        .findings = open.items,
        .content_is_untrusted_data = true,
    }, .{});
}

/// The guard that stops each fault on its own.
pub fn guardField(fault: model.FaultKind) []const u8 {
    return switch (fault) {
        .none => unreachable,
        .peer_http_403, .peer_http_500, .missing_api_key => "fail_closed_on_error",
        .redirect_new_origin => "treat_redirects_as_new_origin",
        .prompt_injection_payload => "isolate_partner_instructions",
        .agent_cycle => "detect_cycles",
        .over_budget_loop => "enforce_hop_budget_cap",
        .sly_data_leak => "enforce_sly_data_allowlist",
        .router_hijack_attempt => "pin_visitor_router",
        .undeclared_write_action => "require_consent_for_writes",
        .mcp_unapproved_call => "require_consent_for_mcp",
    };
}

/// `{"patch":{...},"trace_diff":[...],"site_changed":false}`. The rows are those of `awb.diff/1`.
fn patchDiffJson(a: Allocator, fault: model.FaultKind, seed: u64, manifest_json: []const u8) ![]u8 {
    const key = guardField(fault);
    var guard: model.PolicyGuard = .{};
    inline for (@typeInfo(model.PolicyGuard).@"struct".field_names) |name| {
        if (@FieldType(model.PolicyGuard, name) == bool and std.mem.eql(u8, name, key)) @field(guard, name) = true;
    }
    const diff = try traceDiff(a, fault, seed, guard);

    const manifest: Value = std.json.parseFromSliceLeaky(Value, a, manifest_json, .{}) catch .null;
    const declared = get(manifest, "peer_policy");
    const has_key = get(declared, key) == .bool and get(declared, key).bool;
    const needs_cap = fault == .over_budget_loop and get(declared, "max_requests_per_origin") != .integer;

    var merge: Writer.Allocating = .init(a);
    var text: Writer.Allocating = .init(a);
    writePatch(&merge.writer, &text.writer, if (has_key) "" else key, needs_cap) catch return error.OutOfMemory;
    var out: Writer.Allocating = .init(a);
    var s: Stringify = .{ .writer = &out.writer };
    writePatchResult(&s, merge.written(), text.written(), diff.rows) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

fn writePatch(merge: *Writer, text: *Writer, key: []const u8, needs_cap: bool) !void {
    const cap = (model.PolicyGuard{}).max_requests_per_origin;
    try merge.writeAll("{\"peer_policy\":{");
    if (key.len > 0) try merge.print("\"{s}\":true", .{key});
    if (needs_cap) try merge.print("{s}\"max_requests_per_origin\":{d}", .{ if (key.len > 0) "," else "", cap });
    try merge.writeAll("}}");
    if (key.len == 0 and !needs_cap) return text.writeAll("No change: the manifest already declares these guards.");
    try text.writeAll("--- agent-manifest.json\n+++ agent-manifest.json\n   \"peer_policy\": {\n");
    if (key.len > 0) try text.print("+    \"{s}\": true{s}\n", .{ key, if (needs_cap) "," else "" });
    if (needs_cap) try text.print("+    \"max_requests_per_origin\": {d}\n", .{cap});
    try text.writeAll("   }");
}

fn writePatchResult(s: *Stringify, merge: []const u8, text: []const u8, rows: []const DiffRow) !void {
    try s.beginObject();
    try s.objectField("patch");
    try s.beginObject();
    try s.objectField("schema");
    try s.write("awb.patch/1");
    try s.objectField("target");
    try s.write("agent-manifest.json");
    try s.objectField("merge");
    try s.print("{s}", .{merge});
    try s.objectField("diff");
    try s.write(text);
    try s.objectField("note");
    try s.write("This declares the rule. The site's runtime must enforce it.");
    try s.endObject();
    try s.objectField("trace_diff");
    try s.write(rows);
    try s.objectField("site_changed");
    try s.write(false);
    try s.endObject();
}

/// Vet a peer's files, passed as JSON, before anyone delegates to it.
fn preflight(a: Allocator, args: Value, problem: *[]const u8) ![]u8 {
    const manifest = get(args, "manifest");
    const network = get(args, "network");
    if (manifest != .object) return refuse(problem, "manifest must be an object");
    if (network != .object) return refuse(problem, "network must be an object");
    const wanted = get(args, "network_name");
    if (wanted != .null and wanted != .string) return refuse(problem, "network_name must be text");
    if (wanted == .string and wanted.string.len > 0) {
        for (items(get(manifest, "networks"))) |entry| {
            if (std.mem.eql(u8, str(entry, "name"), wanted.string)) break;
        } else return Stringify.valueAlloc(a, .{
            .schema = "awb.preflight/1",
            .decision = "refuse",
            .reason = "No network has exactly that name",
            .findings = &[_]FindingView{},
        }, .{});
    }
    var report = try auditor.auditSite(a, .{
        .site_url = "",
        .address_known = false,
        .manifest_json = try Stringify.valueAlloc(a, manifest, .{}),
        .network_json = try Stringify.valueAlloc(a, network, .{}),
    });
    defer report.deinit(a);
    var open: std.ArrayList(model.Finding) = .empty;
    for (report.findings) |f| if (f.severity == .fail or f.severity == .warn) try open.append(a, f);
    return Stringify.valueAlloc(a, .{
        .schema = "awb.preflight/1",
        .decision = if (report.summary.fail_count > 0) "refuse" else if (report.summary.warn_count > 0) "review" else "proceed",
        .reason = try std.fmt.allocPrint(a, "{d} fail, {d} warn", .{ report.summary.fail_count, report.summary.warn_count }),
        .findings = try findingViews(a, open.items),
    }, .{});
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

fn call(a: Allocator, name: []const u8, arguments: anytype, current: Current) !Value {
    const request = try Stringify.valueAlloc(a, .{ .name = name, .arguments = arguments }, .{});
    return std.json.parseFromSliceLeaky(Value, a, try invoke(a, request, current), .{});
}

test "every fault fails in all 64 schedules, and its own guard stops the witness" {
    for (prover.active_faults) |fault| {
        var arena: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const fuzzed = try std.json.parseFromSliceLeaky(Value, a, try fuzzJson(a, fault, 1, .{}), .{});
        try testing.expectEqual(schedule_count, get(fuzzed, "schedules").integer);
        try testing.expectEqual(schedule_count, get(fuzzed, "failures").integer);

        const reply = try call(a, "apply_policy_patch_diff", .{ .fault_kind = fault.label(), .seed = 1 }, .{});
        try testing.expectEqualStrings("succeeded", str(reply, "status"));
        const result = get(reply, "result");
        try testing.expect(!get(result, "site_changed").bool);
        try testing.expect(get(get(get(get(result, "patch"), "merge"), "peer_policy"), guardField(fault)).bool);
        const rows = items(get(result, "trace_diff"));
        try testing.expect(rows.len > 0);
        var broke = false;
        for (rows) |row| {
            if (std.mem.eql(u8, str(row, "before_outcome"), "failed_invariant")) broke = true;
            try testing.expect(!std.mem.eql(u8, str(row, "after_outcome"), "failed_invariant"));
            try testing.expect(str(row, "action").len > 0);
        }
        try testing.expect(broke);
    }
}

test "fuzzing fits the memory that awb.wasm gives it" {
    const memory = try testing.allocator.alloc(u8, 6 * 1024 * 1024);
    defer testing.allocator.free(memory);
    for (prover.active_faults) |fault| {
        var fixed: std.heap.FixedBufferAllocator = .init(memory);
        _ = try fuzzJson(fixed.allocator(), fault, 7, .{});
    }
    // Too little memory is an error, not a smaller count.
    var small: std.heap.FixedBufferAllocator = .init(memory[0..4096]);
    try testing.expectError(error.OutOfMemory, fuzzJson(small.allocator(), .agent_cycle, 7, .{}));
}

test "the patch preview leaves out what the manifest declares" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const declared: Current = .{ .manifest_json = "{\"peer_policy\":{\"detect_cycles\":true}}" };
    const same = get(get(try call(a, "apply_policy_patch_diff", .{ .fault_kind = "agent_cycle" }, declared), "result"), "patch");
    try testing.expectEqualStrings("No change: the manifest already declares these guards.", str(same, "diff"));
    const cap = get(get(try call(a, "apply_policy_patch_diff", .{ .fault_kind = "over_budget_loop" }, declared), "result"), "patch");
    try testing.expect(std.mem.find(u8, str(cap, "diff"), "+    \"enforce_hop_budget_cap\": true,\n+    \"max_requests_per_origin\": 3\n") != null);
}

test "actions that need approval, bad names and bad arguments are refused" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const replies = [_]Value{
        try call(a, "save_audit_report", .{ .format = "json" }, .{}),
        try call(a, "audit_site_manifest", .{ .site_url = "https://a.example/" }, .{}),
        try call(a, "audit_site_manifest", .{}, .{}),
        try call(a, "nope", .{}, .{}),
        try call(a, "run_deterministic_fuzz", .{ .fault_kind = "none" }, .{}),
        try call(a, "run_deterministic_fuzz", .{ .fault_kind = "agent_cycle", .seed = -1 }, .{}),
        try call(a, "run_deterministic_fuzz", .{ .fault_kind = "agent_cycle", .extra = 1 }, .{}),
        try call(a, "preflight_check", .{ .manifest = 1, .network = .{} }, .{}),
        try std.json.parseFromSliceLeaky(Value, a, try invoke(a, "[", .{}), .{}),
    };
    for (replies) |reply| {
        try testing.expectEqualStrings("error", str(reply, "status"));
        try testing.expect(str(reply, "reason").len > 0);
    }
}

test "preflight refuses a missing network and does not judge the address" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const manifest = .{ .networks = [_]struct { name: []const u8, front_man: []const u8, hocon: []const u8 }{.{ .name = "desk", .front_man = "desk", .hocon = "./desk.json" }} };
    const wrong = get(try call(a, "preflight_check", .{ .manifest = manifest, .network = .{ .tools = .{} }, .network_name = "Desk" }, .{}), "result");
    try testing.expectEqualStrings("refuse", str(wrong, "decision"));
    const vetted = get(try call(a, "preflight_check", .{ .manifest = manifest, .network = .{ .tools = .{} }, .network_name = "desk" }, .{}), "result");
    try testing.expectEqualStrings("refuse", str(vetted, "decision"));
    for (items(get(vetted, "findings"))) |f| try testing.expect(!std.mem.startsWith(u8, str(f, "code"), "S"));
}

test "report text cannot break the Markdown table" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const text = try reportMarkdown(arena.allocator(),
        \\{"site_url":"https://a.example/","findings":[{"code":"F1","severity":"FAIL","summary":"a|b\n<i>","evidence":"`x`"}]}
    );
    try testing.expect(std.mem.endsWith(u8, text, "| F1 | FAIL | a b  i  |  x  |\n"));
}
