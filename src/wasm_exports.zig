//! Real WASM ABI 1 entrypoints for Agentic Web Bench.
//! Compiles to `awb.wasm` (`wasm32-freestanding`, zero libc, zero OS deps).
//!
//! Exports match `web/awb_bridge.mjs`:
//!   - `ap_abi_version() -> u32` (returns 1)
//!   - `ap_alloc(len: u32) -> u32`
//!   - `ap_reset()`
//!   - `ap_audit(ptr: u32, len: u32) -> u64`   (`(out_ptr << 32) | out_len`)
//!   - `ap_fuzz(ptr: u32, len: u32) -> u64`    (`(out_ptr << 32) | out_len`)
//!   - `ap_render(ptr: u32, len: u32) -> u64`  (JSON in, escaped HTML fragment out)
//!   - `ap_vault_check_leak(key_ptr, key_len, text_ptr, text_len) -> u32` (1 = clean, 0 = leak)
//!
//! Also forces semantic analysis of `auditor`, `engine`, `prover`, and `vault`
//! under `wasm32-freestanding` so `zig build wasm-check` and `zig build web`
//! genuinely prove the entire core compiles cleanly for browsers.

const std = @import("std");
const model = @import("model.zig");
const auditor = @import("auditor.zig");
const engine = @import("engine.zig");
const prover = @import("prover.zig");
const vault = @import("vault.zig");
const policy_script = @import("policy_script.zig");
const topology = @import("topology.zig");
const ui_fragments = @import("ui_fragments.zig");

/// Static 6 MiB linear bump arena — zero host imports, instant reset between calls.
var arena_buf: [6 * 1024 * 1024]u8 = undefined;
var arena_fba = std.heap.FixedBufferAllocator.init(&arena_buf);

fn alloc() std.mem.Allocator {
    return arena_fba.allocator();
}

export fn ap_abi_version() u32 {
    return 1;
}

export fn ap_reset() void {
    arena_fba.reset();
}

export fn ap_alloc(len: u32) u32 {
    const slice = alloc().alloc(u8, len) catch return 0;
    return @intCast(@intFromPtr(slice.ptr));
}

fn packSlice(bytes: []const u8) u64 {
    const ptr: u64 = @intCast(@intFromPtr(bytes.ptr));
    const len: u64 = @intCast(bytes.len);
    return (ptr << 32) | len;
}

fn inputSlice(ptr: u32, len: u32) []const u8 {
    if (ptr == 0 or len == 0) return "";
    const p: [*]const u8 = @ptrFromInt(ptr);
    return p[0..len];
}

fn strField(obj: std.json.ObjectMap, key: []const u8) []const u8 {
    const v = obj.get(key) orelse return "";
    return switch (v) {
        .string => |s| s,
        else => "",
    };
}

fn u16Field(obj: std.json.ObjectMap, key: []const u8) u16 {
    const v = obj.get(key) orelse return 0;
    return switch (v) {
        .integer => |i| if (i >= 0 and i <= 65535) @intCast(i) else 0,
        else => 0,
    };
}

fn boolField(obj: std.json.ObjectMap, key: []const u8) bool {
    const v = obj.get(key) orelse return false;
    return switch (v) {
        .bool => |b| b,
        else => false,
    };
}

fn writeJsonString(out: *std.Io.Writer, s: []const u8) !void {
    try out.writeByte('"');
    for (s) |b| switch (b) {
        '"' => try out.writeAll("\\\""),
        '\\' => try out.writeAll("\\\\"),
        '\n' => try out.writeAll("\\n"),
        '\r' => try out.writeAll("\\r"),
        '\t' => try out.writeAll("\\t"),
        0x00...0x08, 0x0b, 0x0c, 0x0e...0x1f => try out.print("\\u{x:0>4}", .{b}),
        else => try out.writeByte(b),
    };
    try out.writeByte('"');
}

/// Audits a JSON `SiteBundle` and returns `awb.audit/1` JSON.
export fn ap_audit(ptr: u32, len: u32) u64 {
    const a = alloc();
    const raw = inputSlice(ptr, len);

    const parsed = std.json.parseFromSlice(std.json.Value, a, raw, .{}) catch {
        const err_json = "{\"schema\":\"awb.audit/1\",\"site_url\":\"\",\"network\":\"\",\"findings\":[],\"summary\":{\"pass_count\":0,\"warn_count\":0,\"fail_count\":1,\"info_count\":0,\"blindspot_fail_count\":0,\"blindspot_warn_count\":0},\"error\":\"invalid input JSON\"}";
        return packSlice(err_json);
    };
    if (parsed.value != .object) {
        return packSlice("{\"schema\":\"awb.audit/1\",\"site_url\":\"\",\"network\":\"\",\"findings\":[],\"summary\":{\"pass_count\":0,\"warn_count\":0,\"fail_count\":1,\"info_count\":0,\"blindspot_fail_count\":0,\"blindspot_warn_count\":0},\"error\":\"expected JSON object\"}");
    }
    const obj = parsed.value.object;

    // Optional redirect_chain array
    var redirects: std.ArrayList([]const u8) = .empty;
    if (obj.get("redirect_chain")) |rc| {
        if (rc == .array) {
            for (rc.array.items) |item| {
                if (item == .string) redirects.append(a, item.string) catch {};
            }
        }
    }

    const bundle: model.SiteBundle = .{
        .site_url = strField(obj, "site_url"),
        .manifest_url = strField(obj, "manifest_url"),
        .manifest_status = u16Field(obj, "manifest_status"),
        .manifest_cors = strField(obj, "manifest_cors"),
        .manifest_json = strField(obj, "manifest_json"),
        .links_status = u16Field(obj, "links_status"),
        .links_cors = strField(obj, "links_cors"),
        .links_json = strField(obj, "links_json"),
        .network_url = strField(obj, "network_url"),
        .network_status = u16Field(obj, "network_status"),
        .network_cors = strField(obj, "network_cors"),
        .network_json = strField(obj, "network_json"),
        .bridge_js_status = u16Field(obj, "bridge_js_status"),
        .bridge_js_source = strField(obj, "bridge_js_source"),
        .bridge_has_sri = boolField(obj, "bridge_has_sri"),
        .redirect_chain = redirects.items,
        .cors_probed_with_origin = boolField(obj, "cors_probed_with_origin"),
    };

    var report = auditor.auditSite(a, bundle) catch {
        return packSlice("{\"schema\":\"awb.audit/1\",\"site_url\":\"\",\"network\":\"\",\"findings\":[],\"summary\":{\"pass_count\":0,\"warn_count\":0,\"fail_count\":1,\"info_count\":0,\"blindspot_fail_count\":0,\"blindspot_warn_count\":0},\"error\":\"audit failed\"}");
    };
    defer report.deinit(a);

    var out: std.Io.Writer.Allocating = .init(a);
    const w = &out.writer;
    writeAuditSchema1(w, bundle.site_url, &report) catch {
        return packSlice("{\"schema\":\"awb.audit/1\",\"site_url\":\"\",\"network\":\"\",\"findings\":[],\"summary\":{\"pass_count\":0,\"warn_count\":0,\"fail_count\":1,\"info_count\":0,\"blindspot_fail_count\":0,\"blindspot_warn_count\":0},\"error\":\"json serialize failed\"}");
    };
    return packSlice(out.written());
}

fn writeAuditSchema1(w: *std.Io.Writer, site_url: []const u8, report: *const auditor.AuditReport) !void {
    try w.writeAll("{\"schema\":\"awb.audit/1\",\"site_url\":");
    try writeJsonString(w, site_url);
    try w.writeAll(",\"network\":");
    try writeJsonString(w, report.network_name);
    try w.writeAll(",\"findings\":[");
    for (report.findings, 0..) |f, i| {
        if (i != 0) try w.writeByte(',');
        try w.writeAll("{\"code\":");
        try writeJsonString(w, f.code);
        try w.writeAll(",\"group\":");
        try writeJsonString(w, @tagName(f.group));
        try w.writeAll(",\"severity\":");
        try writeJsonString(w, f.severity.label());
        try w.writeAll(",\"summary\":");
        try writeJsonString(w, f.summary);
        try w.writeAll(",\"evidence\":");
        try writeJsonString(w, f.evidence);
        try w.writeAll(",\"remediation\":");
        try writeJsonString(w, f.remediation);
        try w.writeAll(",\"patch_id\":");
        try writeJsonString(w, f.patch_id);
        try w.writeByte('}');
    }
    try w.print(
        "],\"summary\":{{\"pass_count\":{d},\"warn_count\":{d},\"fail_count\":{d},\"info_count\":{d},\"blindspot_fail_count\":{d},\"blindspot_warn_count\":{d}}}}}",
        .{
            report.summary.pass_count,
            report.summary.warn_count,
            report.summary.fail_count,
            report.summary.info_count,
            report.summary.blindspot_fail_count,
            report.summary.blindspot_warn_count,
        },
    );
}

fn parseFaultKind(name: []const u8) model.FaultKind {
    inline for (std.enums.values(model.FaultKind)) |f| {
        if (std.mem.eql(u8, name, @tagName(f))) return f;
    }
    return .none;
}

fn parseGuard(obj: std.json.ObjectMap) model.PolicyGuard {
    var g: model.PolicyGuard = .{};
    inline for (@typeInfo(model.PolicyGuard).@"struct".field_names) |fname| {
        const FT = @FieldType(model.PolicyGuard, fname);
        if (FT == bool) {
            if (obj.get(fname)) |v| if (v == .bool) {
                @field(g, fname) = v.bool;
            };
        }
    }
    return g;
}

/// Runs deterministic fault fuzzing + shrinking in Zig WASM and returns `awb.fuzz/1` JSON.
export fn ap_fuzz(ptr: u32, len: u32) u64 {
    const a = alloc();
    const raw = inputSlice(ptr, len);

    const parsed = std.json.parseFromSlice(std.json.Value, a, raw, .{}) catch {
        return packSlice("{\"schema\":\"awb.fuzz/1\",\"fault_kind\":\"none\",\"spec_ref\":\"-\",\"schedules\":0,\"failures\":0,\"witness\":null}");
    };
    if (parsed.value != .object) {
        return packSlice("{\"schema\":\"awb.fuzz/1\",\"fault_kind\":\"none\",\"spec_ref\":\"-\",\"schedules\":0,\"failures\":0,\"witness\":null}");
    }
    const obj = parsed.value.object;
    const fault_name = strField(obj, "fault_kind");
    const fault = parseFaultKind(fault_name);
    const seed: u64 = if (obj.get("seed")) |sv| switch (sv) {
        .integer => |i| if (i >= 0) @intCast(i) else 1,
        .string => |s| std.fmt.parseInt(u64, s, 10) catch 1,
        else => 1,
    } else 1;
    const guard: model.PolicyGuard = if (obj.get("guard")) |gv|
        if (gv == .object) parseGuard(gv.object) else .{}
    else
        .{};

    const schedules: u32 = 8;
    var failures: u32 = 0;
    var first_witness: ?model.ShrunkWitness = null;
    var first_plan: ?[]const engine.StepPlan = null;
    var first_seed: u64 = seed;

    var i: u32 = 0;
    while (i < schedules) : (i += 1) {
        const run_seed = seed +% i;
        const plan = prover.generateFuzzPlan(a, run_seed, fault, 16) catch continue;
        const w_opt = prover.shrinkFailure(a, run_seed, guard, plan) catch continue;
        if (w_opt) |w| {
            failures += 1;
            if (first_witness == null) {
                first_witness = w;
                first_plan = plan;
                first_seed = run_seed;
            }
        }
    }

    var out: std.Io.Writer.Allocating = .init(a);
    const w = &out.writer;
    writeFuzzSchema1(a, w, fault, schedules, failures, first_witness, first_plan) catch {
        return packSlice("{\"schema\":\"awb.fuzz/1\",\"fault_kind\":\"none\",\"spec_ref\":\"-\",\"schedules\":0,\"failures\":0,\"shrink_runs\":0,\"kept_steps\":[],\"witness\":null}");
    };
    return packSlice(out.written());
}

fn writeFuzzSchema1(
    a: std.mem.Allocator,
    w: *std.Io.Writer,
    fault: model.FaultKind,
    schedules: u32,
    failures: u32,
    witness_opt: ?model.ShrunkWitness,
    plan_opt: ?[]const engine.StepPlan,
) !void {
    try w.writeAll("{\"schema\":\"awb.fuzz/1\",\"fault_kind\":");
    try writeJsonString(w, fault.label());
    try w.writeAll(",\"spec_ref\":");
    try writeJsonString(w, fault.specRef());
    try w.print(",\"schedules\":{d},\"failures\":{d}", .{ schedules, failures });
    if (witness_opt) |wit| {
        const removed = if (wit.original_step_count > wit.shrunk_step_count)
            wit.original_step_count - wit.shrunk_step_count
        else
            0;
        try w.print(",\"shrink_runs\":{d},\"kept_steps\":[", .{removed});
        var wrote_any = false;
        if (plan_opt) |orig| {
            if (prover.parseRepro(a, wit.repro_json)) |shrunk| {
                defer shrunk.deinit();
                var search_from: usize = 0;
                for (shrunk.value.steps) |s| {
                    var found: ?usize = null;
                    var j = search_from;
                    while (j < orig.len) : (j += 1) {
                        const o = orig[j];
                        if (o.fault == s.fault and
                            std.mem.eql(u8, o.agent, s.agent) and
                            std.mem.eql(u8, o.action, s.action) and
                            std.mem.eql(u8, o.target_origin, s.target_origin))
                        {
                            found = j;
                            search_from = j + 1;
                            break;
                        }
                    }
                    if (found) |idx| {
                        if (wrote_any) try w.writeByte(',');
                        try w.print("{d}", .{idx});
                        wrote_any = true;
                    }
                }
            } else |_| {}
        }
        if (!wrote_any) {
            var k: u32 = 0;
            while (k < wit.shrunk_step_count) : (k += 1) {
                if (k != 0) try w.writeByte(',');
                try w.print("{d}", .{k});
            }
        }
        try w.writeAll("],\"witness\":{\"seed\":");
        try w.print("\"{d}\"", .{wit.seed});
        try w.writeAll(",\"fault_kind\":");
        try writeJsonString(w, wit.fault_kind.label());
        try w.writeAll(",\"spec_ref\":");
        try writeJsonString(w, wit.spec_ref);
        try w.print(",\"original_step_count\":{d},\"shrunk_step_count\":{d}", .{
            wit.original_step_count,
            wit.shrunk_step_count,
        });
        try w.writeAll(",\"invariant_broken\":");
        try writeJsonString(w, wit.invariant_broken);
        try w.print(",\"final_state_hash\":\"0x{x:0>16}\",\"repro_json\":", .{wit.final_state_hash});
        try writeJsonString(w, wit.repro_json);
        try w.writeByte('}');
    } else {
        try w.writeAll(",\"shrink_runs\":0,\"kept_steps\":[],\"witness\":null");
    }
    try w.writeByte('}');
}

/// Runs side-by-side Red -> Green trace diff in Zig WASM using the exact same shrunk witness.
export fn ap_diff(ptr: u32, len: u32) u64 {
    const a = alloc();
    const raw = inputSlice(ptr, len);
    const parsed = std.json.parseFromSlice(std.json.Value, a, raw, .{}) catch {
        return packSlice("{\"schema\":\"awb.diff/1\",\"rows\":[],\"before_broken\":\"\",\"after_broken\":\"\"}");
    };
    if (parsed.value != .object) {
        return packSlice("{\"schema\":\"awb.diff/1\",\"rows\":[],\"before_broken\":\"\",\"after_broken\":\"\"}");
    }
    const obj = parsed.value.object;
    const fault = parseFaultKind(strField(obj, "fault_kind"));
    const seed: u64 = if (obj.get("seed")) |sv| switch (sv) {
        .integer => |i| if (i >= 0) @intCast(i) else 1,
        .string => |s| std.fmt.parseInt(u64, s, 10) catch 1,
        else => 1,
    } else 1;
    const after_guard: model.PolicyGuard = if (obj.get("after")) |gv|
        if (gv == .object) parseGuard(gv.object) else model.PolicyGuard.stage2Hardened()
    else
        model.PolicyGuard.stage2Hardened();

    const plan = prover.generateFuzzPlan(a, seed, fault, 16) catch {
        return packSlice("{\"schema\":\"awb.diff/1\",\"rows\":[],\"before_broken\":\"\",\"after_broken\":\"\"}");
    };
    const witness = (prover.shrinkFailure(a, seed, .{}, plan) catch null) orelse {
        return packSlice("{\"schema\":\"awb.diff/1\",\"rows\":[],\"before_broken\":\"\",\"after_broken\":\"\"}");
    };
    const shrunk = prover.parseRepro(a, witness.repro_json) catch {
        return packSlice("{\"schema\":\"awb.diff/1\",\"rows\":[],\"before_broken\":\"\",\"after_broken\":\"\"}");
    };
    defer shrunk.deinit();

    const before_res = engine.runPlan(a, seed, .{}, shrunk.value.steps, null) catch {
        return packSlice("{\"schema\":\"awb.diff/1\",\"rows\":[],\"before_broken\":\"\",\"after_broken\":\"\"}");
    };
    const after_res = engine.runPlan(a, seed, after_guard, shrunk.value.steps, null) catch {
        return packSlice("{\"schema\":\"awb.diff/1\",\"rows\":[],\"before_broken\":\"\",\"after_broken\":\"\"}");
    };
    const rows = prover.diffWithGuard(a, seed, shrunk.value.steps, .{}, after_guard) catch {
        return packSlice("{\"schema\":\"awb.diff/1\",\"rows\":[],\"before_broken\":\"\",\"after_broken\":\"\"}");
    };

    var out: std.Io.Writer.Allocating = .init(a);
    const w = &out.writer;
    w.writeAll("{\"schema\":\"awb.diff/1\",\"before_broken\":") catch return packSlice("{}");
    writeJsonString(w, if (before_res.failed) before_res.failed_fault.label() else "") catch return packSlice("{}");
    w.writeAll(",\"after_broken\":") catch return packSlice("{}");
    writeJsonString(w, if (after_res.failed) after_res.failed_fault.label() else "") catch return packSlice("{}");
    w.writeAll(",\"rows\":[") catch return packSlice("{}");
    for (rows, 0..) |r, idx| {
        if (idx != 0) w.writeByte(',') catch return packSlice("{}");
        const act = if (idx < shrunk.value.steps.len) shrunk.value.steps[idx].action else "step";
        w.print("{{\"step_index\":{d},\"action\":", .{r.step_index}) catch return packSlice("{}");
        writeJsonString(w, act) catch return packSlice("{}");
        w.writeAll(",\"before_outcome\":") catch return packSlice("{}");
        writeJsonString(w, r.before_outcome) catch return packSlice("{}");
        w.writeAll(",\"before_detail\":") catch return packSlice("{}");
        writeJsonString(w, r.before_detail) catch return packSlice("{}");
        w.writeAll(",\"after_outcome\":") catch return packSlice("{}");
        writeJsonString(w, r.after_outcome) catch return packSlice("{}");
        w.writeAll(",\"after_detail\":") catch return packSlice("{}");
        writeJsonString(w, r.after_detail) catch return packSlice("{}");
        w.print(",\"changed\":{}}}", .{r.changed}) catch return packSlice("{}");
    }
    w.writeAll("]}") catch return packSlice("{}");
    return packSlice(out.written());
}

/// Anchors `vault.zig` inside the real WASM binary so freestanding safety is proved
/// and browser code can run secret-blind leak checks in Zig WASM.
export fn ap_vault_check_leak(key_ptr: u32, key_len: u32, text_ptr: u32, text_len: u32) u32 {
    var v = vault.Vault.init();
    defer v.deinit();
    const key = inputSlice(key_ptr, key_len);
    const text = inputSlice(text_ptr, text_len);
    if (key.len > 0) {
        v.setKey(key, "https://router.example") catch return 0;
    }
    defer v.clearKey();
    return if (v.assertNoKeyLeak(text)) 1 else 0;
}

/// Anchors `engine.zig` direct reference to ensure full semantic analysis.
export fn ap_engine_hash(ptr: u32, len: u32) u64 {
    return model.fnv1a64(inputSlice(ptr, len));
}

/// Evaluates a confined bytecode policy script in Zig WASM (`awb.policy/1`).
export fn ap_eval_policy(ptr: u32, len: u32) u64 {
    const a = alloc();
    const raw = inputSlice(ptr, len);
    const parsed = std.json.parseFromSlice(std.json.Value, a, raw, .{}) catch {
        return packSlice("{\"schema\":\"awb.policy/1\",\"passed\":false,\"fuel_used\":0,\"verdicts\":[],\"error_message\":\"invalid input JSON\"}");
    };
    if (parsed.value != .object) {
        return packSlice("{\"schema\":\"awb.policy/1\",\"passed\":false,\"fuel_used\":0,\"verdicts\":[],\"error_message\":\"expected JSON object\"}");
    }
    const obj = parsed.value.object;
    const source = strField(obj, "script");
    const guard: model.PolicyGuard = if (obj.get("guard")) |gv|
        if (gv == .object) parseGuard(gv.object) else model.PolicyGuard.stage2Hardened()
    else
        model.PolicyGuard.stage2Hardened();

    const bundle: model.SiteBundle = .{
        .site_url = strField(obj, "site_url"),
        .manifest_status = if (strField(obj, "manifest_json").len > 0) 200 else 0,
        .manifest_cors = "*",
        .manifest_json = strField(obj, "manifest_json"),
        .links_status = if (strField(obj, "links_json").len > 0) 200 else 0,
        .links_cors = "*",
        .links_json = strField(obj, "links_json"),
        .network_status = if (strField(obj, "network_json").len > 0) 200 else 0,
        .network_cors = "*",
        .network_json = strField(obj, "network_json"),
        .bridge_has_sri = boolField(obj, "bridge_has_sri"),
        .cors_probed_with_origin = true,
    };
    var report = auditor.auditSite(a, bundle) catch {
        return packSlice("{\"schema\":\"awb.policy/1\",\"passed\":false,\"fuel_used\":0,\"verdicts\":[],\"error_message\":\"audit failed\"}");
    };
    defer report.deinit(a);

    var res = policy_script.evalPolicy(a, source, &report, guard, &.{}) catch {
        return packSlice("{\"schema\":\"awb.policy/1\",\"passed\":false,\"fuel_used\":0,\"verdicts\":[],\"error_message\":\"policy evaluation failed\"}");
    };
    defer res.deinit(a);

    const json = policy_script.policyResultToJson(a, &res) catch {
        return packSlice("{\"schema\":\"awb.policy/1\",\"passed\":false,\"fuel_used\":0,\"verdicts\":[],\"error_message\":\"serialization failed\"}");
    };
    return packSlice(json);
}

/// Analyzes a JSON array of crawled sites in Zig WASM and returns `awb.topology/1` JSON.
export fn ap_topology(ptr: u32, len: u32) u64 {
    const a = alloc();
    const raw = inputSlice(ptr, len);
    var report = topology.analyzeTopologyJson(a, raw) catch {
        return packSlice("{\"schema\":\"awb.topology/1\",\"error\":\"topology analysis failed\"}");
    };
    defer report.deinit();
    const json = topology.topologyToJson(a, &report) catch {
        return packSlice("{\"schema\":\"awb.topology/1\",\"error\":\"serialization failed\"}");
    };
    return packSlice(json);
}

/// Renders the peer topology SVG in the page's light palette directly from Zig WASM.
export fn ap_topology_svg(ptr: u32, len: u32) u64 {
    const a = alloc();
    const raw = inputSlice(ptr, len);
    var report = topology.analyzeTopologyJson(a, raw) catch {
        return packSlice("<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>");
    };
    defer report.deinit();
    const svg = topology.renderTopologySvg(a, &report) catch {
        return packSlice("<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>");
    };
    return packSlice(svg);
}

/// Renders one escaped HTML fragment for the page. The input's `view` selects it.
export fn ap_render(ptr: u32, len: u32) u64 {
    return packSlice(ui_fragments.renderJson(alloc(), inputSlice(ptr, len)) catch ui_fragments.failure);
}
