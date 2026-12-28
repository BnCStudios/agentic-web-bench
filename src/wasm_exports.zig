//! Everything `awb.wasm` exports (`wasm32-freestanding`, no imports).
//!
//! The page: `burin_wasm_init`, `burin_app_*`. Burin's `src/web_app.zig` documents these names, and
//! `hosts/web/burin_dom_effects.mjs` calls them. `src/oaw_contract.zig` does the work.
//!
//! Direct calls, for a program that loads the module without the page. Unless noted, each takes
//! UTF-8 JSON at `ptr` and returns `(out_ptr << 32) | out_len`:
//!   - `ap_abi_version() -> u32` (returns 1)
//!   - `ap_alloc(len: u32) -> u32`, 0 when there is no room, and `ap_reset()`
//!   - `ap_audit`, `ap_fuzz`, `ap_diff`, `ap_eval_policy`, `ap_topology`, `ap_action`
//!   - `ap_topology_svg` (JSON in, SVG out) and `ap_render` (JSON in, escaped HTML fragment out)
//!   - `ap_vault_check_leak(key_ptr, key_len, text_ptr, text_len) -> u32` (1 = clean, 0 = leak)
//!   - `ap_engine_hash(ptr, len) -> u64` (FNV-1a of the bytes)
//! These share the scratch arena with the page, so do not mix the two on one instance.

const std = @import("std");
const web = @import("burin").web_app;
const model = @import("model.zig");
const contract = @import("oaw_contract.zig");
const site_actions = @import("site_actions.zig");
const vault = @import("vault.zig");
const topology = @import("topology.zig");
const ui_fragments = @import("ui_fragments.zig");

/// Static 6 MiB linear bump arena — zero host imports, instant reset between calls.
var arena_buf: [6 * 1024 * 1024]u8 = undefined;
var arena_fba = std.heap.FixedBufferAllocator.init(&arena_buf);

// ---------------------------------------------------------------------------
// The page
// ---------------------------------------------------------------------------

// Outside the scratch arena: consent, the key and requests in flight outlive every reset.
var buffers: contract.Buffers = undefined;
var app: contract.App = undefined;
var is_started = false;
var commands: [web.max_effects]web.EffectCommand = undefined;

export fn burin_wasm_init(_: i32, _: i32) i32 {
    app = .init(&buffers, &arena_fba);
    app.boot() catch return 1;
    is_started = true;
    return 0;
}

export fn burin_app_input_ptr() u32 {
    return @intCast(@intFromPtr(&buffers.input));
}

export fn burin_app_input_cap() u32 {
    return buffers.input.len;
}

/// The input buffer holds `action_len` bytes of the action and then `value_len` of the value.
export fn burin_app_dom_event(kind: u32, trusted: u32, action_len: u32, value_len: u32) u32 {
    const event = std.enums.fromInt(web.DomEvent, kind) orelse return 0;
    if (!is_started or action_len > buffers.input.len or value_len > buffers.input.len - action_len) return 0;
    const action = buffers.input[0..action_len];
    const value = buffers.input[action_len..][0..value_len];
    return @intFromBool(app.domEvent(event, trusted == 1, action, value));
}

export fn burin_app_effects_count() u32 {
    if (!is_started) return 0;
    const queued = app.effects();
    for (commands[0..queued.len], queued) |*command, e| {
        command.* = .{
            .op = e.op,
            .flags = e.flags,
            .method = e.method,
            .request_id = e.request_id,
            .value = e.value,
            .target = wire(e.target),
            .meta = wire(e.meta),
            .body = wire(e.body),
        };
        command.assertInvariants();
    }
    return @intCast(queued.len);
}

/// The table that the last `burin_app_effects_count` wrote.
export fn burin_app_effects_ptr() u32 {
    return @intCast(@intFromPtr(&commands));
}

export fn burin_app_effects_ack(count: u32) void {
    if (is_started) app.ackEffects(count);
}

export fn burin_app_effect_done(request_id: u32, outcome: u32, value: u32, len: u32) void {
    if (!is_started) return;
    const ended = std.enums.fromInt(web.EffectOutcome, outcome) orelse .failed;
    app.effectDone(request_id, ended, value, buffers.input[0..@min(len, buffers.input.len)]);
}

fn wire(bytes: []const u8) web.WireSlice {
    return web.WireSlice.of(bytes) catch unreachable; // Addresses have 32 bits here.
}

// ---------------------------------------------------------------------------
// Direct calls
// ---------------------------------------------------------------------------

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

/// Audits a JSON `SiteBundle` and returns `awb.audit/1` JSON.
export fn ap_audit(ptr: u32, len: u32) u64 {
    const a = alloc();
    const obj = objectAt(ptr, len) orelse return packSlice(auditError("invalid input JSON"));
    var redirects: std.ArrayList([]const u8) = .empty;
    if (obj.get("redirect_chain")) |chain| if (chain == .array) {
        for (chain.array.items) |item| {
            if (item == .string) redirects.append(a, item.string) catch return packSlice(auditError("out of memory"));
        }
    };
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
    return packSlice(site_actions.auditJson(a, bundle) catch auditError("audit failed"));
}

fn auditError(comptime reason: []const u8) []const u8 {
    return "{\"schema\":\"awb.audit/1\",\"site_url\":\"\",\"network\":\"\",\"findings\":[],\"summary\":{\"pass_count\":0,\"warn_count\":0,\"fail_count\":1,\"info_count\":0,\"blindspot_fail_count\":0,\"blindspot_warn_count\":0},\"error\":\"" ++ reason ++ "\"}";
}

/// Runs 64 schedules of `fault_kind` from `seed` under `guard`, shrinks the first failure and
/// returns `awb.fuzz/1` JSON. A run that cannot finish has an `error` and counts nothing.
export fn ap_fuzz(ptr: u32, len: u32) u64 {
    const obj = objectAt(ptr, len) orelse return packSlice(fuzzError("expected a JSON object"));
    const fault = site_actions.faultNamed(strField(obj, "fault_kind")) orelse return packSlice(fuzzError("unknown fault_kind"));
    const guard: model.PolicyGuard = guardField(obj, "guard") orelse .{};
    return packSlice(site_actions.fuzzJson(alloc(), fault, seedField(obj), guard) catch fuzzError("out of memory"));
}

fn fuzzError(comptime reason: []const u8) []const u8 {
    return "{\"schema\":\"awb.fuzz/1\",\"fault_kind\":\"none\",\"spec_ref\":\"-\",\"schedules\":0,\"failures\":0,\"shrink_runs\":0,\"witness\":null,\"error\":\"" ++ reason ++ "\"}";
}

/// Replays a witness without guards and with `after`, and returns `awb.diff/1` JSON.
export fn ap_diff(ptr: u32, len: u32) u64 {
    const failure = "{\"schema\":\"awb.diff/1\",\"rows\":[],\"before_broken\":\"\",\"after_broken\":\"\"}";
    const obj = objectAt(ptr, len) orelse return packSlice(failure);
    const fault = site_actions.faultNamed(strField(obj, "fault_kind")) orelse return packSlice(failure);
    const after = guardField(obj, "after") orelse model.PolicyGuard.stage2Hardened();
    return packSlice(site_actions.diffJson(alloc(), fault, seedField(obj), after) catch failure);
}

/// Runs one of the actions that agent-manifest.json declares: `{"name":...,"arguments":{...}}`.
/// Saving a file and contacting another site stay with the page's approval dialog.
export fn ap_action(ptr: u32, len: u32) u64 {
    const current: site_actions.Current = if (is_started) app.current() else .{};
    return packSlice(site_actions.invoke(alloc(), inputSlice(ptr, len), current) catch
        "{\"status\":\"error\",\"reason\":\"Out of memory\"}");
}

fn objectAt(ptr: u32, len: u32) ?std.json.ObjectMap {
    const value = std.json.parseFromSliceLeaky(std.json.Value, alloc(), inputSlice(ptr, len), .{}) catch return null;
    return if (value == .object) value.object else null;
}

fn seedField(obj: std.json.ObjectMap) u64 {
    return switch (obj.get("seed") orelse return 1) {
        .integer => |i| if (i >= 0) @intCast(i) else 1,
        .string => |s| std.fmt.parseInt(u64, s, 10) catch 1,
        else => 1,
    };
}

fn guardField(obj: std.json.ObjectMap, key: []const u8) ?model.PolicyGuard {
    const v = obj.get(key) orelse return null;
    return if (v == .object) site_actions.guardFrom(v.object) else null;
}

/// Whether `text` is free of the key and of anything that looks like a credential.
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

/// FNV-1a 64 of the bytes at `ptr`, the hash that traces use.
export fn ap_engine_hash(ptr: u32, len: u32) u64 {
    return model.fnv1a64(inputSlice(ptr, len));
}

/// Evaluates a confined bytecode policy script in Zig WASM (`awb.policy/1`).
export fn ap_eval_policy(ptr: u32, len: u32) u64 {
    const obj = objectAt(ptr, len) orelse return packSlice(policyError("invalid input JSON"));
    const guard = guardField(obj, "guard") orelse model.PolicyGuard.stage2Hardened();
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
    return packSlice(site_actions.policyJson(alloc(), bundle, strField(obj, "script"), guard) catch policyError("policy evaluation failed"));
}

fn policyError(comptime reason: []const u8) []const u8 {
    return "{\"schema\":\"awb.policy/1\",\"passed\":false,\"fuel_used\":0,\"verdicts\":[],\"error_message\":\"" ++ reason ++ "\"}";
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
