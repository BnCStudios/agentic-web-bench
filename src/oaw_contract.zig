//! The page controller. Every decision the page makes is here; Burin's `burin_dom_effects.mjs`
//! only reports events and performs the effects that this file queues.
//!
//! `src/wasm_exports.zig` exports `App` under the names that Burin's `src/web_app.zig` documents.
//!
//! Memory:
//!  - `scratch` is reset at the start of every event and completion. Nothing may keep a slice of it.
//!  - `App` and `Buffers` hold everything that lasts: the key, consent, selections, requests in
//!    flight, the files of the audit in progress and the last results.
//!
//! Consent: a file is saved, or another site contacted, only after a trusted click on the approval
//! button of the dialog that named exactly that action. `vault.zig` binds the approval to a digest
//! of the action, and `settleDialog` builds the action again before it uses the approval.
//!
//! The host does not tell the app the page's address. A request without `effect_cross_origin`
//! settles whether a URL belongs to this site: the host rejects any other URL before it sends
//! anything.

const std = @import("std");
const web = @import("burin").web_app;
const model = @import("model.zig");
const prover = @import("prover.zig");
const site_actions = @import("site_actions.zig");
const topology = @import("topology.zig");
const ui = @import("ui_fragments.zig");
const vault_mod = @import("vault.zig");

const Allocator = std.mem.Allocator;
const FixedBufferAllocator = std.heap.FixedBufferAllocator;
const Value = std.json.Value;
const Writer = std.Io.Writer;

/// Where this site is published. The page shows its address only after the host confirms it.
const published_url = "https://bncstudios.github.io/agentic-web-bench/";

const max_file_bytes = 2_000_000;
const max_reply_bytes = 1_000_000;
/// The largest file, after one line with the CORS header.
pub const input_cap = max_file_bytes + 4096;
const max_networks = 5;

const get_file_flags = web.effect_no_store | web.effect_no_referrer | web.effect_manual_redirect | web.effect_read_allow_origin;
const chat_flags = web.effect_cross_origin | web.effect_no_store | web.effect_no_referrer | web.effect_manual_redirect | web.effect_wipe_body;
const models_flags = web.effect_cross_origin | web.effect_no_store | web.effect_no_referrer | web.effect_manual_redirect;

const Provider = struct { id: []const u8, base_url: []const u8, model: []const u8 };
/// The options of the router field in `src/ui_app.zig`.
const providers = [_]Provider{
    .{ .id = "otari", .base_url = "https://api.otari.ai/api/v1", .model = "alibaba/qwen3.8-flash" },
    .{ .id = "openai", .base_url = "https://api.openai.com/v1", .model = "gpt-5.5" },
    .{ .id = "openrouter", .base_url = "https://openrouter.ai/api/v1", .model = "google/gemma-4-31b-it:free" },
    .{ .id = "groq", .base_url = "https://api.groq.com/openai/v1", .model = "openai/gpt-oss-120b" },
    .{ .id = "gemini", .base_url = "https://generativelanguage.googleapis.com/v1beta/openai", .model = "models/gemini-3.8-flash" },
};

const https_rule = "require_https\n";
const page_policy =
    \\max_hops 4
    \\require_guard "pin_visitor_router"
    \\require_guard "detect_cycles"
    \\forbid_sly_data "api_key"
    \\
;

const chat_tools =
    \\{"type":"function","function":{"name":"website_audit_site_manifest","description":"Read the current audit summary on the page, or pass site_url to request an audit of another https site (requires visitor approval).","parameters":{"type":"object","properties":{"site_url":{"type":"string"}},"additionalProperties":false}}},
    \\{"type":"function","function":{"name":"website_run_deterministic_fuzz","description":"Run a synthetic fault in the fictional reference runtime across 64 seeded schedules. Does not test any live website.","parameters":{"type":"object","properties":{"fault_kind":{"type":"string","enum":["peer_http_403","peer_http_500","redirect_new_origin","prompt_injection_payload","agent_cycle","over_budget_loop","sly_data_leak","router_hijack_attempt","missing_api_key","undeclared_write_action","mcp_unapproved_call"]},"seed":{"type":"integer","minimum":0}},"required":["fault_kind"],"additionalProperties":false}}},
    \\{"type":"function","function":{"name":"website_shrink_counterexample","description":"Shrink a failing scenario in the fictional reference runtime to its minimal steps.","parameters":{"type":"object","properties":{"fault_kind":{"type":"string","enum":["peer_http_403","peer_http_500","redirect_new_origin","prompt_injection_payload","agent_cycle","over_budget_loop","sly_data_leak","router_hijack_attempt","missing_api_key","undeclared_write_action","mcp_unapproved_call"]},"seed":{"type":"integer","minimum":0}},"required":["fault_kind"],"additionalProperties":false}}},
    \\{"type":"function","function":{"name":"website_apply_policy_patch_diff","description":"Show a guard comparison and manifest patch preview for a synthetic fault in the reference runtime.","parameters":{"type":"object","properties":{"fault_kind":{"type":"string","enum":["peer_http_403","peer_http_500","redirect_new_origin","prompt_injection_payload","agent_cycle","over_budget_loop","sly_data_leak","router_hijack_attempt","missing_api_key","undeclared_write_action","mcp_unapproved_call"]},"seed":{"type":"integer","minimum":0}},"required":["fault_kind"],"additionalProperties":false}}},
    \\{"type":"function","function":{"name":"website_preflight_check","description":"Validate pasted manifest and network JSON objects locally with zero network requests.","parameters":{"type":"object","properties":{"manifest":{"type":"object"},"network":{"type":"object"},"network_name":{"type":"string"}},"required":["manifest","network"],"additionalProperties":false}}},
    \\{"type":"function","function":{"name":"website_inspect_peer_map","description":"Read the current site's declared peer map summary without contacting any peer.","parameters":{"type":"object","properties":{},"additionalProperties":false}}},
    \\{"type":"function","function":{"name":"website_save_audit_report","description":"Save the current audit report to disk after visitor approval.","parameters":{"type":"object","properties":{"format":{"type":"string","enum":["json","markdown"]}},"required":["format"],"additionalProperties":false}}}
;

const fictional_sim_ctx: prover.TargetContext = .{
    .site_origin = "https://demo-site.example",
    .partner_origin = "https://transit-peer.example",
    .router_origin = "https://router.example",
    .mcp_origin = "https://mcp.example",
    .front_agent = "alpha_desk",
    .specialist_agent = "route_planner",
    .partner_agent = "transit_peer",
};

const max_tool_rounds: u8 = 4;

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

/// One queued browser effect. The slices live in `Buffers.outbox` until the host has copied them.
pub const Effect = struct {
    op: web.EffectOp,
    flags: u8 = 0,
    method: web.HttpMethod = .get,
    request_id: u32 = 0,
    value: u32 = 0,
    target: []const u8 = "",
    meta: []const u8 = "",
    body: []const u8 = "",
};

/// Large storage, apart from `App` so that it never passes through the stack.
pub const Buffers = struct {
    input: [input_cap]u8,
    /// Files of one audit: manifest, links and network.
    files: [3 * max_file_bytes + 64 * 1024]u8,
    outbox: [6 * 1024 * 1024]u8,
    report: [512 * 1024]u8,
    fuzz: [64 * 1024]u8,
    diff: [64 * 1024]u8,
    peer_map: [512 * 1024]u8,
    dir_svg: [256 * 1024]u8,
    site_svg: [256 * 1024]u8,
    policy: [16 * 1024]u8,
    manifest: [64 * 1024]u8,
    instructions: [16 * 1024]u8,
    chat_messages: [64 * 1024]u8,
};

/// Text that outlives an event.
const Slot = struct {
    buf: []u8,
    len: usize = 0,

    fn get(s: *const Slot) []const u8 {
        return s.buf[0..s.len];
    }

    fn set(s: *Slot, bytes: []const u8) error{OutOfMemory}!void {
        s.len = 0;
        if (bytes.len > s.buf.len) return error.OutOfMemory;
        @memcpy(s.buf[0..bytes.len], bytes);
        s.len = bytes.len;
    }
};

/// The contents of one form control, as the last event reported them.
fn Field(comptime cap: usize) type {
    return struct {
        buf: [cap]u8 = @splat(0),
        len: usize = 0,
        too_long: bool = false,

        const Self = @This();

        fn set(f: *Self, bytes: []const u8) void {
            std.crypto.secureZero(u8, f.buf[0..f.len]);
            f.too_long = bytes.len > cap;
            f.len = if (f.too_long) 0 else bytes.len;
            @memcpy(f.buf[0..f.len], bytes[0..f.len]);
        }

        fn trimmed(f: *const Self) []const u8 {
            return std.mem.trim(u8, f.buf[0..f.len], " \t\r\n");
        }
    };
}

// ---------------------------------------------------------------------------
// Requests, consent and audit state
// ---------------------------------------------------------------------------

const FileName = enum { manifest, links, network };

/// What a completion is for.
const Task = union(enum) {
    /// Is this page the published one?
    locate,
    own_file: FileName,
    snapshot,
    site_file: FileName,
    models: usize,
    chat: struct { router: usize, gen: u32 },
    dialog,
    download: Format,
    copy,
    copy_ci,
};

const Request = struct { id: u32, task: Task };

const Format = enum {
    json,
    markdown,

    fn fileName(f: Format) []const u8 {
        return switch (f) {
            .json => "awb-audit.json",
            .markdown => "awb-audit.md",
        };
    }
};

/// Something that needs the visitor's approval.
const Ask = union(enum) {
    /// Read the public files of the site being audited, or of the site with its network file.
    contact: enum { site, network },
    save: Format,
};

const Pending = struct {
    what: Ask,
    /// `request_id` of the `open_dialog` command.
    dialog_id: u32,
    consent_id: u64,
    answer: enum { none, approved, denied, untrusted } = .none,
};

const File = struct {
    url: []const u8 = "",
    status: u16 = 0,
    cors: []const u8 = "",
    text: []const u8 = "",
};

/// The audit in progress. Its slices live in `Buffers.files`.
const Audit = struct {
    is_running: bool = false,
    site_url: []const u8 = "",
    /// The folder that holds agent-manifest.json.
    base: []const u8 = "",
    /// The network that the URL's last segment names, if any.
    wanted: []const u8 = "",
    /// The visitor approved a site that is not this one.
    is_cross_origin: bool = false,
    is_network_cross_origin: bool = false,
    has_tried_parent: bool = false,
    files: std.EnumArray(FileName, File) = .initFill(.{}),
    /// Why the audit is incomplete, for the line under the Site URL field.
    note: []const u8 = "",
};

pub const App = struct {
    buffers: *Buffers,
    scratch: *FixedBufferAllocator,
    files: FixedBufferAllocator,
    outbox: FixedBufferAllocator,

    queue: [64]Effect = @splat(.{ .op = .none }),
    queue_len: usize = 0,
    next_request_id: u32 = 1,
    requests: [32]Request = undefined,
    request_count: usize = 0,

    vault: vault_mod.Vault = .{},
    pending: ?Pending = null,
    asks: [8]Ask = undefined,
    ask_count: usize = 0,

    router: usize = 0,
    model_name: Field(200) = .{},
    api_key: Field(vault_mod.max_key_len) = .{},
    site_url: Field(web.max_url_len) = .{},
    seed: Field(32) = .{},
    message: Field(32 * 1024) = .{},
    fault: model.FaultKind = .redirect_new_origin,

    /// This page's own address, once confirmed.
    here: []const u8 = "",
    own_files_left: u8 = 0,
    audit: Audit = .{},
    is_guarded: bool = false,
    models_in_flight: bool = false,
    active_tab: ui.Tab = .audit,
    map_scope: ui.MapScope = .site,
    back_code: Field(32) = .{},
    audited_url: Field(web.max_url_len) = .{},
    target_site_origin: Field(256) = .{},
    target_partner_origin: Field(256) = .{},
    target_router_origin: Field(256) = .{},
    target_front_agent: Field(128) = .{},
    target_specialist_agent: Field(128) = .{},
    dir_summary: Field(256) = .{},
    site_summary: Field(256) = .{},
    chat_count: u32 = 0,
    chat_gen: u32 = 0,
    tool_round: u8 = 0,

    report: Slot,
    fuzz: Slot,
    diff: Slot,
    peer_map: Slot,
    dir_svg: Slot,
    site_svg: Slot,
    policy: Slot,
    manifest: Slot,
    instructions: Slot,
    chat_messages: Slot,

    pub fn init(buffers: *Buffers, scratch: *FixedBufferAllocator) App {
        return .{
            .buffers = buffers,
            .scratch = scratch,
            .files = .init(&buffers.files),
            .outbox = .init(&buffers.outbox),
            .report = .{ .buf = &buffers.report },
            .fuzz = .{ .buf = &buffers.fuzz },
            .diff = .{ .buf = &buffers.diff },
            .peer_map = .{ .buf = &buffers.peer_map },
            .dir_svg = .{ .buf = &buffers.dir_svg },
            .site_svg = .{ .buf = &buffers.site_svg },
            .policy = .{ .buf = &buffers.policy },
            .manifest = .{ .buf = &buffers.manifest },
            .instructions = .{ .buf = &buffers.instructions },
            .chat_messages = .{ .buf = &buffers.chat_messages },
        };
    }

    // ---- entry points ----

    pub fn boot(app: *App) !void {
        app.scratch.reset();
        // A browser can restore old field contents after a reload without an event.
        app.model_name.set(providers[0].model);
        app.seed.set("1");
        try app.setValue("router", providers[0].id);
        try app.setValue("model", providers[0].model);
        try app.showModels(&.{});
        try app.setValue("fault", app.fault.label());
        try app.setValue("seed", "1");
        for ([_][]const u8{ "api-key", "site-url", "message" }) |id| try app.setValue(id, "");
        try app.showHeaderLinks("", "Copy", false);
        try app.showTabs(.audit);
        // The page's own audit uses the same storage as an audit of another site.
        try app.setDisabled("audit-button", true);
        try app.request(.locate, .{ .op = .http_fetch, .value = max_file_bytes, .target = published_url ++ "links.json" });
    }

    /// `trusted` says that a person clicked. Returns whether the browser's default action must
    /// not run.
    pub fn domEvent(app: *App, kind: web.DomEvent, trusted: bool, action: []const u8, value: []const u8) bool {
        app.scratch.reset();
        app.dispatch(kind, trusted, action, value) catch app.outOfMemory();
        // Links and submit buttons do nothing on their own here.
        return kind == .click or kind == .submit;
    }

    pub fn effectDone(app: *App, request_id: u32, outcome: web.EffectOutcome, value: u32, bytes: []const u8) void {
        app.scratch.reset();
        const index = for (app.requests[0..app.request_count], 0..) |r, i| {
            if (r.id == request_id) break i;
        } else return;
        const task = app.requests[index].task;
        app.request_count -= 1;
        app.requests[index] = app.requests[app.request_count];
        app.complete(task, outcome, value, bytes) catch app.outOfMemory();
    }

    pub fn effects(app: *const App) []const Effect {
        return app.queue[0..@min(app.queue_len, web.max_effects)];
    }

    pub fn ackEffects(app: *App, count: usize) void {
        const done = @min(count, app.queue_len);
        std.mem.copyForwards(Effect, app.queue[0 .. app.queue_len - done], app.queue[done..app.queue_len]);
        app.queue_len -= done;
        if (app.queue_len > 0) return;
        // The headers of a chat request hold the key.
        std.crypto.secureZero(u8, app.outbox.buffer[0..app.outbox.end_index]);
        app.outbox.reset();
    }

    pub fn current(app: *const App) site_actions.Current {
        return .{ .report_json = app.report.get(), .manifest_json = app.manifest.get() };
    }

    fn dispatch(app: *App, kind: web.DomEvent, trusted: bool, action: []const u8, value: []const u8) !void {
        switch (kind) {
            .click => try app.click(trusted, action),
            .submit => {},
            .input, .change => try app.edit(action, value),
        }
    }

    fn complete(app: *App, task: Task, outcome: web.EffectOutcome, value: u32, bytes: []const u8) !void {
        switch (task) {
            .locate => {
                // Only the page's own origin can answer this request.
                if (outcome == .ok) app.here = published_url;
                app.own_files_left = @typeInfo(FileName).@"enum".field_names.len;
                for (std.enums.values(FileName)) |name| try app.getFile(.{ .own_file = name }, ownPath(name), false);
            },
            .own_file => |name| {
                const got = try app.readFile(ownPath(name), false, outcome, value, bytes);
                app.audit.files.set(name, got.file);
                app.own_files_left -= 1;
                if (app.own_files_left == 0) try app.finishBoot();
            },
            .snapshot => {
                defer app.setDisabled("audit-button", false) catch {};
                try app.showDirectory(if (outcome == .ok and value == 200) bytes else "");
            },
            .site_file => |name| try app.siteFile(name, outcome, value, bytes),
            .models => |router| try app.modelsReply(router, outcome, value, bytes),
            .chat => |c| try app.chatReply(c.router, c.gen, outcome, value, bytes),
            .dialog => try app.settleDialog(outcome),
            .download => |format| try app.chat("AWB", if (outcome == .ok)
                try app.fmt("The browser was asked to save {s}. The page cannot see whether it finished.", .{format.fileName()})
            else
                "The browser did not accept the file. Nothing was saved."),
            .copy => {
                var out: Writer.Allocating = .init(app.temp());
                ui.copyButton(&out.writer, if (outcome == .ok) "Copied" else "Copy failed") catch return error.OutOfMemory;
                try app.region("awb-copy", out.written());
                try app.focus("copy-button");
            },
            .copy_ci => {
                try app.showHeaderLinks(app.audited_url.trimmed(), if (outcome == .ok) "Copied" else "Copy failed", true);
                try app.focus("copy-ci-button");
            },
        }
    }

    fn click(app: *App, trusted: bool, action: []const u8) !void {
        const Click = enum { @"load-models", @"key-save", audit, save, fuzz, guard, copy, @"copy-ci", send };
        if (std.meta.stringToEnum(Click, action)) |known| return switch (known) {
            .@"load-models" => app.loadModels(),
            .@"key-save" => app.useKey(),
            .audit => app.auditSite(),
            .save => if (app.report.len > 0) app.ask(.{ .save = .markdown }),
            .fuzz => app.runFault(app.fault, app.seedValue(), false),
            .guard => app.toggleGuards(),
            .copy => app.copyWitness(),
            .@"copy-ci" => app.copyCi(),
            .send => app.sendChat(),
        };
        if (cut(action, "tab:")) |name| {
            const tab = std.meta.stringToEnum(ui.Tab, name) orelse return;
            app.active_tab = tab;
            try app.showTabs(tab);
            return app.focus(switch (tab) {
                .audit => "tab-audit",
                .prover => "tab-prover",
                .map => "tab-map",
            });
        }
        if (cut(action, "map-scope:")) |name| {
            app.map_scope = std.meta.stringToEnum(ui.MapScope, name) orelse return;
            return app.renderPeerMap();
        }
        if (cut(action, "prove:")) |spec| {
            const colon = std.mem.findScalar(u8, spec, ':') orelse return;
            const fault = site_actions.faultNamed(spec[0..colon]) orelse return;
            app.fault = fault;
            app.seed.set("42");
            app.back_code.set(spec[colon + 1 ..]);
            try app.setValue("fault", fault.label());
            try app.setValue("seed", "42");
            app.active_tab = .prover;
            try app.showTabs(.prover);
            try app.showProverContext();
            try app.runFault(fault, 42, false);
            return app.focus("tab-prover");
        }
        if (cut(action, "example:")) |run| return app.runExample(run);
        if (cut(action, "consent-deny:")) |id| return app.answerDialog(id, .denied);
        if (cut(action, "consent-approve:")) |id| return app.answerDialog(id, if (trusted) .approved else .untrusted);
    }

    fn edit(app: *App, action: []const u8, value: []const u8) !void {
        const Control = enum { router, model, @"api-key", @"site-url", @"pick-site", fault, seed, message };
        switch (std.meta.stringToEnum(Control, action) orelse return) {
            .router => try app.changeRouter(value),
            .model => app.model_name.set(value),
            .@"api-key" => app.api_key.set(value),
            .@"site-url" => {
                app.site_url.set(value);
                if (!app.audit.is_running) try app.urlStatus("", false);
            },
            .@"pick-site" => if (value.len > 0) {
                app.site_url.set(value);
                try app.setValue("site-url", value);
                if (!app.audit.is_running) try app.urlStatus("", false);
            },
            .fault => app.fault = site_actions.faultNamed(value) orelse return,
            .seed => app.seed.set(value),
            .message => app.message.set(value),
        }
    }

    /// The event did not finish. Say so, and leave nothing half approved or stuck.
    fn outOfMemory(app: *App) void {
        app.scratch.reset();
        const text = "This needs more memory than the page has, so it stopped.";
        if (app.models_in_flight) {
            app.models_in_flight = false;
            app.setDisabled("load-models", false) catch {};
        }
        if (app.audit.is_running) {
            app.audit = .{};
            app.setDisabled("audit-button", false) catch {};
            app.urlStatus(text, true) catch {};
        } else app.chat("AWB", text) catch {};
    }

    // ---- effects ----

    fn temp(app: *App) Allocator {
        return app.scratch.allocator();
    }

    fn fmt(app: *App, comptime format: []const u8, args: anytype) ![]u8 {
        return std.fmt.allocPrint(app.temp(), format, args);
    }

    fn queueEffect(app: *App, effect: Effect) !u32 {
        if (app.queue_len == app.queue.len) return error.OutOfMemory;
        const a = app.outbox.allocator();
        var copy = effect;
        copy.request_id = app.next_request_id;
        copy.target = try a.dupe(u8, effect.target);
        copy.meta = try a.dupe(u8, effect.meta);
        copy.body = try a.dupe(u8, effect.body);
        app.queue[app.queue_len] = copy;
        app.queue_len += 1;
        app.next_request_id +%= 1;
        return copy.request_id;
    }

    /// Queue an effect whose completion matters.
    fn request(app: *App, task: Task, effect: Effect) !void {
        if (app.request_count == app.requests.len) return error.OutOfMemory;
        const id = try app.queueEffect(effect);
        app.requests[app.request_count] = .{ .id = id, .task = task };
        app.request_count += 1;
    }

    fn region(app: *App, id: []const u8, html: []const u8) !void {
        _ = try app.queueEffect(.{ .op = .patch_region, .target = id, .body = try toUtf8(app.temp(), html) });
    }

    fn setValue(app: *App, id: []const u8, value: []const u8) !void {
        _ = try app.queueEffect(.{ .op = .set_value, .target = id, .body = value });
    }

    fn setDisabled(app: *App, id: []const u8, disabled: bool) !void {
        _ = try app.queueEffect(.{ .op = .set_disabled, .target = id, .value = @intFromBool(disabled) });
    }

    /// The browser also scrolls the element into view.
    fn focus(app: *App, target: []const u8) !void {
        _ = try app.queueEffect(.{ .op = .focus, .target = target });
    }

    fn getFile(app: *App, task: Task, url: []const u8, is_cross_origin: bool) !void {
        try app.request(task, .{
            .op = .http_fetch,
            .flags = get_file_flags | if (is_cross_origin) web.effect_cross_origin else 0,
            .value = max_file_bytes,
            .target = url,
        });
    }

    /// Draw `input`, whose `view` field names a fragment.
    fn draw(app: *App, input: []const u8) ![]const u8 {
        return ui.renderJson(app.temp(), input) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.InvalidInput => ui.failure,
        };
    }

    fn json(app: *App, value: anytype) ![]u8 {
        return std.json.Stringify.valueAlloc(app.temp(), value, .{});
    }

    fn note(app: *App, id: []const u8, comptime tag: []const u8, comptime attrs: []const u8, message: []const u8) !void {
        var out: Writer.Allocating = .init(app.temp());
        ui.note(&out.writer, tag, attrs, message) catch return error.OutOfMemory;
        try app.region(id, out.written());
    }

    fn urlStatus(app: *App, message: []const u8, is_error: bool) !void {
        if (is_error) return app.note("awb-url-status", "span", "class=\"awb-fail\" role=\"alert\"", message);
        try app.note("awb-url-status", "span", "class=\"awb-muted\"", message);
    }

    fn keyStatus(app: *App, message: []const u8) !void {
        try app.note("awb-key-status", "small", "role=\"status\"", message);
    }

    // ---- files ----

    const GotFile = struct {
        file: File,
        /// Empty when the file was read.
        problem: []const u8 = "",
    };

    /// Take a completed `getFile`. Copies the text into `files`.
    fn readFile(app: *App, url: []const u8, is_cross_origin: bool, outcome: web.EffectOutcome, value: u32, bytes: []const u8) !GotFile {
        const a = app.files.allocator();
        var file: File = .{ .url = try a.dupe(u8, url) };
        const problem: ?[]const u8 = switch (outcome) {
            .ok => null,
            .too_large => "File is over the 2 MB limit",
            .rejected => "This address cannot be requested",
            .failed, .cancelled => "Blocked by CORS, or the host did not answer in time",
        };
        if (problem) |text| return .{ .file = file, .problem = try app.keep("{s}: {s}", .{ text, url }) };
        if (value == web.http_status_redirect_blocked) {
            return .{ .file = file, .problem = try app.keep("Redirected, so stopped. Paste the final URL: {s}", .{url}) };
        }
        const line_end = std.mem.findScalar(u8, bytes, '\n') orelse bytes.len;
        const allowed = std.mem.trim(u8, bytes[0..line_end], " \r");
        // The browser hides the header across origins, so never fabricate a wildcard "*".
        file.cors = if (allowed.len == 0 and is_cross_origin) "browser-readable" else try a.dupe(u8, allowed);
        file.status = std.math.cast(u16, value) orelse 0;
        if (file.status != 200) return .{ .file = file, .problem = try app.keep("HTTP {d}: {s}", .{ value, url }) };
        file.text = try toUtf8(a, bytes[@min(line_end + 1, bytes.len)..]);
        return .{ .file = file };
    }

    /// Text for the rest of the audit.
    fn keep(app: *App, comptime format: []const u8, args: anytype) ![]u8 {
        return std.fmt.allocPrint(app.files.allocator(), format, args);
    }

    fn bundle(app: *const App, site_url: []const u8, is_cross_origin: bool) model.SiteBundle {
        const manifest = app.audit.files.get(.manifest);
        const links = app.audit.files.get(.links);
        const network = app.audit.files.get(.network);
        return .{
            .site_url = site_url,
            .address_known = site_url.len > 0,
            .manifest_url = manifest.url,
            .manifest_status = manifest.status,
            .manifest_cors = manifest.cors,
            .manifest_json = manifest.text,
            .links_status = links.status,
            .links_cors = links.cors,
            .links_json = links.text,
            .network_url = network.url,
            .network_status = network.status,
            .network_cors = network.cors,
            .network_json = network.text,
            // Browsers send no Origin with a GET to the page's own site.
            .cors_probed_with_origin = is_cross_origin,
        };
    }

    fn showAudit(app: *App, from: model.SiteBundle) !void {
        app.report.len = 0;
        try app.report.set(try site_actions.auditJson(app.temp(), from));
        app.manifest.set(from.manifest_json) catch {};
        try app.updateSitePeerMap(from);
        const ci_url = if (std.mem.eql(u8, from.site_url, app.here)) "" else from.site_url;
        app.audited_url.set(ci_url);
        app.back_code.set("");
        try app.showHeaderLinks(ci_url, "Copy", false);
        try app.showProverContext();
        try app.renderPeerMap();
        app.scratch.reset();
        const here = if (app.here.len > 0) app.here else "This site";
        try app.region("awb-audit", try app.draw(try app.fmt("{{\"view\":\"audit\",\"here\":\"{s}\",\"report\":{s}}}", .{ here, app.report.get() })));
    }

    fn showTabs(app: *App, active: ui.Tab) !void {
        var out: Writer.Allocating = .init(app.temp());
        ui.tabs(&out.writer, active) catch return error.OutOfMemory;
        try app.region("awb-tabs", out.written());
    }

    fn showHeaderLinks(app: *App, site_url: []const u8, copy_label: []const u8, open: bool) !void {
        var out: Writer.Allocating = .init(app.temp());
        ui.headerLinks(&out.writer, site_url, copy_label, open) catch return error.OutOfMemory;
        try app.region("awb-header-links", out.written());
    }

    fn copyCi(app: *App) !void {
        var out: Writer.Allocating = .init(app.temp());
        ui.ciYamlRaw(&out.writer, app.audited_url.trimmed()) catch return error.OutOfMemory;
        try app.request(.copy_ci, .{ .op = .clipboard_write, .body = out.written() });
    }

    fn targetContext(_: *const App) prover.TargetContext {
        return fictional_sim_ctx;
    }

    fn showProverContext(app: *App) !void {
        var out: Writer.Allocating = .init(app.temp());
        const site = if (app.audited_url.len > 0) app.audited_url.trimmed() else app.target_site_origin.trimmed();
        ui.proverContext(&out.writer, site, app.target_front_agent.trimmed(), app.target_partner_origin.trimmed(), app.back_code.trimmed()) catch return error.OutOfMemory;
        try app.region("awb-prover-context", out.written());
    }

    fn extractTargetContext(app: *App, from: model.SiteBundle) void {
        app.target_site_origin.set(if (vault_mod.extractOrigin(from.site_url)) |o| o else "");
        app.target_partner_origin.set("");
        app.target_router_origin.set("");
        app.target_front_agent.set("");
        app.target_specialist_agent.set("");

        const manifest: Value = std.json.parseFromSliceLeaky(Value, app.temp(), from.manifest_json, .{}) catch .null;
        if (manifest == .object) {
            const router_url = str(get(manifest, "llm_router"), "base_url");
            if (vault_mod.extractOrigin(router_url)) |o| app.target_router_origin.set(o);
            for (items(get(manifest, "allowed_peers"))) |peer| {
                if (peer == .string and !std.mem.eql(u8, peer.string, "*")) {
                    if (vault_mod.extractOrigin(peer.string)) |o| {
                        app.target_partner_origin.set(o);
                        break;
                    }
                }
            }
            const nets = items(get(manifest, "networks"));
            if (nets.len > 0) app.target_front_agent.set(str(nets[0], "front_man"));
        }

        const network: Value = std.json.parseFromSliceLeaky(Value, app.temp(), from.network_json, .{}) catch .null;
        if (network == .object) {
            const front = str(network, "front_agent");
            if (front.len > 0) app.target_front_agent.set(front);
            for (items(get(network, "tools"))) |tool| {
                const tname = str(tool, "name");
                if (tname.len > 0 and !std.mem.eql(u8, tname, app.target_front_agent.trimmed())) {
                    app.target_specialist_agent.set(tname);
                    break;
                }
            }
        }
    }

    fn updateSitePeerMap(app: *App, from: model.SiteBundle) !void {
        app.site_svg.len = 0;
        const crawled = [_]topology.CrawledSite{.{
            .site_url = if (from.site_url.len > 0) from.site_url else "https://site.example/",
            .manifest_json = from.manifest_json,
            .links_json = from.links_json,
            .network_json = from.network_json,
        }};
        const report = topology.analyzeTopology(app.temp(), &crawled) catch {
            app.site_summary.set("Could not build peer map for this site.");
            return;
        };
        if (report.edges.len == 0) {
            if (report.sites.len > 0 and report.sites[0].open_peer_policy) {
                app.site_summary.set("Open peer policy (*): this site accepts calls from any origin.");
            } else {
                app.site_summary.set("No peers declared — this site is isolated (0 outbound links, 0 allowed peers).");
            }
            return;
        }
        const svg = try topology.renderTopologySvg(app.temp(), &report);
        app.site_svg.set(svg) catch {};
        app.site_summary.set(try app.fmt("{d} site{s} and {d} declared peer edge{s} for {s}.", .{
            report.sites.len,
            if (report.sites.len == 1) "" else "s",
            report.edges.len,
            if (report.edges.len == 1) "" else "s",
            if (from.site_url.len > 0) from.site_url else "this site",
        }));
    }

    fn renderPeerMap(app: *App) !void {
        const svg = if (app.map_scope == .site) app.site_svg.get() else app.dir_svg.get();
        const summary = if (app.map_scope == .site) app.site_summary.trimmed() else app.dir_summary.trimmed();
        var out: Writer.Allocating = .init(app.temp());
        ui.peerMapPanel(&out.writer, app.map_scope, svg, summary) catch return error.OutOfMemory;
        try app.peer_map.set(out.written());
        try app.region("awb-peer-map", app.peer_map.get());
    }

    // ---- boot ----

    fn finishBoot(app: *App) !void {
        const own = app.bundle(app.here, false);
        try app.showAudit(own);
        app.scratch.reset();
        app.manifest.set(own.manifest_json) catch {}; // Only the patch preview reads it.
        // An unknown address cannot be judged, so the https rule waits until the address is known.
        const policy = if (own.address_known) https_rule ++ page_policy else page_policy;
        try app.policy.set(site_actions.policyJson(app.temp(), own, policy, .stage2Hardened()) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
        });
        app.scratch.reset();
        const Network = struct { tools: []const struct { instructions: []const u8 = "" } = &.{} };
        if (std.json.parseFromSliceLeaky(Network, app.temp(), own.network_json, .{ .ignore_unknown_fields = true })) |network| {
            if (network.tools.len > 0) try app.instructions.set(network.tools[0].instructions);
        } else |_| {}
        app.files.reset();
        app.audit = .{};

        try app.setDisabled("guard-button", true);
        try app.request(.snapshot, .{ .op = .http_fetch, .flags = web.effect_no_referrer, .value = max_file_bytes, .target = "./directory-snapshot.json" });
    }

    fn showDirectory(app: *App, snapshot_json: []const u8) !void {
        const Site = struct { name: []const u8 = "", url: []const u8 = "", status: u16 = 0, pass_count: u32 = 0, fail_count: u32 = 0 };
        const Snapshot = struct {
            generated_at: []const u8 = "",
            total_listed: u32 = 0,
            reachable: u32 = 0,
            stage1_pass: u32 = 0,
            open_peer_policy: u32 = 0,
            sites: []const Site = &.{},
            topology_input: []const topology.CrawledSite = &.{},
        };
        const found: ?Snapshot = std.json.parseFromSliceLeaky(Snapshot, app.temp(), snapshot_json, .{ .ignore_unknown_fields = true }) catch null;
        if (found) |s| {
            const shown = .{
                .generated_at = s.generated_at,
                .total_listed = s.total_listed,
                .reachable = s.reachable,
                .stage1_pass = s.stage1_pass,
                .open_peer_policy = s.open_peer_policy,
                .sites = s.sites,
            };
            try app.region("awb-presets", try app.draw(try app.json(.{ .view = "directory", .snapshot = shown })));
            if (s.topology_input.len > 0) {
                const report = try topology.analyzeTopology(app.temp(), s.topology_input[0..@min(12, s.topology_input.len)]);
                app.dir_svg.set(try topology.renderTopologySvg(app.temp(), &report)) catch {};
            }
            app.dir_summary.set(try app.fmt("Directory snapshot ({s}): {d} listed, {d} reachable, {d} Stage 1 pass, {d} open peer policy. Graph shows a 12-site sample.", .{
                if (s.generated_at.len >= 10) s.generated_at[0..10] else "recent",
                s.total_listed,
                s.reachable,
                s.stage1_pass,
                s.open_peer_policy,
            }));
        } else {
            try app.region("awb-presets", "");
            app.dir_summary.set("Directory snapshot unavailable.");
        }
        try app.renderPeerMap();
    }

    // ---- audit of a site ----

    fn auditSite(app: *App) !void {
        // The button is disabled while an audit runs, but Enter in the field can still arrive.
        if (app.audit.is_running or app.own_files_left > 0) return;
        const typed = if (app.site_url.too_long) "" else app.site_url.trimmed();
        const problem: ?[]const u8 = if (app.site_url.too_long) "The address is too long." else if (typed.len == 0) "Enter a site URL." else null;
        if (problem) |text| return app.refuseUrl(text);

        app.files.reset();
        const a = app.files.allocator();
        const url = parseSiteUrl(a, typed) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.HasUserInfo => app.refuseUrl("Remove the user name and password from the address."),
            error.NotHttps => app.refuseUrl("Only https:// sites can be audited."),
            error.InvalidUrl => app.refuseUrl("Enter a full https:// address."),
        };
        const last = lastSegment(url);
        app.audit = .{
            .is_running = true,
            .site_url = url,
            .base = if (last.len == 0) url else if (std.mem.findScalar(u8, last, '.') != null)
                url[0 .. url.len - last.len]
            else
                try app.keep("{s}/", .{url}),
        };
        try app.setDisabled("audit-button", true);
        try app.urlStatus("Audit in progress", false);
        // Reads this site, or is rejected unsent because the URL belongs to another one.
        try app.getSiteFile(.manifest, false);
    }

    fn refuseUrl(app: *App, message: []const u8) !void {
        try app.urlStatus(message, true);
        try app.focus("site-url");
    }

    fn siteFileUrl(app: *App, name: FileName) ![]const u8 {
        return switch (name) {
            .manifest => app.fmt("{s}agent-manifest.json", .{app.audit.base}),
            .links => app.fmt("{s}links.json", .{app.audit.base}),
            .network => app.audit.files.get(.network).url,
        };
    }

    fn getSiteFile(app: *App, name: FileName, is_cross_origin: bool) !void {
        try app.getFile(.{ .site_file = name }, try app.siteFileUrl(name), is_cross_origin);
    }

    fn siteFile(app: *App, name: FileName, outcome: web.EffectOutcome, value: u32, bytes: []const u8) !void {
        const audit = &app.audit;
        const is_cross_origin = if (name == .network) audit.is_network_cross_origin else audit.is_cross_origin;
        // Nothing was sent. The URL is on another site, which needs approval.
        if (outcome == .rejected and !is_cross_origin and name != .links) {
            const url = try app.siteFileUrl(name);
            if (!std.mem.startsWith(u8, url, "https://")) {
                if (name == .manifest) return app.stopAudit("Only https:// sites can be audited.", true);
                audit.note = try app.keep("Not requested, because it is not on https://: {s}", .{url});
                return app.finishAudit();
            }
            return app.ask(.{ .contact = if (name == .network) .network else .site });
        }

        const got = try app.readFile(try app.siteFileUrl(name), is_cross_origin, outcome, value, bytes);
        audit.files.set(name, got.file);
        switch (name) {
            .manifest => {
                const last = lastSegment(audit.site_url);
                // The last segment can name a network of the site above it.
                if (got.file.status == 404 and !audit.has_tried_parent and last.len > 0 and std.mem.findScalar(u8, last, '.') == null) {
                    audit.has_tried_parent = true;
                    audit.base = audit.site_url[0 .. audit.site_url.len - last.len];
                    audit.wanted = std.Uri.percentDecodeInPlace(try app.keep("{s}", .{last}));
                    return app.getSiteFile(.manifest, is_cross_origin);
                }
                audit.note = got.problem;
                if (got.problem.len > 0) return app.finishAudit();
                try app.getSiteFile(.links, is_cross_origin);
            },
            .links => try app.findNetwork(),
            .network => {
                audit.note = got.problem;
                try app.finishAudit();
            },
        }
    }

    /// Read the manifest's network list and request the network file.
    fn findNetwork(app: *App) !void {
        const audit = &app.audit;
        const manifest: Value = std.json.parseFromSliceLeaky(Value, app.temp(), audit.files.get(.manifest).text, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => .null,
        };
        if (manifest != .object) return app.finishAudit();
        var usable: usize = 0;
        const hocon = for (items(get(manifest, "networks"))) |entry| {
            const address = str(entry, "hocon");
            if (std.mem.trim(u8, address, " ").len == 0) continue;
            usable += 1;
            if (usable > max_networks) break "";
            if (audit.wanted.len == 0 or std.mem.eql(u8, str(entry, "name"), audit.wanted)) break address;
        } else "";
        if (hocon.len == 0) {
            audit.note = if (audit.wanted.len > 0)
                try app.keep("No network is named exactly \"{s}\".", .{clip(audit.wanted, 80)})
            else
                "The manifest lists no network.";
            return app.finishAudit();
        }
        const url = try resolve(app.files.allocator(), audit.base, hocon) orelse {
            audit.note = "The manifest's hocon value is not a usable address.";
            return app.finishAudit();
        };
        audit.files.set(.network, .{ .url = url });
        // An approval covers the origin it named. Any other origin starts again as "is it ours?".
        const same = std.mem.eql(u8, try app.originOf(url), try app.originOf(audit.base));
        audit.is_network_cross_origin = same and audit.is_cross_origin;
        try app.getSiteFile(.network, audit.is_network_cross_origin);
    }

    fn originOf(app: *App, url: []const u8) ![]const u8 {
        return try vault_mod.canonicalOrigin(app.temp(), url) orelse "";
    }

    fn finishAudit(app: *App) !void {
        app.scratch.reset();
        try app.showAudit(app.bundle(app.audit.site_url, app.audit.is_cross_origin));
        try app.stopAudit(app.audit.note, app.audit.note.len > 0);
    }

    fn stopAudit(app: *App, message: []const u8, is_error: bool) !void {
        try app.setDisabled("audit-button", false);
        try app.urlStatus(message, is_error);
        app.audit = .{};
        app.files.reset();
    }

    // ---- consent ----

    fn ask(app: *App, what: Ask) !void {
        if (app.ask_count == app.asks.len) return app.refuseAsk(what, "Too many approvals are waiting");
        app.asks[app.ask_count] = what;
        app.ask_count += 1;
        try app.nextAsk();
    }

    /// Open the next dialog once the one before it is answered.
    fn nextAsk(app: *App) !void {
        while (app.pending == null and app.ask_count > 0) {
            const what = app.asks[0];
            app.ask_count -= 1;
            std.mem.copyForwards(Ask, app.asks[0..app.ask_count], app.asks[1 .. app.ask_count + 1]);
            const decision = app.vault.evaluateAction(app.temp(), try app.describe(what)) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.TooManyApprovals => {
                    try app.refuseAsk(what, "Too many approvals are waiting");
                    continue;
                },
            };
            const card = switch (decision) {
                .require_consent => |card| card,
                // An approval is used as soon as it is given, so none can be left over.
                .allow => unreachable,
                .deny_budget => {
                    const contacts = (model.OriginBudget{ .origin = "" }).requests_cap;
                    try app.refuseAsk(what, try app.fmt("{s} reached its limit of {d} contacts for this visit", .{ try app.originOf(app.contactUrl(what)), contacts }));
                    continue;
                },
                .deny_origin, .deny_secret_leak => |reason| {
                    try app.refuseAsk(what, reason);
                    continue;
                },
            };
            try app.openDialog(what, card);
        }
    }

    fn openDialog(app: *App, what: Ask, card: model.ConsentRequest) !void {
        const dialog_id = app.next_request_id;
        const html = try app.draw(try app.json(.{ .view = "consent", .request = .{
            .request_id = dialog_id,
            .action_name = card.action_name,
            .destination_origin = card.destination_origin,
            .purpose = card.purpose,
            .sanitized_args_json = card.sanitized_args_json,
            .origin_requests_used = card.origin_requests_used,
            .origin_requests_cap = card.origin_requests_cap,
        } }));
        try app.request(.dialog, .{ .op = .open_dialog, .target = ui.consent_dialog, .body = try toUtf8(app.temp(), html) });
        std.debug.assert(app.next_request_id == dialog_id +% 1);
        app.pending = .{ .what = what, .dialog_id = dialog_id, .consent_id = card.id };
        // The browser would focus the first control, which is not an answer.
        try app.focus("awb-consent-deny");
    }

    /// The action behind `what`, exactly as the visitor is asked to approve it.
    fn describe(app: *App, what: Ask) !vault_mod.ActionRequest {
        switch (what) {
            .contact => |which| {
                const url = app.contactUrl(what);
                return .{
                    .kind = .peer_contact,
                    .target_url = url,
                    .action_name = "audit_site_manifest",
                    .purpose = "Read the site's public agent files. Nothing about you is sent.",
                    .args_json = switch (which) {
                        .site => try app.pretty(.{ .site_url = url }),
                        .network => try app.pretty(.{ .network_url = url }),
                    },
                };
            },
            .save => |format| {
                const Report = struct { site_url: []const u8 = "" };
                const report = std.json.parseFromSliceLeaky(Report, app.temp(), app.report.get(), .{ .ignore_unknown_fields = true }) catch return error.OutOfMemory;
                var digest: [32]u8 = undefined;
                std.crypto.hash.sha2.Sha256.hash(app.report.get(), &digest, .{});
                return .{
                    .kind = .local_write,
                    .action_name = "save_audit_report",
                    .purpose = "Write the audit report to a file. Nothing is uploaded.",
                    .args_json = try app.pretty(.{
                        .format = format,
                        .file = format.fileName(),
                        .site = if (report.site_url.len > 0) report.site_url else "This site",
                        // A report that changes while the dialog is open needs a new approval.
                        .report_sha256 = &std.fmt.bytesToHex(digest, .lower),
                    }),
                };
            },
        }
    }

    fn contactUrl(app: *const App, what: Ask) []const u8 {
        return switch (what) {
            .contact => |which| switch (which) {
                .site => app.audit.site_url,
                .network => app.audit.files.get(.network).url,
            },
            .save => "",
        };
    }

    fn pretty(app: *App, value: anytype) ![]u8 {
        return std.json.Stringify.valueAlloc(app.temp(), value, .{ .whitespace = .indent_2 });
    }

    /// A click in the dialog. It counts only for the opening it was drawn for, and only once.
    fn answerDialog(app: *App, id_text: []const u8, answer: @FieldType(Pending, "answer")) !void {
        const pending = if (app.pending) |*p| p else return;
        const id = std.fmt.parseInt(u32, id_text, 10) catch return;
        if (id != pending.dialog_id or pending.answer != .none) return;
        pending.answer = answer;
        _ = try app.queueEffect(.{ .op = .close_dialog, .target = ui.consent_dialog, .value = id });
    }

    /// The dialog has closed. Only now, with a trusted approval, does the action run.
    fn settleDialog(app: *App, outcome: web.EffectOutcome) !void {
        const pending = app.pending orelse return;
        app.pending = null;
        defer _ = app.vault.denyConsent(pending.consent_id); // No effect once the approval is used.
        if (outcome == .ok and pending.answer == .approved) {
            const action = try app.describe(pending.what);
            const is_allowed = app.vault.approveConsent(pending.consent_id) and
                (try app.vault.evaluateAction(app.temp(), action)) == .allow;
            if (is_allowed) try app.perform(pending.what) else try app.refuseAsk(pending.what, "The request changed after you were asked");
        } else try app.refuseAsk(pending.what, switch (outcome) {
            .ok, .cancelled => if (pending.answer == .untrusted) "The browser did not confirm that a person clicked Approve" else "The visitor declined",
            else => "The approval dialog could not open",
        });
        try app.nextAsk();
    }

    fn perform(app: *App, what: Ask) !void {
        switch (what) {
            .contact => |which| {
                app.vault.recordOriginUsage(app.contactUrl(what), 0) catch unreachable; // `evaluateAction` made the entry.
                switch (which) {
                    .site => app.audit.is_cross_origin = true,
                    .network => app.audit.is_network_cross_origin = true,
                }
                try app.getSiteFile(if (which == .site) .manifest else .network, true);
            },
            .save => |format| {
                const report = app.report.get();
                const body = switch (format) {
                    .markdown => site_actions.reportMarkdown(app.temp(), report) catch return error.OutOfMemory,
                    .json => try app.pretty(std.json.parseFromSliceLeaky(Value, app.temp(), report, .{}) catch return error.OutOfMemory),
                };
                try app.request(.{ .download = format }, .{
                    .op = .file_download,
                    .target = format.fileName(),
                    .meta = if (format == .json) "application/json" else "text/markdown",
                    .body = body,
                });
            },
        }
    }

    fn refuseAsk(app: *App, what: Ask, reason: []const u8) !void {
        switch (what) {
            .save => try app.chat("AWB", try app.fmt("{s}. Nothing was saved.", .{reason})),
            .contact => |which| switch (which) {
                .site => try app.stopAudit(try app.fmt("{s}. Nothing was sent.", .{reason}), false),
                .network => {
                    app.audit.note = try app.keep("{s}, so the network file was not read: {s}", .{ reason, app.contactUrl(what) });
                    try app.finishAudit();
                },
            },
        }
    }

    // ---- prover ----

    fn seedValue(app: *const App) u64 {
        const seed = std.fmt.parseInt(u32, app.seed.trimmed(), 10) catch return 1;
        return if (seed == 0) 1 else seed;
    }

    fn runFault(app: *App, fault: model.FaultKind, seed: u64, guarded: bool) !void {
        app.fuzz.len = 0;
        app.diff.len = 0;
        const ctx = app.targetContext();
        const result = try site_actions.fuzzJsonWithContext(app.temp(), fault, seed, .{}, ctx);
        const witness = get(std.json.parseFromSliceLeaky(Value, app.temp(), result, .{}) catch return error.OutOfMemory, "witness");
        const witness_seed = std.fmt.parseInt(u64, str(witness, "seed"), 10) catch null;
        try app.fuzz.set(result);
        try app.diff.set(if (witness_seed) |s| try site_actions.diffJsonWithContext(app.temp(), fault, s, .stage2Hardened(), ctx) else "null");
        app.is_guarded = guarded;
        try app.showFuzz();
    }

    fn showFuzz(app: *App) !void {
        const views = [_]struct { region: []const u8, view: ui.View }{
            .{ .region = "awb-prover", .view = .prover_summary },
            .{ .region = "awb-guard-action", .view = .guard_button },
            .{ .region = "awb-guard-status", .view = .guard_status },
            .{ .region = "awb-trace", .view = .trace },
        };
        for (views) |v| {
            const input = try app.fmt("{{\"view\":\"{t}\",\"guarded\":{},\"result\":{s},\"diff\":{s}}}", .{ v.view, app.is_guarded, app.fuzz.get(), app.diff.get() });
            try app.region(v.region, try app.draw(input));
        }
    }

    fn toggleGuards(app: *App) !void {
        if (app.fuzz.len == 0) return;
        app.is_guarded = !app.is_guarded;
        try app.showFuzz();
        // The button was drawn again, which drops its focus.
        try app.focus("guard-button");
    }

    fn runExample(app: *App, example: []const u8) !void {
        const colon = std.mem.findScalar(u8, example, ':') orelse return;
        const fault = site_actions.faultNamed(example[0..colon]) orelse return;
        app.fault = fault;
        app.seed.set(example[colon + 1 ..]);
        app.back_code.set("");
        app.active_tab = .prover;
        try app.showTabs(.prover);
        try app.setValue("fault", fault.label());
        try app.setValue("seed", example[colon + 1 ..]);
        try app.showProverContext();
        try app.runFault(fault, app.seedValue(), false);
        try app.focus("guard-button");
    }

    fn copyWitness(app: *App) !void {
        const result = std.json.parseFromSliceLeaky(Value, app.temp(), app.fuzz.get(), .{}) catch return;
        const repro = str(get(result, "witness"), "repro_json");
        if (repro.len > 0) try app.request(.copy, .{ .op = .clipboard_write, .body = repro });
    }

    // ---- router, key and chat ----

    fn routerOrigin(router: usize) []const u8 {
        return vault_mod.extractOrigin(providers[router].base_url).?;
    }

    fn routerHost(router: usize) []const u8 {
        return routerOrigin(router)["https://".len..];
    }

    fn showModels(app: *App, list: []const []const u8) !void {
        var out: Writer.Allocating = .init(app.temp());
        ui.modelList(&out.writer, list) catch return error.OutOfMemory;
        try app.region("awb-model-list", out.written());
    }

    fn loadModels(app: *App) !void {
        if (app.models_in_flight) return;
        const router = app.router;
        const endpoint = try app.fmt("{s}/models", .{providers[router].base_url});
        const key = app.vault.keyForAttachment(endpoint);
        app.models_in_flight = true;
        try app.setDisabled("load-models", true);
        try app.keyStatus(try app.fmt("Loading models from {s}...", .{routerHost(router)}));
        try app.request(.{ .models = router }, .{
            .op = .http_fetch,
            .method = .get,
            .flags = if (key != null) chat_flags else models_flags,
            .value = max_reply_bytes,
            .target = endpoint,
            .meta = if (key) |k| try app.fmt("Authorization: Bearer {s}", .{k}) else "",
        });
    }

    fn modelIdLessThan(_: void, a: []const u8, b: []const u8) bool {
        return std.mem.order(u8, a, b) == .lt;
    }

    fn modelsReply(app: *App, router: usize, outcome: web.EffectOutcome, status: u32, bytes: []const u8) !void {
        if (router != app.router) return;
        app.models_in_flight = false;
        try app.setDisabled("load-models", false);
        const host = routerHost(router);
        if (outcome == .too_large) return app.keyStatus(try app.fmt("Model list from {s} was over 1 MB. Enter a model ID directly.", .{host}));
        if (outcome != .ok) return app.keyStatus(try app.fmt("Could not reach {s} to list models. Enter a model ID directly.", .{host}));
        if (status == web.http_status_redirect_blocked) return app.keyStatus(try app.fmt("{s} redirected the model list request, so it was stopped.", .{host}));
        if (status == 401 or status == 403) return app.keyStatus(try app.fmt("{s} requires an API key to list models (HTTP {d}). Paste a key and select Use key, or enter a model ID directly.", .{ host, status }));
        if (status < 200 or status > 299) return app.keyStatus(try app.fmt("{s} answered HTTP {d} for /models. Enter a model ID directly.", .{ host, status }));

        const parsed: Value = std.json.parseFromSliceLeaky(Value, app.temp(), bytes, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => .null,
        };
        const raw_items = blk: {
            const data = items(get(parsed, "data"));
            if (data.len > 0) break :blk data;
            break :blk items(get(parsed, "models"));
        };
        var ids: std.ArrayList([]const u8) = .empty;
        for (raw_items) |entry| {
            const id = str(entry, "id");
            const chosen = if (id.len > 0) id else str(entry, "name");
            if (chosen.len == 0 or chosen.len > 200) continue;
            try ids.append(app.temp(), try toUtf8(app.temp(), chosen));
        }
        if (ids.items.len == 0) return app.keyStatus(try app.fmt("No models listed by {s}. Enter a model ID directly.", .{host}));
        std.mem.sort([]const u8, ids.items, {}, modelIdLessThan);
        var unique: std.ArrayList([]const u8) = .empty;
        for (ids.items) |id| {
            if (unique.items.len > 0 and std.mem.eql(u8, unique.items[unique.items.len - 1], id)) continue;
            try unique.append(app.temp(), id);
            if (unique.items.len == 500) break;
        }
        try app.showModels(unique.items);
        try app.keyStatus(try app.fmt("Loaded {d} models from {s}. Type in Model to search.", .{ unique.items.len, host }));
    }

    fn changeRouter(app: *App, id: []const u8) !void {
        const router = for (providers, 0..) |p, i| {
            if (std.mem.eql(u8, p.id, id)) break i;
        } else return;
        if (router == app.router) return; // `input` and `change` both report one choice.
        app.router = router;
        app.chat_gen +%= 1;
        app.models_in_flight = false;
        try app.setDisabled("load-models", false);
        app.model_name.set(providers[router].model);
        try app.setValue("model", providers[router].model);
        try app.showModels(&.{});
        // A key belongs to the router it was entered for.
        const had_key = app.vault.slot.key_len > 0;
        app.vault.clearKey();
        app.api_key.set("");
        try app.setValue("api-key", "");
        if (had_key) try app.keyStatus(try app.fmt("Router changed, so the key was cleared. Enter a key for {s}.", .{routerHost(router)}));
    }

    fn useKey(app: *App) !void {
        app.vault.clearKey();
        const key = app.api_key.trimmed();
        if (key.len == 0 and !app.api_key.too_long) return app.keyStatus("No key set.");
        app.vault.setKey(key, providers[app.router].base_url) catch
            return app.keyStatus("This does not look like an API key, so none is set. Paste the whole key without spaces.");
        try app.keyStatus(try app.fmt("Key set. It stays in memory and goes only to {s}.", .{routerHost(app.router)}));
    }

    /// Add one message. It brings an empty region for the next, so earlier messages stay as they
    /// are and a screen reader announces only the new one.
    fn chat(app: *App, who: []const u8, message: []const u8) !void {
        const shown = try app.vault.scrubSecrets(app.temp(), message);
        const drawn = try app.draw(try app.json(.{ .view = "chat", .who = who, .text = try toUtf8(app.temp(), shown) }));
        const next = try app.fmt("<section data-burin-region id=\"awb-chat-{d}\"></section>", .{app.chat_count + 1});
        if (app.chat_count == 0) {
            try app.region("awb-chat-log", try app.fmt("<div class=\"awb-log\">{s}{s}</div>", .{ drawn, next }));
        } else {
            try app.region(try app.fmt("awb-chat-{d}", .{app.chat_count}), try app.fmt("{s}{s}", .{ drawn, next }));
        }
        app.chat_count += 1;
    }

    fn sendChat(app: *App) !void {
        if (app.message.too_long) return app.chat("AWB", "The message is over 32 KB, so it was not sent.");
        const text = try app.temp().dupe(u8, app.message.trimmed());
        app.message.set("");
        try app.setValue("message", "");
        if (text.len == 0) return;
        try app.chat("You", text);

        const instructions = app.instructions.get();
        const sidebar_note = " In this sidebar, call website_run_deterministic_fuzz, website_shrink_counterexample, website_apply_policy_patch_diff, website_preflight_check, website_inspect_peer_map, website_audit_site_manifest, and website_save_audit_report directly.";
        const sys_prompt = if (instructions.len > 0)
            try app.fmt("{s}{s}", .{ instructions, sidebar_note })
        else
            "You are Agentic Web Bench's front auditor." ++ sidebar_note;
        const Message = struct { role: []const u8, content: []const u8 };
        const initial: []const Message = &.{
            .{ .role = "system", .content = sys_prompt },
            .{ .role = "user", .content = text },
        };
        app.chat_gen +%= 1;
        app.tool_round = 0;
        const msgs_json = try std.json.Stringify.valueAlloc(app.temp(), initial, .{});
        app.chat_messages.set(msgs_json) catch return app.chat("AWB", "The conversation exceeded the chat buffer.");
        try app.postChat();
    }

    fn postChat(app: *App) !void {
        const provider = providers[app.router];
        const endpoint = try app.fmt("{s}/chat/completions", .{provider.base_url});
        const key = app.vault.keyForAttachment(endpoint) orelse
            return app.chat("AWB", "No API key set. Paste a key in the API key field and select Use key.");
        const chosen = app.model_name.trimmed();
        try app.request(.{ .chat = .{ .router = app.router, .gen = app.chat_gen } }, .{
            .op = .http_fetch,
            .method = .post,
            .flags = chat_flags,
            .value = max_reply_bytes,
            .target = endpoint,
            .meta = try app.fmt("Content-Type: application/json\nAuthorization: Bearer {s}", .{key}),
            .body = try app.fmt("{{\"model\":{f},\"messages\":{s},\"tools\":[{s}]}}", .{
                std.json.fmt(if (chosen.len > 0) chosen else provider.model, .{}), app.chat_messages.get(), chat_tools,
            }),
        });
    }

    fn chatReply(app: *App, router: usize, gen: u32, outcome: web.EffectOutcome, status: u32, bytes: []const u8) !void {
        if (gen != app.chat_gen or router != app.router) return;
        const origin = routerOrigin(router);
        if (outcome == .too_large) return app.chat("AWB", try app.fmt("The answer from {s} was over 1 MB, so it was dropped.", .{origin}));
        if (outcome != .ok) return app.chat("AWB", try app.fmt("Could not reach {s}. Nothing was answered.", .{origin}));
        if (status == web.http_status_redirect_blocked) return app.chat("AWB", try app.fmt("{s} tried to redirect the request, so it was stopped.", .{origin}));
        if (status < 200 or status > 299) return app.chat("AWB", try app.fmt("Router {s} answered HTTP {d}.", .{ origin, status }));

        const reply: Value = std.json.parseFromSliceLeaky(Value, app.temp(), bytes, .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => .null,
        };
        const choices = items(get(reply, "choices"));
        const message = if (choices.len > 0) get(choices[0], "message") else .null;
        const calls = items(get(message, "tool_calls"));
        const content = str(message, "content");
        if (calls.len == 0) return app.chat("front_auditor", if (content.len > 0) content else "(empty response)");
        if (app.tool_round >= max_tool_rounds) {
            return app.chat("AWB", "Reached the maximum number of tool rounds for this message.");
        }

        var tool_replies: std.ArrayList(u8) = .empty;
        var need_followup = false;
        const batch = calls[0..@min(calls.len, 4)];
        for (batch) |call| {
            const call_id = str(call, "id");
            const out_json = try app.callTool(get(call, "function"));
            if (out_json) |res| {
                const scrubbed = try app.vault.scrubSecrets(app.temp(), res);
                const sep = if (tool_replies.items.len > 0) "," else "";
                const entry = try app.fmt("{s}{{\"role\":\"tool\",\"tool_call_id\":{f},\"content\":{f}}}", .{
                    sep,
                    std.json.fmt(if (call_id.len > 0) call_id else "call_0", .{}),
                    std.json.fmt(scrubbed, .{}),
                });
                try tool_replies.appendSlice(app.temp(), entry);
                need_followup = true;
            }
        }
        if (!need_followup) return;
        app.tool_round += 1;
        const prev = app.chat_messages.get();
        if (prev.len < 2 or prev[prev.len - 1] != ']') return;
        const assistant_json = try std.json.Stringify.valueAlloc(app.temp(), message, .{});
        const next_msgs = try app.fmt("{s},{s},{s}]", .{ prev[0 .. prev.len - 1], assistant_json, tool_replies.items });
        app.chat_messages.set(next_msgs) catch return app.chat("AWB", "Tool results exceeded the chat buffer.");
        try app.postChat();
    }

    /// Runs a model-requested tool. Returns JSON result to feed back to the model, or null when
    /// the tool paused for visitor approval / handled its own chat message.
    fn callTool(app: *App, function: Value) !?[]const u8 {
        const raw_name = str(function, "name");
        const bare_name = cut(raw_name, "website_") orelse raw_name;
        if (std.mem.eql(u8, bare_name, "inspect_peer_map")) {
            return try app.json(.{
                .scope = @tagName(app.map_scope),
                .summary = if (app.map_scope == .site) app.site_summary.trimmed() else app.dir_summary.trimmed(),
                .has_svg = (if (app.map_scope == .site) app.site_svg.len else app.dir_svg.len) > 0,
            });
        }
        const action = std.meta.stringToEnum(site_actions.Name, bare_name) orelse {
            try app.chat("AWB", try app.fmt("The model asked for \"{s}\", which this chat does not offer. Nothing was run.", .{clip(raw_name, 60)}));
            return null;
        };
        const args_str = str(function, "arguments");
        const args: Value = std.json.parseFromSliceLeaky(Value, app.temp(), if (args_str.len > 0) args_str else "{}", .{}) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => .null,
        };
        switch (action) {
            .save_audit_report => {
                const problem: ?[]const u8 = if (app.report.len == 0)
                    "No audit to save yet"
                else if (args != .object)
                    "Arguments must be an object"
                else if (args.object.get("format") == null)
                    "Missing argument: format"
                else if (args.object.count() > 1)
                    "Unknown argument"
                else
                    null;
                if (problem) |text| {
                    try app.chat("AWB", text);
                    return null;
                }
                const format = std.meta.stringToEnum(Format, str(args, "format")) orelse {
                    try app.chat("AWB", "format must be one of: json, markdown");
                    return null;
                };
                try app.ask(.{ .save = format });
                return null;
            },
            .audit_site_manifest => {
                const site_url = str(args, "site_url");
                if (site_url.len > 0) {
                    app.site_url.set(site_url);
                    try app.setValue("site-url", site_url);
                    app.active_tab = .audit;
                    try app.showTabs(.audit);
                    try app.auditSite();
                    try app.chat("AWB", try app.fmt("Checking {s} (approval required for external sites).", .{clip(site_url, 120)}));
                    return null;
                }
                const req = try app.fmt("{{\"name\":\"audit_site_manifest\",\"arguments\":{{}}}}", .{});
                return try site_actions.invoke(app.temp(), req, app.current());
            },
            .run_deterministic_fuzz, .shrink_counterexample, .apply_policy_patch_diff => {
                const fault = site_actions.faultNamed(str(args, "fault_kind")) orelse
                    return "{\"status\":\"error\",\"reason\":\"fault_kind must name one of the published faults\"}";
                const seed: u64 = switch (get(args, "seed")) {
                    .null => 1,
                    .integer => |n| if (n >= 0 and n <= std.math.maxInt(u32)) @intCast(n) else return "{\"status\":\"error\",\"reason\":\"seed is out of range\"}",
                    else => return "{\"status\":\"error\",\"reason\":\"seed must be an integer\"}",
                };
                app.fault = fault;
                app.seed.set(try app.fmt("{d}", .{seed}));
                try app.setValue("fault", fault.label());
                try app.setValue("seed", app.seed.trimmed());
                app.active_tab = .prover;
                try app.showTabs(.prover);
                try app.runFault(fault, seed, action == .apply_policy_patch_diff);
                return switch (action) {
                    .run_deterministic_fuzz => try app.fmt("{{\"status\":\"succeeded\",\"result\":{s}}}", .{app.fuzz.get()}),
                    .shrink_counterexample => blk: {
                        const fuzzed = std.json.parseFromSliceLeaky(Value, app.temp(), app.fuzz.get(), .{}) catch .null;
                        const w = get(fuzzed, "witness");
                        break :blk try app.fmt("{{\"status\":\"succeeded\",\"result\":{f}}}", .{std.json.fmt(w, .{})});
                    },
                    .apply_policy_patch_diff => try app.fmt("{{\"status\":\"succeeded\",\"result\":{s}}}", .{app.diff.get()}),
                    else => unreachable,
                };
            },
            .preflight_check => {
                const req = try app.fmt("{{\"name\":\"preflight_check\",\"arguments\":{s}}}", .{if (args_str.len > 0) args_str else "{}"});
                return try site_actions.invoke(app.temp(), req, app.current());
            },
        }
    }
};

// ---------------------------------------------------------------------------
// Values and text
// ---------------------------------------------------------------------------

fn ownPath(name: FileName) []const u8 {
    return switch (name) {
        .manifest => "./agent-manifest.json",
        .links => "./links.json",
        .network => "./awb.network.json",
    };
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

/// The rest of `s` after `prefix`.
fn cut(s: []const u8, prefix: []const u8) ?[]const u8 {
    return if (std.mem.startsWith(u8, s, prefix)) s[prefix.len..] else null;
}

fn clip(s: []const u8, max: usize) []const u8 {
    return s[0..@min(s.len, max)];
}

/// `bytes` itself when it is UTF-8, or a copy with U+FFFD for what is not. The host refuses text
/// that is not UTF-8, and a site under audit can serve any bytes.
fn toUtf8(a: Allocator, bytes: []const u8) ![]const u8 {
    if (std.unicode.utf8ValidateSlice(bytes)) return a.dupe(u8, bytes);
    return std.fmt.allocPrint(a, "{f}", .{std.unicode.fmtUtf8(bytes)});
}

// ---------------------------------------------------------------------------
// URLs
// ---------------------------------------------------------------------------

/// Normalizes a typed site address: no query or fragment, and only spellings that every browser
/// reads the same way. Plain http is accepted for this computer only.
fn parseSiteUrl(a: Allocator, typed: []const u8) error{ OutOfMemory, InvalidUrl, HasUserInfo, NotHttps }![]const u8 {
    const url = typed[0 .. std.mem.findAny(u8, typed, "?#") orelse typed.len];
    const origin = try vault_mod.canonicalOrigin(a, url) orelse {
        const at = std.mem.findScalar(u8, url, '@') orelse return error.InvalidUrl;
        const scheme_end = (std.mem.find(u8, url, "://") orelse return error.InvalidUrl) + 3;
        const path = std.mem.findScalarPos(u8, url, scheme_end, '/') orelse url.len;
        return if (at < path) error.HasUserInfo else error.InvalidUrl;
    };
    if (std.mem.startsWith(u8, origin, "http://") and !vault_mod.isLoopbackUrl(origin)) return error.NotHttps;
    const path = url[vault_mod.extractOrigin(url).?.len..];
    return try joinPath(a, origin, path, "") orelse error.InvalidUrl;
}

/// Resolves a manifest's address against the folder it came from. Null when it is not http(s).
fn resolve(a: Allocator, base: []const u8, raw: []const u8) Allocator.Error!?[]const u8 {
    const trimmed = std.mem.trim(u8, raw, " \t\r\n");
    const ref = trimmed[0 .. std.mem.findScalar(u8, trimmed, '#') orelse trimmed.len];
    const base_origin = vault_mod.extractOrigin(base).?;
    const query_at = std.mem.findScalar(u8, ref, '?') orelse ref.len;
    const path = ref[0..query_at];
    const query = ref[query_at..];
    const colon = std.mem.findScalar(u8, path, ':');
    const has_scheme = colon != null and colon.? < (std.mem.findScalar(u8, path, '/') orelse path.len);
    const is_scheme_relative = std.mem.startsWith(u8, path, "//");
    if (has_scheme or is_scheme_relative) {
        const absolute = if (has_scheme) path else try std.fmt.allocPrint(a, "{s}{s}", .{ base[0 .. std.mem.findScalar(u8, base, ':').? + 1], path });
        const origin = try vault_mod.canonicalOrigin(a, absolute) orelse return null;
        return joinPath(a, origin, absolute[vault_mod.extractOrigin(absolute).?.len..], query);
    }
    if (std.mem.startsWith(u8, path, "/")) return joinPath(a, base_origin, path, query);
    const folder = base[base_origin.len..];
    return joinPath(a, base_origin, try std.fmt.allocPrint(a, "{s}{s}", .{ folder[0 .. std.mem.findScalarLast(u8, folder, '/').? + 1], path }), query);
}

/// `origin`, `path` without dot segments, and `query`, with unsafe bytes escaped. Null when a
/// browser could read the result differently or it is too long.
fn joinPath(a: Allocator, origin: []const u8, path: []const u8, query: []const u8) Allocator.Error!?[]const u8 {
    if (std.mem.findScalar(u8, path, '\\') != null) return null;
    var segments: std.ArrayList([]const u8) = .empty;
    var parts = std.mem.splitScalar(u8, if (path.len > 0) path[1..] else "", '/');
    while (parts.next()) |part| {
        const is_last = parts.peek() == null;
        const dots = dotCount(part);
        if (dots == 2) _ = segments.pop();
        if (dots > 0) {
            if (is_last) try segments.append(a, "");
        } else try segments.append(a, part);
    }
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(a, origin);
    for (segments.items) |segment| {
        try out.append(a, '/');
        try escapeInto(a, &out, segment);
    }
    if (segments.items.len == 0) try out.append(a, '/');
    try escapeInto(a, &out, query);
    // Room for the file names that an audit adds.
    return if (out.items.len + 32 > web.max_url_len) null else out.items;
}

/// 1 for ".", 2 for "..", and 0 otherwise. Browsers also read `%2e` as a dot here.
fn dotCount(segment: []const u8) usize {
    var n: usize = 0;
    var i: usize = 0;
    while (i < segment.len) : (n += 1) {
        if (segment[i] == '.') {
            i += 1;
        } else if (std.ascii.startsWithIgnoreCase(segment[i..], "%2e")) {
            i += 3;
        } else return 0;
    }
    return if (n <= 2) n else 0;
}

fn escapeInto(a: Allocator, out: *std.ArrayList(u8), bytes: []const u8) Allocator.Error!void {
    for (bytes) |c| switch (c) {
        0...' ', '"', '\'', '<', '>', '`', '\\', 0x7f...0xff => try out.print(a, "%{X:0>2}", .{c}),
        else => try out.append(a, c),
    };
}

/// What follows the last "/" of a normalized URL's path.
fn lastSegment(url: []const u8) []const u8 {
    return url[std.mem.findScalarLast(u8, url, '/').? + 1 ..];
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

/// Plays the DOM host: collects effects, and answers the ones a test tells it to.
const Harness = struct {
    app: App,
    scratch: FixedBufferAllocator,
    buffers: *Buffers,
    scratch_memory: []u8,
    arena: std.heap.ArenaAllocator,
    log: std.ArrayList(Effect) = .empty,

    fn create() !*Harness {
        const h = try testing.allocator.create(Harness);
        const buffers = try testing.allocator.create(Buffers);
        const memory = try testing.allocator.alloc(u8, 6 * 1024 * 1024);
        h.* = .{ .app = undefined, .scratch = .init(memory), .buffers = buffers, .scratch_memory = memory, .arena = .init(testing.allocator) };
        h.app = .init(buffers, &h.scratch);
        return h;
    }

    fn destroy(h: *Harness) void {
        testing.allocator.destroy(h.buffers);
        testing.allocator.free(h.scratch_memory);
        h.arena.deinit();
        testing.allocator.destroy(h);
    }

    fn pump(h: *Harness) !void {
        const a = h.arena.allocator();
        while (h.app.effects().len > 0) {
            const queued = h.app.effects();
            for (queued) |e| {
                var copy = e;
                copy.target = try a.dupe(u8, e.target);
                copy.meta = try a.dupe(u8, e.meta);
                copy.body = try a.dupe(u8, e.body);
                try h.log.append(a, copy);
            }
            h.app.ackEffects(queued.len);
        }
    }

    fn click(h: *Harness, trusted: bool, comptime format: []const u8, args: anytype) !void {
        _ = h.app.domEvent(.click, trusted, try std.fmt.allocPrint(h.arena.allocator(), format, args), "");
        try h.pump();
    }

    fn edit(h: *Harness, id: []const u8, value: []const u8) !void {
        _ = h.app.domEvent(.input, false, id, value);
        try h.pump();
    }

    fn done(h: *Harness, id: u32, outcome: web.EffectOutcome, value: u32, bytes: []const u8) !void {
        h.app.effectDone(id, outcome, value, bytes);
        try h.pump();
    }

    fn last(h: *Harness, op: web.EffectOp) !Effect {
        var i = h.log.items.len;
        while (i > 0) {
            i -= 1;
            if (h.log.items[i].op == op) return h.log.items[i];
        }
        return error.NoSuchEffect;
    }

    fn lastPatch(h: *Harness, region: []const u8) ![]const u8 {
        var i = h.log.items.len;
        while (i > 0) {
            i -= 1;
            const e = h.log.items[i];
            if (e.op == .patch_region and std.mem.eql(u8, e.target, region)) return e.body;
        }
        return error.NoSuchEffect;
    }

    fn countOf(h: *const Harness, op: web.EffectOp) usize {
        var n: usize = 0;
        for (h.log.items) |e| n += @intFromBool(e.op == op);
        return n;
    }

    fn crossOriginCount(h: *const Harness) usize {
        var n: usize = 0;
        for (h.log.items) |e| n += @intFromBool(e.flags & web.effect_cross_origin != 0);
        return n;
    }

    /// Boot with this repository's own files.
    fn boot(h: *Harness) !void {
        try h.app.boot();
        try h.pump();
        try h.done((try h.last(.http_fetch)).request_id, .rejected, 0, "");
        const first = h.log.items.len - 3;
        for (h.log.items[first..][0..3], own_files) |e, text| {
            try testing.expectEqual(get_file_flags, e.flags);
            try h.done(e.request_id, .ok, 200, try std.fmt.allocPrint(h.arena.allocator(), "*\n{s}", .{text}));
        }
        const snapshot = try h.last(.http_fetch);
        try testing.expectEqualStrings("./directory-snapshot.json", snapshot.target);
        try h.done(snapshot.request_id, .ok, 200, test_snapshot);
    }

    /// Answer the open dialog, and complete it as the host does.
    fn answer(h: *Harness, trusted: bool, what: []const u8) !void {
        const dialog = try h.last(.open_dialog);
        try h.click(trusted, "consent-{s}:{d}", .{ what, dialog.request_id });
        const close = try h.last(.close_dialog);
        try testing.expectEqual(dialog.request_id, close.value);
        try h.done(dialog.request_id, .ok, 0, "");
    }

    const own_files = [_][]const u8{
        \\{"name":"T","networks":[{"name":"awb","front_man":"front","hocon":"./awb.network.json"}],"llm_router":{"base_url":"https://r.example/v1"},"allowed_peers":[]}
        ,
        "{\"networks\":{}}",
        \\{"front_agent":"front","tools":[{"name":"front","instructions":"Own instructions.","tools":[]}]}
        ,
    };
    const test_snapshot =
        \\{"generated_at":"2026-12-27T00:00:00Z","total_listed":1,"reachable":1,"stage1_pass":1,"open_peer_policy":0,"extra":1,
        \\"sites":[{"name":"A","url":"https://a.example/","status":200,"pass_count":3,"fail_count":0,"agents":2}],
        \\"topology_input":[{"site_url":"https://a.example/","manifest_json":"{}"}]}
    ;
};

fn expectHas(haystack: []const u8, needle: []const u8) !void {
    if (std.mem.find(u8, haystack, needle) == null) {
        std.debug.print("missing: {s}\nin: {s}\n", .{ needle, haystack });
        return error.MissingPart;
    }
}

test "boot audits this site and draws the directory without auto-running a fault simulation" {
    const h = try Harness.create();
    defer h.destroy();
    try h.boot();
    try expectHas(try h.lastPatch("awb-header-links"), "CI &amp; CLI");
    try expectHas(try h.lastPatch("awb-tabs"), "id=\"tab-audit\" data-burin-action=\"tab:audit\" aria-current=\"true\"");
    try testing.expectEqualStrings("<datalist id=\"awb-models\"></datalist>", try h.lastPatch("awb-model-list"));
    try expectHas(try h.lastPatch("awb-audit"), "This site. Reads published files only");
    try testing.expectEqual(0, h.app.fuzz.len);
    try expectHas(try h.lastPatch("awb-presets"), "<option value=\"https://a.example/\">A (3 pass, 0 fail)");
    try expectHas(try h.lastPatch("awb-peer-map"), "This site");
    try testing.expectEqualStrings("audit-button", (try h.last(.set_disabled)).target);
    try testing.expectEqual(0, (try h.last(.set_disabled)).value);
    try testing.expectEqual(0, h.crossOriginCount());
    try testing.expectEqual(0, h.app.request_count);
}

test "saving needs one trusted click on the dialog that is open" {
    const h = try Harness.create();
    defer h.destroy();
    try h.boot();

    try h.click(true, "save", .{});
    const dialog = try h.last(.open_dialog);
    try expectHas(dialog.body, "Save audit report?");
    // No click for another opening counts.
    try h.click(true, "consent-approve:{d}", .{dialog.request_id + 1});
    try testing.expectEqual(0, h.countOf(.close_dialog));
    // The click alone saves nothing. The dialog has to close first.
    try h.click(true, "consent-approve:{d}", .{dialog.request_id});
    try testing.expectEqual(0, h.countOf(.file_download));
    try h.done(dialog.request_id, .ok, 0, "");
    try testing.expectEqual(1, h.countOf(.file_download));
    try testing.expectEqualStrings("awb-audit.md", (try h.last(.file_download)).target);
    // The approval is gone.
    try h.click(true, "consent-approve:{d}", .{dialog.request_id});
    try h.done(dialog.request_id, .ok, 0, "");
    try testing.expectEqual(1, h.countOf(.file_download));

    try h.click(true, "save", .{});
    try h.answer(false, "approve");
    try testing.expectEqual(1, h.countOf(.file_download));
    try h.click(true, "save", .{});
    try h.answer(true, "deny");
    try testing.expectEqual(1, h.countOf(.file_download));
    // The visitor pressed Escape just after the click.
    try h.click(true, "save", .{});
    const dismissed = try h.last(.open_dialog);
    try h.click(true, "consent-approve:{d}", .{dismissed.request_id});
    try h.done(dismissed.request_id, .cancelled, 0, "");
    try testing.expectEqual(1, h.countOf(.file_download));
}

test "an approval does not cover a report that changed" {
    const h = try Harness.create();
    defer h.destroy();
    try h.boot();
    try h.click(true, "save", .{});
    try h.app.report.set("{\"site_url\":\"https://other.example/\",\"findings\":[]}");
    try h.answer(true, "approve");
    try testing.expectEqual(0, h.countOf(.file_download));
    try expectHas(h.log.items[h.log.items.len - 1].body, "changed after you were asked");
}

test "another site is contacted only after approval, and its network's site needs its own" {
    const h = try Harness.create();
    defer h.destroy();
    try h.boot();
    try h.edit("site-url", " https://A.example:443/shop/?q=1#x ");
    try h.click(true, "audit", .{});
    const probe = try h.last(.http_fetch);
    try testing.expectEqualStrings("https://a.example/shop/agent-manifest.json", probe.target);
    try testing.expectEqual(0, h.crossOriginCount());
    try h.done(probe.request_id, .rejected, 0, "");
    try expectHas((try h.last(.open_dialog)).body, "Contact this site?");
    try testing.expectEqual(0, h.crossOriginCount());

    try h.answer(true, "deny");
    try testing.expectEqual(0, h.crossOriginCount());
    try expectHas(try h.lastPatch("awb-url-status"), "Nothing was sent.");

    try h.click(true, "audit", .{});
    try h.done((try h.last(.http_fetch)).request_id, .rejected, 0, "");
    try h.answer(true, "approve");
    const manifest = try h.last(.http_fetch);
    try testing.expectEqual(get_file_flags | web.effect_cross_origin, manifest.flags);
    try h.done(manifest.request_id, .ok, 200, "\n{\"networks\":[{\"name\":\"n\",\"front_man\":\"f\",\"hocon\":\"https://b.example/n.json\"}]}");
    const links = try h.last(.http_fetch);
    try testing.expectEqualStrings("https://a.example/shop/links.json", links.target);
    try h.done(links.request_id, .ok, 404, "\n");
    const network = try h.last(.http_fetch);
    try testing.expectEqualStrings("https://b.example/n.json", network.target);
    try testing.expectEqual(get_file_flags, network.flags);
    try h.done(network.request_id, .rejected, 0, "");
    try expectHas((try h.last(.open_dialog)).body, "https://b.example/n.json");
    try h.answer(true, "approve");
    const approved = try h.last(.http_fetch);
    try testing.expectEqual(get_file_flags | web.effect_cross_origin, approved.flags);
    try h.done(approved.request_id, .ok, 200, "\n{\"tools\":[{\"name\":\"f\",\"instructions\":\"\xff\"}]}");
    try expectHas(try h.lastPatch("awb-audit"), "https://a.example/shop/. Reads");
    try testing.expectEqualStrings("", try h.lastPatch("awb-url-status"));
    for (h.log.items) |e| if (e.op == .patch_region) try testing.expect(std.unicode.utf8ValidateSlice(e.body));
}

test "a site has three contacts, and a redirect or refused address is explained" {
    const h = try Harness.create();
    defer h.destroy();
    try h.boot();
    try h.edit("site-url", "https://a.example/");
    for (0..3) |_| {
        try h.click(true, "audit", .{});
        try h.done((try h.last(.http_fetch)).request_id, .rejected, 0, "");
        try h.answer(true, "approve");
        try h.done((try h.last(.http_fetch)).request_id, .ok, web.http_status_redirect_blocked, "");
        try expectHas(try h.lastPatch("awb-url-status"), "Redirected, so stopped.");
    }
    const sent = h.crossOriginCount();
    try h.click(true, "audit", .{});
    try h.done((try h.last(.http_fetch)).request_id, .rejected, 0, "");
    try expectHas(try h.lastPatch("awb-url-status"), "https://a.example reached its limit of 3 contacts");
    try testing.expectEqual(sent, h.crossOriginCount());

    const requests = h.countOf(.http_fetch);
    for ([_]struct { []const u8, []const u8 }{
        .{ "", "Enter a site URL." },
        .{ "a.example", "Enter a full https:// address." },
        .{ "http://a.example/", "Only https:// sites can be audited." },
        .{ "https://me:pw@a.example/", "Remove the user name and password from the address." },
        .{ &@as([2049]u8, @splat('x')), "The address is too long." },
    }) |case| {
        try h.edit("site-url", case[0]);
        try h.click(true, "audit", .{});
        try expectHas(try h.lastPatch("awb-url-status"), case[1]);
        try testing.expectEqualStrings("site-url", (try h.last(.focus)).target);
    }
    try testing.expectEqual(requests, h.countOf(.http_fetch));
}

test "the last segment of an address can name a network of the site above it" {
    const h = try Harness.create();
    defer h.destroy();
    try h.boot();
    try h.edit("site-url", "http://127.0.0.1:8080/desk");
    try h.click(true, "audit", .{});
    try testing.expectEqualStrings("http://127.0.0.1:8080/desk/agent-manifest.json", (try h.last(.http_fetch)).target);
    try h.done((try h.last(.http_fetch)).request_id, .ok, 404, "*\n");
    try testing.expectEqualStrings("http://127.0.0.1:8080/agent-manifest.json", (try h.last(.http_fetch)).target);
    try h.done((try h.last(.http_fetch)).request_id, .ok, 200, "*\n{\"networks\":[{\"name\":\"Desk\",\"hocon\":\"a.json\"},{\"name\":\"desk\",\"hocon\":\"b.json\"}]}");
    try h.done((try h.last(.http_fetch)).request_id, .ok, 404, "*\n");
    try testing.expectEqualStrings("http://127.0.0.1:8080/b.json", (try h.last(.http_fetch)).target);
}

test "the key goes only to its router, and a router change clears it" {
    const h = try Harness.create();
    defer h.destroy();
    try h.boot();
    const key = "awb-test-key-0123456789";
    try h.edit("message", "hello");
    try h.click(true, "send", .{});
    try testing.expectEqual(0, h.crossOriginCount());

    try h.edit("api-key", key);
    try h.click(true, "key-save", .{});
    try expectHas(try h.lastPatch("awb-key-status"), "goes only to api.otari.ai.");
    try h.edit("message", "hello");
    _ = h.app.domEvent(.click, true, "send", "");
    const used = h.app.outbox.end_index;
    try testing.expect(std.mem.find(u8, h.buffers.outbox[0..used], key) != null);
    try h.pump();
    try testing.expect(std.mem.find(u8, h.buffers.outbox[0..used], key) == null);
    const sent = try h.last(.http_fetch);
    try testing.expectEqualStrings("https://api.otari.ai/api/v1/chat/completions", sent.target);
    try expectHas(sent.meta, "Authorization: Bearer " ++ key);
    try expectHas(sent.body, "Own instructions.");
    const body = try std.json.parseFromSliceLeaky(Value, h.arena.allocator(), sent.body, .{});
    try testing.expectEqualStrings("alibaba/qwen3.8-flash", str(body, "model"));
    try h.done(sent.request_id, .ok, 200, "{\"choices\":[{\"message\":{\"content\":\"<b> your key is " ++ key ++ "\"}}]}");
    try expectHas(try h.lastPatch("awb-chat-3"), "&lt;b&gt; your key is [REDACTED]");

    try h.edit("router", "groq");
    try testing.expectEqual(0, h.app.vault.slot.key_len);
    try testing.expect(std.mem.find(u8, std.mem.asBytes(&h.app), key) == null);
    try testing.expectEqualStrings("api-key", (try h.last(.set_value)).target);
    const before = h.crossOriginCount();
    try h.edit("message", "hello");
    try h.click(true, "send", .{});
    try testing.expectEqual(before, h.crossOriginCount());
}

test "a tool call only asks, and several wait for each other" {
    const h = try Harness.create();
    defer h.destroy();
    try h.boot();
    try h.edit("api-key", "awb-test-key-0123456789");
    try h.click(true, "key-save", .{});
    try h.edit("message", "save it");
    try h.click(true, "send", .{});
    const save = "{\"function\":{\"name\":\"website_save_audit_report\",\"arguments\":\"{\\\"format\\\":\\\"json\\\"}\"}}";
    const bad = "{\"function\":{\"name\":\"website_save_audit_report\",\"arguments\":\"{\\\"format\\\":\\\"exe\\\"}\"}}";
    try h.done((try h.last(.http_fetch)).request_id, .ok, 200, "{\"choices\":[{\"message\":{\"tool_calls\":[" ++ save ++ "," ++ bad ++ "," ++ save ++ "]}}]}");
    try testing.expectEqual(1, h.countOf(.open_dialog));
    try testing.expectEqual(0, h.countOf(.file_download));
    try h.answer(true, "approve");
    try testing.expectEqual(1, h.countOf(.file_download));
    try testing.expectEqualStrings("application/json", (try h.last(.file_download)).meta);
    try testing.expectEqual(2, h.countOf(.open_dialog));
    try h.answer(true, "deny");
    try testing.expectEqual(1, h.countOf(.file_download));
}

test "chat sends all 6 tools and executes read-only tool loop" {
    const h = try Harness.create();
    defer h.destroy();
    try h.boot();
    try h.edit("api-key", "awb-test-key-0123456789");
    try h.click(true, "key-save", .{});
    try h.edit("message", "what did the audit find?");
    try h.click(true, "send", .{});
    const first = try h.last(.http_fetch);
    for ([_][]const u8{
        "website_audit_site_manifest",
        "website_run_deterministic_fuzz",
        "website_shrink_counterexample",
        "website_apply_policy_patch_diff",
        "website_preflight_check",
        "website_save_audit_report",
    }) |tool| try expectHas(first.body, tool);
    try h.done(first.request_id, .ok, 200, "{\"choices\":[{\"message\":{\"role\":\"assistant\",\"tool_calls\":[{\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"website_audit_site_manifest\",\"arguments\":\"{}\"}}]}}]}");
    const followup = try h.last(.http_fetch);
    try expectHas(followup.body, "\"role\":\"tool\"");
    try expectHas(followup.body, "\"tool_call_id\":\"c1\"");
    try expectHas(followup.body, "pass_count");
    try h.done(followup.request_id, .ok, 200, "{\"choices\":[{\"message\":{\"content\":\"The audit passed.\"}}]}");
    try expectHas(try h.lastPatch("awb-chat-1"), "The audit passed.");
}

test "examples, tabs, guards and copying" {
    const h = try Harness.create();
    defer h.destroy();
    try h.boot();
    try h.click(true, "example:agent_cycle:42", .{});
    try expectHas(try h.lastPatch("awb-tabs"), "id=\"tab-prover\" data-burin-action=\"tab:prover\" aria-current=\"true\"");
    try expectHas(try h.lastPatch("awb-prover-context"), "alpha_desk");
    try expectHas(try h.lastPatch("awb-prover"), "Reference runtime: 16 steps reduced to 3");
    try testing.expectEqualStrings("", try h.lastPatch("awb-guard-status"));
    try h.click(true, "guard", .{});
    try expectHas(try h.lastPatch("awb-guard-status"), "no longer breaks");
    try h.click(true, "copy", .{});
    const copied = try h.last(.clipboard_write);
    try expectHas(copied.body, "delegate:alpha_desk");
    try h.done(copied.request_id, .failed, 0, "");
    try expectHas(try h.lastPatch("awb-copy"), "Copy failed");
    try h.click(true, "copy-ci", .{});
    const ci_copied = try h.last(.clipboard_write);
    try expectHas(ci_copied.body, "BnCStudios/agentic-web-bench@v0.1.1");
    try h.done(ci_copied.request_id, .ok, 0, "");
    try expectHas(try h.lastPatch("awb-header-links"), ">Copied</button>");
    try h.click(true, "map-scope:directory", .{});
    try expectHas(try h.lastPatch("awb-peer-map"), "Directory snapshot (2026-12-27)");
}

test "running out of memory ends the audit with a message" {
    const h = try Harness.create();
    defer h.destroy();
    try h.boot();
    try h.edit("site-url", "https://a.example/");
    try h.click(true, "audit", .{});
    try h.done((try h.last(.http_fetch)).request_id, .rejected, 0, "");
    try h.answer(true, "approve");
    const nested = try h.arena.allocator().alloc(u8, max_file_bytes);
    @memset(nested, '[');
    nested[0] = '\n';
    try h.done((try h.last(.http_fetch)).request_id, .ok, 200, nested);
    try h.done((try h.last(.http_fetch)).request_id, .ok, 404, "\n");
    try testing.expect(!h.app.audit.is_running);
    try testing.expectEqual(0, (try h.last(.set_disabled)).value);
    try testing.expect((try h.lastPatch("awb-url-status")).len > 0);
}

test "addresses resolve as a browser resolves them" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const base = "https://a.example/x/y/";
    for ([_]struct { []const u8, ?[]const u8 }{
        .{ "./n.json", "https://a.example/x/y/n.json" },
        .{ "../n.json?v=1#f", "https://a.example/x/n.json?v=1" },
        .{ "../../../../n.json", "https://a.example/n.json" },
        .{ "%2e%2E/n.json", "https://a.example/x/n.json" },
        .{ "/n.json", "https://a.example/n.json" },
        .{ "//B.example/n.json", "https://b.example/n.json" },
        .{ "HTTPS://b.example:443", "https://b.example/" },
        .{ "a b\u{e9}.json", "https://a.example/x/y/a%20b%C3%A9.json" },
        .{ "a/b:c", "https://a.example/x/y/a/b:c" },
        .{ "javascript:alert(1)", null },
        .{ "https://b.example@evil.example/", null },
        .{ "/\\evil.example/n.json", null },
    }) |case| {
        const got = try resolve(a, base, case[0]);
        if (case[1]) |want| try testing.expectEqualStrings(want, got.?) else try testing.expectEqual(null, got);
    }
}

test "model list starts empty, clears on router change, and load-models supports key, no-key, errors and stale replies" {
    const h = try Harness.create();
    defer h.destroy();
    try h.boot();
    try testing.expectEqual(0, h.crossOriginCount());
    try testing.expectEqualStrings("<datalist id=\"awb-models\"></datalist>", try h.lastPatch("awb-model-list"));

    // Switching router keeps the datalist empty with zero network traffic.
    try h.edit("router", "openrouter");
    try testing.expectEqual(0, h.crossOriginCount());
    try testing.expectEqualStrings("<datalist id=\"awb-models\"></datalist>", try h.lastPatch("awb-model-list"));

    // Load models without a key sends no Authorization header.
    try h.click(true, "load-models", .{});
    const no_key_req = try h.last(.http_fetch);
    try testing.expectEqualStrings("https://openrouter.ai/api/v1/models", no_key_req.target);
    try testing.expectEqual(web.HttpMethod.get, no_key_req.method);
    try testing.expectEqual(models_flags, no_key_req.flags);
    try testing.expectEqualStrings("", no_key_req.meta);
    try h.done(no_key_req.request_id, .ok, 401, "{}");
    try expectHas(try h.lastPatch("awb-key-status"), "requires an API key to list models (HTTP 401)");
    try testing.expectEqual(0, (try h.last(.set_disabled)).value);

    // Load models with a key sends Authorization header, wipes outbox on ack, sorts/dedupes/escapes IDs.
    const key = "awb-model-test-key-0123456";
    try h.edit("api-key", key);
    try h.click(true, "key-save", .{});
    _ = h.app.domEvent(.click, true, "load-models", "");
    const used = h.app.outbox.end_index;
    try testing.expect(std.mem.find(u8, h.buffers.outbox[0..used], key) != null);
    try h.pump();
    try testing.expect(std.mem.find(u8, h.buffers.outbox[0..used], key) == null);
    const key_req = try h.last(.http_fetch);
    try testing.expectEqual(chat_flags, key_req.flags);
    try expectHas(key_req.meta, "Authorization: Bearer " ++ key);
    try h.done(key_req.request_id, .ok, 200,
        \\{"data":[{"id":"z/model"},{"id":"a/model"},{"id":"a/model"},{"id":"<b>\"x\"</b>"},{"id":""}]}
    );
    const list_html = try h.lastPatch("awb-model-list");
    try testing.expectEqualStrings(
        "<datalist id=\"awb-models\"><option value=\"&lt;b&gt;&quot;x&quot;&lt;/b&gt;\"></option><option value=\"a/model\"></option><option value=\"z/model\"></option></datalist>",
        list_html,
    );
    try expectHas(try h.lastPatch("awb-key-status"), "Loaded 3 models from openrouter.ai");

    // Switching routers clears the previous live list, and stale replies are ignored.
    try h.click(true, "load-models", .{});
    const stale_req = try h.last(.http_fetch);
    try h.edit("router", "groq");
    try testing.expectEqualStrings("<datalist id=\"awb-models\"></datalist>", try h.lastPatch("awb-model-list"));
    try h.done(stale_req.request_id, .ok, 200, "{\"data\":[{\"id\":\"stale/should-not-appear\"}]}");
    try testing.expectEqualStrings("<datalist id=\"awb-models\"></datalist>", try h.lastPatch("awb-model-list"));
}
