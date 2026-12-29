//! HTML fragments for the parts of the page that depend on run-time data.
//!
//! `src/ui_app.zig` defines the static page; this file draws audit findings, prover traces,
//! consent requests and chat messages for `awb.wasm`. The input is one JSON object whose
//! `view` names the fragment. Every value in it is untrusted: a site under audit chooses
//! much of this text, so values reach the output only through `text` and `scalar`.
//!
//! Freestanding: no OS, libc or file access. The rules for the class names are in
//! `src/gen_web.zig`.

const std = @import("std");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const Writer = std.Io.Writer;

pub const Tab = enum { audit, prover, map };
pub const MapScope = enum { site, directory };

pub const View = enum { audit, prover_summary, guard_button, guard_status, trace, consent, chat, directory, peer_map };

pub const Error = Writer.Error || error{InvalidInput};

/// Shown in place of a fragment that could not be drawn. It has no buttons, so a consent
/// request that fails to draw cannot be approved.
pub const failure = "<div role=\"alert\">This part could not be drawn.</div>";

/// The id of the page's one consent dialog. `openDialog` fills it.
pub const consent_dialog = "awb-consent";

pub const drawer_summary = "Peer map, policy check and GitHub Action";
pub const action_snippet_label = "GitHub Action workflow step";
pub const action_snippet =
    \\- uses: BnCStudios/agentic-web-bench@v0.1.1
    \\  with:
    \\    url: "https://your-site.example/"
;

/// Parse `json` and return the fragment it asks for. The caller owns the result.
pub fn renderJson(allocator: Allocator, json: []const u8) (Allocator.Error || error{InvalidInput})![]u8 {
    const parsed = std.json.parseFromSlice(Value, allocator, json, .{}) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidInput,
    };
    defer parsed.deinit();
    var out: Writer.Allocating = .init(allocator);
    defer out.deinit();
    render(parsed.arena.allocator(), &out.writer, parsed.value) catch |err| return switch (err) {
        error.WriteFailed => error.OutOfMemory, // The only failure an allocating writer has.
        error.InvalidInput => error.InvalidInput,
    };
    return out.toOwnedSlice();
}

fn render(arena: Allocator, w: *Writer, input: Value) Error!void {
    const view = std.meta.stringToEnum(View, string(field(input, "view"))) orelse return error.InvalidInput;
    switch (view) {
        .audit => try audit(w, field(input, "report"), string(field(input, "here"))),
        .prover_summary => try proverSummary(w, field(input, "result")),
        .guard_button => try guardButton(w, input),
        .guard_status => try guardStatus(w, input),
        .trace => try trace(w, input),
        .consent => try consent(arena, w, field(input, "request")),
        .chat => try chat(w, string(field(input, "who")), string(field(input, "text"))),
        .directory => try directory(w, field(input, "snapshot")),
        .peer_map => try peerMap(w, string(field(input, "svg")), field(input, "policy")),
    }
}

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------

fn field(v: Value, key: []const u8) Value {
    return if (v == .object) v.object.get(key) orelse .null else .null;
}

fn string(v: Value) []const u8 {
    return if (v == .string) v.string else "";
}

fn count(v: Value) i64 {
    return if (v == .integer) v.integer else 0;
}

fn flag(v: Value) bool {
    return v == .bool and v.bool;
}

fn items(v: Value) []const Value {
    return if (v == .array) v.array.items else &.{};
}

/// Escape text for element content or a quoted attribute.
fn text(w: *Writer, s: []const u8) Writer.Error!void {
    for (s) |c| switch (c) {
        '&' => try w.writeAll("&amp;"),
        '<' => try w.writeAll("&lt;"),
        '>' => try w.writeAll("&gt;"),
        '"' => try w.writeAll("&quot;"),
        '\'' => try w.writeAll("&#39;"),
        0 => try w.writeAll("\u{fffd}"),
        else => try w.writeByte(c),
    };
}

/// Text, a number or a boolean. Anything else is left out.
fn scalar(w: *Writer, v: Value) Writer.Error!void {
    switch (v) {
        .string, .number_string => |s| try text(w, s),
        .integer => |n| try w.print("{d}", .{n}),
        .float => |n| try w.print("{d}", .{n}),
        .bool => |b| try w.print("{}", .{b}),
        .null, .array, .object => {},
    }
}

/// Text with "_" shown as a space, for identifiers such as `failed_invariant`.
fn words(w: *Writer, s: []const u8) Writer.Error!void {
    var parts = std.mem.splitScalar(u8, s, '_');
    try text(w, parts.first());
    while (parts.next()) |part| {
        try w.writeByte(' ');
        try text(w, part);
    }
}

fn code(w: *Writer, s: []const u8) Writer.Error!void {
    try w.writeAll("<pre data-burin-code tabindex=\"0\"><code>");
    try text(w, s);
    try w.writeAll("</code></pre>");
}

// ---------------------------------------------------------------------------
// Audit findings
// ---------------------------------------------------------------------------

const Severity = enum {
    FAIL,
    WARN,
    PASS,
    INFO,

    fn of(finding: Value) Severity {
        return std.meta.stringToEnum(Severity, string(field(finding, "severity"))) orelse .INFO;
    }

    fn lower(s: Severity) []const u8 {
        return switch (s) {
            .FAIL => "fail",
            .WARN => "warn",
            .PASS => "pass",
            .INFO => "info",
        };
    }

    fn open(s: Severity) bool {
        return s == .FAIL or s == .WARN;
    }
};

const Section = enum {
    stage1,
    s3_1,
    s3_2,
    s4,
    s5,
    s6,
    other,

    fn of(finding: Value) Section {
        const group = string(field(finding, "group"));
        if (std.mem.startsWith(u8, group, "stage1")) return .stage1;
        const prefix = "blindspot_";
        if (!std.mem.startsWith(u8, group, prefix)) return .other;
        return std.meta.stringToEnum(Section, group[prefix.len..]) orelse .other;
    }

    fn label(s: Section) []const u8 {
        return switch (s) {
            .stage1 => "Stage 1 file checks",
            .s3_1 => "Runtime behavior",
            .s3_2 => "Partner loading",
            .s4 => "Router and key",
            .s5 => "Untrusted input",
            .s6 => "Interoperability",
            .other => "Other checks",
        };
    }
};

fn audit(w: *Writer, report: Value, here: []const u8) Error!void {
    if (report != .object) return error.InvalidInput;
    const site_url = string(field(report, "site_url"));
    const summary = field(report, "summary");
    const findings = items(field(report, "findings"));

    try w.writeAll("<div class=\"awb-stack\"><span class=\"awb-muted\">");
    try text(w, if (site_url.len > 0) site_url else here);
    if (site_url.len > 0 and std.mem.eql(u8, site_url, here)) try w.writeAll(" (this site)");
    try w.writeAll(". Reads published files only; the page itself is not run.</span><div class=\"awb-counts\">");
    inline for (comptime std.enums.values(Severity)) |s| {
        const n = count(field(summary, comptime s.lower() ++ "_count"));
        const tone = if (n == 0 and s.open()) "info" else s.lower();
        try w.print("<span class=\"awb-{s}\">{d} {s}</span>", .{ tone, n, @tagName(s) });
    }
    try w.writeAll("</div><div>");
    for (std.enums.values(Section)) |section| try auditSection(w, section, findings);
    try w.writeAll("</div></div>");
}

fn auditSection(w: *Writer, section: Section, findings: []const Value) Error!void {
    var tally: std.EnumArray(Severity, usize) = .initFill(0);
    var total: usize = 0;
    for (findings) |f| if (Section.of(f) == section) {
        tally.getPtr(.of(f)).* += 1;
        total += 1;
    };
    if (total == 0) return;

    const open = tally.get(.FAIL) + tally.get(.WARN) > 0;
    try w.print("<details class=\"awb-group\"{s}><summary>{s}<span class=\"awb-mono awb-muted\">", .{ if (open) " open" else "", section.label() });
    var first = true;
    for (std.enums.values(Severity)) |s| if (tally.get(s) > 0) {
        try w.print("{s}{d} {s}", .{ if (first) "" else ", ", tally.get(s), s.lower() });
        first = false;
    };
    try w.writeAll("</span></summary>");
    for (findings) |f| if (Section.of(f) == section) {
        const s: Severity = .of(f);
        const name = string(field(f, "code"));
        const fault = string(field(f, "fault"));
        const evidence = string(field(f, "evidence"));
        try w.print("<div class=\"awb-finding\"><span class=\"awb-mono awb-{s}\">{s}</span><span class=\"awb-mono awb-muted\">", .{ s.lower(), @tagName(s) });
        try text(w, if (name.len > 0) name else "check");
        try w.writeAll("</span><div><p>");
        try text(w, string(field(f, "summary")));
        if (s != .PASS and fault.len > 0 and name.len > 0) {
            try w.writeAll(" <button type=\"button\" class=\"awb-sim-link\" data-burin-action=\"example:");
            try text(w, fault);
            try w.writeAll(":42\">Explore scenario</button>");
        }
        try w.writeAll("</p>");
        if (evidence.len > 0) {
            try w.writeAll("<code class=\"awb-ev\">");
            try text(w, evidence);
            try w.writeAll("</code>");
        }
        const cors_info = s == .INFO and (std.mem.eql(u8, name, "M2") or std.mem.eql(u8, name, "N2"));
        if (s.open() or cors_info) {
            try w.writeAll("<small>");
            try text(w, string(field(f, "remediation")));
            try w.writeAll("</small>");
        }
        try w.writeAll("</div></div>");
    };
    try w.writeAll("</details>");
}

// ---------------------------------------------------------------------------
// Prover
// ---------------------------------------------------------------------------

fn proverSummary(w: *Writer, result: Value) Error!void {
    if (result != .object) return error.InvalidInput;
    const witness = field(result, "witness");
    const schedules = count(field(result, "schedules"));
    if (witness != .object) {
        try w.print("<div role=\"status\">No failure in {d} schedules for ", .{schedules});
        try words(w, string(field(result, "fault_kind")));
        return w.writeAll(".</div>");
    }
    const steps = count(field(witness, "original_step_count"));
    try w.print("<div class=\"awb-stack\"><div class=\"awb-line\"><span class=\"awb-headline\">Reference runtime: {d} step{s} reduced to {d}</span>" ++
        "<span class=\"awb-muted\">{d}/{d} unguarded schedules failed; {d} shrink replays.</span></div><span class=\"awb-muted\">Rule (", .{
        steps,                                      if (steps == 1) "" else "s",
        count(field(witness, "shrunk_step_count")), count(field(result, "failures")),
        schedules,                                  count(field(result, "shrink_runs")),
    });
    try text(w, string(field(witness, "spec_ref")));
    try w.writeAll("): ");
    try text(w, string(field(witness, "invariant_broken")));
    try w.writeAll("</span></div>");
}

fn guardButton(w: *Writer, input: Value) Error!void {
    const ready = field(field(input, "result"), "witness") == .object;
    try w.print("<button type=\"button\" id=\"guard-button\" class=\"awb-btn-secondary\" data-role-id=\"guard-button\" data-burin-action=\"guard\"{s}>{s}</button>", .{
        if (ready) "" else " disabled",
        if (ready and flag(field(input, "guarded"))) "Hide guard comparison" else "Show guard comparison",
    });
}

/// Empty until a witness has been replayed with guards.
fn guardStatus(w: *Writer, input: Value) Error!void {
    if (field(field(input, "result"), "witness") != .object or !flag(field(input, "guarded"))) return;
    const diff = field(input, "diff");
    // An absent result is not a pass.
    const after = field(diff, "after_broken");
    const held = after == .string and after.string.len == 0 and items(field(diff, "rows")).len > 0;
    try w.writeAll(if (held)
        "<span role=\"status\" class=\"awb-pass\">With guards on, the same trace no longer breaks the rule.</span>"
    else
        "<span role=\"status\" class=\"awb-fail\">The guards did not stop this fault.</span>");
}

/// The before/after table and the reproduction data. Empty without a witness.
fn trace(w: *Writer, input: Value) Error!void {
    const witness = field(field(input, "result"), "witness");
    if (witness != .object) return;
    const guarded = flag(field(input, "guarded"));
    const diff = field(input, "diff");

    try w.writeAll("<div class=\"awb-stack\">");
    if (diff == .object) {
        try w.writeAll("<table class=\"awb-table\"><thead><tr><th>Step</th><th>Unguarded reference</th><th>With Stage 2 guards</th></tr></thead><tbody>");
        for (items(field(diff, "rows"))) |row| {
            const changed = flag(field(row, "changed"));
            try w.print("<tr><td class=\"awb-mono\">{d} ", .{count(field(row, "step_index")) +| 1});
            try text(w, string(field(row, "action")));
            try w.writeAll("</td>");
            try outcomeCell(w, string(field(row, "before_outcome")), string(field(row, "before_detail")), changed);
            if (guarded)
                try outcomeCell(w, string(field(row, "after_outcome")), string(field(row, "after_detail")), changed)
            else
                try w.writeAll("<td class=\"awb-muted\">Not replayed yet</td>");
            try w.writeAll("</tr>");
        }
        try w.writeAll("</tbody></table>");
    }
    try w.writeAll("<div class=\"awb-repro\"><details class=\"awb-details\"><summary>Reproduction data</summary>");
    try code(w, string(field(witness, "repro_json")));
    try w.writeAll("</details><section data-burin-region id=\"awb-copy\">");
    try copyButton(w, "Copy JSON");
    try w.writeAll("</section></div></div>");
}

pub fn copyButton(w: *Writer, label: []const u8) Writer.Error!void {
    try w.writeAll("<button type=\"button\" id=\"copy-button\" class=\"awb-btn-secondary\" data-role-id=\"copy-button\" data-burin-action=\"copy\">");
    try text(w, label);
    try w.writeAll("</button>");
}

fn outcomeCell(w: *Writer, outcome: []const u8, detail: []const u8, changed: bool) Error!void {
    if (!changed and std.mem.eql(u8, outcome, "ok")) {
        try w.writeAll("<td>");
        try text(w, if (std.ascii.eqlIgnoreCase(detail, "completed")) "Completed" else detail);
        return w.writeAll("</td>");
    }
    const failed = for ([_][]const u8{ "fail", "leak", "broken", "violat" }) |sign| {
        if (std.ascii.findIgnoreCase(outcome, sign) != null) break true;
    } else false;
    const tone = if (failed) "fail" else "pass";
    if (changed) try w.print("<td class=\"awb-cell-{s}\">", .{tone}) else try w.writeAll("<td>");
    if (failed or changed) try w.print("<strong class=\"awb-{s}\">", .{tone}) else try w.writeAll("<strong>");
    try words(w, outcome);
    try w.writeAll("</strong><span>");
    try text(w, detail);
    try w.writeAll("</span></td>");
}

// ---------------------------------------------------------------------------
// Consent, chat, directory and peer map
// ---------------------------------------------------------------------------

/// Contents of the consent dialog. Fails rather than ask about an unnamed action or destination.
/// Both buttons carry `request_id`, so a click can answer only the opening it was drawn for.
fn consent(arena: Allocator, w: *Writer, request: Value) Error!void {
    const action = string(field(request, "action_name"));
    const destination = string(field(request, "destination_origin"));
    const id = count(field(request, "request_id"));
    if (action.len == 0 or destination.len == 0 or id <= 0) return error.InvalidInput;
    const args_json = string(field(request, "sanitized_args_json"));
    const args = std.json.parseFromSliceLeaky(Value, arena, args_json, .{}) catch .null;
    const saving = std.mem.eql(u8, action, "save_audit_report");

    try w.print("<h2 id=\"awb-consent-title\">{s}</h2><dl>", .{if (saving) "Save audit report?" else "Contact this site?"});
    if (saving) {
        try entry(w, "File", field(args, "file"));
        try entry(w, "Site", field(args, "site"));
        try entry(w, "Destination", .{ .string = destination });
    } else {
        try entry(w, "Destination", .{ .string = destination });
        for ([_][]const u8{ "site_url", "network_url" }) |key| {
            const address = field(args, key);
            if (string(address).len == 0) continue;
            try entry(w, "Address", address);
            break;
        }
        try w.print("<dt>Approvals</dt><dd>{d} of {d} used for this site</dd>", .{
            count(field(request, "origin_requests_used")), count(field(request, "origin_requests_cap")),
        });
    }
    try w.writeAll("</dl><p>");
    try text(w, string(field(request, "purpose")));
    try w.writeAll("</p><details class=\"awb-details\"><summary>Technical details</summary><pre data-burin-code tabindex=\"0\"><code>");
    try text(w, action);
    try w.writeByte('\n');
    try text(w, if (args_json.len > 0) args_json else "{}");
    try w.print("</code></pre></details><div class=\"awb-actions\">" ++
        "<button type=\"button\" id=\"awb-consent-deny\" class=\"awb-btn-secondary\" data-awb-consent=\"deny\" data-burin-action=\"consent-deny:{d}\">Deny</button>" ++
        "<button type=\"button\" id=\"awb-consent-approve\" data-awb-consent=\"approve\" data-burin-action=\"consent-approve:{d}\">Approve once</button></div>", .{ id, id });
}

fn entry(w: *Writer, name: []const u8, value: Value) Error!void {
    try w.print("<dt>{s}</dt><dd>", .{name});
    try scalar(w, value);
    try w.writeAll("</dd>");
}

fn chat(w: *Writer, who: []const u8, message: []const u8) Error!void {
    try w.print("<div class=\"awb-msg{s}\"><small>", .{if (std.mem.eql(u8, who, "You")) " awb-msg-user" else ""});
    try text(w, who);
    try w.writeAll("</small><span>");
    try text(w, message);
    try w.writeAll("</span></div>");
}

/// Picker for the bundled directory snapshot. Empty when the snapshot did not load.
fn directory(w: *Writer, snapshot: Value) Error!void {
    if (field(snapshot, "sites") != .array) return;
    const sites = items(field(snapshot, "sites"));
    const checked = string(field(snapshot, "generated_at"));
    try w.print("<div class=\"awb-stack\"><label>Or pick a listed site<select data-role-id=\"site-picker\" data-burin-action=\"pick-site\"><option value=\"\">{d} sites, checked ", .{sites.len});
    try text(w, if (checked.len >= 10) checked[0..10] else "earlier");
    try w.writeAll("</option>");
    for (sites) |site| {
        try w.writeAll("<option value=\"");
        try text(w, string(field(site, "url")));
        try w.writeAll("\">");
        try text(w, string(field(site, "name")));
        if (count(field(site, "status")) == 200)
            try w.print(" ({d} pass, {d} fail)", .{ count(field(site, "pass_count")), count(field(site, "fail_count")) })
        else
            try w.writeAll(" (offline)");
        try w.writeAll("</option>");
    }
    try w.print("</select></label><span class=\"awb-muted\">Of {d} listed sites, {d} were reachable, {d} pass the Stage 1 file checks and {d} accept any peer.</span></div>", .{
        count(field(snapshot, "total_listed")), count(field(snapshot, "reachable")),
        count(field(snapshot, "stage1_pass")),  count(field(snapshot, "open_peer_policy")),
    });
}

/// One line of status text. Empty text draws nothing.
pub fn note(w: *Writer, comptime tag: []const u8, comptime attrs: []const u8, message: []const u8) Writer.Error!void {
    if (message.len == 0) return;
    try w.writeAll("<" ++ tag ++ " " ++ attrs ++ ">");
    try text(w, message);
    try w.writeAll("</" ++ tag ++ ">");
}

/// Datalist of model suggestions for the Model input.
pub fn modelList(w: *Writer, models: []const []const u8) Writer.Error!void {
    try w.writeAll("<datalist id=\"awb-models\">");
    for (models) |id| {
        try w.writeAll("<option value=\"");
        try text(w, id);
        try w.writeAll("\"></option>");
    }
    try w.writeAll("</datalist>");
}

/// The top-level 3-tab strip separating Observed files, Peer map, and fictional Simulator.
pub fn tabs(w: *Writer, active: Tab) Writer.Error!void {
    try w.writeAll("<nav class=\"awb-tabs\" aria-label=\"Views\">");
    inline for (.{
        .{ Tab.audit, "tab-audit", "tab:audit", "Inspect site" },
        .{ Tab.map, "tab-map", "tab:map", "Peer map" },
        .{ Tab.prover, "tab-prover", "tab:prover", "Simulator" },
    }) |t| {
        const current = active == t[0];
        try w.print("<button type=\"button\" id=\"{s}\" data-burin-action=\"{s}\"{s}>{s}</button>", .{
            t[1],
            t[2],
            if (current) " aria-current=\"true\"" else "",
            t[3],
        });
    }
    try w.writeAll("</nav>");
}

/// The GitHub Action step for `site_url`, falling back to a placeholder when empty.
pub fn ciYaml(w: *Writer, site_url: []const u8) Writer.Error!void {
    try w.writeAll("- uses: BnCStudios/agentic-web-bench@v0.1.1\n  with:\n    url: \"");
    try text(w, if (site_url.len > 0) site_url else "https://your-site.example/");
    try w.writeByte('"');
}

/// Unescaped YAML for clipboard copy (escapes only quotes and backslashes inside the URL).
pub fn ciYamlRaw(w: *Writer, site_url: []const u8) Writer.Error!void {
    try w.writeAll("- uses: BnCStudios/agentic-web-bench@v0.1.1\n  with:\n    url: \"");
    const target = if (site_url.len > 0) site_url else "https://your-site.example/";
    for (target) |c| switch (c) {
        '"', '\\' => {
            try w.writeByte('\\');
            try w.writeByte(c);
        },
        '\r', '\n' => {},
        else => try w.writeByte(c),
    };
    try w.writeByte('"');
}

/// Header right-hand links: CI & CLI popover (Action + local CLI + stdio MCP) and GitHub link.
pub fn headerLinks(w: *Writer, site_url: []const u8, copy_label: []const u8, open: bool) Writer.Error!void {
    try w.print("<div class=\"awb-header-nav\"><details class=\"awb-ci-pop\"{s}><summary>CI &amp; CLI</summary><div class=\"awb-ci-card\">" ++
        "<div class=\"awb-ci-head\"><span class=\"awb-muted\">GitHub Action</span>" ++
        "<button type=\"button\" id=\"copy-ci-button\" class=\"awb-btn-secondary\" data-burin-action=\"copy-ci\">", .{if (open) " open" else ""});
    try text(w, copy_label);
    try w.writeAll("</button></div><pre data-burin-code tabindex=\"0\"><code>");
    try ciYaml(w, site_url);
    try w.writeAll("</code></pre><span class=\"awb-muted\">Local CLI &amp; stdio MCP server</span>" ++
        "<pre data-burin-code tabindex=\"0\"><code>zig build audit-live\n" ++
        "./zig-out/bin/awb-audit check --dir ./web\n" ++
        "./zig-out/bin/awb-audit simulate --fault agent_cycle --seed 42\n" ++
        "zig build mcp &amp;&amp; ./zig-out/bin/awb-mcp</code></pre></div></details>" ++
        "<a href=\"https://github.com/BnCStudios/agentic-web-bench\" target=\"_blank\" rel=\"noopener noreferrer\">GitHub</a></div>");
}

/// Honest scope note inside the standalone Simulator tab (always fictional actors).
pub fn proverContext(w: *Writer, site_url: []const u8, front_agent: []const u8, partner_origin: []const u8, back_code: []const u8) Writer.Error!void {
    _ = site_url;
    _ = front_agent;
    _ = partner_origin;
    _ = back_code;
    try w.writeAll("<span class=\"awb-muted\">Explore how an agent runtime handles faults using fictional agents (alpha_desk, transit_peer). No website is contacted or tested.</span>");
}

/// The peer map view with a toggle between the audited site and the directory snapshot.
fn peerMap(w: *Writer, svg: []const u8, scope_val: Value) Error!void {
    _ = scope_val;
    try w.writeAll("<div class=\"awb-stack\">");
    if (svg.len > 0) {
        try w.writeAll("<img class=\"awb-map\" alt=\"Map of peer declarations\" src=\"data:image/svg+xml;base64,");
        try w.printBase64(svg);
        try w.writeAll("\">");
    }
    try w.writeAll("</div>");
}

pub fn peerMapPanel(w: *Writer, scope: MapScope, svg: []const u8, summary: []const u8) Writer.Error!void {
    try w.writeAll("<div class=\"awb-stack\"><div class=\"awb-toggle\" role=\"group\" aria-label=\"Peer map scope\">");
    try w.print("<button type=\"button\" data-burin-action=\"map-scope:site\" aria-pressed=\"{s}\">This site</button>", .{if (scope == .site) "true" else "false"});
    try w.print("<button type=\"button\" data-burin-action=\"map-scope:directory\" aria-pressed=\"{s}\">Directory snapshot</button>", .{if (scope == .directory) "true" else "false"});
    try w.writeAll("</div><span class=\"awb-muted\">");
    try text(w, summary);
    try w.writeAll("</span>");
    if (svg.len > 0) {
        try w.writeAll("<img class=\"awb-map\" alt=\"Map of peer declarations\" src=\"data:image/svg+xml;base64,");
        try w.printBase64(svg);
        try w.writeAll("\">");
    }
    try w.writeAll("</div>");
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

fn expectRender(want: []const u8, json: []const u8) !void {
    const html = try renderJson(testing.allocator, json);
    defer testing.allocator.free(html);
    try testing.expectEqualStrings(want, html);
}

fn expectParts(json: []const u8, present: []const []const u8, absent: []const []const u8) !void {
    const html = try renderJson(testing.allocator, json);
    defer testing.allocator.free(html);
    for (present) |part| if (std.mem.find(u8, html, part) == null) {
        std.debug.print("missing: {s}\nin: {s}\n", .{ part, html });
        return error.MissingPart;
    };
    for (absent) |part| if (std.mem.find(u8, html, part) != null) {
        std.debug.print("unexpected: {s}\nin: {s}\n", .{ part, html });
        return error.UnexpectedPart;
    };
}

test "chat escapes markup and marks the visitor" {
    try expectRender(
        "<div class=\"awb-msg awb-msg-user\"><small>You</small><span>&lt;img src=x onerror=&quot;a&#39;&quot;&gt; &amp;\u{fffd}</span></div>",
        "{\"view\":\"chat\",\"who\":\"You\",\"text\":\"<img src=x onerror=\\\"a'\\\"> &\\u0000\"}",
    );
    try expectRender("<div class=\"awb-msg\"><small>AWB</small><span></span></div>", "{\"view\":\"chat\",\"who\":\"AWB\"}");
}

test "audit groups findings by section and opens only the ones with problems" {
    try expectParts(
        \\{"view":"audit","here":"https://a.example/","report":{"site_url":"https://a.example/",
        \\"summary":{"pass_count":1,"warn_count":1,"fail_count":0,"info_count":1},"findings":[
        \\{"code":"X<1>","group":"blindspot_s4","severity":"WARN","summary":"<b>","remediation":"fix & retry"},
        \\{"code":"","group":"stage1_manifest","severity":"PASS","summary":"fine","remediation":"hidden"},
        \\{"code":"Z","group":"new_kind","severity":"INFO","summary":"note"}]}}
    , &.{
        "https://a.example/ (this site). Reads",
        "<span class=\"awb-info\">0 FAIL</span><span class=\"awb-warn\">1 WARN</span><span class=\"awb-pass\">1 PASS</span>",
        "<details class=\"awb-group\"><summary>Stage 1 file checks<span class=\"awb-mono awb-muted\">1 pass</span>",
        "<details class=\"awb-group\" open><summary>Router and key<span class=\"awb-mono awb-muted\">1 warn</span>",
        "X&lt;1&gt;</span><div><p>&lt;b&gt;</p><small>fix &amp; retry</small>",
        "<summary>Other checks",
        ">check</span>",
    }, &.{ "<b>", "hidden", "§" });
}

test "prover fragments show the witness, the diff and the guard result" {
    const result =
        \\"result":{"fault_kind":"agent_cycle","schedules":8,"failures":8,"shrink_runs":13,"witness":{"original_step_count":16,
        \\"shrunk_step_count":3,"spec_ref":"Section 6","invariant_broken":"acyclic","repro_json":"{\"a\":\"</pre>\"}"}}
    ;
    const rows =
        \\"rows":[{"step_index":0,"action":"go","before_outcome":"ok","before_detail":"completed","after_outcome":"ok","after_detail":"completed","changed":false},
        \\{"step_index":1,"action":"<i>","before_outcome":"failed_invariant","before_detail":"loop","after_outcome":"error_visible","after_detail":"halted","changed":true}]
    ;
    try expectParts("{\"view\":\"prover_summary\"," ++ result ++ "}", &.{
        "Reference runtime: 16 steps reduced to 3", "8/8 unguarded schedules failed; 13 shrink replays.",
        "Rule (Section 6): acyclic",
    }, &.{});
    const held = "," ++ result ++ ",\"diff\":{\"after_broken\":\"\"," ++ rows ++ "}";
    try expectParts("{\"view\":\"trace\",\"guarded\":true" ++ held ++ "}", &.{
        "<td class=\"awb-mono\">1 go</td><td>Completed</td><td>Completed</td>",
        "2 &lt;i&gt;</td><td class=\"awb-cell-fail\"><strong class=\"awb-fail\">failed invariant</strong><span>loop</span></td>",
        "<td class=\"awb-cell-pass\"><strong class=\"awb-pass\">error visible</strong><span>halted</span></td>",
        "<details class=\"awb-details\"><summary>Reproduction data",
        "{&quot;a&quot;:&quot;&lt;/pre&gt;&quot;}",
    }, &.{ "Not replayed yet", "<i>" });
    try expectParts("{\"view\":\"trace\",\"guarded\":false" ++ held ++ "}", &.{"Not replayed yet"}, &.{"halted"});
    try expectParts("{\"view\":\"guard_status\",\"guarded\":true" ++ held ++ "}", &.{"no longer breaks"}, &.{});
    try expectRender("", "{\"view\":\"guard_status\",\"guarded\":false" ++ held ++ "}");
    try expectParts("{\"view\":\"guard_button\",\"guarded\":true" ++ held ++ "}", &.{">Hide guard comparison<"}, &.{"disabled"});
    try expectParts("{\"view\":\"guard_button\",\"guarded\":true,\"result\":{\"witness\":null}}", &.{" disabled>Show guard comparison<"}, &.{});
    const broken = "{\"view\":\"guard_status\",\"guarded\":true," ++ result ++ ",\"diff\":";
    try expectParts(broken ++ "{\"after_broken\":\"agent_cycle\"," ++ rows ++ "}}", &.{"did not stop"}, &.{});
    // The diff engine answers a failed replay with no rows. That must not read as a pass.
    try expectParts(broken ++ "{\"after_broken\":\"\",\"rows\":[]}}", &.{"did not stop"}, &.{});
    try expectParts(broken ++ "null}", &.{"did not stop"}, &.{});
}

test "prover fragments without a witness" {
    const input = ",\"guarded\":true,\"result\":{\"fault_kind\":\"peer_http_403\",\"schedules\":8,\"witness\":null}}";
    try expectRender("<div role=\"status\">No failure in 8 schedules for peer http 403.</div>", "{\"view\":\"prover_summary\"" ++ input);
    try expectRender("", "{\"view\":\"trace\"" ++ input);
    try expectRender("", "{\"view\":\"guard_status\"" ++ input);
}

test "consent names the action, the destination and the exact arguments" {
    try expectParts(
        \\{"view":"consent","request":{"request_id":7,"action_name":"save_audit_report","destination_origin":"This device","purpose":"Write a file.",
        \\"sanitized_args_json":"{\"file\":\"r.md\",\"site\":\"<s>\"}"}}
    , &.{
        "Save audit report?",                                    "<dt>File</dt><dd>r.md</dd><dt>Site</dt><dd>&lt;s&gt;</dd><dt>Destination</dt><dd>This device</dd>",
        "save_audit_report\n{&quot;file&quot;:&quot;r.md&quot;", "data-burin-action=\"consent-deny:7\">Deny",
        "data-burin-action=\"consent-approve:7\">Approve once",
    }, &.{ "Approvals", "<s>" });
    try expectParts(
        \\{"view":"consent","request":{"request_id":8,"action_name":"audit_site_manifest","destination_origin":"https://b.example","purpose":"Read.",
        \\"sanitized_args_json":"{\"network_url\":\"https://b.example/n\"}","origin_requests_used":1,"origin_requests_cap":4}}
    , &.{ "Contact this site?", "<dt>Address</dt><dd>https://b.example/n</dd>", "1 of 4 used for this site" }, &.{"File"});
}

test "consent without a destination, an action or a request id is refused" {
    for ([_][]const u8{
        "{\"view\":\"consent\"}",
        "{\"view\":\"consent\",\"request\":{\"request_id\":1,\"action_name\":\"x\"}}",
        "{\"view\":\"consent\",\"request\":{\"request_id\":1,\"destination_origin\":\"https://b.example\"}}",
        "{\"view\":\"consent\",\"request\":{\"action_name\":\"x\",\"destination_origin\":\"https://b.example\"}}",
        "{\"view\":\"nope\"}",
        "[]",
        "{",
    }) |json| try testing.expectError(error.InvalidInput, renderJson(testing.allocator, json));
    try testing.expect(std.mem.find(u8, failure, "button") == null);
}

test "directory and peer map" {
    try expectParts(
        \\{"view":"directory","snapshot":{"generated_at":"2026-12-27T01:00:00Z","total_listed":3,"reachable":2,"stage1_pass":1,"open_peer_policy":0,
        \\"sites":[{"name":"A & B","url":"https://a.example/\"","status":200,"pass_count":5,"fail_count":1},{"name":"C","url":"https://c.example/","status":0}]}}
    , &.{
        "2 sites, checked 2026-12-27</option>", "<option value=\"https://a.example/&quot;\">A &amp; B (5 pass, 1 fail)</option>",
        "C (offline)",                          "Of 3 listed sites, 2 were reachable, 1 pass",
    }, &.{});
    try expectRender("", "{\"view\":\"directory\",\"snapshot\":null}");
    try expectParts(
        \\{"view":"peer_map","svg":"<svg/>"}
    , &.{"src=\"data:image/svg+xml;base64,PHN2Zy8+\""}, &.{"<svg"});
}

test "headerLinks, tabs, proverContext and peerMapPanel render escaped markup" {
    var out: Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try headerLinks(&out.writer, "https://shop.example/", "Copied", true);
    try testing.expect(std.mem.find(u8, out.written(), "<details class=\"awb-ci-pop\" open>") != null);
    try testing.expect(std.mem.find(u8, out.written(), "url: \"https://shop.example/\"") != null);
    try testing.expect(std.mem.find(u8, out.written(), ">Copied</button>") != null);
    try testing.expect(std.mem.find(u8, out.written(), "https://github.com/BnCStudios/agentic-web-bench") != null);

    out.clearRetainingCapacity();
    try tabs(&out.writer, .prover);
    try testing.expect(std.mem.find(u8, out.written(), "id=\"tab-prover\" data-burin-action=\"tab:prover\" aria-current=\"true\"") != null);

    out.clearRetainingCapacity();
    try proverContext(&out.writer, "https://shop.example/", "shop_front", "https://peer.example", "B6-CYCLE");
    try testing.expect(std.mem.find(u8, out.written(), "alpha_desk") != null);
    try testing.expect(std.mem.find(u8, out.written(), "shop.example") == null);

    out.clearRetainingCapacity();
    try peerMapPanel(&out.writer, .site, "<svg/>", "1 peer declared.");
    try testing.expect(std.mem.find(u8, out.written(), "data-burin-action=\"map-scope:site\" aria-pressed=\"true\"") != null);
    try testing.expect(std.mem.find(u8, out.written(), "1 peer declared.") != null);
}

fn renderOnce(gpa: Allocator, json: []const u8) !void {
    gpa.free(try renderJson(gpa, json));
}

test "out of memory is reported, not hidden" {
    try testing.checkAllAllocationFailures(testing.allocator, renderOnce, .{
        \\{"view":"consent","request":{"request_id":1,"action_name":"a","destination_origin":"d","sanitized_args_json":"{}"}}
    });
}

test "modelList escapes option values and handles empty slices" {
    var empty: Writer.Allocating = .init(testing.allocator);
    defer empty.deinit();
    try modelList(&empty.writer, &.{});
    try testing.expectEqualStrings("<datalist id=\"awb-models\"></datalist>", empty.written());

    var out: Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try modelList(&out.writer, &.{ "a/b", "<x\"&>" });
    try testing.expectEqualStrings(
        "<datalist id=\"awb-models\"><option value=\"a/b\"></option><option value=\"&lt;x&quot;&amp;&gt;\"></option></datalist>",
        out.written(),
    );
}
