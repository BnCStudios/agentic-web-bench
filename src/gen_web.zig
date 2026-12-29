//! Generates static `index.html` and `_burin/components.css` purely from `src/ui_app.zig`
//! via `burin.ui.web`. Zero hand-written HTML or CSS files live in the repo.

const std = @import("std");
const burin = @import("burin");
const fragments = @import("ui_fragments.zig");
const ui_app = @import("ui_app.zig");

pub fn main(init: std.process.Init) !void {
    const alloc = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(alloc);
    const out_dir = if (args.len > 1) args[1] else "zig-out/web";

    const cwd = std.Io.Dir.cwd();
    const css_dir = try std.fs.path.join(alloc, &.{ out_dir, "_burin" });
    try cwd.createDirPath(io, css_dir);

    var html_out: std.Io.Writer.Allocating = .init(alloc);
    try writePage(alloc, &html_out.writer);

    var css_out: std.Io.Writer.Allocating = .init(alloc);
    defer css_out.deinit();
    try burin.ui.web.stylesheet(ui_app.app, &css_out.writer);
    try writePalette(&css_out.writer);
    try css_out.writer.writeAll(page_rules);

    const html_path = try std.fs.path.join(alloc, &.{ out_dir, "index.html" });
    try cwd.writeFile(io, .{ .sub_path = html_path, .data = html_out.written() });
    const css_path = try std.fs.path.join(alloc, &.{ out_dir, "_burin/components.css" });
    try cwd.writeFile(io, .{ .sub_path = css_path, .data = css_out.written() });
}

/// Every script and style is a file of this site. `'wasm-unsafe-eval'` lets the page compile
/// `awb.wasm`; it allows no JavaScript `eval`.
const content_policy = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; " ++
    "connect-src 'self' https:; img-src 'self' data: blob:; font-src 'self'; base-uri 'none'; " ++
    "form-action 'none'; object-src 'none';";

/// Bounds every request, including the model's answer, because the host has one limit for all.
const fetch_timeout_ms = "60000";

/// Burin's own `documentWithOptions` has no place for a policy, for the host script's settings or
/// for a `<dialog>`, so this writes the document around Burin's `workspace`.
fn writePage(alloc: std.mem.Allocator, out: *std.Io.Writer) !void {
    const app = ui_app.app;
    try burin.ui.validate(app);
    const doc: burin.html.Document = .{ .title = app.pages[0].title };
    try doc.openHead(out);
    try out.writeAll("<meta http-equiv=\"Content-Security-Policy\" content=\"" ++ content_policy ++ "\">" ++
        "<meta name=\"color-scheme\" content=\"light\"><meta name=\"theme-color\" content=\"#faf9f5\">" ++
        "<link rel=\"agent-manifest\" href=\"./agent-manifest.json\">" ++
        "<link rel=\"stylesheet\" href=\"./_burin/components.css\">" ++
        "<script type=\"module\" src=\"./_burin/burin_dom_effects.mjs\" data-burin-dom-wasm=\"./awb.wasm\" " ++
        "data-burin-fetch-timeout-ms=\"" ++ fetch_timeout_ms ++ "\"></script>");
    try doc.openBody(out);
    try out.writeAll("<div class=\"burin\">");
    var workspace: std.Io.Writer.Allocating = .init(alloc);
    const state: burin.ui.State = .{ .page = 0 };
    try burin.ui.web.workspace(app, &state, &workspace.writer, .{});
    try writeBound(out, workspace.written());
    const dialog = fragments.consent_dialog;
    try out.writeAll("<dialog id=\"" ++ dialog ++ "\" aria-labelledby=\"" ++ dialog ++ "-title\"></dialog></div>");
    try doc.end(out);
}

/// Copies Burin's HTML and turns the attribute names of `src/ui_app.zig` into the ones that the
/// DOM host and the browser read. Burin escapes every quote in a value, so ` data-x="` can only
/// be an attribute.
fn writeBound(out: *std.Io.Writer, markup: []const u8) !void {
    const names = [_]struct { []const u8, []const u8 }{
        .{ " data-awb-action=\"", " data-burin-action=\"" },
        .{ " data-awb-placeholder=\"", " placeholder=\"" },
        .{ " data-awb-describedby=\"", " aria-describedby=\"" },
        .{ " data-awb-live=\"", " aria-live=\"" },
        .{ " data-awb-list=\"", " list=\"" },
        .{ " data-awb-autocomplete=\"", " autocomplete=\"" },
    };
    const role = " data-role-id=\"";
    var rest = markup;
    scan: while (rest.len > 0) {
        if (rest[0] == ' ') {
            for (names) |name| if (std.mem.startsWith(u8, rest, name[0])) {
                try out.writeAll(name[1]);
                rest = rest[name[0].len..];
                continue :scan;
            };
            if (std.mem.startsWith(u8, rest, role)) {
                const value = rest[role.len..][0 .. std.mem.findScalar(u8, rest[role.len..], '"').? + 1];
                try out.print(" id=\"{s}{s}{s}", .{ value, role, value });
                rest = rest[role.len + value.len ..];
                continue;
            }
        }
        try out.writeByte(rest[0]);
        rest = rest[1..];
    }
}

test "the page has one script, a policy before it, and every id the controller uses" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    var out: std.Io.Writer.Allocating = .init(arena.allocator());
    try writePage(arena.allocator(), &out.writer);
    const page = out.written();
    try std.testing.expectEqual(1, std.mem.count(u8, page, "<script"));
    try std.testing.expect(std.mem.find(u8, page, content_policy).? < std.mem.find(u8, page, "<script").?);
    try std.testing.expect(std.mem.find(u8, page, "data-awb-action") == null);
    try std.testing.expect(std.mem.find(u8, page, "data-awb-list") == null);
    try std.testing.expect(std.mem.find(u8, page, "data-awb-autocomplete") == null);
    try std.testing.expect(std.mem.find(u8, page, "list=\"awb-models\"") != null);
    try std.testing.expect(std.mem.find(u8, page, "autocomplete=\"off\"") != null);
    try std.testing.expect(std.mem.find(u8, page, " style=\"") == null);
    for ([_][]const u8{
        "router",             "load-models",  "model",            "awb-model-list",   "api-key",     "key-save",
        "site-url",           "audit-button", "save-button",      "fault",            "seed",        "fuzz-button",
        "guard-button",       "message",      "send",             "awb-header-links", "awb-tabs",    "view-audit",
        "view-prover",        "view-map",     "awb-key-status",   "awb-url-status",   "awb-presets", "awb-audit",
        "awb-prover-context", "awb-prover",   "awb-guard-action", "awb-guard-status", "awb-trace",   "awb-peer-map",
        "awb-chat-log",       "awb-consent",
    }) |id| {
        const attribute = try std.fmt.allocPrint(arena.allocator(), " id=\"{s}\"", .{id});
        try std.testing.expectEqual(1, std.mem.count(u8, page, attribute));
    }
}

/// Publishes the colors of `src/ui_app.zig` as `--awb-*` for the rules below.
fn writePalette(w: *std.Io.Writer) !void {
    try w.writeAll(":root{");
    for (ui_app.palette) |c| try w.print("--awb-{s}:#{x:0>6};", .{ c.name, c.rgba >> 8 });
    try w.writeAll("--awb-mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace}\n");
}

/// What `burin.ui.Style` cannot express, and the classes that `src/ui_fragments.zig` uses.
/// Follows the generated rules, so equal selectors here win.
const page_rules =
    \\:root { background: var(--awb-paper); scrollbar-color: #cfc9bc transparent; }
    \\.burin { overflow-wrap: break-word; font-variant-numeric: tabular-nums; }
    \\.burin #awb-header-links { display: contents; }
    \\.burin .awb-header-nav { display: flex; align-items: center; gap: 16px; position: relative; }
    \\.burin .awb-header-nav > a { font-size: 13px; color: var(--awb-muted); text-decoration: none; }
    \\.burin .awb-header-nav > a:hover { color: var(--awb-accent); text-decoration: underline; }
    \\.burin .awb-ci-pop { position: relative; --burin-inset: 0px; background: none; border: 0; border-radius: 0; padding: 0; min-height: 0; }
    \\.burin .awb-ci-pop > summary { list-style: none; cursor: pointer; font-size: 13px; color: var(--awb-muted); min-height: 0; padding: 0; }
    \\.burin .awb-ci-pop > summary::-webkit-details-marker { display: none; }
    \\.burin .awb-ci-pop > summary:hover { color: var(--awb-accent); }
    \\.burin .awb-ci-card { position: absolute; right: 0; top: calc(100% + 8px); z-index: 20; width: min(460px, calc(100vw - 48px)); padding: 14px; background: var(--awb-surface); border: 1px solid var(--awb-border); border-radius: 6px; box-shadow: 0 8px 24px rgba(23, 27, 30, 0.12); display: flex; flex-direction: column; gap: 10px; }
    \\.burin .awb-ci-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
    \\.burin .awb-ci-head button { height: 28px; padding: 0 10px; font-size: 12px; }
    \\.burin #awb-tabs { display: contents; }
    \\.burin .awb-tabs { display: flex; gap: 24px; border-bottom: 1px solid var(--awb-border); }
    \\.burin .awb-tabs button { background: none; border: 0; border-bottom: 2px solid transparent; border-radius: 0; color: var(--awb-muted); font-size: 14px; font-weight: 500; height: 38px; padding: 0 2px; margin-bottom: -1px; cursor: pointer; }
    \\.burin .awb-tabs button:hover { background: none; border-color: var(--awb-border); color: var(--awb-ink); }
    \\.burin .awb-tabs button[aria-current="true"] { color: var(--awb-ink); font-weight: 600; border-bottom-color: var(--awb-accent); }
    \\.burin :is(#view-audit, #view-prover, #view-map) { display: contents; }
    \\.burin main:has(#tab-audit[aria-current="true"]) :is(#view-prover, #view-map),
    \\.burin main:has(#tab-prover[aria-current="true"]) :is(#view-audit, #view-map),
    \\.burin main:has(#tab-map[aria-current="true"]) :is(#view-audit, #view-prover) { display: none; }
    \\.burin .awb-ev { display: inline-block; margin-top: 4px; font-family: var(--awb-mono); font-size: 11px; color: var(--awb-muted); background: var(--awb-input); padding: 1px 6px; border-radius: 3px; overflow-wrap: anywhere; }
    \\.burin .awb-sim-link { background: none; border: 0; padding: 0; height: auto; min-height: 0; color: var(--awb-accent); font-size: 12px; font-weight: 600; cursor: pointer; margin-left: 8px; }
    \\.burin .awb-sim-link:hover { background: none; border: 0; text-decoration: underline; }
    \\.burin .awb-back { background: none; border: 0; padding: 0; height: auto; min-height: 0; color: var(--awb-accent); font-size: 13px; font-weight: 500; cursor: pointer; align-self: flex-start; }
    \\.burin .awb-back:hover { background: none; border: 0; text-decoration: underline; }
    \\.burin .awb-toggle { display: inline-flex; gap: 4px; padding: 2px; border: 1px solid var(--awb-border); border-radius: 4px; background: var(--awb-input); align-self: flex-start; }
    \\.burin .awb-toggle button { height: 28px; padding: 0 10px; font-size: 12px; font-weight: 500; background: none; border: 0; color: var(--awb-muted); border-radius: 3px; cursor: pointer; }
    \\.burin .awb-toggle button:hover { background: none; color: var(--awb-ink); }
    \\.burin .awb-toggle button[aria-pressed="true"] { background: var(--awb-surface); color: var(--awb-ink); font-weight: 600; box-shadow: 0 1px 2px rgba(23, 27, 30, 0.08); }
    \\.burin #awb-model-list { display: none; }
    \\.burin h1 { letter-spacing: -0.025em; margin: 8px 0 0; }
    \\.burin small { line-height: 1.45; }
    \\.burin main > .row { align-items: baseline; padding-bottom: 12px; border-bottom: 1px solid var(--awb-border); }
    \\.burin main > .column { gap: 8px; margin-bottom: 8px; }
    \\.burin main > .column > p { max-width: 76ch; color: var(--awb-muted); }
    \\.burin article > small { max-width: 90ch; }
    \\.burin label { font-size: 12px; font-weight: 400; color: var(--awb-muted); }
    \\.burin :is(select, input, textarea) { margin-top: 4px; }
    \\.burin :is(input, textarea)::placeholder { color: var(--awb-muted); opacity: 1; }
    \\/* Selects carry 4px of native inset, so 8px here lines their text up with the 12px inputs. */
    \\.burin input { height: 36px; padding: 0 12px; }
    \\.burin select { height: 36px; padding: 0 8px; }
    \\.burin textarea { padding: 8px 12px; }
    \\.burin :is(input[name="model"], input[name="seed"], input[name="site_url"]) { font-family: var(--awb-mono); }
    \\.burin article > .row { align-items: center; }
    \\.burin article { scroll-margin-top: 24px; }
    \\.burin form .row > button { align-self: flex-end; }
    \\.burin button[type] { min-width: 0; height: 36px; padding: 0 14px; white-space: nowrap; line-height: 1; transition: background-color 120ms ease, border-color 120ms ease; }
    \\.burin button:hover { box-shadow: none; background: var(--awb-accent-hover); border-color: var(--awb-accent-hover); }
    \\.burin button:is([data-burin-style], .awb-btn-secondary):hover { background: var(--awb-accent-tint); border-color: var(--awb-accent); }
    \\.burin button:disabled { opacity: 0.5; cursor: default; }
    \\.burin :focus-visible { outline: 2px solid var(--awb-accent); outline-offset: 2px; }
    \\.burin main > section > details > summary { font-size: 15px; font-weight: 600; }
    \\/* The open summary keeps 16px below its text; pull the content up to a 12px gap. */
    \\.burin main > section > details > .column { margin-top: -4px; gap: 12px; }
    \\.burin main > :is(.column, section) small { line-height: inherit; }
    \\.burin [data-burin-region] > :is(small, span) { display: block; font-size: 13px; line-height: 1.45; }
    \\.burin pre[data-burin-code] { padding: 12px; max-height: 240px; overflow: auto; scrollbar-width: thin; border-radius: 4px; background: var(--awb-input); border: 1px solid var(--awb-border); color: var(--awb-ink); font-size: 12px; line-height: 1.5; white-space: pre-wrap; overflow-wrap: break-word; }
    \\
    \\.burin .awb-stack { display: flex; flex-direction: column; gap: 12px; }
    \\.burin .awb-line { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
    \\.burin .awb-muted { color: var(--awb-muted); font-size: 13px; font-weight: 400; }
    \\.burin .awb-mono { font-family: var(--awb-mono); font-size: 12px; }
    \\.burin .awb-pass { color: var(--awb-pass); }
    \\.burin .awb-warn { color: var(--awb-warn); }
    \\.burin .awb-fail { color: var(--awb-fail); }
    \\.burin .awb-info { color: var(--awb-muted); }
    \\
    \\.burin .awb-btn-secondary { background: var(--awb-surface); color: var(--awb-ink); border: 1px solid var(--awb-control); }
    \\.burin form:has(#awb-url-status .awb-fail) input[name="site_url"] { border-color: var(--awb-fail); }
    \\.burin #awb-url-status:empty { margin-top: -8px; }
    \\
    \\.burin .awb-counts { display: flex; flex-wrap: wrap; gap: 16px; font-family: var(--awb-mono); font-size: 13px; font-weight: 600; }
    \\.burin :is(.awb-group, .awb-details) { --burin-inset: 0px; background: none; border: 0; border-radius: 0; padding: 0; min-height: 0; }
    \\.burin :is(.awb-group, .awb-details) > summary { min-height: 0; }
    \\.burin .awb-group { border-top: 1px solid var(--awb-border); }
    \\.burin .awb-group > summary { padding: 9px 0; font-size: 13px; font-weight: 600; color: var(--awb-ink); }
    \\.burin .awb-group > summary > span { margin-left: 8px; font-weight: 400; }
    \\.burin .awb-finding { display: grid; grid-template-columns: 44px 108px minmax(0, 1fr); gap: 12px; padding: 6px 0 6px 16px; font-size: 13px; }
    \\.burin .awb-finding > .awb-mono { line-height: 20px; }
    \\.burin .awb-finding p { font-size: 13px; }
    \\
    \\.burin .awb-headline { font-size: 15px; font-weight: 600; color: var(--awb-ink); margin-right: 8px; }
    \\
    \\.burin .awb-table { width: 100%; border-collapse: collapse; table-layout: fixed; font-size: 14px; line-height: 20px; }
    \\.burin .awb-table :is(th, td) { padding: 8px 12px; border-bottom: 1px solid var(--awb-border); text-align: left; vertical-align: top; }
    \\.burin .awb-table th { color: var(--awb-muted); font-size: 12px; font-weight: 600; }
    \\.burin .awb-table :is(th, td):first-child { padding-left: 0; width: 28%; }
    \\.burin .awb-table td.awb-mono { font-size: 13px; }
    \\.burin .awb-table strong { display: block; font-weight: 600; }
    \\.burin .awb-table strong::first-letter { text-transform: uppercase; }
    \\.burin .awb-table .awb-cell-fail { background: var(--awb-fail-tint); }
    \\.burin .awb-table .awb-cell-pass { background: var(--awb-pass-tint); }
    \\.burin .awb-details > summary { font-size: 13px; color: var(--awb-muted); }
    \\.burin .awb-details > pre[data-burin-code] { margin-top: 8px; }
    \\.burin .awb-repro { position: relative; }
    \\.burin .awb-repro > .awb-details > summary { padding-right: 120px; font-size: 15px; font-weight: 600; line-height: 36px; color: var(--awb-ink); }
    \\.burin .awb-repro > section { position: absolute; top: 0; right: 0; }
    \\.burin .awb-map { max-width: 100%; height: auto; border: 1px solid var(--awb-border); border-radius: 4px; background: var(--awb-surface); }
    \\
    \\/* Only the chat log gives way when the panel is full. */
    \\.burin .workspace > aside > :not(#awb-chat-log) { flex-shrink: 0; }
    \\/* Reversed with one child, so the log stays scrolled to the newest message. */
    \\.burin #awb-chat-log { display: flex; flex-direction: column-reverse; max-height: 360px; padding: 12px 0; overflow-y: auto; border: solid var(--awb-border); border-width: 1px 0; }
    \\.burin #awb-chat-log:empty { padding: 0; border-bottom-width: 0; }
    \\.burin .awb-log { display: flex; flex-direction: column; gap: 8px; }
    \\/* Each message brings the empty region that the next one fills. */
    \\.burin .awb-log [data-burin-region] { display: contents; }
    \\.burin .awb-msg { padding: 8px 12px; border-radius: 4px; border: 1px solid var(--awb-border); background: var(--awb-surface); font-size: 13px; white-space: pre-wrap; }
    \\.burin .awb-msg > small { display: block; font-size: 12px; }
    \\.burin .awb-msg-user { background: var(--awb-input); }
    \\
    \\#awb-consent::backdrop { background: rgba(23, 27, 30, 0.32); }
    \\.burin #awb-consent { width: min(560px, calc(100vw - 32px)); padding: 24px; background: var(--awb-surface); color: var(--awb-ink); border: 1px solid var(--awb-border); border-radius: 6px; box-shadow: 0 8px 24px rgba(23, 27, 30, 0.12); }
    \\/* The dialog moves focus itself, which :focus-visible skips after a mouse click. */
    \\.burin #awb-consent button:focus { outline: 2px solid var(--awb-accent); outline-offset: 2px; }
    \\.burin #awb-consent h2 { font-size: 18px; font-weight: 600; color: var(--awb-ink); }
    \\.burin #awb-consent dl { display: grid; grid-template-columns: 88px minmax(0, 1fr); gap: 8px 16px; margin: 16px 0; font-size: 14px; }
    \\.burin #awb-consent dt { color: var(--awb-muted); }
    \\.burin #awb-consent dd { margin: 0; overflow-wrap: anywhere; }
    \\.burin #awb-consent .awb-details { margin-top: 12px; }
    \\.burin #awb-consent .awb-actions { display: flex; justify-content: flex-end; gap: 12px; margin-top: 16px; }
    \\
    \\@media (min-width: 980px) {
    \\  .burin .workspace > aside { position: sticky; top: 24px; max-height: calc(100vh - 48px); overflow-y: auto; }
    \\  .burin #awb-chat-log { flex: 0 1 auto; max-height: none; }
    \\}
    \\@media (max-width: 719px) {
    \\  .burin .awb-finding { grid-template-columns: 44px minmax(0, 1fr); }
    \\  .burin .awb-finding > div { grid-column: 1 / -1; }
    \\  .burin form .row > button { align-self: stretch; }
    \\}
    \\@media (prefers-reduced-motion: reduce) {
    \\  .burin *, .burin *::before, .burin *::after { transition: none; animation: none; scroll-behavior: auto; }
    \\}
    \\
;
