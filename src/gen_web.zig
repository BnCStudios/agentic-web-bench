//! Generates static `index.html` and `_burin/components.css` purely from `src/ui_app.zig`
//! via `burin.ui.web`. Zero hand-written HTML or CSS files live in the repo.

const std = @import("std");
const burin = @import("burin");
const ui_app = @import("ui_app.zig");

pub fn main(init: std.process.Init) !void {
    const alloc = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(alloc);
    const out_dir = if (args.len > 1) args[1] else "zig-out/web";

    const cwd = std.Io.Dir.cwd();
    const css_dir = try std.fs.path.join(alloc, &.{ out_dir, "_burin" });
    try cwd.createDirPath(io, css_dir);

    var state: burin.ui.State = .{ .page = 0 };
    var html_out: std.Io.Writer.Allocating = .init(alloc);
    defer html_out.deinit();
    try burin.ui.web.documentWithOptions(ui_app.app, &state, &html_out.writer, .{
        .navigation = false,
        .fragments = false,
        .stylesheet_href = "./_burin/components.css",
        .manifest_href = "./agent-manifest.json",
        .module_scripts = &.{"./awb_bridge.mjs"},
    });

    var css_out: std.Io.Writer.Allocating = .init(alloc);
    defer css_out.deinit();
    try burin.ui.web.stylesheet(ui_app.app, &css_out.writer);

    const html_path = try std.fs.path.join(alloc, &.{ out_dir, "index.html" });
    try cwd.writeFile(io, .{ .sub_path = html_path, .data = html_out.written() });
    const css_path = try std.fs.path.join(alloc, &.{ out_dir, "_burin/components.css" });
    try cwd.writeFile(io, .{ .sub_path = css_path, .data = css_out.written() });
}
