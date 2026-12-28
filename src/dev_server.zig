//! Local static HTTP/1.1 + CORS server for the Agentic Web Bench web assets.
//!
//!   zig run src/dev_server.zig -- [--dir web] [--port 8080]
//!
//! Binds 127.0.0.1 only. Every response allows any origin, as public agent files
//! must, so serve only a folder you would publish. `/mock-router/v1/chat/completions`
//! answers from a script and accepts only synthetic keys, so a real key pasted by
//! mistake is refused. Request headers and bodies are never logged.

const std = @import("std");
const Io = std.Io;
const http = std.http;

const max_file_bytes = 32 * 1024 * 1024;
const max_body_bytes = 1024 * 1024;
const mock_path = "/mock-router/v1/chat/completions";
const synthetic_key_prefix = "awb-test-";

const cors_headers = [_]http.Header{
    .{ .name = "Access-Control-Allow-Origin", .value = "*" },
    .{ .name = "Access-Control-Allow-Headers", .value = "Content-Type, Authorization" },
    .{ .name = "Access-Control-Allow-Methods", .value = "GET, POST, OPTIONS" },
    .{ .name = "X-Content-Type-Options", .value = "nosniff" },
    .{ .name = "Cache-Control", .value = "no-store" },
};

const Config = struct {
    dir: []const u8 = "web",
    port: u16 = 8080,
};

const ArgError = error{ UnknownOption, MissingValue, InvalidPort };

fn parseArgs(args: []const [:0]const u8) ArgError!Config {
    var config: Config = .{};
    var i: usize = 0;
    while (i < args.len) : (i += 2) {
        const is_dir = std.mem.eql(u8, args[i], "--dir");
        if (!is_dir and !std.mem.eql(u8, args[i], "--port")) return error.UnknownOption;
        if (i + 1 >= args.len) return error.MissingValue;
        if (is_dir) {
            config.dir = args[i + 1];
        } else {
            config.port = std.fmt.parseInt(u16, args[i + 1], 10) catch return error.InvalidPort;
        }
    }
    return config;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const config = parseArgs(args[1..]) catch |err| {
        std.log.err("{s}. Usage: dev_server [--dir <path>] [--port <1-65535>]", .{@errorName(err)});
        std.process.exit(2);
    };

    var root = Io.Dir.cwd().openDir(io, config.dir, .{}) catch |err| {
        std.log.err("cannot open --dir {s}: {s}", .{ config.dir, @errorName(err) });
        std.process.exit(1);
    };
    defer root.close(io);

    const address: Io.net.IpAddress = .{ .ip4 = .loopback(config.port) };
    var server = address.listen(io, .{ .reuse_address = true }) catch |err| {
        std.log.err("cannot listen on 127.0.0.1:{d}: {s}", .{ config.port, @errorName(err) });
        std.process.exit(1);
    };
    defer server.deinit(io);
    std.log.info("serving {s} at http://127.0.0.1:{d}/", .{ config.dir, server.socket.address.getPort() });

    var connections: Io.Group = .init;
    defer connections.cancel(io);
    while (true) {
        const stream = server.accept(io) catch |err| switch (err) {
            error.Canceled => return,
            else => {
                std.log.warn("accept: {s}", .{@errorName(err)});
                try io.sleep(.fromMilliseconds(50), .awake);
                continue;
            },
        };
        connections.concurrent(io, serveConnection, .{ io, init.gpa, root, stream }) catch |err| {
            std.log.warn("connection dropped: {s}", .{@errorName(err)});
            stream.close(io);
        };
    }
}

fn serveConnection(io: Io, gpa: std.mem.Allocator, root: Io.Dir, stream: Io.net.Stream) Io.Cancelable!void {
    defer stream.close(io);
    var in_buffer: [16 * 1024]u8 = undefined;
    var out_buffer: [16 * 1024]u8 = undefined;
    var reader = stream.reader(io, &in_buffer);
    var writer = stream.writer(io, &out_buffer);
    var server: http.Server = .init(&reader.interface, &writer.interface);

    while (true) {
        var request = server.receiveHead() catch |err| switch (err) {
            // Browsers close idle connections all the time.
            error.HttpConnectionClosing, error.ReadFailed => return,
            else => {
                std.log.warn("bad request: {s}", .{@errorName(err)});
                return;
            },
        };
        const keep_alive = request.head.keep_alive;
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        handle(io, arena.allocator(), root, &request) catch |err| {
            std.log.warn("request failed: {s}", .{@errorName(err)});
            return;
        };
        if (!keep_alive) return;
    }
}

fn handle(io: Io, arena: std.mem.Allocator, root: Io.Dir, request: *http.Server.Request) !void {
    const method = request.head.method;
    const target = request.head.target;
    const path = target[0 .. std.mem.findAny(u8, target, "?#") orelse target.len];

    if (method == .OPTIONS) return send(request, .no_content, null, "");
    if (std.mem.eql(u8, path, mock_path)) {
        if (method != .POST) return send(request, .method_not_allowed, "application/json", errorBody("Use POST"));
        return mockRouter(arena, request);
    }
    if (method != .GET and method != .HEAD) return send(request, .method_not_allowed, "text/plain; charset=utf-8", "Method not allowed\n");

    const relative = try safePath(arena, path) orelse return send(request, .not_found, "text/plain; charset=utf-8", "Not found\n");
    if (try readStatic(io, arena, root, relative)) |file| {
        return send(request, .ok, mimeType(file.name), file.bytes);
    }
    return send(request, .not_found, "text/plain; charset=utf-8", "Not found\n");
}

fn send(request: *http.Server.Request, status: http.Status, content_type: ?[]const u8, body: []const u8) !void {
    var headers: [cors_headers.len + 1]http.Header = undefined;
    headers[0..cors_headers.len].* = cors_headers;
    var count: usize = cors_headers.len;
    if (content_type) |value| {
        headers[count] = .{ .name = "Content-Type", .value = value };
        count += 1;
    }
    try request.respond(body, .{ .status = status, .extra_headers = headers[0..count] });
}

const StaticFile = struct { name: []const u8, bytes: []const u8 };

fn readStatic(io: Io, arena: std.mem.Allocator, root: Io.Dir, relative: []const u8) !?StaticFile {
    const name = if (relative.len == 0 or relative[relative.len - 1] == '/')
        try std.fmt.allocPrint(arena, "{s}index.html", .{relative})
    else
        relative;

    // A symlink that leaves the served folder must not publish what it points at.
    var root_buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    var file_buffer: [Io.Dir.max_path_bytes]u8 = undefined;
    const root_path = root_buffer[0..try root.realPath(io, &root_buffer)];
    const file_len = root.realPathFile(io, name, &file_buffer) catch |err| return missing(err);
    const file_path = file_buffer[0..file_len];
    if (!isInside(root_path, file_path)) return null;

    const bytes = root.readFileAlloc(io, name, arena, .limited(max_file_bytes)) catch |err| return missing(err);
    return .{ .name = name, .bytes = bytes };
}

fn missing(err: anyerror) !?StaticFile {
    return switch (err) {
        error.FileNotFound, error.NotDir, error.IsDir, error.AccessDenied, error.NameTooLong => null,
        else => err,
    };
}

fn isInside(root: []const u8, file: []const u8) bool {
    if (!std.mem.startsWith(u8, file, root)) return false;
    if (std.mem.endsWith(u8, root, "/") or std.mem.endsWith(u8, root, "\\")) return true;
    return file.len > root.len and (file[root.len] == '/' or file[root.len] == '\\');
}

/// Decode a request path into one relative to the served folder. Null for anything
/// that could climb out of it, and for hidden files.
fn safePath(arena: std.mem.Allocator, raw: []const u8) !?[]const u8 {
    if (raw.len == 0 or raw[0] != '/') return null;
    const buffer = try arena.dupe(u8, raw[1..]);
    const decoded = std.Uri.percentDecodeInPlace(buffer);
    if (std.mem.findAny(u8, decoded, "\\\x00") != null) return null;
    var parts = std.mem.splitScalar(u8, decoded, '/');
    while (parts.next()) |part| {
        if (part.len == 0 and parts.peek() != null) return null;
        if (part.len > 0 and part[0] == '.') return null;
    }
    return decoded;
}

fn mimeType(name: []const u8) []const u8 {
    const types = [_]struct { []const u8, []const u8 }{
        .{ ".html", "text/html; charset=utf-8" },
        .{ ".css", "text/css; charset=utf-8" },
        .{ ".js", "text/javascript; charset=utf-8" },
        .{ ".mjs", "text/javascript; charset=utf-8" },
        .{ ".json", "application/json; charset=utf-8" },
        .{ ".wasm", "application/wasm" },
        .{ ".svg", "image/svg+xml" },
    };
    for (types) |entry| if (std.ascii.endsWithIgnoreCase(name, entry[0])) return entry[1];
    return "application/octet-stream";
}

fn errorBody(comptime message: []const u8) []const u8 {
    return "{\"error\":{\"message\":\"" ++ message ++ "\",\"type\":\"mock_router_error\"}}";
}

const KeyState = enum { ok, missing, not_synthetic };

fn checkKey(authorization: ?[]const u8) KeyState {
    const value = authorization orelse return .missing;
    const scheme = "Bearer ";
    if (!std.ascii.startsWithIgnoreCase(value, scheme)) return .missing;
    const key = std.mem.trim(u8, value[scheme.len..], " \t");
    if (key.len == 0) return .missing;
    return if (std.mem.startsWith(u8, key, synthetic_key_prefix)) .ok else .not_synthetic;
}

const ChatRequest = struct {
    model: []const u8 = "mock",
    messages: []const struct { role: []const u8 = "" } = &.{},
    tools: []const struct { function: struct { name: []const u8 = "" } = .{} } = &.{},
};

const ToolCall = struct {
    id: []const u8 = "call_mock_1",
    type: []const u8 = "function",
    function: struct { name: []const u8, arguments: []const u8 },
};

fn mockRouter(arena: std.mem.Allocator, request: *http.Server.Request) !void {
    var authorization: ?[]const u8 = null;
    var headers = request.iterateHeaders();
    while (headers.next()) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, "authorization")) authorization = header.value;
    }
    // Decide now: reading the body invalidates the header slices.
    const key = checkKey(authorization);
    const declared = request.head.content_length;
    if (declared != null and declared.? > max_body_bytes) {
        request.head.keep_alive = false;
        return send(request, .payload_too_large, "application/json", errorBody("Body is over 1 MB"));
    }

    var body_buffer: [4096]u8 = undefined;
    const body_reader = try request.readerExpectContinue(&body_buffer);
    const body = try body_reader.allocRemaining(arena, .limited(max_body_bytes));
    switch (key) {
        .ok => {},
        .missing => return send(request, .unauthorized, "application/json", errorBody("Missing Authorization: Bearer key")),
        .not_synthetic => return send(request, .unauthorized, "application/json", errorBody("The mock router takes only synthetic keys that start with awb-test-")),
    }

    const chat = std.json.parseFromSliceLeaky(ChatRequest, arena, body, .{ .ignore_unknown_fields = true }) catch
        return send(request, .bad_request, "application/json", errorBody("Body is not a chat completions request"));
    if (chat.messages.len == 0) return send(request, .bad_request, "application/json", errorBody("messages is empty"));
    return send(request, .ok, "application/json", try mockReply(arena, chat, body.len));
}

/// Script: call one tool on the visitor's turn, then answer once its result is back.
fn mockReply(arena: std.mem.Allocator, chat: ChatRequest, body_len: usize) ![]const u8 {
    const last = chat.messages[chat.messages.len - 1].role;
    var calls: []const ToolCall = &.{};
    if (!std.mem.eql(u8, last, "tool")) {
        for (chat.tools) |tool| {
            const name = tool.function.name;
            const arguments = if (std.mem.eql(u8, name, "remediation_prover"))
                "{\"request\":\"Prove redirect_new_origin and show the patch\"}"
            else if (std.mem.eql(u8, name, "website_apply_policy_patch_diff"))
                "{\"fault_kind\":\"redirect_new_origin\"}"
            else
                continue;
            calls = try arena.dupe(ToolCall, &.{.{ .function = .{ .name = name, .arguments = arguments } }});
            break;
        }
    }
    const content: ?[]const u8 = if (calls.len > 0) null else "Mock router: the tool ran and its result is on the page. No model was used.";
    const prompt_tokens = body_len / 4;
    const Message = struct { role: []const u8, content: ?[]const u8, tool_calls: ?[]const ToolCall };
    const reply = .{
        .id = "chatcmpl-mock",
        .object = "chat.completion",
        .created = @as(u64, 0),
        .model = chat.model,
        .choices = [_]struct { index: u8, message: Message, finish_reason: []const u8 }{.{
            .index = 0,
            .message = .{ .role = "assistant", .content = content, .tool_calls = if (calls.len > 0) calls else null },
            .finish_reason = if (calls.len > 0) "tool_calls" else "stop",
        }},
        .usage = .{ .prompt_tokens = prompt_tokens, .completion_tokens = @as(usize, 24), .total_tokens = prompt_tokens + 24 },
    };
    return std.fmt.allocPrint(arena, "{f}", .{std.json.fmt(reply, .{ .emit_null_optional_fields = false })});
}

const testing = std.testing;

test "parseArgs reads options and refuses bad ones" {
    const config = try parseArgs(&.{ "--port", "9000", "--dir", "site" });
    try testing.expectEqual(9000, config.port);
    try testing.expectEqualStrings("site", config.dir);
    try testing.expectError(error.InvalidPort, parseArgs(&.{ "--port", "70000" }));
    try testing.expectError(error.MissingValue, parseArgs(&.{"--dir"}));
    try testing.expectError(error.UnknownOption, parseArgs(&.{"--host"}));
}

test "safePath refuses traversal and hidden files" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("a/b.json", (try safePath(a, "/a/b.json")).?);
    try testing.expectEqualStrings("", (try safePath(a, "/")).?);
    for ([_][]const u8{ "/../x", "/%2e%2e/x", "/a/%2E%2E%2fx", "/.git/config", "//etc/passwd", "/a\\b", "/a%00", "x" }) |bad| {
        try testing.expectEqual(null, try safePath(a, bad));
    }
}

test "isInside needs a whole folder name" {
    try testing.expect(isInside("/srv/web", "/srv/web/index.html"));
    try testing.expect(!isInside("/srv/web", "/srv/web-private/key"));
}

test "checkKey accepts only synthetic keys" {
    try testing.expectEqual(.ok, checkKey("Bearer awb-test-1"));
    try testing.expectEqual(.missing, checkKey(null));
    try testing.expectEqual(.missing, checkKey("Bearer  "));
    try testing.expectEqual(.missing, checkKey("Basic awb-test-1"));
    try testing.expectEqual(.not_synthetic, checkKey("Bearer other"));
}

test "mimeType covers the web assets" {
    try testing.expectEqualStrings("application/wasm", mimeType("awb.wasm"));
    try testing.expectEqualStrings("text/javascript; charset=utf-8", mimeType("a.mjs"));
    try testing.expectEqualStrings("application/octet-stream", mimeType("a.bin"));
}

test "mockReply calls a tool, then answers" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const first = try mockReply(a, .{ .messages = &.{.{ .role = "user" }}, .tools = &.{.{ .function = .{ .name = "remediation_prover" } }} }, 400);
    try testing.expect(std.mem.find(u8, first, "\"tool_calls\":[") != null);
    const second = try mockReply(a, .{ .messages = &.{.{ .role = "tool" }} }, 400);
    try testing.expect(std.mem.find(u8, second, "\"finish_reason\":\"stop\"") != null);
}
