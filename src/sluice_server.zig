//! HTTP/1.1 adapter that serves the Agentic Web Bench web bundle and mock router as bytes in,
//! bytes out. It opens no socket, reads no file and logs nothing, so any transport can
//! drive it. It needs only the Zig standard library.
//!
//! With `sluice` built as `-Dprofile=core`, pass each pump event to `respondPumpEvent`:
//!
//!   while (pump.pollEvent()) |event| switch (event) {
//!       .http_request => |request| try respondPumpEvent(gpa, &pump, request, lookup),
//!       else => {},
//!   };
//!
//! Routes and policy match `dev_server.zig`: every response allows any origin, so serve
//! only files you would publish, and the mock router accepts only synthetic keys.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Status = std.http.Status;

pub const max_head_bytes = 64 * 1024;
pub const max_body_bytes = 1024 * 1024;
pub const mock_path = "/mock-router/v1/chat/completions";
pub const synthetic_key_prefix = "awb-test-";

const common_headers =
    "Access-Control-Allow-Origin: *\r\n" ++
    "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n" ++
    "Access-Control-Allow-Headers: Content-Type, Authorization\r\n" ++
    "X-Content-Type-Options: nosniff\r\n" ++
    "Cache-Control: no-store\r\n" ++
    "Connection: close\r\n";

const json_type = "application/json; charset=utf-8";
const text_type = "text/plain; charset=utf-8";

/// Finds published files by relative path, such as `index.html` or `assets/app.js`.
/// Paths are already decoded and checked. Returned bytes must stay valid until
/// `handleHttpRequest` returns. A lookup backed by a folder must also refuse symlinks
/// that leave it.
pub const StaticLookup = struct {
    context: *const anyopaque,
    findFn: *const fn (context: *const anyopaque, path: []const u8) ?[]const u8,

    pub fn find(self: StaticLookup, path: []const u8) ?[]const u8 {
        return self.findFn(self.context, path);
    }

    /// Serve a fixed list, such as files embedded with `@embedFile`.
    pub fn fromAssets(assets: *const []const Asset) StaticLookup {
        return .{ .context = @ptrCast(assets), .findFn = findAsset };
    }

    fn findAsset(context: *const anyopaque, path: []const u8) ?[]const u8 {
        const assets: *const []const Asset = @ptrCast(@alignCast(context));
        for (assets.*) |asset| if (std.mem.eql(u8, asset.path, path)) return asset.bytes;
        return null;
    }
};

pub const Asset = struct { path: []const u8, bytes: []const u8 };

/// Answer one complete HTTP/1.1 request. The caller owns the returned response bytes.
/// Bad requests get an HTTP error response; the only Zig error is `OutOfMemory`.
pub fn handleHttpRequest(allocator: Allocator, raw_request: []const u8, static_lookup: StaticLookup) Allocator.Error![]u8 {
    var arena_state: std.heap.ArenaAllocator = .init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const request = Request.parse(raw_request) catch |err| return render(allocator, parseFailure(err), false);
    const response = try route(arena, request, static_lookup);
    return render(allocator, response, std.mem.eql(u8, request.method, "HEAD"));
}

/// Answer one `HttpPump` request event. The pump frees the response once it is sent.
/// `pump` is a pointer to any type with `requestBytes` and `respondRawOwned`.
pub fn respondPumpEvent(allocator: Allocator, pump: anytype, event: anytype, static_lookup: StaticLookup) !void {
    // The response is HTTP/1.1 text, which must not go out on an HTTP/2 stream.
    if (event.stream_id > 0) return error.Http2Unsupported;
    const raw_request = pump.requestBytes(event) orelse return error.UnknownConn;
    const owned = try allocator.create(OwnedResponse);
    errdefer allocator.destroy(owned);
    const bytes = try handleHttpRequest(allocator, raw_request, static_lookup);
    errdefer allocator.free(bytes);
    owned.* = .{ .allocator = allocator, .bytes = bytes };
    try pump.respondRawOwned(event.conn_id, bytes, owned, OwnedResponse.release);
}

const OwnedResponse = struct {
    allocator: Allocator,
    bytes: []u8,

    fn release(context: *anyopaque) void {
        const self: *OwnedResponse = @ptrCast(@alignCast(context));
        const allocator = self.allocator;
        allocator.free(self.bytes);
        allocator.destroy(self);
    }
};

const ParseError = error{ BadRequest, HeadTooLarge, BodyTooLarge, UnsupportedTransferEncoding, UnsupportedVersion };

/// A parsed request. Every slice points into the raw bytes.
const Request = struct {
    method: []const u8,
    path: []const u8,
    authorization: ?[]const u8,
    body: []const u8,

    fn parse(raw: []const u8) ParseError!Request {
        const head_end = std.mem.find(u8, raw[0..@min(raw.len, max_head_bytes)], "\r\n\r\n") orelse
            return if (raw.len >= max_head_bytes) error.HeadTooLarge else error.BadRequest;
        var lines = std.mem.splitSequence(u8, raw[0..head_end], "\r\n");

        var words = std.mem.splitScalar(u8, lines.first(), ' ');
        const method = words.first();
        const target = words.next() orelse return error.BadRequest;
        const version = words.next() orelse return error.BadRequest;
        if (words.next() != null or !isToken(method) or target.len == 0 or hasControl(target)) return error.BadRequest;
        const is_http11 = std.mem.eql(u8, version, "HTTP/1.1");
        if (!is_http11 and !std.mem.eql(u8, version, "HTTP/1.0")) {
            return if (std.mem.startsWith(u8, version, "HTTP/")) error.UnsupportedVersion else error.BadRequest;
        }

        var host: ?[]const u8 = null;
        var authorization: ?[]const u8 = null;
        var length_text: ?[]const u8 = null;
        while (lines.next()) |line| {
            const colon = std.mem.findScalar(u8, line, ':') orelse return error.BadRequest;
            const name = line[0..colon];
            const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
            // The token rule also refuses folded lines and a space before the colon.
            if (!isToken(name) or hasControl(value)) return error.BadRequest;
            if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) return error.UnsupportedTransferEncoding;
            const single = if (std.ascii.eqlIgnoreCase(name, "host"))
                &host
            else if (std.ascii.eqlIgnoreCase(name, "authorization"))
                &authorization
            else if (std.ascii.eqlIgnoreCase(name, "content-length"))
                &length_text
            else
                continue;
            // Two values would let this parser and a proxy in front of it disagree.
            if (single.* != null) return error.BadRequest;
            single.* = value;
        }
        if (is_http11 and host == null) return error.BadRequest;

        const body = raw[head_end + 4 ..];
        const length = try parseLength(length_text orelse "0");
        if (length > max_body_bytes) return error.BodyTooLarge;
        if (body.len != length) return error.BadRequest;
        return .{
            .method = method,
            .path = target[0 .. std.mem.findAny(u8, target, "?#") orelse target.len],
            .authorization = authorization,
            .body = body,
        };
    }

    fn parseLength(text: []const u8) ParseError!u64 {
        if (text.len == 0) return error.BadRequest;
        // `parseInt` alone would also accept a sign and underscores.
        for (text) |c| if (!std.ascii.isDigit(c)) return error.BadRequest;
        return std.fmt.parseInt(u64, text, 10) catch error.BodyTooLarge;
    }
};

fn isToken(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |c| {
        if (!std.ascii.isAlphanumeric(c) and std.mem.findScalar(u8, "!#$%&'*+-.^_`|~", c) == null) return false;
    }
    return true;
}

fn hasControl(text: []const u8) bool {
    for (text) |c| if (std.ascii.isControl(c) and c != '\t') return true;
    return false;
}

const Response = struct {
    status: Status,
    content_type: []const u8 = text_type,
    body: []const u8 = "",
    allow: ?[]const u8 = null,
};

fn parseFailure(err: ParseError) Response {
    return switch (err) {
        error.BadRequest => .{ .status = .bad_request, .body = "Bad request\n" },
        error.HeadTooLarge => .{ .status = .request_header_fields_too_large, .body = "Request head is over 64 KB\n" },
        error.BodyTooLarge => .{ .status = .payload_too_large, .body = "Body is over 1 MB\n" },
        error.UnsupportedTransferEncoding => .{ .status = .not_implemented, .body = "Send the body with Content-Length\n" },
        error.UnsupportedVersion => .{ .status = .http_version_not_supported, .body = "Use HTTP/1.1\n" },
    };
}

fn route(arena: Allocator, request: Request, static_lookup: StaticLookup) Allocator.Error!Response {
    if (std.mem.eql(u8, request.method, "OPTIONS")) return .{ .status = .no_content };
    if (std.mem.eql(u8, request.path, mock_path)) {
        if (!std.mem.eql(u8, request.method, "POST")) {
            var refusal = mockError(.method_not_allowed, "Use POST");
            refusal.allow = "POST, OPTIONS";
            return refusal;
        }
        return mockRouter(arena, request);
    }
    if (!std.mem.eql(u8, request.method, "GET") and !std.mem.eql(u8, request.method, "HEAD")) {
        return .{ .status = .method_not_allowed, .body = "Method not allowed\n", .allow = "GET, HEAD, OPTIONS" };
    }
    const path = try safePath(arena, request.path) orelse return not_found;
    const bytes = static_lookup.find(path) orelse return not_found;
    return .{ .status = .ok, .content_type = mimeType(path), .body = bytes };
}

const not_found: Response = .{ .status = .not_found, .body = "Not found\n" };

fn render(allocator: Allocator, response: Response, head_only: bool) Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    writeResponse(&out.writer, response, head_only) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

fn writeResponse(w: *std.Io.Writer, response: Response, head_only: bool) std.Io.Writer.Error!void {
    try w.print("HTTP/1.1 {d} {s}\r\n" ++ common_headers, .{ @backingInt(response.status), response.status.phrase() orelse "" });
    if (response.allow) |methods| try w.print("Allow: {s}\r\n", .{methods});
    // A 204 response has no body, so it must not state a length.
    if (response.status == .no_content) return w.writeAll("\r\n");
    try w.print("Content-Type: {s}\r\nContent-Length: {d}\r\n\r\n", .{ response.content_type, response.body.len });
    if (!head_only) try w.writeAll(response.body);
}

/// Decode a request path into a relative file path, adding `index.html` for a folder.
/// Null for anything that could climb out of the served files, and for hidden files.
fn safePath(arena: Allocator, raw: []const u8) Allocator.Error!?[]const u8 {
    if (raw.len == 0 or raw[0] != '/') return null;
    const decoded = std.Uri.percentDecodeInPlace(try arena.dupe(u8, raw[1..]));
    if (std.mem.findScalar(u8, decoded, '\\') != null) return null;
    for (decoded) |c| if (std.ascii.isControl(c)) return null;
    var parts = std.mem.splitScalar(u8, decoded, '/');
    while (parts.next()) |part| {
        if (part.len == 0 and parts.peek() != null) return null;
        // Covers `.`, `..` and dotfiles.
        if (part.len > 0 and part[0] == '.') return null;
    }
    if (decoded.len > 0 and decoded[decoded.len - 1] != '/') return decoded;
    return try std.mem.concat(arena, u8, &.{ decoded, "index.html" });
}

fn mimeType(path: []const u8) []const u8 {
    const types = [_]struct { []const u8, []const u8 }{
        .{ ".html", "text/html; charset=utf-8" },
        .{ ".css", "text/css; charset=utf-8" },
        .{ ".js", "text/javascript; charset=utf-8" },
        .{ ".mjs", "text/javascript; charset=utf-8" },
        .{ ".json", json_type },
        .{ ".wasm", "application/wasm" },
        .{ ".svg", "image/svg+xml" },
    };
    for (types) |entry| if (std.ascii.endsWithIgnoreCase(path, entry[0])) return entry[1];
    return "application/octet-stream";
}

fn mockError(status: Status, comptime message: []const u8) Response {
    return .{
        .status = status,
        .content_type = json_type,
        .body = "{\"error\":{\"message\":\"" ++ message ++ "\",\"type\":\"mock_router_error\"}}",
    };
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
    messages: []const struct { role: []const u8 = "" } = &.{},
    tools: []const struct { function: struct { name: []const u8 = "" } = .{} } = &.{},
};

/// Script: call one known tool on the visitor's turn, then answer once its result is
/// back. Replies hold no text from the request, so a key pasted anywhere stays out.
fn mockRouter(arena: Allocator, request: Request) Allocator.Error!Response {
    switch (checkKey(request.authorization)) {
        .ok => {},
        .missing => return mockError(.unauthorized, "Missing Authorization: Bearer key"),
        .not_synthetic => return mockError(.unauthorized, "The mock router takes only synthetic keys that start with " ++ synthetic_key_prefix),
    }
    const chat = std.json.parseFromSliceLeaky(ChatRequest, arena, request.body, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return mockError(.bad_request, "Body is not a chat completions request"),
    };
    if (chat.messages.len == 0) return mockError(.bad_request, "messages is empty");

    const tool = if (std.mem.eql(u8, chat.messages[chat.messages.len - 1].role, "tool")) null else scriptedTool(chat);
    const message: Message = if (tool) |call|
        .{ .tool_calls = &.{.{ .function = call }} }
    else
        .{ .content = "Mock router: the tool ran and its result is on the page. No model was used." };
    const prompt_tokens = request.body.len / 4;
    const reply = .{
        .id = "chatcmpl-mock",
        .object = "chat.completion",
        .created = @as(u64, 0),
        .model = "mock",
        .choices = [_]struct { index: u8, message: Message, finish_reason: []const u8 }{.{
            .index = 0,
            .message = message,
            .finish_reason = if (tool != null) "tool_calls" else "stop",
        }},
        .usage = .{ .prompt_tokens = prompt_tokens, .completion_tokens = @as(usize, 24), .total_tokens = prompt_tokens + 24 },
    };
    const body = try std.fmt.allocPrint(arena, "{f}", .{std.json.fmt(reply, .{ .emit_null_optional_fields = false })});
    return .{ .status = .ok, .content_type = json_type, .body = body };
}

const Message = struct {
    role: []const u8 = "assistant",
    content: ?[]const u8 = null,
    tool_calls: ?[]const struct {
        id: []const u8 = "call_mock_1",
        type: []const u8 = "function",
        function: ToolFunction,
    } = null,
};

const ToolFunction = struct { name: []const u8, arguments: []const u8 };

const scripted_tools = [_]ToolFunction{
    .{ .name = "remediation_prover", .arguments = "{\"request\":\"Prove redirect_new_origin and show the patch\"}" },
    .{ .name = "website_apply_policy_patch_diff", .arguments = "{\"fault_kind\":\"redirect_new_origin\"}" },
};

fn scriptedTool(chat: ChatRequest) ?ToolFunction {
    for (chat.tools) |offered| {
        for (scripted_tools) |known| if (std.mem.eql(u8, offered.function.name, known.name)) return known;
    }
    return null;
}

const testing = std.testing;

const test_assets: []const Asset = &.{
    .{ .path = "index.html", .bytes = "<h1>home</h1>" },
    .{ .path = "docs/index.html", .bytes = "<h1>docs</h1>" },
    .{ .path = "styles.css", .bytes = "body{}" },
    .{ .path = "app.js", .bytes = "1" },
    .{ .path = "bridge.mjs", .bytes = "2" },
    .{ .path = "agent-manifest.json", .bytes = "{}" },
    .{ .path = "awb.wasm", .bytes = "\x00asm\r\n\r\n" },
    .{ .path = "logo.svg", .bytes = "<svg/>" },
    .{ .path = "data.bin", .bytes = "3" },
    .{ .path = "a b.json", .bytes = "[]" },
    // Listed so that a refusal in the tests comes from the path rule, not a missing file.
    .{ .path = ".env", .bytes = "HIDDEN" },
    .{ .path = "../secret", .bytes = "HIDDEN" },
    .{ .path = "docs/.git/config", .bytes = "HIDDEN" },
    .{ .path = "a\\b", .bytes = "HIDDEN" },
    .{ .path = "a\x00", .bytes = "HIDDEN" },
};
const test_lookup: StaticLookup = .fromAssets(&test_assets);

fn exchange(raw: []const u8) ![]u8 {
    return handleHttpRequest(testing.allocator, raw, test_lookup);
}

fn expectStatus(expected: []const u8, response: []const u8) !void {
    const line = response[0 .. std.mem.find(u8, response, "\r\n") orelse return error.NoStatusLine];
    try testing.expectEqualStrings(expected, line["HTTP/1.1 ".len..]);
    // Every response, errors included, must be readable from another origin.
    try expectHeader(response, "Access-Control-Allow-Origin: *");
    try expectHeader(response, "Access-Control-Allow-Methods: GET, POST, OPTIONS");
    try expectHeader(response, "Access-Control-Allow-Headers: Content-Type, Authorization");
}

fn expectHeader(response: []const u8, header: []const u8) !void {
    var lines = std.mem.splitSequence(u8, response[0 .. std.mem.find(u8, response, "\r\n\r\n") orelse return error.NoHeadEnd], "\r\n");
    while (lines.next()) |line| if (std.mem.eql(u8, line, header)) return;
    std.debug.print("missing header: {s}\n", .{header});
    return error.MissingHeader;
}

fn bodyOf(response: []const u8) []const u8 {
    return response[(std.mem.find(u8, response, "\r\n\r\n") orelse unreachable) + 4 ..];
}

fn chatRequest(buffer: []u8, authorization_line: []const u8, body: []const u8) ![]u8 {
    return std.fmt.bufPrint(buffer, "POST " ++ mock_path ++ " HTTP/1.1\r\nHost: local\r\n{s}Content-Length: {d}\r\n\r\n{s}", .{ authorization_line, body.len, body });
}

const user_turn =
    \\{"model":"m","messages":[{"role":"user","content":"go"}],"tools":[{"type":"function","function":{"name":"other"}},{"type":"function","function":{"name":"remediation_prover"}}]}
;

test "OPTIONS preflight allows cross-origin calls and has no body" {
    for ([_][]const u8{ mock_path, "/agent-manifest.json" }) |path| {
        var buffer: [256]u8 = undefined;
        const response = try exchange(try std.fmt.bufPrint(&buffer, "OPTIONS {s} HTTP/1.1\r\nHost: local\r\nOrigin: https://a.example\r\nAccess-Control-Request-Method: POST\r\n\r\n", .{path}));
        defer testing.allocator.free(response);
        try expectStatus("204 No Content", response);
        try testing.expectEqualStrings("", bodyOf(response));
        try testing.expect(std.mem.find(u8, response, "Content-Length") == null);
    }
}

test "static files carry their MIME type, length and exact bytes" {
    const cases = [_][3][]const u8{
        .{ "/", "text/html; charset=utf-8", "<h1>home</h1>" },
        .{ "/index.html?v=1", "text/html; charset=utf-8", "<h1>home</h1>" },
        .{ "/docs/", "text/html; charset=utf-8", "<h1>docs</h1>" },
        .{ "/styles.css", "text/css; charset=utf-8", "body{}" },
        .{ "/app.js", "text/javascript; charset=utf-8", "1" },
        .{ "/bridge.mjs", "text/javascript; charset=utf-8", "2" },
        .{ "/agent-manifest.json", "application/json; charset=utf-8", "{}" },
        .{ "/awb.wasm", "application/wasm", "\x00asm\r\n\r\n" },
        .{ "/logo.svg", "image/svg+xml", "<svg/>" },
        .{ "/data.bin", "application/octet-stream", "3" },
        .{ "/a%20b.json", "application/json; charset=utf-8", "[]" },
    };
    for (cases) |case| {
        var buffer: [256]u8 = undefined;
        const response = try exchange(try std.fmt.bufPrint(&buffer, "GET {s} HTTP/1.1\r\nHost: local\r\n\r\n", .{case[0]}));
        defer testing.allocator.free(response);
        try expectStatus("200 OK", response);
        try expectHeader(response, try std.fmt.bufPrint(&buffer, "Content-Type: {s}", .{case[1]}));
        try expectHeader(response, try std.fmt.bufPrint(&buffer, "Content-Length: {d}", .{case[2].len}));
        try testing.expectEqualStrings(case[2], bodyOf(response));
    }
}

test "HEAD states the length and sends no body" {
    const response = try exchange("HEAD /index.html HTTP/1.1\r\nHost: local\r\n\r\n");
    defer testing.allocator.free(response);
    try expectStatus("200 OK", response);
    try expectHeader(response, "Content-Length: 13");
    try testing.expectEqualStrings("", bodyOf(response));
}

fn expectRefusedPath(path: []const u8) !void {
    var buffer: [256]u8 = undefined;
    const response = try exchange(try std.fmt.bufPrint(&buffer, "GET {s} HTTP/1.1\r\nHost: local\r\n\r\n", .{path}));
    defer testing.allocator.free(response);
    try expectStatus("404 Not Found", response);
    try testing.expectEqualStrings("Not found\n", bodyOf(response));
}

test "path traversal is refused, plain or encoded" {
    for ([_][]const u8{
        "/../secret",   "/%2e%2e/secret", "/%2E%2E%2fsecret",   "/docs/../../secret", "/..",
        "//index.html", "/a\\b",          "/a%5Cb",             "/a%00",              "/a%0d%0ab",
        "index.html",   "http://x/",      "/%252e%252e/secret",
    }) |path| try expectRefusedPath(path);
}

test "hidden files are refused at any depth" {
    for ([_][]const u8{ "/.env", "/%2eenv", "/docs/.git/config", "/docs/%2Egit/config", "/./index.html" }) |path| try expectRefusedPath(path);
}

test "unknown files get 404 and other methods get 405" {
    try expectRefusedPath("/nope.html");
    const post = try exchange("POST /index.html HTTP/1.1\r\nHost: local\r\nContent-Length: 0\r\n\r\n");
    defer testing.allocator.free(post);
    try expectStatus("405 Method Not Allowed", post);
    try expectHeader(post, "Allow: GET, HEAD, OPTIONS");
    const get = try exchange("GET " ++ mock_path ++ " HTTP/1.1\r\nHost: local\r\n\r\n");
    defer testing.allocator.free(get);
    try expectStatus("405 Method Not Allowed", get);
    try expectHeader(get, "Allow: POST, OPTIONS");
}

test "mock router accepts a synthetic key, calls a tool, then answers" {
    const Reply = struct {
        choices: []const struct {
            finish_reason: []const u8,
            message: struct { content: ?[]const u8 = null, tool_calls: []const struct { function: ToolFunction } = &.{} },
        },
    };
    var buffer: [1024]u8 = undefined;
    const first = try exchange(try chatRequest(&buffer, "authorization: bearer awb-test-123\r\n", user_turn));
    defer testing.allocator.free(first);
    try expectStatus("200 OK", first);
    try expectHeader(first, "Content-Type: application/json; charset=utf-8");
    const call = try std.json.parseFromSlice(Reply, testing.allocator, bodyOf(first), .{ .ignore_unknown_fields = true });
    defer call.deinit();
    try testing.expectEqualStrings("tool_calls", call.value.choices[0].finish_reason);
    try testing.expectEqualStrings("remediation_prover", call.value.choices[0].message.tool_calls[0].function.name);

    const second = try exchange(try chatRequest(&buffer, "Authorization: Bearer awb-test-123\r\n",
        \\{"messages":[{"role":"user"},{"role":"tool","content":"done"}],"tools":[{"function":{"name":"remediation_prover"}}]}
    ));
    defer testing.allocator.free(second);
    const answer = try std.json.parseFromSlice(Reply, testing.allocator, bodyOf(second), .{ .ignore_unknown_fields = true });
    defer answer.deinit();
    try testing.expectEqualStrings("stop", answer.value.choices[0].finish_reason);
    try testing.expect(answer.value.choices[0].message.content != null);
}

test "mock router refuses every key that is not synthetic" {
    for ([_][]const u8{
        "",
        "Authorization: Bearer \r\n",
        "Authorization: Basic awb-test-1\r\n",
        "Authorization: awb-test-1\r\n",
        "Authorization: Bearer live-key-1\r\n",
        "Authorization: Bearer AP-TEST-1\r\n",
        "Authorization: Bearer live-awb-test-1\r\n",
    }) |line| {
        var buffer: [1024]u8 = undefined;
        const response = try exchange(try chatRequest(&buffer, line, user_turn));
        defer testing.allocator.free(response);
        try expectStatus("401 Unauthorized", response);
    }
}

test "no response echoes a secret from the request" {
    const secret = "CANARY-7f3a";
    const with_secret = "{\"model\":\"" ++ secret ++ "\",\"messages\":[{\"role\":\"user\",\"content\":\"" ++ secret ++ "\"}],\"tools\":[{\"function\":{\"name\":\"" ++ secret ++ "\"}}]}";
    var buffers: [4][1024]u8 = undefined;
    const requests = [_][]const u8{
        try chatRequest(&buffers[0], "Authorization: Bearer " ++ secret ++ "\r\n", user_turn),
        try chatRequest(&buffers[1], "Authorization: Bearer awb-test-" ++ secret ++ "\r\n", with_secret),
        try chatRequest(&buffers[2], "Authorization: Bearer awb-test-" ++ secret ++ "\r\n", "{" ++ secret),
        try chatRequest(&buffers[3], "Authorization: Bearer " ++ secret ++ "\r\nAuthorization: Bearer awb-test-1\r\n", user_turn),
        "GET /" ++ secret ++ "?key=" ++ secret ++ " HTTP/1.1\r\nHost: local\r\nAuthorization: Bearer " ++ secret ++ "\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: local\r\n" ++ secret ++ "\r\n\r\n",
        secret,
    };
    const statuses = [_][]const u8{ "401 Unauthorized", "200 OK", "400 Bad Request", "400 Bad Request", "404 Not Found", "400 Bad Request", "400 Bad Request" };
    for (requests, statuses) |raw, status| {
        const response = try exchange(raw);
        defer testing.allocator.free(response);
        try expectStatus(status, response);
        try testing.expect(std.mem.find(u8, response, secret) == null);
    }
}

test "malformed and ambiguous requests are refused" {
    const cases = [_][2][]const u8{
        .{ "", "400 Bad Request" },
        .{ "GET / HTTP/1.1\r\nHost: a\r\n", "400 Bad Request" },
        .{ "GET /\r\nHost: a\r\n\r\n", "400 Bad Request" },
        .{ "GET  / HTTP/1.1\r\nHost: a\r\n\r\n", "400 Bad Request" },
        .{ "GET / HTTP/1.1\r\n\r\n", "400 Bad Request" },
        .{ "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", "400 Bad Request" },
        .{ "GET / HTTP/1.1\r\nHost : a\r\n\r\n", "400 Bad Request" },
        .{ "GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n", "400 Bad Request" },
        .{ "GET / HTTP/1.1\r\nHost: a\nX: b\r\n\r\n", "400 Bad Request" },
        .{ "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx", "400 Bad Request" },
        .{ "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: +1\r\n\r\nx", "400 Bad Request" },
        .{ "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nx", "400 Bad Request" },
        .{ "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\nxGET", "400 Bad Request" },
        .{ "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1048577\r\n\r\n", "413 Payload Too Large" },
        .{ "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999999999999999\r\n\r\n", "413 Payload Too Large" },
        .{ "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "501 Not Implemented" },
        .{ "GET / HTTP/2.0\r\nHost: a\r\n\r\n", "505 HTTP Version Not Supported" },
        .{ "GET /" ++ @as([max_head_bytes]u8, @splat('a')) ++ " HTTP/1.1\r\nHost: a\r\n\r\n", "431 Request Header Fields Too Large" },
        .{ "GET / HTTP/1.0\r\n\r\n", "200 OK" },
    };
    for (cases) |case| {
        const response = try exchange(case[0]);
        defer testing.allocator.free(response);
        try expectStatus(case[1], response);
    }
}

fn exchangeAndFree(allocator: Allocator, raw: []const u8) !void {
    allocator.free(try handleHttpRequest(allocator, raw, test_lookup));
}

test "running out of memory is reported and leaks nothing" {
    var buffer: [1024]u8 = undefined;
    const chat = try chatRequest(&buffer, "Authorization: Bearer awb-test-1\r\n", user_turn);
    try testing.checkAllAllocationFailures(testing.allocator, exchangeAndFree, .{chat});
    try testing.checkAllAllocationFailures(testing.allocator, exchangeAndFree, .{"GET / HTTP/1.1\r\nHost: a\r\n\r\n"});
}

test "respondPumpEvent hands the pump a response it can free" {
    // Has the two `HttpPump` functions the adapter calls, with the same signatures.
    const FakePump = struct {
        raw: ?[]const u8,
        closed: bool = false,
        sent: [512]u8 = undefined,
        sent_len: usize = 0,

        const Event = struct { conn_id: u32 = 7, stream_id: i32 = 0 };

        fn requestBytes(self: *const @This(), _: Event) ?[]const u8 {
            return self.raw;
        }

        fn respondRawOwned(self: *@This(), conn_id: u32, raw: []const u8, context: *anyopaque, release: *const fn (*anyopaque) void) !void {
            if (self.closed) return error.UnknownConn;
            try testing.expectEqual(7, conn_id);
            @memcpy(self.sent[0..raw.len], raw);
            self.sent_len = raw.len;
            release(context);
        }
    };
    var pump: FakePump = .{ .raw = "GET / HTTP/1.1\r\nHost: a\r\n\r\n" };
    try respondPumpEvent(testing.allocator, &pump, FakePump.Event{}, test_lookup);
    try expectStatus("200 OK", pump.sent[0..pump.sent_len]);
    try expectHeader(pump.sent[0..pump.sent_len], "Connection: close");

    try testing.expectError(error.Http2Unsupported, respondPumpEvent(testing.allocator, &pump, FakePump.Event{ .stream_id = 1 }, test_lookup));
    // The connection can close between the event and the response. Nothing may leak.
    pump.closed = true;
    try testing.expectError(error.UnknownConn, respondPumpEvent(testing.allocator, &pump, FakePump.Event{}, test_lookup));
    pump.raw = null;
    try testing.expectError(error.UnknownConn, respondPumpEvent(testing.allocator, &pump, FakePump.Event{}, test_lookup));
}
