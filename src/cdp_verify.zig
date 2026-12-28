//! awb-cdp: check a published Agentic Web Bench page in a real headless browser.
//!
//!   awb-cdp [url] [--json] [--chrome <path>] [--no-sandbox]
//!
//! Starts Chrome, Chromium or Edge with a throwaway profile, connects to its DevTools port over
//! loopback, and checks what only a running page can show. Uses the Zig standard library and
//! nothing else: the RFC 6455 client and the DevTools JSON-RPC client are both in this file.
//!
//! Exit codes: 0 all checks passed, 1 a check failed, 2 the checks could not run.
//! With --json, stdout holds only the JSON report and the readable lines go to stderr.

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const is_windows = builtin.os.tag == .windows;

const default_url = "http://127.0.0.1:8080/";
/// Synthetic. The local mock router accepts only keys with the `awb-test-` prefix.
const test_key = "awb-test-cdp-secret-12345";

const launch_timeout_ms = 30_000;
const command_timeout_ms = 15_000;
const page_timeout_ms = 20_000;
const dialog_timeout_ms = 5_000;
const close_timeout_ms = 5_000;
const poll_ms = 100;
/// Leaks can appear after a delay, so the key check needs this many clean looks in a row.
const leak_samples = 6;

const max_head_bytes = 16 * 1024;
const max_message_bytes = 64 * 1024 * 1024;

// ---------------------------------------------------------------- RFC 6455 handshake

const websocket_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const key_len = std.base64.standard.Encoder.calcSize(16);
const accept_len = std.base64.standard.Encoder.calcSize(std.crypto.hash.Sha1.digest_length);

pub fn acceptKey(key: []const u8) [accept_len]u8 {
    var sha: std.crypto.hash.Sha1 = .init(.{});
    sha.update(key);
    sha.update(websocket_guid);
    var digest: [std.crypto.hash.Sha1.digest_length]u8 = undefined;
    sha.final(&digest);
    var out: [accept_len]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&out, &digest);
    return out;
}

pub const HandshakeError = error{ UpgradeRefused, BadUpgradeHeader, BadAcceptKey };

/// Check the server's answer, given as the head up to and including the blank line.
pub fn validateHandshake(head: []const u8, key: []const u8) HandshakeError!void {
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const status = lines.first();
    if (!std.mem.startsWith(u8, status, "HTTP/1.1 101") or (status.len > 12 and status[12] != ' ')) return error.UpgradeRefused;
    var upgrade = false;
    var connection = false;
    var accept: ?[]const u8 = null;
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const name = line[0..colon];
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (std.ascii.eqlIgnoreCase(name, "upgrade")) {
            upgrade = std.ascii.eqlIgnoreCase(value, "websocket");
        } else if (std.ascii.eqlIgnoreCase(name, "connection")) {
            var tokens = std.mem.splitScalar(u8, value, ',');
            while (tokens.next()) |token| {
                if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, token, " \t"), "upgrade")) connection = true;
            }
        } else if (std.ascii.eqlIgnoreCase(name, "sec-websocket-accept")) {
            accept = value;
        }
    }
    if (!upgrade or !connection) return error.BadUpgradeHeader;
    if (!std.mem.eql(u8, accept orelse return error.BadAcceptKey, &acceptKey(key))) return error.BadAcceptKey;
}

// ---------------------------------------------------------------- RFC 6455 frames

pub const Opcode = enum(u4) {
    continuation = 0x0,
    text = 0x1,
    binary = 0x2,
    close = 0x8,
    ping = 0x9,
    pong = 0xA,

    fn isControl(op: Opcode) bool {
        return @backingInt(op) >= 0x8;
    }
};

pub const Frame = struct {
    fin: bool,
    opcode: Opcode,
    payload: []u8,
    /// Bytes of input this frame used, header included.
    size: usize,
};

/// Who sent the frame. A client must mask every frame and a server must mask none.
pub const Sender = enum { client, server };

pub const FrameError = error{ ReservedBits, UnknownOpcode, WrongMasking, BadLength, BadControlFrame, MessageTooLarge };

fn applyMask(bytes: []u8, mask: [4]u8) void {
    for (bytes, 0..) |*b, i| b.* ^= mask[i % 4];
}

/// Append one frame. A `mask` makes it a client frame.
pub fn encodeFrame(gpa: Allocator, out: *std.ArrayList(u8), opcode: Opcode, fin: bool, payload: []const u8, mask: ?[4]u8) Allocator.Error!void {
    std.debug.assert(!opcode.isControl() or (fin and payload.len <= 125));
    try out.ensureUnusedCapacity(gpa, payload.len + 14);
    const mask_bit: u8 = if (mask != null) 0x80 else 0;
    out.appendAssumeCapacity((if (fin) @as(u8, 0x80) else 0) | @backingInt(opcode));
    if (payload.len < 126) {
        out.appendAssumeCapacity(mask_bit | @as(u8, @intCast(payload.len)));
    } else if (payload.len <= 0xffff) {
        out.appendAssumeCapacity(mask_bit | 126);
        var len: [2]u8 = undefined;
        std.mem.writeInt(u16, &len, @intCast(payload.len), .big);
        out.appendSliceAssumeCapacity(&len);
    } else {
        out.appendAssumeCapacity(mask_bit | 127);
        var len: [8]u8 = undefined;
        std.mem.writeInt(u64, &len, payload.len, .big);
        out.appendSliceAssumeCapacity(&len);
    }
    if (mask) |m| out.appendSliceAssumeCapacity(&m);
    const start = out.items.len;
    out.appendSliceAssumeCapacity(payload);
    if (mask) |m| applyMask(out.items[start..], m);
}

/// Decode the frame at the start of `bytes`, or return null if it has not all arrived.
/// The payload is a slice of `bytes`, unmasked in place.
pub fn decodeFrame(bytes: []u8, sender: Sender) FrameError!?Frame {
    if (bytes.len < 2) return null;
    if (bytes[0] & 0x70 != 0) return error.ReservedBits;
    const opcode: Opcode = switch (@as(u4, @truncate(bytes[0]))) {
        0x0 => .continuation,
        0x1 => .text,
        0x2 => .binary,
        0x8 => .close,
        0x9 => .ping,
        0xA => .pong,
        else => return error.UnknownOpcode,
    };
    const fin = bytes[0] & 0x80 != 0;
    const masked = bytes[1] & 0x80 != 0;
    if (masked != (sender == .client)) return error.WrongMasking;
    const short: u8 = bytes[1] & 0x7f;
    if (opcode.isControl() and (!fin or short > 125)) return error.BadControlFrame;

    var at: usize = 2;
    const len: u64 = switch (short) {
        126 => len: {
            if (bytes.len < 4) return null;
            at = 4;
            const n = std.mem.readInt(u16, bytes[2..4], .big);
            if (n < 126) return error.BadLength;
            break :len n;
        },
        127 => len: {
            if (bytes.len < 10) return null;
            at = 10;
            const n = std.mem.readInt(u64, bytes[2..10], .big);
            if (n <= 0xffff or n >> 63 != 0) return error.BadLength;
            break :len n;
        },
        else => short,
    };
    if (len > max_message_bytes) return error.MessageTooLarge;
    const n: usize = @intCast(len);
    var mask: [4]u8 = undefined;
    if (masked) {
        if (bytes.len < at + 4) return null;
        mask = bytes[at..][0..4].*;
        at += 4;
    }
    if (bytes.len - at < n) return null;
    const payload = bytes[at..][0..n];
    if (masked) applyMask(payload, mask);
    return .{ .fin = fin, .opcode = opcode, .payload = payload, .size = at + n };
}

/// Joins fragments into messages. Control frames may arrive between fragments.
pub const Assembler = struct {
    buffer: std.ArrayList(u8) = .empty,
    in_message: bool = false,

    pub const Event = union(enum) {
        /// Valid until the next `push`.
        message: []const u8,
        ping: []const u8,
        close,
    };

    pub fn deinit(a: *Assembler, gpa: Allocator) void {
        a.buffer.deinit(gpa);
    }

    pub fn push(a: *Assembler, gpa: Allocator, frame: Frame) (Allocator.Error || error{ BadFragment, MessageTooLarge })!?Event {
        switch (frame.opcode) {
            .ping => return .{ .ping = frame.payload },
            .pong => return null,
            .close => return .close,
            .text, .binary => {
                if (a.in_message) return error.BadFragment;
                a.buffer.clearRetainingCapacity();
                a.in_message = true;
            },
            .continuation => if (!a.in_message) return error.BadFragment,
        }
        if (a.buffer.items.len + frame.payload.len > max_message_bytes) return error.MessageTooLarge;
        try a.buffer.appendSlice(gpa, frame.payload);
        if (!frame.fin) return null;
        a.in_message = false;
        return .{ .message = a.buffer.items };
    }
};

// ---------------------------------------------------------------- interruption and time

var interrupted: std.atomic.Value(bool) = .init(false);

fn onSignal(_: std.posix.SIG) callconv(.c) void {
    interrupted.store(true, .monotonic);
}

/// Ctrl-C and a CI runner's SIGTERM must still stop the browser and remove its profile.
fn installSignalHandlers() void {
    if (is_windows) return;
    const action: std.posix.Sigaction = .{
        .handler = .{ .handler = onSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.INT, &action, null);
    std.posix.sigaction(.TERM, &action, null);
}

fn nowMs(io: Io) i64 {
    return Io.Clock.awake.now(io).toMilliseconds();
}

fn pause(io: Io, ms: i64) !void {
    if (interrupted.load(.monotonic)) return error.Interrupted;
    try io.sleep(.fromMilliseconds(ms), .awake);
}

// ---------------------------------------------------------------- WebSocket connection

const Socket = struct {
    io: Io,
    gpa: Allocator,
    stream: Io.net.Stream,
    in: std.ArrayList(u8) = .empty,
    /// Bytes of `in` already handed out.
    used: usize = 0,
    out: std.ArrayList(u8) = .empty,
    assembler: Assembler = .{},

    fn connect(io: Io, gpa: Allocator, port: u16, path: []const u8, deadline: i64) !Socket {
        const address: Io.net.IpAddress = .{ .ip4 = .loopback(port) };
        var s: Socket = .{ .io = io, .gpa = gpa, .stream = try address.connect(io, .{ .mode = .stream }) };
        errdefer s.close();

        var nonce: [16]u8 = undefined;
        io.random(&nonce);
        var key: [key_len]u8 = undefined;
        _ = std.base64.standard.Encoder.encode(&key, &nonce);
        // No Origin header: Chrome refuses DevTools connections from an origin it was not told of.
        try s.out.print(gpa, "GET {s} HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
            "Sec-WebSocket-Key: {s}\r\nSec-WebSocket-Version: 13\r\n\r\n", .{ path, port, &key });
        try s.flush();
        const end = while (true) {
            if (std.mem.indexOf(u8, s.in.items, "\r\n\r\n")) |i| break i + 4;
            if (s.in.items.len > max_head_bytes) return error.UpgradeRefused;
            try s.fill(deadline);
        };
        try validateHandshake(s.in.items[0..end], &key);
        s.used = end;
        return s;
    }

    fn close(s: *Socket) void {
        s.stream.close(s.io);
        s.in.deinit(s.gpa);
        s.out.deinit(s.gpa);
        s.assembler.deinit(s.gpa);
    }

    fn flush(s: *Socket) !void {
        var writer = s.stream.writer(s.io, &.{});
        try writer.interface.writeAll(s.out.items);
        try writer.interface.flush();
        s.out.clearRetainingCapacity();
    }

    fn send(s: *Socket, opcode: Opcode, payload: []const u8) !void {
        var mask: [4]u8 = undefined;
        s.io.random(&mask);
        try encodeFrame(s.gpa, &s.out, opcode, true, payload, mask);
        try s.flush();
    }

    /// Wait for more bytes. Wakes often enough to notice a signal.
    fn fill(s: *Socket, deadline: i64) !void {
        if (s.used > 0) {
            s.in.replaceRangeAssumeCapacity(0, s.used, &.{});
            s.used = 0;
        }
        try s.in.ensureUnusedCapacity(s.gpa, 32 * 1024);
        while (true) {
            if (interrupted.load(.monotonic)) return error.Interrupted;
            const left = deadline - nowMs(s.io);
            if (left <= 0) return error.Timeout;
            var data = [1][]u8{s.in.unusedCapacitySlice()};
            const result = s.io.operateTimeout(
                .{ .net_read = .{ .socket_handle = s.stream.socket.handle, .data = &data } },
                .{ .duration = .{ .raw = .fromMilliseconds(@min(left, 200)), .clock = .awake } },
            ) catch |err| switch (err) {
                error.Timeout => continue,
                else => |e| return e,
            };
            const n = (try result.net_read).data_len;
            if (n == 0) return error.ConnectionClosed;
            s.in.items.len += n;
            return;
        }
    }

    /// The next whole message. Answers pings on the way. Valid until the next call.
    fn receive(s: *Socket, deadline: i64) ![]const u8 {
        while (true) {
            const frame = try decodeFrame(s.in.items[s.used..], .server) orelse {
                try s.fill(deadline);
                continue;
            };
            s.used += frame.size;
            switch (try s.assembler.push(s.gpa, frame) orelse continue) {
                .message => |text| return text,
                .ping => |payload| try s.send(.pong, payload),
                .close => {
                    s.send(.close, "") catch {}; // The peer is leaving; the reply is a courtesy.
                    return error.ConnectionClosed;
                },
            }
        }
    }
};

// ---------------------------------------------------------------- DevTools JSON-RPC

pub fn formatCommand(gpa: Allocator, id: u32, method: []const u8, params: anytype, session: ?[]const u8) Allocator.Error![]u8 {
    // `.{}` is an empty tuple, which would serialize as `[]`. DevTools needs an object.
    const Empty = struct {};
    return std.json.Stringify.valueAlloc(gpa, .{
        .id = id,
        .method = method,
        .params = if (@TypeOf(params) == @TypeOf(.{})) Empty{} else params,
        .sessionId = session,
    }, .{ .emit_null_optional_fields = false });
}

fn field(value: Value, name: []const u8) ?Value {
    return switch (value) {
        .object => |o| o.get(name),
        else => null,
    };
}

fn stringField(value: Value, name: []const u8) ?[]const u8 {
    return switch (field(value, name) orelse return null) {
        .string => |s| s,
        else => null,
    };
}

pub const Reply = union(enum) { result: Value, failure: []const u8 };

/// The reply to command `id`, or null if `message` is an event or answers another command.
pub fn matchReply(message: Value, id: u32) ?Reply {
    switch (field(message, "id") orelse return null) {
        .integer => |n| if (n != id) return null,
        else => return null,
    }
    if (field(message, "error")) |e| return .{ .failure = stringField(e, "message") orelse "unknown DevTools error" };
    return .{ .result = field(message, "result") orelse return .{ .failure = "reply has no result" } };
}

const Client = struct {
    io: Io,
    arena: Allocator,
    socket: Socket,
    next_id: u32 = 1,
    session: ?[]const u8 = null,
    /// Why the last command returned `error.CommandFailed`.
    failure: []const u8 = "",

    fn call(c: *Client, method: []const u8, params: anytype) !Value {
        return c.callTimeout(method, params, command_timeout_ms);
    }

    fn callTimeout(c: *Client, method: []const u8, params: anytype, timeout_ms: i64) !Value {
        const deadline = nowMs(c.io) + timeout_ms;
        const id = try c.post(method, params);
        while (true) {
            const text = try c.socket.receive(deadline);
            const message = try std.json.parseFromSliceLeaky(Value, c.arena, text, .{ .allocate = .alloc_always });
            if (matchReply(message, id)) |reply| switch (reply) {
                .result => |value| return value,
                .failure => |why| {
                    c.failure = why;
                    return error.CommandFailed;
                },
            };
            // An alert() would block every later evaluation.
            if (std.mem.eql(u8, stringField(message, "method") orelse "", "Page.javascriptDialogOpening")) {
                _ = try c.post("Page.handleJavaScriptDialog", .{ .accept = false });
            }
        }
    }

    fn post(c: *Client, method: []const u8, params: anytype) !u32 {
        const id = c.next_id;
        c.next_id += 1;
        try c.socket.send(.text, try formatCommand(c.arena, id, method, params, c.session));
        return id;
    }

    /// Open a tab and send every later command to it.
    fn openTab(c: *Client) !void {
        const target = try c.call("Target.createTarget", .{ .url = "about:blank" });
        const attached = try c.call("Target.attachToTarget", .{
            .targetId = stringField(target, "targetId") orelse return error.UnexpectedReply,
            .flatten = true,
        });
        c.session = stringField(attached, "sessionId") orelse return error.UnexpectedReply;
        _ = try c.call("Page.enable", .{});
    }

    /// Run a probe: an expression whose value is `{ ok, detail }`.
    fn probe(c: *Client, expression: []const u8) !Outcome {
        const reply = try c.call("Runtime.evaluate", .{
            .expression = expression,
            .returnByValue = true,
            .userGesture = true,
        });
        if (field(reply, "exceptionDetails")) |details| {
            c.failure = if (field(details, "exception")) |e| stringField(e, "description") orelse "script threw" else "script threw";
            return error.CommandFailed;
        }
        const value = field(field(reply, "result") orelse return error.UnexpectedReply, "value") orelse return error.UnexpectedReply;
        return .{
            .ok = switch (field(value, "ok") orelse return error.UnexpectedReply) {
                .bool => |b| b,
                else => return error.UnexpectedReply,
            },
            .detail = stringField(value, "detail") orelse return error.UnexpectedReply,
        };
    }

    /// Repeat a probe until it is ok or time runs out, then return the last outcome.
    fn waitFor(c: *Client, expression: []const u8, timeout_ms: i64) !Outcome {
        const deadline = nowMs(c.io) + timeout_ms;
        while (true) {
            const outcome: Outcome = c.probe(expression) catch |err| switch (err) {
                // The page may be between documents.
                error.CommandFailed => .{ .ok = false, .detail = c.failure },
                else => |e| return e,
            };
            if (outcome.ok or nowMs(c.io) >= deadline) return outcome;
            try pause(c.io, poll_ms);
        }
    }
};

// ---------------------------------------------------------------- browser

const Endpoint = struct { port: u16, path: []const u8 };

/// Find the address in the browser's log. Null until the whole line is there.
pub fn endpointFromLog(log: []const u8) ?Endpoint {
    const marker = "DevTools listening on ws://";
    const start = (std.mem.indexOf(u8, log, marker) orelse return null) + marker.len;
    const end = std.mem.indexOfScalarPos(u8, log, start, '\n') orelse return null;
    const address = std.mem.trimEnd(u8, log[start..end], "\r");
    const slash = std.mem.indexOfScalar(u8, address, '/') orelse return null;
    const colon = std.mem.lastIndexOfScalar(u8, address[0..slash], ':') orelse return null;
    return .{
        .port = std.fmt.parseInt(u16, address[colon + 1 .. slash], 10) catch return null,
        .path = address[slash..],
    };
}

/// Parse the profile's DevToolsActivePort file: a port line, then a path ending in a UUID.
pub fn endpointFromPortFile(text: []const u8) ?Endpoint {
    const prefix = "/devtools/browser/";
    const newline = std.mem.indexOfScalar(u8, text, '\n') orelse return null;
    const path = std.mem.trimEnd(u8, text[newline + 1 ..], "\r\n");
    if (!std.mem.startsWith(u8, path, prefix) or path.len < prefix.len + 36) return null;
    return .{
        .port = std.fmt.parseInt(u16, std.mem.trimEnd(u8, text[0..newline], "\r"), 10) catch return null,
        .path = path,
    };
}

fn isFile(io: Io, path: []const u8) bool {
    const stat = Io.Dir.cwd().statFile(io, path, .{}) catch return false;
    return stat.kind == .file;
}

fn findBrowser(io: Io, arena: Allocator, env: *const std.process.Environ.Map) !?[]const u8 {
    if (is_windows) {
        const installs = [_][]const u8{ "Google\\Chrome\\Application\\chrome.exe", "Chromium\\Application\\chrome.exe", "Microsoft\\Edge\\Application\\msedge.exe" };
        const roots = [_][]const u8{
            env.get("ProgramFiles") orelse "C:\\Program Files",
            env.get("ProgramFiles(x86)") orelse "C:\\Program Files (x86)",
            env.get("LOCALAPPDATA") orelse "",
        };
        for (installs) |install| for (roots) |root| {
            if (root.len == 0) continue;
            const path = try std.fs.path.join(arena, &.{ root, install });
            if (isFile(io, path)) return path;
        };
        return null;
    }
    const names = [_][]const u8{ "google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge" };
    for (names) |name| {
        var dirs = std.mem.tokenizeScalar(u8, env.get("PATH") orelse "", ':');
        while (dirs.next()) |dir| {
            const path = try std.fs.path.join(arena, &.{ dir, name });
            if (isFile(io, path)) return path;
        }
    }
    const fixed = [_][]const u8{
        "/usr/bin/google-chrome",
        "/usr/bin/chromium",
        "/usr/bin/chromium-browser",
        "/opt/google/chrome/chrome",
        "/snap/bin/chromium",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    };
    for (fixed) |path| if (isFile(io, path)) return path;
    return null;
}

const Browser = struct {
    io: Io,
    child: std.process.Child,
    /// Holds the profile and the browser's log. Removed by `stop`.
    dir: []const u8,
    /// On POSIX, Chrome also makes a small directory for its single-instance socket, outside the profile.
    socket_dir: ?[]const u8,
    endpoint: Endpoint,

    fn start(io: Io, arena: Allocator, env: *const std.process.Environ.Map, exe: []const u8, sandbox: bool) !Browser {
        const cwd = Io.Dir.cwd();
        const temp_root = if (is_windows)
            env.get("TEMP") orelse env.get("TMP") orelse return error.NoTempDir
        else
            env.get("TMPDIR") orelse "/tmp";
        var id: [8]u8 = undefined;
        io.random(&id);
        const name = try std.fmt.allocPrint(arena, "awb-cdp-{x}", .{&id});
        const dir = try std.fs.path.resolve(arena, &.{ try std.process.currentPathAlloc(io, arena), temp_root, name });
        try cwd.createDir(io, dir, if (is_windows) .default_dir else .fromMode(0o700));
        errdefer removeTree(io, dir);

        const profile = try std.fs.path.join(arena, &.{ dir, "profile" });
        const port_path = try std.fs.path.join(arena, &.{ profile, "DevToolsActivePort" });
        const log_path = try std.fs.path.join(arena, &.{ dir, "browser.log" });
        const log = try cwd.createFile(io, log_path, .{});
        defer log.close(io);

        var argv: std.ArrayList([]const u8) = .empty;
        try argv.appendSlice(arena, &.{
            exe,
            "--headless=new",
            "--remote-debugging-port=0",
            try std.fmt.allocPrint(arena, "--user-data-dir={s}", .{profile}),
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-component-update",
            "--disable-dev-shm-usage",
            "--disable-extensions",
            "--disable-sync",
            "--mute-audio",
            "--password-store=basic",
            "--use-mock-keychain",
        });
        if (!sandbox) try argv.append(arena, "--no-sandbox");
        try argv.append(arena, "about:blank");

        var child = try std.process.spawn(io, .{
            .argv = argv.items,
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .{ .file = log },
            // A group of its own, so `kill` reaches the helper processes too.
            .pgid = if (is_windows) null else 0,
            .create_no_window = true,
        });
        errdefer kill(io, &child);

        const deadline = nowMs(io) + launch_timeout_ms;
        while (true) {
            const text = cwd.readFileAlloc(io, log_path, arena, .limited(1024 * 1024)) catch "";
            const port_file = cwd.readFileAlloc(io, port_path, arena, .limited(4096)) catch "";
            if (endpointFromLog(text) orelse endpointFromPortFile(port_file)) |endpoint| return .{
                .io = io,
                .child = child,
                .dir = dir,
                .socket_dir = try findSocketDir(io, arena, profile),
                .endpoint = endpoint,
            };
            const no_sandbox = std.mem.indexOf(u8, text, "No usable sandbox") != null or
                std.mem.indexOf(u8, text, "without --no-sandbox is not supported") != null;
            if (no_sandbox) return error.NoUsableSandbox;
            if (nowMs(io) >= deadline) {
                std.log.err("browser log:\n{s}", .{text[text.len -| 2000..]});
                return error.BrowserDidNotStart;
            }
            try pause(io, 50);
        }
    }

    fn stop(b: *Browser) void {
        kill(b.io, &b.child);
        if (b.socket_dir) |path| removeSocketDir(b.io, path);
        removeTree(b.io, b.dir);
    }

    /// The profile links to the socket, which is how a second Chrome would find it.
    fn findSocketDir(io: Io, arena: Allocator, profile: []const u8) !?[]const u8 {
        if (is_windows) return null;
        const link = try std.fs.path.join(arena, &.{ profile, "SingletonSocket" });
        var buffer: [Io.Dir.max_path_bytes]u8 = undefined;
        const n = Io.Dir.cwd().readLink(io, link, &buffer) catch return null;
        if (!std.fs.path.isAbsolute(buffer[0..n])) return null;
        return try arena.dupe(u8, std.fs.path.dirname(buffer[0..n]) orelse return null);
    }

    /// Chrome removes this itself on a clean exit. Not recursive, so it can only take the known files.
    fn removeSocketDir(io: Io, path: []const u8) void {
        var dir = Io.Dir.cwd().openDir(io, path, .{}) catch return;
        for ([_][]const u8{ "SingletonSocket", "SingletonCookie" }) |name| dir.deleteFile(io, name) catch {}; // May be gone already.
        dir.close(io);
        Io.Dir.cwd().deleteDir(io, path) catch |err| std.log.warn("could not remove {s}: {s}", .{ path, @errorName(err) });
    }

    fn kill(io: Io, child: *std.process.Child) void {
        // Signal the group before reaping, while the process ID is certainly still ours.
        if (!is_windows) if (child.id) |pid| std.posix.kill(-pid, .KILL) catch {}; // `child.kill` is next.
        child.kill(io);
    }

    /// Helper processes can write for a moment after the browser exits, so try more than once.
    fn removeTree(io: Io, path: []const u8) void {
        var tries: usize = 0;
        while (true) : (tries += 1) {
            if (Io.Dir.cwd().deleteTree(io, path)) |_| return else |err| if (tries == 30) {
                std.log.warn("could not remove {s}: {s}", .{ path, @errorName(err) });
                return;
            }
            io.sleep(.fromMilliseconds(100), .awake) catch return;
        }
    }
};

// ---------------------------------------------------------------- report

const Outcome = struct { ok: bool, detail: []const u8 };

pub const CheckId = enum { engine_wasm, dom_budget, agent_check_hooks, consent_modal_p4, key_isolation_p6 };
const check_count = @typeInfo(CheckId).@"enum".field_names.len;

pub const Check = struct { name: CheckId, ok: bool = false, detail: []const u8 = "not run" };

pub const Report = struct {
    url: []const u8,
    browser: []const u8 = "",
    /// Set when the checks could not run to the end.
    problem: ?[]const u8 = null,
    checks: [check_count]Check = checks: {
        var all: [check_count]Check = undefined;
        for (&all, 0..) |*check, i| check.* = .{ .name = @fromBackingInt(@intCast(i)) };
        break :checks all;
    },

    fn set(r: *Report, id: CheckId, outcome: Outcome) void {
        r.checks[@backingInt(id)] = .{ .name = id, .ok = outcome.ok, .detail = outcome.detail };
    }

    pub fn passed(r: *const Report) usize {
        var n: usize = 0;
        for (r.checks) |check| n += @intFromBool(check.ok);
        return n;
    }

    pub fn ok(r: *const Report) bool {
        return r.problem == null and r.passed() == check_count;
    }

    pub fn exitCode(r: *const Report) u8 {
        return if (r.problem != null) 2 else if (r.ok()) 0 else 1;
    }

    pub fn writeJson(r: *const Report, w: *Io.Writer) Io.Writer.Error!void {
        try std.json.Stringify.value(.{
            .schema = "awb.cdp/1",
            .url = r.url,
            .browser = r.browser,
            .ok = r.ok(),
            .passed = r.passed(),
            .failed = check_count - r.passed(),
            .@"error" = r.problem,
            .checks = &r.checks,
        }, .{ .whitespace = .indent_2 }, w);
        try w.writeByte('\n');
    }

    pub fn writeText(r: *const Report, w: *Io.Writer) Io.Writer.Error!void {
        try w.print("awb-cdp {s}", .{r.url});
        if (r.browser.len > 0) try w.print(" ({s})", .{r.browser});
        try w.writeByte('\n');
        for (r.checks) |check| {
            try w.print("{s}  {s: <18} ", .{ if (check.ok) "PASS" else "FAIL", @tagName(check.name) });
            // Details quote the page, so keep each on one line and free of terminal codes.
            for (check.detail) |c| try w.writeByte(if (std.ascii.isControl(c)) ' ' else c);
            try w.writeByte('\n');
        }
        if (r.problem) |problem| try w.print("ERROR {s}\n", .{problem});
        try w.print("{d} of {d} checks passed\n", .{ r.passed(), check_count });
    }
};

// ---------------------------------------------------------------- checks

const js_engine =
    \\(() => {
    \\  const node = document.querySelector("#awb-audit .awb-counts");
    \\  const text = (node?.textContent ?? "").trim();
    \\  return { ok: !!node, detail: node ? `audit counts rendered: "${text.slice(0, 120)}"` : "#awb-audit .awb-counts is missing" };
    \\})()
;

const js_dom_budget =
    \\(() => {
    \\  const nodes = document.querySelectorAll("*").length;
    \\  const controls = document.querySelectorAll('a[href],button,input,select,textarea,summary,[role="button"],[contenteditable]').length;
    \\  return { ok: nodes < 50000 && controls < 5000, detail: `${nodes} elements (limit 50000), ${controls} controls (limit 5000)` };
    \\})()
;

const js_hooks =
    \\(() => {
    \\  const missing = ["key", "input", "send"].filter((name) => !document.querySelector(`[data-agent-check="${name}"]`));
    \\  return { ok: !missing.length, detail: missing.length ? `missing data-agent-check: ${missing.join(", ")}` : "key, input and send are present" };
    \\})()
;

const js_save_ready =
    \\(() => {
    \\  const button = document.querySelector('[data-role-id="save-button"]');
    \\  // The button works from the start, but there is nothing to save before the first audit.
    \\  const audited = !!document.querySelector("#awb-audit .awb-counts");
    \\  return { ok: !!button && !button.disabled && audited, detail: button ? "the first audit never appeared" : "the save button is missing" };
    \\})()
;

/// A dialog that is already open would make the check pass without the click doing anything.
const js_save_click =
    \\(() => {
    \\  const dialog = document.querySelector("dialog#awb-consent");
    \\  if (!dialog) return { ok: false, detail: "<dialog id=awb-consent> is missing" };
    \\  if (dialog.open) return { ok: false, detail: "the consent dialog was open before the click" };
    \\  document.querySelector('[data-role-id="save-button"]').click();
    \\  return { ok: true, detail: "" };
    \\})()
;

const js_consent_open =
    \\(() => {
    \\  const dialog = document.querySelector("dialog#awb-consent[open]");
    \\  const ok = !!dialog && dialog.getClientRects().length > 0;
    \\  return { ok, detail: ok ? "the save button opened the consent dialog" : "the save button did not open a visible consent dialog" };
    \\})()
;

/// Decline, so that nothing is saved.
const js_consent_dismiss =
    \\(() => {
    \\  const dialog = document.querySelector("dialog#awb-consent");
    \\  document.querySelector("#awb-consent-deny")?.click();
    \\  if (dialog?.open) dialog.close();
    \\  return { ok: true, detail: "" };
    \\})()
;

/// Fill the field as typing would, then use the page's own save button if it has one.
const js_key_enter = "((key) => {\n" ++
    \\  const field = document.querySelector('[data-agent-check="key"]');
    \\  if (!field) return { ok: false, detail: "the key field is missing" };
    \\  const kind = [HTMLInputElement, HTMLTextAreaElement].find((k) => field instanceof k);
    \\  if (!kind) return { ok: false, detail: "the key field is not a text field" };
    \\  field.focus();
    \\  Object.getOwnPropertyDescriptor(kind.prototype, "value").set.call(field, key);
    \\  const took = field.value === key;
    \\  field.dispatchEvent(new InputEvent("input", { bubbles: true, data: key, inputType: "insertText" }));
    \\  field.dispatchEvent(new Event("change", { bubbles: true }));
    \\  document.querySelector('[data-agent-check="key-save"]')?.click();
    \\  return { ok: took, detail: took ? "" : "the key field did not accept the key" };
    \\})
++ "(\"" ++ test_key ++ "\")";

const js_key_leaks = "((key) => {\n" ++
    \\  const found = [];
    \\  if ((document.body?.innerText ?? "").includes(key)) found.push("page text");
    \\  if (location.href.includes(key)) found.push("address");
    \\  for (const name of ["localStorage", "sessionStorage"]) {
    \\    if (Object.entries(window[name]).some((entry) => entry.join("\n").includes(key))) found.push(name);
    \\  }
    \\  return { ok: !found.length, detail: found.length ? `the key leaked into: ${found.join(", ")}` : "the key stayed out of page text, address, localStorage and sessionStorage" };
    \\})
++ "(\"" ++ test_key ++ "\")";

fn checkConsent(c: *Client) !Outcome {
    const ready = try c.waitFor(js_save_ready, page_timeout_ms);
    if (!ready.ok) return ready;
    const clicked = try c.probe(js_save_click);
    if (!clicked.ok) return clicked;
    const opened = try c.waitFor(js_consent_open, dialog_timeout_ms);
    _ = try c.probe(js_consent_dismiss);
    return opened;
}

fn checkKeyIsolation(c: *Client) !Outcome {
    const entered = try c.probe(js_key_enter);
    if (!entered.ok) return entered;
    var outcome: Outcome = undefined;
    for (0..leak_samples) |_| {
        try pause(c.io, 150);
        // A form that submits the key starts a new document; ask again once it is there.
        outcome = c.probe(js_key_leaks) catch |err| switch (err) {
            error.CommandFailed => retry: {
                try pause(c.io, 500);
                break :retry try c.probe(js_key_leaks);
            },
            else => |e| return e,
        };
        if (!outcome.ok) return outcome;
    }
    return outcome;
}

/// Record a check. A script failure fails that check only; a lost browser ends the run.
fn record(report: *Report, c: *Client, id: CheckId, result: anyerror!Outcome) !void {
    report.set(id, result catch |err| switch (err) {
        error.CommandFailed => .{ .ok = false, .detail = c.failure },
        error.UnexpectedReply => .{ .ok = false, .detail = "the browser sent an unexpected reply" },
        else => |e| return e,
    });
}

fn verify(io: Io, arena: Allocator, env: *const std.process.Environ.Map, options: Options, report: *Report) !void {
    const exe = options.chrome orelse try findBrowser(io, arena, env) orelse return error.BrowserNotFound;
    var browser: Browser = try .start(io, arena, env, exe, options.sandbox);
    defer browser.stop();

    var c: Client = .{
        .io = io,
        .arena = arena,
        .socket = try .connect(io, arena, browser.endpoint.port, browser.endpoint.path, nowMs(io) + command_timeout_ms),
    };
    defer c.socket.close();
    defer closeBrowser(&c);

    const version = try c.call("Browser.getVersion", .{});
    report.browser = stringField(version, "product") orelse "";
    try c.openTab();
    const navigation = try c.callTimeout("Page.navigate", .{ .url = options.url }, page_timeout_ms);
    if (stringField(navigation, "errorText")) |why| {
        report.problem = try std.fmt.allocPrint(arena, "could not open the page: {s}", .{why});
        return;
    }

    try record(report, &c, .engine_wasm, c.waitFor(js_engine, page_timeout_ms));
    try record(report, &c, .agent_check_hooks, c.waitFor(js_hooks, 2_000));
    try record(report, &c, .consent_modal_p4, checkConsent(&c));
    // Counted here because the page has now rendered its first audit.
    try record(report, &c, .dom_budget, c.probe(js_dom_budget));
    try record(report, &c, .key_isolation_p6, checkKeyIsolation(&c));
}

/// Ask the browser to exit and wait until it hangs up. `Browser.stop` kills it if it does not.
fn closeBrowser(c: *Client) void {
    c.session = null;
    const deadline = nowMs(c.io) + close_timeout_ms;
    _ = c.post("Browser.close", .{}) catch return;
    while (true) _ = c.socket.receive(deadline) catch return;
}

fn explain(arena: Allocator, err: anyerror) []const u8 {
    return switch (err) {
        error.BrowserNotFound => "no Chrome, Chromium or Edge found; pass --chrome <path>",
        error.NoUsableSandbox => "the browser has no usable sandbox here; in a disposable CI container, pass --no-sandbox",
        error.BrowserDidNotStart => "the browser did not open its DevTools port in time",
        error.Interrupted => "interrupted",
        error.Timeout => "the browser stopped answering",
        error.ConnectionClosed => "the browser closed the connection",
        else => std.fmt.allocPrint(arena, "the run stopped: {s}", .{@errorName(err)}) catch "out of memory",
    };
}

// ---------------------------------------------------------------- command line

const usage = "Usage: awb-cdp [url] [--json] [--chrome <path>] [--no-sandbox]\n";

pub const Options = struct {
    url: []const u8 = default_url,
    json: bool = false,
    chrome: ?[]const u8 = null,
    sandbox: bool = true,
    help: bool = false,
};

pub fn parseArgs(args: []const [:0]const u8) error{ UnknownOption, MissingValue, TooManyUrls, BadUrl }!Options {
    var options: Options = .{};
    var have_url = false;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--json")) {
            options.json = true;
        } else if (std.mem.eql(u8, arg, "--no-sandbox")) {
            options.sandbox = false;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            options.help = true;
        } else if (std.mem.eql(u8, arg, "--chrome")) {
            i += 1;
            if (i == args.len) return error.MissingValue;
            options.chrome = args[i];
        } else if (std.mem.startsWith(u8, arg, "-")) {
            return error.UnknownOption;
        } else {
            if (have_url) return error.TooManyUrls;
            const uri = std.Uri.parse(arg) catch return error.BadUrl;
            const web = std.ascii.eqlIgnoreCase(uri.scheme, "http") or std.ascii.eqlIgnoreCase(uri.scheme, "https");
            if (!web or uri.host == null or uri.host.?.isEmpty()) return error.BadUrl;
            options.url = arg;
            have_url = true;
        }
    }
    return options;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    var out_buffer: [4096]u8 = undefined;
    var out = Io.File.stdout().writer(io, &out_buffer);
    var err_buffer: [4096]u8 = undefined;
    var err_out = Io.File.stderr().writer(io, &err_buffer);

    const options = parseArgs(args[1..]) catch |err| {
        try err_out.interface.print("{s}\n" ++ usage, .{switch (err) {
            error.UnknownOption => "Unknown option.",
            error.MissingValue => "--chrome needs a path.",
            error.TooManyUrls => "Give one address only.",
            error.BadUrl => "The address must start with http:// or https:// and name a host.",
        }});
        try err_out.interface.flush();
        std.process.exit(2);
    };
    if (options.help) {
        try out.interface.writeAll(usage);
        return out.interface.flush();
    }

    installSignalHandlers();
    var report: Report = .{ .url = options.url };
    verify(io, arena, init.environ_map, options, &report) catch |err| {
        report.problem = explain(arena, err);
    };
    if (options.json) {
        try report.writeJson(&out.interface);
        try report.writeText(&err_out.interface);
    } else {
        try report.writeText(&out.interface);
    }
    try out.interface.flush();
    try err_out.interface.flush();
    std.process.exit(report.exitCode());
}

// ---------------------------------------------------------------- tests

const testing = std.testing;

test "Sec-WebSocket-Accept matches the RFC 6455 section 1.3 example" {
    try testing.expectEqualStrings("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", &acceptKey("dGhlIHNhbXBsZSBub25jZQ=="));
}

test "handshake accepts a correct answer and rejects wrong ones" {
    const key = "dGhlIHNhbXBsZSBub25jZQ==";
    const good = "HTTP/1.1 101 Switching Protocols\r\nupgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
    try validateHandshake(good, key);
    try testing.expectError(error.BadAcceptKey, validateHandshake(good, "AAAAAAAAAAAAAAAAAAAAAA=="));
    try testing.expectError(error.UpgradeRefused, validateHandshake("HTTP/1.1 403 Forbidden\r\n\r\n", key));
    try testing.expectError(error.BadUpgradeHeader, validateHandshake("HTTP/1.1 101 OK\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n", key));
    try testing.expectError(error.BadAcceptKey, validateHandshake("HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", key));
}

fn expectRoundTrip(len: usize, header_len: usize) !void {
    const gpa = testing.allocator;
    const payload = try gpa.alloc(u8, len);
    defer gpa.free(payload);
    for (payload, 0..) |*b, i| b.* = @truncate(i *% 31);
    for ([_]?[4]u8{ null, .{ 0x37, 0xfa, 0x21, 0x3d } }) |mask| {
        var wire: std.ArrayList(u8) = .empty;
        defer wire.deinit(gpa);
        try encodeFrame(gpa, &wire, .text, true, payload, mask);
        const size = header_len + len + @as(usize, if (mask != null) 4 else 0);
        try testing.expectEqual(size, wire.items.len);
        const sender: Sender = if (mask != null) .client else .server;
        try testing.expectEqual(null, try decodeFrame(wire.items[0 .. size - 1], sender));
        const frame = (try decodeFrame(wire.items, sender)).?;
        try testing.expect(frame.fin);
        try testing.expectEqual(Opcode.text, frame.opcode);
        try testing.expectEqual(size, frame.size);
        try testing.expectEqualSlices(u8, payload, frame.payload);
    }
}

test "short frames round-trip" {
    for ([_]usize{ 0, 1, 125 }) |len| try expectRoundTrip(len, 2);
}

test "medium frames round-trip with a 16-bit length" {
    for ([_]usize{ 126, 127, 65535 }) |len| try expectRoundTrip(len, 4);
}

test "large frames round-trip with a 64-bit length" {
    for ([_]usize{ 65536, 200_000 }) |len| try expectRoundTrip(len, 10);
}

test "masked bytes match the RFC 6455 section 5.7 example" {
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(testing.allocator);
    try encodeFrame(testing.allocator, &wire, .text, true, "Hello", .{ 0x37, 0xfa, 0x21, 0x3d });
    try testing.expectEqualSlices(u8, &.{ 0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58 }, wire.items);
}

test "malformed frames are refused" {
    const cases = [_]struct { FrameError, []const u8 }{
        .{ error.WrongMasking, &.{ 0x81, 0x81, 1, 2, 3, 4, 5 } },
        .{ error.ReservedBits, &.{ 0xc1, 0x00 } },
        .{ error.UnknownOpcode, &.{ 0x83, 0x00 } },
        .{ error.BadControlFrame, &.{ 0x09, 0x00 } },
        .{ error.BadControlFrame, &.{ 0x89, 126, 0, 200 } },
        .{ error.BadLength, &.{ 0x81, 126, 0, 5 } },
        .{ error.BadLength, &.{ 0x81, 127, 0x80, 0, 0, 0, 0, 1, 0, 0 } },
        .{ error.MessageTooLarge, &.{ 0x81, 127, 0, 0, 1, 0, 0, 0, 0, 0 } },
    };
    for (cases) |case| {
        var buffer: [16]u8 = undefined;
        @memcpy(buffer[0..case[1].len], case[1]);
        try testing.expectError(case[0], decodeFrame(buffer[0..case[1].len], .server));
    }
}

test "fragments join around a ping" {
    const gpa = testing.allocator;
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodeFrame(gpa, &wire, .text, false, "Hel", null);
    try encodeFrame(gpa, &wire, .ping, true, "beat", null);
    try encodeFrame(gpa, &wire, .continuation, true, "lo", null);
    var a: Assembler = .{};
    defer a.deinit(gpa);
    var at: usize = 0;
    const first = (try decodeFrame(wire.items[at..], .server)).?;
    at += first.size;
    try testing.expectEqual(null, try a.push(gpa, first));
    const second = (try decodeFrame(wire.items[at..], .server)).?;
    at += second.size;
    try testing.expectEqualStrings("beat", (try a.push(gpa, second)).?.ping);
    const third = (try decodeFrame(wire.items[at..], .server)).?;
    try testing.expectEqualStrings("Hello", (try a.push(gpa, third)).?.message);
    try testing.expectError(error.BadFragment, a.push(gpa, third));
}

test "commands carry id, method, params and an optional session" {
    const gpa = testing.allocator;
    const plain = try formatCommand(gpa, 7, "Page.enable", .{}, null);
    defer gpa.free(plain);
    try testing.expectEqualStrings("{\"id\":7,\"method\":\"Page.enable\",\"params\":{}}", plain);
    const scoped = try formatCommand(gpa, 8, "Runtime.evaluate", .{ .expression = "\"a\"\n" }, "S1");
    defer gpa.free(scoped);
    try testing.expectEqualStrings("{\"id\":8,\"method\":\"Runtime.evaluate\",\"params\":{\"expression\":\"\\\"a\\\"\\n\"},\"sessionId\":\"S1\"}", scoped);
}

test "replies match on id; events and other replies do not" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const parse = struct {
        fn parse(a: Allocator, text: []const u8) !Value {
            return std.json.parseFromSliceLeaky(Value, a, text, .{});
        }
    }.parse;
    const a = arena.allocator();
    const reply = try parse(a, "{\"id\":3,\"result\":{\"frameId\":\"F\"}}");
    try testing.expectEqualStrings("F", stringField(matchReply(reply, 3).?.result, "frameId").?);
    try testing.expectEqual(null, matchReply(reply, 4));
    try testing.expectEqual(null, matchReply(try parse(a, "{\"method\":\"Page.loadEventFired\",\"params\":{}}"), 3));
    try testing.expectEqualStrings("no such page", matchReply(try parse(a, "{\"id\":3,\"error\":{\"code\":-32000,\"message\":\"no such page\"}}"), 3).?.failure);
}

test "endpoint is read from a complete log line or port file" {
    const line = "noise\nDevTools listening on ws://127.0.0.1:41234/devtools/browser/abc";
    try testing.expectEqual(null, endpointFromLog(line));
    const from_log = endpointFromLog(line ++ "\r\nmore").?;
    try testing.expectEqual(41234, from_log.port);
    try testing.expectEqualStrings("/devtools/browser/abc", from_log.path);

    const file = "9222\n/devtools/browser/01234567-89ab-cdef-0123-456789abcdef";
    try testing.expectEqual(9222, endpointFromPortFile(file).?.port);
    try testing.expectEqual(null, endpointFromPortFile(file[0 .. file.len - 1]));
    try testing.expectEqual(null, endpointFromPortFile("9222"));
}

test "report serializes and sets the exit code" {
    var report: Report = .{ .url = "http://127.0.0.1:8080/", .browser = "Chrome/1" };
    try testing.expectEqual(1, report.exitCode());
    for (std.enums.values(CheckId)) |id| report.set(id, .{ .ok = true, .detail = "say \"hi\"\n" });
    try testing.expectEqual(0, report.exitCode());

    var out: Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try report.writeJson(&out.writer);
    const parsed = try std.json.parseFromSlice(Value, testing.allocator, out.written(), .{});
    defer parsed.deinit();
    const root = parsed.value;
    try testing.expectEqualStrings("awb.cdp/1", stringField(root, "schema").?);
    try testing.expect(field(root, "ok").?.bool);
    try testing.expect(field(root, "error").? == .null);
    try testing.expectEqual(check_count, field(root, "checks").?.array.items.len);
    const first = field(root, "checks").?.array.items[0];
    try testing.expectEqualStrings("engine_wasm", stringField(first, "name").?);
    try testing.expectEqualStrings("say \"hi\"\n", stringField(first, "detail").?);

    report.set(.dom_budget, .{ .ok = false, .detail = "too big" });
    try testing.expectEqual(1, report.exitCode());
    report.problem = "stopped";
    try testing.expectEqual(2, report.exitCode());
}

test "arguments" {
    try testing.expectEqualStrings(default_url, (try parseArgs(&.{})).url);
    const options = try parseArgs(&.{ "--json", "https://site.example/", "--chrome", "/x/chrome", "--no-sandbox" });
    try testing.expect(options.json and !options.sandbox);
    try testing.expectEqualStrings("https://site.example/", options.url);
    try testing.expectEqualStrings("/x/chrome", options.chrome.?);
    try testing.expectError(error.UnknownOption, parseArgs(&.{"--jsn"}));
    try testing.expectError(error.MissingValue, parseArgs(&.{"--chrome"}));
    try testing.expectError(error.BadUrl, parseArgs(&.{"file:///etc/hosts"}));
    try testing.expectError(error.BadUrl, parseArgs(&.{"site.example"}));
    try testing.expectError(error.TooManyUrls, parseArgs(&.{ "http://a/", "http://b/" }));
}

/// Plays the browser: upgrades, then sends a ping, an event and a reply in two fragments.
fn fakeBrowser(io: Io, server: *Io.net.Server) anyerror!void {
    const gpa = testing.allocator;
    const stream = try server.accept(io);
    defer stream.close(io);
    var in_buffer: [4096]u8 = undefined;
    var reader = stream.reader(io, &in_buffer);
    var writer = stream.writer(io, &.{});
    const w = &writer.interface;
    var key: ?[key_len]u8 = null;
    while (true) {
        const line = std.mem.trimEnd(u8, try reader.interface.takeDelimiterInclusive('\n'), "\r\n");
        if (line.len == 0) break;
        const name = "Sec-WebSocket-Key: ";
        if (std.mem.startsWith(u8, line, name)) key = line[name.len..][0..key_len].*;
    }
    try w.print("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\n\r\n", .{&acceptKey(&key.?)});

    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try encodeFrame(gpa, &wire, .ping, true, "beat", null);
    try encodeFrame(gpa, &wire, .text, true, "{\"method\":\"Page.loadEventFired\"}", null);
    try encodeFrame(gpa, &wire, .text, false, "{\"id\":1,\"result\":", null);
    try encodeFrame(gpa, &wire, .continuation, true, "{\"product\":\"Fake/1\"}}", null);
    // Split inside a frame header, as TCP may.
    try w.writeAll(wire.items[0..7]);
    try io.sleep(.fromMilliseconds(20), .awake);
    try w.writeAll(wire.items[7..]);

    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(gpa);
    var used: usize = 0;
    var opcodes: [2]Opcode = undefined;
    for (&opcodes) |*opcode| {
        const frame = while (true) {
            if (try decodeFrame(got.items[used..], .client)) |frame| break frame;
            try got.append(gpa, try reader.interface.takeByte());
        };
        used += frame.size;
        opcode.* = frame.opcode;
        if (frame.opcode == .pong) try testing.expectEqualStrings("beat", frame.payload);
    }
    try testing.expectEqualSlices(Opcode, &.{ .text, .pong }, &opcodes);
}

test "client completes a command over a real loopback socket" {
    const io = testing.io;
    const address: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try address.listen(io, .{});
    defer server.deinit(io);
    var peer = try io.concurrent(fakeBrowser, .{ io, &server });
    defer peer.cancel(io) catch {};

    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var c: Client = .{
        .io = io,
        .arena = arena.allocator(),
        .socket = try .connect(io, testing.allocator, server.socket.address.getPort(), "/devtools/browser/x", nowMs(io) + 5_000),
    };
    defer c.socket.close();
    const version = try c.call("Browser.getVersion", .{});
    try testing.expectEqualStrings("Fake/1", stringField(version, "product").?);
    try peer.await(io);
    try testing.expectError(error.ConnectionClosed, c.socket.receive(nowMs(io) + 5_000));
}
