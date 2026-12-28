//! Confined policy scripts: an organisation's own rules, checked against one audit report.
//!
//! A script is one rule per line; `#` starts a comment outside quotes:
//!
//!   require_https                     site, router, partners and tool servers all use https
//!   require_sri                       the audit positively found an integrity digest
//!   max_hops 4                        the hop cap is on in the guard, and is at most 4
//!   max_agents 8                      the network has at most 8 agents
//!   deny_origin "ads.example"         neither the site nor any destination is on this host
//!   allow_origin "partner.example"    every off-site destination is on some allow_origin host
//!   forbid_sly_data "email"           no agent may pass this private field downstream
//!   require_guard "detect_cycles"     this `model.PolicyGuard` switch is on
//!   block_fault "agent_cycle"         this `model.FaultKind` is among the blocked faults
//!
//! The compiler turns each rule into one fixed-size instruction. The machine runs them in
//! order, one unit of fuel each. There is no jump, no I/O and no access to anything but the
//! arguments of `evalPolicy`, so every run ends and equal inputs give equal results.
//!
//! Rules fail closed. If the audit could not read what a rule is about, the rule fails.
//! Hosts match exactly (ignoring case and a final dot): a subdomain is another host.
//!
//! A rule sees only what `auditor.AuditReport` carries: each agent's own `tools` and its
//! downstream `sly_data` fields. The report does not list references under `args.tools` or
//! those of coded tools. When its N9 check counts more partners than it lists, the origin
//! and https rules fail; when N9 warns, they also check the partners it quotes. Gaps remain
//! that no rule covers: a hidden partner that N9 does not quote while warning about another,
//! hidden tool servers, and upstream `sly_data` fields.
//!
//! Freestanding-safe: no OS, libc, clock or filesystem use.

const std = @import("std");
const model = @import("model.zig");
const auditor = @import("auditor.zig");

const Allocator = std.mem.Allocator;

/// Instructions one run may execute.
pub const max_fuel: u32 = 1024;

const max_quote = 120;
const max_host = 253;

/// Each tag is the directive's spelling in a script.
pub const Op = enum(u8) {
    require_https,
    require_sri,
    max_hops,
    max_agents,
    deny_origin,
    allow_origin,
    forbid_sly_data,
    require_guard,
    block_fault,

    const Operand = enum { none, number, text };

    fn operand(op: Op) Operand {
        return switch (op) {
            .require_https, .require_sri => .none,
            .max_hops, .max_agents => .number,
            .deny_origin, .allow_origin, .forbid_sly_data, .require_guard, .block_fault => .text,
        };
    }
};

pub const Instruction = struct {
    op: Op,
    /// The number itself, an index into `Program.strings`, a `PolicyGuard` field index, or
    /// a `FaultKind` value, depending on `op`.
    arg: u32 = 0,
    /// Index into `Program.rules`.
    rule: u32,
};

const Rule = struct { line: u32, text: []const u8 };

const Program = struct {
    code: []const Instruction,
    rules: []const Rule,
    strings: []const []const u8,
};

pub const RuleVerdict = struct {
    /// 1-based source line.
    line: u32,
    rule: []const u8,
    passed: bool,
    message: []const u8,
};

/// Owns every slice it exposes. A non-empty `error_message` means the script was rejected:
/// `passed` is then false and `verdicts` is empty.
pub const PolicyResult = struct {
    passed: bool,
    fuel_used: u32,
    verdicts: []const RuleVerdict,
    error_message: []const u8,
    arena_state: std.heap.ArenaAllocator.State,

    /// `allocator` must be the one given to `evalPolicy`.
    pub fn deinit(self: *PolicyResult, allocator: Allocator) void {
        self.arena_state.promote(allocator).deinit();
        self.* = undefined;
    }
};

/// Compile and run `source`. A bad script is a rejected result, not an error; the only
/// error is running out of memory. A script with no rules passes.
pub fn evalPolicy(
    allocator: Allocator,
    source: []const u8,
    report: *const auditor.AuditReport,
    guard: model.PolicyGuard,
    blocked_faults: []const model.FaultKind,
) !PolicyResult {
    var arena_impl = std.heap.ArenaAllocator.init(allocator);
    errdefer arena_impl.deinit();
    const arena = arena_impl.allocator();

    var compiler: Compiler = .{ .arena = arena };
    var vm: Vm = .{ .arena = arena, .report = report, .guard = guard, .blocked = blocked_faults };
    var failure: []const u8 = "";
    if (compiler.compile(source)) |program| {
        vm.run(program) catch |err| switch (err) {
            error.OutOfFuel => failure = try std.fmt.allocPrint(arena, "line {d}: fuel exhausted: a script may run at most {d} instructions", .{
                program.rules[program.code[vm.fuel_used].rule].line, max_fuel,
            }),
            error.OutOfMemory => return error.OutOfMemory,
        };
    } else |err| switch (err) {
        error.Rejected => failure = compiler.failure,
        error.OutOfMemory => return error.OutOfMemory,
    }

    const rejected = failure.len > 0;
    return .{
        .passed = !rejected and vm.passed,
        .fuel_used = vm.fuel_used,
        .verdicts = if (rejected) &.{} else vm.verdicts.items,
        .error_message = failure,
        .arena_state = arena_impl.state,
    };
}

/// Serialize a result as one line of `awb.policy/1` JSON. The caller owns it.
pub fn policyResultToJson(allocator: Allocator, result: *const PolicyResult) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    var s: std.json.Stringify = .{ .writer = &out.writer };
    s.write(.{
        .schema = "awb.policy/1",
        .passed = result.passed,
        .fuel_used = result.fuel_used,
        .max_fuel = max_fuel,
        .error_message = result.error_message,
        .verdicts = result.verdicts,
    }) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

// ---------------------------------------------------------------------------
// Compiler
// ---------------------------------------------------------------------------

const Compiler = struct {
    arena: Allocator,
    line: u32 = 0,
    failure: []const u8 = "",
    code: std.ArrayList(Instruction) = .empty,
    rules: std.ArrayList(Rule) = .empty,
    strings: std.ArrayList([]const u8) = .empty,

    const Error = error{ Rejected, OutOfMemory };

    fn reject(c: *Compiler, comptime fmt: []const u8, args: anytype) Error {
        c.failure = try std.fmt.allocPrint(c.arena, "line {d}: " ++ fmt, .{c.line} ++ args);
        return error.Rejected;
    }

    fn compile(c: *Compiler, source: []const u8) Error!Program {
        var lines = std.mem.splitScalar(u8, source, '\n');
        while (lines.next()) |raw| {
            c.line += 1;
            // Checked here so that every message quoting the script is valid JSON text.
            if (!std.unicode.utf8ValidateSlice(raw)) return c.reject("the script is not valid UTF-8", .{});
            const text = trim(raw[0..commentStart(raw)]);
            if (text.len > 0) try c.compileRule(text);
        }
        return .{ .code = c.code.items, .rules = c.rules.items, .strings = c.strings.items };
    }

    fn compileRule(c: *Compiler, text: []const u8) Error!void {
        const name_end = std.mem.findAny(u8, text, " \t") orelse text.len;
        const name = text[0..name_end];
        const rest = trim(text[name_end..]);
        const op = std.meta.stringToEnum(Op, name) orelse
            return c.reject("unknown directive \"{s}\"", .{clip(name)});
        const arg: u32 = switch (op.operand()) {
            .none => if (rest.len == 0) 0 else return c.reject("{s} takes no operand", .{name}),
            .number => try c.number(name, rest),
            .text => try c.textArg(op, try c.quoted(name, rest)),
        };
        const rule: u32 = @intCast(c.rules.items.len);
        try c.rules.append(c.arena, .{ .line = c.line, .text = try c.arena.dupe(u8, text) });
        try c.code.append(c.arena, .{ .op = op, .arg = arg, .rule = rule });
    }

    fn number(c: *Compiler, name: []const u8, s: []const u8) Error!u32 {
        // `parseInt` alone would also accept "+4" and "1_000".
        for (s) |ch| if (!std.ascii.isDigit(ch)) return c.reject("{s} needs one whole number, not \"{s}\"", .{ name, clip(s) });
        if (s.len == 0) return c.reject("{s} needs one whole number", .{name});
        return std.fmt.parseInt(u32, s, 10) catch c.reject("{s} is too large for {s}", .{ clip(s), name });
    }

    fn quoted(c: *Compiler, name: []const u8, s: []const u8) Error![]const u8 {
        if (s.len < 2 or s[0] != '"' or s[s.len - 1] != '"') return c.reject("{s} needs one operand in double quotes", .{name});
        const inner = s[1 .. s.len - 1];
        if (inner.len == 0) return c.reject("{s} has an empty operand", .{name});
        if (std.mem.findScalar(u8, inner, '"') != null) return c.reject("{s} takes exactly one operand", .{name});
        return inner;
    }

    fn textArg(c: *Compiler, op: Op, s: []const u8) Error!u32 {
        switch (op) {
            .deny_origin, .allow_origin => {
                const host = canonicalHost(s) orelse
                    return c.reject("\"{s}\" is not a host name; leave out the scheme, port and path", .{clip(s)});
                return c.intern(host);
            },
            .forbid_sly_data => return c.intern(s),
            .require_guard => {
                inline for (@typeInfo(model.PolicyGuard).@"struct".field_names, 0..) |field, i| {
                    if (std.mem.eql(u8, field, s)) {
                        if (@FieldType(model.PolicyGuard, field) == bool) return i;
                        return c.reject("PolicyGuard field \"{s}\" is not an on/off switch", .{field});
                    }
                }
                return c.reject("unknown PolicyGuard field \"{s}\"", .{clip(s)});
            },
            .block_fault => {
                const fault = std.meta.stringToEnum(model.FaultKind, s) orelse .none;
                if (fault == .none) return c.reject("unknown fault \"{s}\"", .{clip(s)});
                return @backingInt(fault);
            },
            else => unreachable,
        }
    }

    fn intern(c: *Compiler, s: []const u8) Error!u32 {
        try c.strings.append(c.arena, s);
        return @intCast(c.strings.items.len - 1);
    }
};

fn commentStart(line: []const u8) usize {
    var in_quotes = false;
    for (line, 0..) |ch, i| switch (ch) {
        '"' => in_quotes = !in_quotes,
        '#' => if (!in_quotes) return i,
        else => {},
    };
    return line.len;
}

// ---------------------------------------------------------------------------
// Machine
// ---------------------------------------------------------------------------

/// Somewhere the audited network sends requests. Same-site paths are not listed.
const Destination = struct {
    what: []const u8,
    url: []const u8,
    /// Null when the URL has no host this module is sure a browser would agree on.
    host: ?[]const u8,
};

const Outcome = struct { passed: bool, message: []const u8 };

const Vm = struct {
    arena: Allocator,
    report: *const auditor.AuditReport,
    guard: model.PolicyGuard,
    blocked: []const model.FaultKind,

    fuel_used: u32 = 0,
    passed: bool = true,
    verdicts: std.ArrayList(RuleVerdict) = .empty,
    destinations: std.ArrayList(Destination) = .empty,
    /// All allow_origin rules form one list, so they share one outcome.
    allow_outcome: ?Outcome = null,

    fn run(vm: *Vm, program: Program) error{ OutOfFuel, OutOfMemory }!void {
        try vm.collectDestinations();
        for (program.code) |ins| {
            if (vm.fuel_used == max_fuel) return error.OutOfFuel;
            vm.fuel_used += 1;
            const outcome = try vm.step(program, ins);
            const rule = program.rules[ins.rule];
            try vm.verdicts.append(vm.arena, .{
                .line = rule.line,
                .rule = rule.text,
                .passed = outcome.passed,
                .message = outcome.message,
            });
            vm.passed = vm.passed and outcome.passed;
        }
    }

    fn step(vm: *Vm, program: Program, ins: Instruction) !Outcome {
        return switch (ins.op) {
            .require_https => vm.requireHttps(),
            .require_sri => vm.requireSri(),
            .max_hops => vm.maxHops(ins.arg),
            .max_agents => vm.maxAgents(ins.arg),
            .deny_origin => vm.denyOrigin(program.strings[ins.arg]),
            .allow_origin => blk: {
                if (vm.allow_outcome == null) vm.allow_outcome = try vm.allowOrigins(program);
                break :blk vm.allow_outcome.?;
            },
            .forbid_sly_data => vm.forbidSlyData(program.strings[ins.arg]),
            .require_guard => vm.requireGuard(ins.arg),
            .block_fault => vm.blockFault(@fromBackingInt(@intCast(ins.arg))),
        };
    }

    fn pass(vm: *Vm, comptime fmt: []const u8, args: anytype) !Outcome {
        return .{ .passed = true, .message = try std.fmt.allocPrint(vm.arena, fmt, args) };
    }

    fn fail(vm: *Vm, comptime fmt: []const u8, args: anytype) !Outcome {
        return .{ .passed = false, .message = try std.fmt.allocPrint(vm.arena, fmt, args) };
    }

    /// The audited site's URL. The report has no field for it, but S2 always quotes it.
    fn siteUrl(vm: *const Vm) ?[]const u8 {
        return if (vm.report.worst("S2")) |f| f.evidence else null;
    }

    fn collectDestinations(vm: *Vm) !void {
        const r = vm.report;
        if (looksLikeUrl(r.router_url)) try vm.addDestination("the default router", r.router_url);
        for (r.agents) |agent| {
            for (agent.peers) |url| try vm.addDestination("a partner", url);
            for (agent.tools) |tool| if (looksLikeUrl(tool)) try vm.addDestination("a tool server", tool);
        }
        // An N9 warning quotes "<agent> -> <partner>", even for a partner no agent lists.
        for (r.findings) |f| {
            if (!std.mem.eql(u8, f.code, "N9") or f.severity == .pass) continue;
            const arrow = std.mem.findLast(u8, f.evidence, " -> ");
            const url = trim(if (arrow) |i| f.evidence[i + 4 ..] else f.evidence);
            const known = for (vm.destinations.items) |d| {
                if (std.mem.eql(u8, d.url, url)) break true;
            } else false;
            if (!known) try vm.addDestination("a partner", url);
        }
    }

    fn addDestination(vm: *Vm, what: []const u8, raw: []const u8) !void {
        const url = trim(raw);
        if (isSitePath(url)) return;
        try vm.destinations.append(vm.arena, .{ .what = what, .url = url, .host = hostOf(url) });
    }

    /// Set when the report describes no network, so rules about it cannot be proved.
    fn unreadNetwork(vm: *Vm) !?Outcome {
        if (vm.report.agents.len > 0) return null;
        return try vm.fail("the audit read no agents, so this rule cannot be proved", .{});
    }

    /// Set when the destination list is known to be incomplete.
    fn unlistedDestinations(vm: *Vm) !?Outcome {
        if (try vm.unreadNetwork()) |o| return o;
        const n9 = vm.report.worst("N9") orelse return null;
        if (n9.severity != .pass) return null;
        var listed: usize = 0;
        for (vm.report.agents) |agent| listed += agent.peers.len;
        // N9 passes with "<count> partner references" as its evidence.
        const end = std.mem.findScalar(u8, n9.evidence, ' ') orelse n9.evidence.len;
        const counted = std.fmt.parseInt(usize, n9.evidence[0..end], 10) catch
            return try vm.fail("the audit's partner count could not be read", .{});
        if (counted == listed) return null;
        return try vm.fail("the network references {d} partners but its agents list {d}, so this rule cannot be proved", .{ counted, listed });
    }

    fn requireHttps(vm: *Vm) !Outcome {
        const site = vm.siteUrl() orelse return vm.fail("the site URL could not be read", .{});
        if (!isHttps(site)) return vm.fail("the site does not use https: {s}", .{clip(site)});
        for (vm.destinations.items) |d| {
            if (!isHttps(d.url)) return vm.fail("{s} does not use https: {s}", .{ d.what, clip(d.url) });
        }
        if (try vm.unlistedDestinations()) |o| return o;
        return vm.pass("the site and {d} destinations use https", .{vm.destinations.items.len});
    }

    fn requireSri(vm: *Vm) !Outcome {
        const f = vm.report.worst("B5-SRI") orelse return vm.fail("the audit has no integrity finding", .{});
        const message = "{s} [{s}]";
        if (f.severity == .pass) return vm.pass(message, .{ f.summary, clip(f.evidence) });
        return vm.fail(message, .{ f.summary, clip(f.evidence) });
    }

    fn maxHops(vm: *Vm, limit: u32) !Outcome {
        if (!vm.guard.enforce_hop_budget_cap) return vm.fail("the guard does not enforce a hop cap (enforce_hop_budget_cap is off)", .{});
        if (vm.guard.max_hops > limit) return vm.fail("the guard allows {d} hops, more than {d}", .{ vm.guard.max_hops, limit });
        return vm.pass("the guard stops at {d} hops, within {d}", .{ vm.guard.max_hops, limit });
    }

    fn maxAgents(vm: *Vm, limit: u32) !Outcome {
        if (try vm.unreadNetwork()) |o| return o;
        const n = vm.report.agents.len;
        if (n > limit) return vm.fail("the network has {d} agents, more than {d}", .{ n, limit });
        return vm.pass("the network has {d} agents, within {d}", .{ n, limit });
    }

    fn denyOrigin(vm: *Vm, denied: []const u8) !Outcome {
        const site = vm.siteUrl() orelse return vm.fail("the site URL could not be read", .{});
        const site_host = hostOf(site) orelse return vm.fail("the site's host is not readable: {s}", .{clip(site)});
        if (sameHost(site_host, denied)) return vm.fail("the site is on the denied host: {s}", .{clip(site)});
        for (vm.destinations.items) |d| {
            const host = d.host orelse return vm.fail("the host of {s} is not readable: {s}", .{ d.what, clip(d.url) });
            if (sameHost(host, denied)) return vm.fail("{s} is on the denied host: {s}", .{ d.what, clip(d.url) });
        }
        if (try vm.unlistedDestinations()) |o| return o;
        return vm.pass("the site and {d} destinations avoid {s}", .{ vm.destinations.items.len, denied });
    }

    fn allowOrigins(vm: *Vm, program: Program) !Outcome {
        const site_host = if (vm.siteUrl()) |u| hostOf(u) else null;
        for (vm.destinations.items) |d| {
            const host = d.host orelse return vm.fail("the host of {s} is not readable: {s}", .{ d.what, clip(d.url) });
            if (site_host) |s| if (sameHost(s, host)) continue;
            const listed = for (program.code) |ins| {
                if (ins.op == .allow_origin and sameHost(program.strings[ins.arg], host)) break true;
            } else false;
            if (!listed) return vm.fail("{s} is on a host no allow_origin rule names: {s}", .{ d.what, clip(d.url) });
        }
        if (try vm.unlistedDestinations()) |o| return o;
        return vm.pass("all {d} destinations are on the site or an allowed host", .{vm.destinations.items.len});
    }

    fn forbidSlyData(vm: *Vm, name: []const u8) !Outcome {
        for (vm.report.agents) |agent| for (agent.sly_data_allow) |allowed| {
            if (std.mem.eql(u8, allowed, name)) return vm.fail("agent {s} may pass private field \"{s}\" downstream", .{ clip(agent.name), clip(name) });
        };
        // A rule such as `sly_data: true` passes every field without naming one.
        const n11 = vm.report.worst("N11");
        if (n11) |f| if (f.severity == .fail) return vm.fail("{s} [{s}]", .{ f.summary, clip(f.evidence) });
        if (try vm.unreadNetwork()) |o| return o;
        return vm.pass("no agent passes private field \"{s}\" downstream", .{clip(name)});
    }

    fn requireGuard(vm: *Vm, index: u32) !Outcome {
        inline for (@typeInfo(model.PolicyGuard).@"struct".field_names, 0..) |field, i| {
            if (@FieldType(model.PolicyGuard, field) == bool and i == index) {
                if (@field(vm.guard, field)) return vm.pass("guard {s} is on", .{field});
                return vm.fail("guard {s} is off", .{field});
            }
        }
        unreachable; // the compiler resolved the index
    }

    fn blockFault(vm: *Vm, fault: model.FaultKind) !Outcome {
        if (std.mem.findScalar(model.FaultKind, vm.blocked, fault) != null) return vm.pass("fault {s} is blocked", .{@tagName(fault)});
        return vm.fail("fault {s} is not among the blocked faults", .{@tagName(fault)});
    }
};

// ---------------------------------------------------------------------------
// Text and URL helpers
// ---------------------------------------------------------------------------

fn trim(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\r\n");
}

/// Shorten quoted text without splitting a UTF-8 sequence.
fn clip(s: []const u8) []const u8 {
    if (s.len <= max_quote) return s;
    var end: usize = max_quote;
    while (end > 0 and s[end] & 0xC0 == 0x80) end -= 1;
    return s[0..end];
}

fn isHttps(url: []const u8) bool {
    return std.ascii.startsWithIgnoreCase(url, "https://");
}

/// A path on the audited site. Browsers read "//x" and "/\x" as the host x.
fn isSitePath(s: []const u8) bool {
    if (std.mem.startsWith(u8, s, "./") or std.mem.startsWith(u8, s, "../")) return true;
    if (s.len == 0 or s[0] != '/') return false;
    return s.len == 1 or (s[1] != '/' and s[1] != '\\');
}

/// Whether a tool or router entry leaves the page, as opposed to naming something local.
fn looksLikeUrl(raw: []const u8) bool {
    const s = trim(raw);
    return std.mem.find(u8, s, "://") != null or
        std.mem.startsWith(u8, s, "//") or std.mem.startsWith(u8, s, "/\\") or
        std.ascii.startsWithIgnoreCase(s, "http:") or std.ascii.startsWithIgnoreCase(s, "https:");
}

/// The host of an absolute http(s) URL, or null for anything less plain than that.
fn hostOf(url: []const u8) ?[]const u8 {
    const sep = std.mem.find(u8, url, "://") orelse return null;
    if (!std.ascii.eqlIgnoreCase(url[0..sep], "https") and !std.ascii.eqlIgnoreCase(url[0..sep], "http")) return null;
    const rest = url[sep + 3 ..];
    var auth = rest[0 .. std.mem.findAny(u8, rest, "/\\?#") orelse rest.len];
    if (std.mem.findScalarLast(u8, auth, '@')) |at| auth = auth[at + 1 ..];
    // An IPv6 host keeps its brackets; the port is what follows them.
    const from = if (std.mem.startsWith(u8, auth, "[")) std.mem.findScalar(u8, auth, ']') orelse return null else 0;
    const end = std.mem.findScalarPos(u8, auth, from, ':') orelse auth.len;
    return canonicalHost(auth[0..end]);
}

/// `s` without its final dot, or null when it is not a plain ASCII host. That refuses
/// percent-encoded and non-ASCII spellings, which a browser would turn into another host.
fn canonicalHost(s: []const u8) ?[]const u8 {
    if (s.len > 2 and s[0] == '[' and s[s.len - 1] == ']') {
        for (s[1 .. s.len - 1]) |ch| if (!std.ascii.isHex(ch) and ch != ':' and ch != '.') return null;
        return s;
    }
    const host = if (std.mem.endsWith(u8, s, ".")) s[0 .. s.len - 1] else s;
    if (host.len == 0 or host.len > max_host) return null;
    var labels = std.mem.splitScalar(u8, host, '.');
    while (labels.next()) |label| {
        if (label.len == 0) return null;
        for (label) |ch| if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '_') return null;
    }
    return host;
}

const sameHost = std.ascii.eqlIgnoreCase;

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

const test_manifest =
    \\{
    \\  "networks": [{ "name": "desk_net", "front_man": "desk", "hocon": "./desk_net.network.json" }],
    \\  "llm_router": { "base_url": "https://router.example/v1" },
    \\  "allowed_peers": ["https://partner.example"]
    \\}
;

const test_network =
    \\{ "tools": [
    \\  { "name": "desk", "instructions": "Help.",
    \\    "allow": { "to_downstream": { "sly_data": ["trip_code"] } },
    \\    "tools": ["trips", "https://partner.example/rooms"] },
    \\  { "name": "trips", "instructions": "Find trips.",
    \\    "tools": [{ "url": "https://tools.example/mcp", "tools": ["search"] }] }
    \\] }
;

const test_bundle: model.SiteBundle = .{
    .site_url = "https://harbor.example/",
    .manifest_json = test_manifest,
    .network_json = test_network,
    .bridge_has_sri = true,
};

const Env = struct {
    bundle: model.SiteBundle = test_bundle,
    guard: model.PolicyGuard = .stage2Hardened(),
    blocked: []const model.FaultKind = &.{.agent_cycle},
};

fn evalWith(env: Env, source: []const u8) !PolicyResult {
    var report = try auditor.auditSite(testing.allocator, env.bundle);
    // The result must not borrow from the report.
    defer report.deinit(testing.allocator);
    return evalPolicy(testing.allocator, source, &report, env.guard, env.blocked);
}

/// Run one rule and check its verdict; `needle` must appear in the message.
fn expectRule(env: Env, source: []const u8, passed: bool, needle: []const u8) !void {
    var r = try evalWith(env, source);
    defer r.deinit(testing.allocator);
    errdefer std.debug.print("{s}\n  error: {s}\n", .{ source, r.error_message });
    try testing.expectEqualStrings("", r.error_message);
    try testing.expect(r.verdicts.len > 0);
    const v = r.verdicts[0];
    errdefer std.debug.print("  message: {s}\n", .{v.message});
    try testing.expectEqual(passed, v.passed);
    try testing.expectEqual(passed, r.passed);
    try testing.expect(std.mem.find(u8, v.message, needle) != null);
}

fn expectRejected(source: []const u8, needle: []const u8) !void {
    var r = try evalWith(.{}, source);
    defer r.deinit(testing.allocator);
    errdefer std.debug.print("{s}\n  error: {s}\n", .{ source, r.error_message });
    try testing.expect(!r.passed);
    try testing.expectEqual(0, r.verdicts.len);
    try testing.expect(std.mem.find(u8, r.error_message, needle) != null);
}

fn withNetwork(json: []const u8) Env {
    var env: Env = .{};
    env.bundle.network_json = json;
    return env;
}

fn withSite(url: []const u8) Env {
    var env: Env = .{};
    env.bundle.site_url = url;
    return env;
}

test "a full policy passes, with line numbers and fuel per rule" {
    var r = try evalWith(.{},
        \\# house rules
        \\require_https
        \\require_sri            # trailing comment
        \\
        \\max_hops 4
        \\max_agents 2
        \\deny_origin "ads.example"
        \\allow_origin "partner.example"
        \\allow_origin "tools.example"
        \\allow_origin "router.example"
        \\forbid_sly_data "email"
        \\require_guard "detect_cycles"
        \\block_fault "agent_cycle"
    );
    defer r.deinit(testing.allocator);
    for (r.verdicts) |v| if (!v.passed) std.debug.print("{d}: {s}: {s}\n", .{ v.line, v.rule, v.message });
    try testing.expect(r.passed);
    try testing.expectEqual(11, r.fuel_used);
    try testing.expectEqual(11, r.verdicts.len);
    try testing.expectEqual(2, r.verdicts[0].line);
    try testing.expectEqualStrings("require_sri", r.verdicts[1].rule);
    try testing.expectEqual(5, r.verdicts[2].line);
}

test "require_https covers the site, the partners and the tool servers" {
    try expectRule(.{}, "require_https", true, "3 destinations");
    try expectRule(withSite("http://harbor.example/"), "require_https", false, "the site does not");
    // The audit tolerates http on loopback; this rule does not.
    try expectRule(withSite("http://localhost:8080/"), "require_https", false, "the site does not");
    try expectRule(withNetwork(
        \\{ "tools": [{ "name": "a", "instructions": "i", "tools": ["http://partner.example/x"] }] }
    ), "require_https", false, "a partner does not");
    try expectRule(withNetwork(
        \\{ "tools": [{ "name": "a", "instructions": "i", "tools": [{ "url": "http://tools.example/mcp" }] }] }
    ), "require_https", false, "a tool server does not");
}

test "require_sri needs a digest, not merely the absence of a violation" {
    try expectRule(.{}, "require_sri", true, "integrity");
    var env: Env = .{};
    env.bundle.bridge_has_sri = false;
    try expectRule(env, "require_sri", false, "No bridge code");
    env.bundle.bridge_js_source = "export const x = 1;";
    try expectRule(env, "require_sri", false, "no integrity digest");
}

test "max_hops needs an enforced cap within the limit" {
    try expectRule(.{}, "max_hops 4", true, "4 hops");
    try expectRule(.{}, "max_hops 3", false, "more than 3");
    // The default guard carries max_hops = 4 but does not enforce it.
    try expectRule(.{ .guard = .{} }, "max_hops 4", false, "enforce_hop_budget_cap is off");
}

test "max_agents counts the network's agents" {
    try expectRule(.{}, "max_agents 2", true, "2 agents");
    try expectRule(.{}, "max_agents 1", false, "more than 1");
}

test "deny_origin covers every destination and the site itself" {
    try expectRule(.{}, "deny_origin \"ads.example\"", true, "avoid ads.example");
    for ([_][]const u8{ "partner.example", "PARTNER.example.", "tools.example", "router.example", "harbor.example" }) |host| {
        const source = try std.fmt.allocPrint(testing.allocator, "deny_origin \"{s}\"", .{host});
        defer testing.allocator.free(source);
        try expectRule(.{}, source, false, "denied host");
    }
}

test "deny_origin is not fooled by other spellings of a host" {
    const cases = [_]struct { url: []const u8, needle: []const u8 }{
        .{ .url = "https://EVIL.example/x", .needle = "denied host" },
        .{ .url = "https://evil.example.:443/x", .needle = "denied host" },
        .{ .url = "https://good.example@evil.example/x", .needle = "denied host" },
        .{ .url = "https://evil.example\\\\@good.example/x", .needle = "denied host" },
        .{ .url = "https://ev%69l.example/x", .needle = "not readable" },
        .{ .url = "https://\u{ff45}vil.example/x", .needle = "not readable" },
    };
    for (cases) |c| {
        const json = try std.fmt.allocPrint(testing.allocator,
            \\{{ "tools": [{{ "name": "a", "instructions": "i", "tools": ["{s}"] }}] }}
        , .{c.url});
        defer testing.allocator.free(json);
        try expectRule(withNetwork(json), "deny_origin \"evil.example\"", false, c.needle);
    }
}

test "a partner outside the agents' own tools still meets the origin rules" {
    const network =
        \\{ "tools": [{ "name": "a", "instructions": "i", "tools": [],
        \\  "args": { "tools": ["https://evil.example/x"] } }] }
    ;
    // Not in allowed_peers: N9 warns and quotes the partner.
    const quoted = withNetwork(network);
    try expectRule(quoted, "deny_origin \"evil.example\"", false, "denied host");
    try expectRule(quoted, "allow_origin \"router.example\"", false, "evil.example");
    // No allowed_peers at all: N9 passes, and only its count shows the partner.
    var counted = withNetwork(network);
    counted.bundle.manifest_json = "{ \"networks\": [{ \"name\": \"n\", \"hocon\": \"./n.json\" }] }";
    for ([_][]const u8{ "require_https", "deny_origin \"evil.example\"", "allow_origin \"evil.example\"" }) |source| {
        try expectRule(counted, source, false, "references 1 partners but its agents list 0");
    }
}

test "allow_origin rules form one list" {
    try expectRule(.{},
        \\allow_origin "partner.example"
        \\allow_origin "tools.example"
        \\allow_origin "router.example"
    , true, "3 destinations");
    try expectRule(.{},
        \\allow_origin "partner.example"
        \\allow_origin "router.example"
    , false, "tools.example");
    // A subdomain or a lookalike suffix is another host.
    try expectRule(.{}, "allow_origin \"example\"", false, "no allow_origin rule names");
}

test "forbid_sly_data finds named fields and open rules" {
    try expectRule(.{}, "forbid_sly_data \"email\"", true, "no agent passes");
    try expectRule(.{}, "forbid_sly_data \"trip_code\"", false, "agent desk");
    try expectRule(withNetwork(
        \\{ "tools": [{ "name": "a", "instructions": "i", "allow": { "to_downstream": { "sly_data": true } } }] }
    ), "forbid_sly_data \"email\"", false, "does not name the fields");
}

test "require_guard accepts every PolicyGuard switch and reports its state" {
    inline for (@typeInfo(model.PolicyGuard).@"struct".field_names) |field| {
        if (@FieldType(model.PolicyGuard, field) != bool) continue;
        const source = "require_guard \"" ++ field ++ "\"";
        try expectRule(.{}, source, true, field ++ " is on");
        var env: Env = .{};
        @field(env.guard, field) = false;
        try expectRule(env, source, false, field ++ " is off");
    }
}

test "block_fault accepts every fault and checks the supplied list" {
    inline for (comptime std.enums.values(model.FaultKind)) |fault| {
        if (fault == .none) continue;
        const source = "block_fault \"" ++ @tagName(fault) ++ "\"";
        try expectRule(.{ .blocked = &.{ .none, fault } }, source, true, "is blocked");
        try expectRule(.{ .blocked = &.{} }, source, false, "not among");
    }
}

test "rules about a network fail closed when none was read" {
    for ([_][]const u8{
        "require_https",
        "max_agents 9",
        "deny_origin \"ads.example\"",
        "allow_origin \"router.example\"",
        "forbid_sly_data \"email\"",
    }) |source| try expectRule(withNetwork(""), source, false, "read no agents");
    try expectRule(withSite("not a url"), "deny_origin \"ads.example\"", false, "site URL");
}

test "syntax errors are rejected with their line" {
    try expectRejected("require_https\n\nlaunch_missiles", "line 3: unknown directive \"launch_missiles\"");
    try expectRejected("Require_https", "unknown directive");
    try expectRejected("require_https now", "takes no operand");
    try expectRejected("require_sri \"x\"", "takes no operand");
    for ([_][]const u8{ "", " four", " -1", " +4", " 1_0", " 4 5", " \"4\"" }) |arg| {
        const source = try std.fmt.allocPrint(testing.allocator, "max_hops{s}", .{arg});
        defer testing.allocator.free(source);
        try expectRejected(source, "whole number");
    }
    try expectRejected("max_agents 4294967296", "too large");
    for ([_][]const u8{ "", " evil.example", " \"", " \"evil.example", " 'evil.example'" }) |arg| {
        const source = try std.fmt.allocPrint(testing.allocator, "deny_origin{s}", .{arg});
        defer testing.allocator.free(source);
        try expectRejected(source, "double quotes");
    }
    try expectRejected("deny_origin \"\"", "empty operand");
    try expectRejected("deny_origin \"a.example\" \"b.example\"", "exactly one operand");
    for ([_][]const u8{ "https://a.example", "a.example/x", "a.example:443", "*.a.example", "a b", "a#b" }) |host| {
        const source = try std.fmt.allocPrint(testing.allocator, "allow_origin \"{s}\"", .{host});
        defer testing.allocator.free(source);
        try expectRejected(source, "not a host name");
    }
    try expectRejected("# \xff", "not valid UTF-8");
}

test "unknown guard fields and faults are rejected" {
    try expectRejected("require_guard \"trust_me\"", "unknown PolicyGuard field \"trust_me\"");
    try expectRejected("require_guard \"max_hops\"", "not an on/off switch");
    try expectRejected("block_fault \"gremlins\"", "unknown fault \"gremlins\"");
    try expectRejected("block_fault \"none\"", "unknown fault");
}

test "fuel runs out after exactly max_fuel instructions" {
    const rule = "max_agents 9\n";
    var script: std.ArrayList(u8) = .empty;
    defer script.deinit(testing.allocator);
    for (0..max_fuel) |_| try script.appendSlice(testing.allocator, rule);
    try script.appendSlice(testing.allocator, "# comments and blank lines are free\n\n");
    var full = try evalWith(.{}, script.items);
    defer full.deinit(testing.allocator);
    try testing.expect(full.passed);
    try testing.expectEqual(max_fuel, full.fuel_used);

    try script.appendSlice(testing.allocator, rule);
    var over = try evalWith(.{}, script.items);
    defer over.deinit(testing.allocator);
    try testing.expect(!over.passed);
    try testing.expectEqual(max_fuel, over.fuel_used);
    try testing.expectEqual(0, over.verdicts.len);
    try testing.expect(std.mem.startsWith(u8, over.error_message, "line 1027: fuel exhausted"));
}

test "an empty script passes with no verdicts, and CRLF is accepted" {
    var empty = try evalWith(.{}, "# nothing\n\n");
    defer empty.deinit(testing.allocator);
    try testing.expect(empty.passed);
    try testing.expectEqual(0, empty.fuel_used);
    try expectRule(.{}, "max_agents 2\r\nmax_hops 4\r\n", true, "2 agents");
}

test "JSON output is one line, escaped, and the same on every run" {
    const source = "max_agents 1\nforbid_sly_data \"a\\b\"\n";
    var first = try evalWith(.{}, source);
    defer first.deinit(testing.allocator);
    var second = try evalWith(.{}, source);
    defer second.deinit(testing.allocator);
    const a = try policyResultToJson(testing.allocator, &first);
    defer testing.allocator.free(a);
    const b = try policyResultToJson(testing.allocator, &second);
    defer testing.allocator.free(b);
    try testing.expectEqualStrings(a, b);
    try testing.expect(std.mem.findScalar(u8, a, '\n') == null);

    const parsed = try std.json.parseFromSlice(struct {
        schema: []const u8,
        passed: bool,
        fuel_used: u32,
        max_fuel: u32,
        error_message: []const u8,
        verdicts: []const RuleVerdict,
    }, testing.allocator, a, .{});
    defer parsed.deinit();
    try testing.expectEqualStrings("awb.policy/1", parsed.value.schema);
    try testing.expect(!parsed.value.passed);
    try testing.expectEqualStrings("forbid_sly_data \"a\\b\"", parsed.value.verdicts[1].rule);
}

test "running out of memory leaks nothing" {
    var report = try auditor.auditSite(testing.allocator, test_bundle);
    defer report.deinit(testing.allocator);
    const run = struct {
        fn run(allocator: Allocator, r: *const auditor.AuditReport) !void {
            var result = try evalPolicy(allocator, "require_https\nmax_hops 4\nallow_origin \"a.example\"", r, .{}, &.{});
            defer result.deinit(allocator);
            allocator.free(try policyResultToJson(allocator, &result));
        }
    }.run;
    try testing.checkAllAllocationFailures(testing.allocator, run, .{&report});
}
