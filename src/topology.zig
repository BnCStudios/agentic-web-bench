//! Multi-site peer topology and blast-radius analysis.
//!
//! Takes the published files of several crawled sites, joins them into one directed graph of
//! origins, and answers: if peer X is compromised, which write actions and private `sly_data`
//! fields on other sites can it reach?
//!
//! An edge A -> B means that an agent on A may call B. So a write action on B is exposed to
//! everything upstream of B, and private context flows downstream from A.
//!
//! What the result does and does not claim:
//!   - It reads declarations only. It does not prove that a runtime enforces them.
//!   - Sites that share an origin are merged, because browsers and peer policies cannot
//!     tell them apart.
//!   - `sly_data` rules belong to agents, but are joined per site: any field that some agent may
//!     pass downstream is assumed able to leave by any of the site's edges.
//!   - An "open" peer policy permits partners that no file lists. Those edges cannot be drawn,
//!     so the site is flagged with `open_peer_policy` instead.
//!   - Refused calls (`blocked` edges) stay in the graph but carry no reachability.
//!
//! Freestanding: no OS, libc or file access; all memory comes from the caller's allocator.
//! Nodes, edges and results are sorted, so output does not depend on input order.

const std = @import("std");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const ObjectMap = std.json.ObjectMap;

pub const schema = "awb.topology/1";
/// Transitive reachability stops after this many calls.
pub const max_hops: u32 = 8;
/// Cycles recorded from DFS back edges. A dense graph has too many to list them all.
pub const max_dfs_cycles: usize = 256;

const max_json_depth: u32 = 32;

pub const CrawledSite = struct {
    site_url: []const u8,
    manifest_json: []const u8 = "",
    links_json: []const u8 = "",
    network_json: []const u8 = "",
};

pub const EdgeKind = enum {
    /// The manifest allows calls to this partner.
    peer_policy,
    /// links.json, or the network's own `links`, binds a name to this partner.
    link,
    /// An agent lists this partner's URL in its tools.
    peer_ref,
};

pub const Edge = struct {
    from_origin: []const u8,
    to_origin: []const u8,
    kind: EdgeKind,
    /// The calling site's own policy refuses this call.
    blocked: bool,
};

pub const WriteAction = struct {
    name: []const u8,
    /// `declared`: the action states its effect. `name`: only its name suggests a write.
    basis: enum { declared, name },
    /// The site's own statement on whether partners may call it; null when it says nothing.
    peer_callable: ?bool,
};

pub const Site = struct {
    origin: []const u8,
    /// False for a partner that is only named by other sites.
    crawled: bool,
    has_manifest: bool,
    agent_count: u32,
    write_actions: []const WriteAction,
    /// Fields that agents may pass downstream. "*" means every field.
    sly_data_fields: []const []const u8,
    open_peer_policy: bool,
    in_cycle: bool,
    /// Another origin can reach a write action here that is not closed to partners.
    write_bridge: bool,
    /// Supplied files that are not JSON objects, so nothing was read from them.
    unreadable: []const []const u8,
    /// Partner entries that are not http(s) URLs, so they match no partner.
    ignored_refs: u32,
};

/// Origins in call order; the last one calls the first.
pub const Cycle = struct { origins: []const []const u8 };

pub const Reacher = struct {
    origin: []const u8,
    hops: u32,
    /// A shortest path, from `origin` to the target, both included.
    path: []const []const u8,
};

pub const BlastRadius = struct {
    target_origin: []const u8,
    write_actions: []const WriteAction,
    reachable_by: []const Reacher,
};

pub const Relay = enum {
    /// The source passes the field straight to the receiver.
    direct,
    /// Every site on the path declares that it passes the field on.
    declared,
    /// A site on the path has no rule for the field; it leaks only if that site is compromised.
    undeclared,
};

pub const SlyEgress = struct {
    from_origin: []const u8,
    to_origin: []const u8,
    field: []const u8,
    hops: u32,
    relay: Relay,
    path: []const []const u8,
};

pub const ReachableWrite = struct { site_origin: []const u8, action: []const u8, hops: u32 };
pub const ExposedField = struct { site_origin: []const u8, field: []const u8, hops: u32, relay: Relay };

/// What an attacker who controls `origin` gains on other sites.
pub const Compromise = struct {
    origin: []const u8,
    /// Leaves out actions that their site closes to partners.
    reachable_writes: []const ReachableWrite,
    exposed_sly_data: []const ExposedField,
};

pub const TopologyReport = struct {
    arena: std.heap.ArenaAllocator,
    /// Sorted by origin.
    sites: []const Site,
    edges: []const Edge,
    cycles: []const Cycle,
    cycles_truncated: bool,
    blast_radius: []const BlastRadius,
    sly_data_egress: []const SlyEgress,
    compromise: []const Compromise,

    pub fn deinit(self: *TopologyReport) void {
        self.arena.deinit();
        self.* = undefined;
    }

    pub fn siteIndex(self: *const TopologyReport, origin: []const u8) ?usize {
        return std.sort.binarySearch(Site, self.sites, origin, struct {
            fn order(key: []const u8, s: Site) std.math.Order {
                return std.mem.order(u8, key, s.origin);
            }
        }.order);
    }
};

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn eqlFold(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(a, b);
}

fn lessStr(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.lessThan(u8, a, b);
}

fn isOneOf(s: []const u8, list: []const []const u8) bool {
    for (list) |x| if (eqlFold(s, x)) return true;
    return false;
}

fn trim(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\r\n");
}

fn getStr(o: ObjectMap, key: []const u8) ?[]const u8 {
    const v = o.get(key) orelse return null;
    return if (v == .string and v.string.len > 0) v.string else null;
}

fn getObj(o: ObjectMap, key: []const u8) ?ObjectMap {
    const v = o.get(key) orelse return null;
    return if (v == .object) v.object else null;
}

fn getArr(o: ObjectMap, key: []const u8) ?[]const Value {
    const v = o.get(key) orelse return null;
    return if (v == .array) v.array.items else null;
}

fn getBool(o: ObjectMap, key: []const u8) ?bool {
    const v = o.get(key) orelse return null;
    return if (v == .bool) v.bool else null;
}

/// Walks text by code point and yields U+FFFD for each byte that is not valid UTF-8.
const LossyUtf8 = struct {
    bytes: []const u8,
    i: usize = 0,

    fn next(self: *LossyUtf8) ?u21 {
        if (self.i >= self.bytes.len) return null;
        const rest = self.bytes[self.i..];
        const n = std.unicode.utf8ByteSequenceLength(rest[0]) catch 1;
        if (n <= rest.len) if (std.unicode.utf8Decode(rest[0..n])) |cp| {
            self.i += n;
            return cp;
        } else |_| {};
        self.i += 1;
        return 0xFFFD;
    }
};

fn toValidUtf8(arena: Allocator, s: []const u8) ![]const u8 {
    if (std.unicode.utf8ValidateSlice(s)) return arena.dupe(u8, s);
    var out: std.ArrayList(u8) = .empty;
    var it: LossyUtf8 = .{ .bytes = s };
    while (it.next()) |cp| {
        var buf: [4]u8 = undefined;
        const n = std.unicode.utf8Encode(cp, &buf) catch unreachable; // next() yields valid scalars
        try out.appendSlice(arena, buf[0..n]);
    }
    return out.items;
}

const Url = struct {
    https: bool,
    host: []const u8,
    port: u16,
    path: []const u8,

    /// Parse an absolute http(s) URL, or return null.
    fn parse(raw: []const u8) ?Url {
        const s = trim(raw);
        const sep = std.mem.find(u8, s, "://") orelse return null;
        const https = eqlFold(s[0..sep], "https");
        if (!https and !eqlFold(s[0..sep], "http")) return null;
        const rest = s[sep + 3 ..];
        // Browsers read "\" as "/", so "https://good.example\@evil" has the host good.example.
        const auth_end = std.mem.findAny(u8, rest, "/\\?#") orelse rest.len;
        var auth = rest[0..auth_end];
        if (std.mem.findScalarLast(u8, auth, '@')) |at| auth = auth[at + 1 ..];
        var host_end = std.mem.findScalar(u8, auth, ':') orelse auth.len;
        if (std.mem.startsWith(u8, auth, "[")) host_end = (std.mem.findScalar(u8, auth, ']') orelse return null) + 1;
        const host = auth[0..host_end];
        var port: u16 = if (https) 443 else 80;
        if (host_end < auth.len) {
            if (auth[host_end] != ':') return null;
            const digits = auth[host_end + 1 ..];
            if (digits.len > 0) port = std.fmt.parseInt(u16, digits, 10) catch return null;
        }
        if (host.len == 0) return null;
        for (host) |c| if (c <= ' ' or c == '<' or c == '>' or c == '"' or c == 0x7f) return null;
        const tail = rest[auth_end..];
        return .{
            .https = https,
            .host = host,
            .port = port,
            .path = tail[0 .. std.mem.findAny(u8, tail, "?#") orelse tail.len],
        };
    }

    /// The canonical origin: lower case, and no default port.
    fn origin(u: Url, arena: Allocator) ![]const u8 {
        const host = try std.ascii.allocLowerString(arena, u.host);
        const scheme = if (u.https) "https" else "http";
        if (u.port == @as(u16, if (u.https) 443 else 80)) return std.fmt.allocPrint(arena, "{s}://{s}", .{ scheme, host });
        return std.fmt.allocPrint(arena, "{s}://{s}:{d}", .{ scheme, host, u.port });
    }

    /// MCP servers are tools, not partner sites.
    fn isMcp(u: Url) bool {
        var labels = std.mem.splitScalar(u8, u.host, '.');
        while (labels.next()) |l| if (eqlFold(l, "mcp")) return true;
        var segments = std.mem.splitScalar(u8, u.path, '/');
        while (segments.next()) |seg| if (eqlFold(seg, "mcp")) return true;
        return false;
    }
};

const read_effects = [_][]const u8{ "read", "read_only", "read-only", "readonly", "none", "pure" };
const read_verbs = [_][]const u8{
    "read",    "get",      "list",   "find",  "search",  "show",    "view", "fetch", "check",   "describe",
    "lookup",  "query",    "browse", "count", "preview", "compare", "is",   "has",   "explain", "audit",
    "inspect", "validate",
};
const write_verbs = [_][]const u8{
    "write",  "create",   "update",    "delete",      "remove",   "add",     "save",   "set",      "post",  "put",
    "patch",  "submit",   "send",      "book",        "order",    "buy",     "pay",    "purchase", "place", "cancel",
    "edit",   "insert",   "publish",   "upload",      "transfer", "refund",  "charge", "checkout", "apply", "register",
    "enroll", "reserve",  "subscribe", "deploy",      "merge",    "approve", "grant",  "revoke",   "reset", "rename",
    "move",   "schedule", "sign",      "unsubscribe",
};

/// Guess from an action's name whether it writes. "get_order" reads; "website_book_trip" writes.
fn nameSuggestsWrite(name: []const u8) bool {
    var first = true;
    var i: usize = 0;
    while (i < name.len) {
        if (!std.ascii.isAlphabetic(name[i])) {
            i += 1;
            continue;
        }
        // A word ends at a separator or where camelCase starts a new one.
        const start = i;
        i += 1;
        while (i < name.len and std.ascii.isAlphabetic(name[i]) and
            !(std.ascii.isUpper(name[i]) and std.ascii.isLower(name[i - 1]))) i += 1;
        const word = name[start..i];
        if (first and isOneOf(word, &.{ "website", "site", "action" })) continue;
        if (first and isOneOf(word, &read_verbs)) return false;
        if (isOneOf(word, &write_verbs)) return true;
        first = false;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Reading the published files
// ---------------------------------------------------------------------------

/// A private field, and the name the receiver sees it under.
const Field = struct { name: []const u8, as: []const u8 };

const Draft = struct {
    origin: []const u8,
    crawled: bool = false,
    has_manifest: bool = false,
    agent_count: u32 = 0,
    writes: std.ArrayList(WriteAction) = .empty,
    fields: std.ArrayList(Field) = .empty,
    open: bool = false,
    unreadable: std.ArrayList([]const u8) = .empty,
    ignored: u32 = 0,
};

const Policy = struct {
    open: bool = false,
    has_allowed: bool = false,
    allowed: []const []const u8 = &.{},
    denied: []const []const u8 = &.{},

    fn refuses(p: Policy, kind: EdgeKind, origin: []const u8) bool {
        for (p.denied) |d| if (eql(d, origin)) return true;
        // The reference runtime lets a bound link through without a listed origin.
        if (kind != .peer_ref or p.open or !p.has_allowed) return false;
        for (p.allowed) |x| if (eql(x, origin)) return false;
        return true;
    }
};

const RawEdge = struct { from: u32, to: u32, kind: EdgeKind, blocked: bool };

const Reader = struct {
    arena: Allocator,
    drafts: std.ArrayList(Draft) = .empty,
    by_origin: std.StringHashMapUnmanaged(u32) = .empty,
    edges: std.ArrayList(RawEdge) = .empty,

    fn node(r: *Reader, origin: []const u8) !u32 {
        const slot = try r.by_origin.getOrPut(r.arena, origin);
        if (!slot.found_existing) {
            slot.value_ptr.* = @intCast(r.drafts.items.len);
            try r.drafts.append(r.arena, .{ .origin = origin });
        }
        return slot.value_ptr.*;
    }

    fn parseFile(r: *Reader, me: u32, file: []const u8, text: []const u8) !?ObjectMap {
        const body = trim(if (std.mem.startsWith(u8, text, "\xEF\xBB\xBF")) text[3..] else text);
        if (body.len == 0) return null;
        if (std.json.parseFromSliceLeaky(Value, r.arena, body, .{
            .allocate = .alloc_always,
            .duplicate_field_behavior = .use_last,
        })) |v| {
            if (v == .object) return v.object;
        } else |e| if (e == error.OutOfMemory) return error.OutOfMemory;
        const list = &r.drafts.items[me].unreadable;
        for (list.items) |x| if (eql(x, file)) return null;
        try list.append(r.arena, file);
        return null;
    }

    fn origins(r: *Reader, me: u32, out: *std.ArrayList([]const u8), list: ?[]const Value) !void {
        for (list orelse return) |v| {
            const u = (if (v == .string) Url.parse(v.string) else null) orelse {
                r.drafts.items[me].ignored += 1;
                continue;
            };
            try out.append(r.arena, try u.origin(r.arena));
        }
    }

    fn edge(r: *Reader, me: u32, url: Url, kind: EdgeKind, policy: Policy) !void {
        const origin = try url.origin(r.arena);
        const to = try r.node(origin);
        if (to == me) return; // Calls within one origin do not cross a trust boundary.
        try r.edges.append(r.arena, .{ .from = me, .to = to, .kind = kind, .blocked = policy.refuses(kind, origin) });
    }

    fn site(r: *Reader, s: CrawledSite) !void {
        const raw = try toValidUtf8(r.arena, trim(s.site_url));
        // Keep a site with a bad URL visible, under the text it was given.
        const me = try r.node(if (Url.parse(raw)) |u| try u.origin(r.arena) else if (raw.len > 0) raw else "(no site URL)");
        r.drafts.items[me].crawled = true;

        var policy: Policy = .{};
        const manifest = try r.parseFile(me, "agent-manifest.json", s.manifest_json);
        const network = try r.parseFile(me, "network file", s.network_json);
        const links = try r.parseFile(me, "links.json", s.links_json);

        if (manifest) |m| {
            r.drafts.items[me].has_manifest = true;
            const own = getObj(m, "peer_policy") orelse getObj(m, "web_policy");
            var allowed: std.ArrayList([]const u8) = .empty;
            var denied: std.ArrayList([]const u8) = .empty;
            try r.origins(me, &allowed, getArr(m, "allowed_peers"));
            policy.has_allowed = getArr(m, "allowed_peers") != null;
            if (own) |p| {
                try r.origins(me, &allowed, getArr(p, "allowed_peers"));
                try r.origins(me, &denied, getArr(p, "deny_origins"));
                policy.has_allowed = policy.has_allowed or getArr(p, "allowed_peers") != null;
                if (getStr(p, "mode")) |mode| policy.open = eqlFold(mode, "open");
            }
            policy.allowed = allowed.items;
            policy.denied = denied.items;
            if (policy.open) r.drafts.items[me].open = true;
            for (allowed.items) |o| try r.edge(me, Url.parse(o).?, .peer_policy, policy);
        }

        if (links) |l| {
            // Published files hold bindings under "networks"; accept close variants and a flat map.
            var found = false;
            for ([_][]const u8{ "networks", "links", "peers" }) |key| if (l.get(key)) |v| {
                found = true;
                try r.linkUrls(me, v, policy, 0);
            };
            if (!found) try r.linkUrls(me, .{ .object = l }, policy, 0);
        }
        if (network) |n| {
            if (n.get("links")) |v| try r.linkUrls(me, v, policy, 0);
            if (getObj(n, "sly_data")) |d| if (d.get("allow")) |rule| try r.slyRule(me, rule);
            for (getArr(n, "tools") orelse &.{}) |t| if (t == .object) try r.agent(me, t.object, policy);
        }
        try r.actions(me, manifest, network);
    }

    fn linkUrls(r: *Reader, me: u32, v: Value, policy: Policy, depth: u32) !void {
        if (depth > max_json_depth) return;
        switch (v) {
            .string => |s| if (Url.parse(s)) |u| try r.edge(me, u, .link, policy),
            .array => |a| for (a.items) |x| try r.linkUrls(me, x, policy, depth + 1),
            .object => |o| {
                var it = o.iterator();
                while (it.next()) |e| {
                    if (std.mem.startsWith(u8, e.key_ptr.*, "$")) continue; // "$schema" is no partner.
                    try r.linkUrls(me, e.value_ptr.*, policy, depth + 1);
                }
            },
            else => {},
        }
    }

    fn agent(r: *Reader, me: u32, o: ObjectMap, policy: Policy) !void {
        if (getStr(o, "name") != null and getStr(o, "class") == null and getStr(o, "toolbox") == null) {
            r.drafts.items[me].agent_count += 1;
        }
        for (getArr(o, "tools") orelse &.{}) |t| {
            if (t != .string) continue; // An object describes an MCP server.
            const ref = trim(t.string);
            const u = Url.parse(ref) orelse {
                if (std.mem.find(u8, ref, "://") != null) r.drafts.items[me].ignored += 1;
                continue; // A local agent, site action or bound name.
            };
            if (!u.isMcp()) try r.edge(me, u, .peer_ref, policy);
        }
        const allow = getObj(o, "allow") orelse return;
        // As in the auditor, a plain allow.sly_data is the to_downstream rule.
        const down = if (getObj(allow, "to_downstream")) |d| d.get("sly_data") else null;
        if (down orelse allow.get("sly_data")) |rule| try r.slyRule(me, rule);
    }

    fn slyRule(r: *Reader, me: u32, rule: Value) !void {
        switch (rule) {
            .bool => |on| if (on) try r.field(me, "*", "*"),
            .array => |a| for (a.items) |x| {
                if (x == .string) try r.field(me, x.string, x.string);
            },
            .object => |o| {
                var it = o.iterator();
                while (it.next()) |e| {
                    const name = e.key_ptr.*;
                    switch (e.value_ptr.*) {
                        .bool => |on| if (on) try r.field(me, name, name),
                        .string => |as| try r.field(me, name, as),
                        else => {},
                    }
                }
            },
            else => {},
        }
    }

    fn field(r: *Reader, me: u32, name: []const u8, as: []const u8) !void {
        if (name.len == 0) return;
        const list = &r.drafts.items[me].fields;
        for (list.items) |f| if (eql(f.name, name) and eql(f.as, as)) return;
        try list.append(r.arena, .{ .name = name, .as = as });
    }

    fn actions(r: *Reader, me: u32, manifest: ?ObjectMap, network: ?ObjectMap) !void {
        // Declarations first: a stated effect outranks a guess from the name.
        var known: std.StringHashMapUnmanaged(void) = .empty;
        const lists = [_]?[]const Value{
            if (manifest) |m| getArr(m, "site_actions") else null,
            if (network) |n| getArr(n, "site_actions") else null,
        };
        for (lists) |list| for (list orelse &.{}) |v| {
            if (v == .object) try r.declared(me, v.object, &known);
        };
        const tools: []const Value = if (network) |n| getArr(n, "tools") orelse &.{} else &.{};
        for (tools) |t| if (t == .object) for (getArr(t.object, "site_actions") orelse &.{}) |v| {
            if (v == .object) try r.declared(me, v.object, &known);
        };

        for (lists) |list| try r.named(me, list, &known);
        for (tools) |t| if (t == .object) try r.named(me, getArr(t.object, "site_actions"), &known);
        if (manifest) |m| if (getObj(m, "actions")) |a| try r.named(me, getArr(a, "agentTools"), &known);
    }

    fn declared(r: *Reader, me: u32, o: ObjectMap, known: *std.StringHashMapUnmanaged(void)) !void {
        const name = getStr(o, "name") orelse return;
        try known.put(r.arena, name, {});
        var stated = true;
        const writes = blk: {
            if (getBool(o, "writes")) |w| break :blk w;
            // "write", "irreversible" and any effect this code does not know count as writes.
            if (getStr(o, "effect")) |e| break :blk !isOneOf(e, &read_effects);
            if (getStr(o, "method")) |m| break :blk !isOneOf(m, &.{ "GET", "HEAD", "OPTIONS" });
            stated = false;
            break :blk nameSuggestsWrite(name);
        };
        if (writes) try r.addWrite(me, .{
            .name = name,
            .basis = if (stated) .declared else .name,
            .peer_callable = getBool(o, "peer_callable"),
        });
    }

    fn named(r: *Reader, me: u32, list: ?[]const Value, known: *std.StringHashMapUnmanaged(void)) !void {
        for (list orelse return) |v| {
            if (v != .string or known.contains(v.string) or !nameSuggestsWrite(v.string)) continue;
            try known.put(r.arena, v.string, {});
            try r.addWrite(me, .{ .name = v.string, .basis = .name, .peer_callable = null });
        }
    }

    fn addWrite(r: *Reader, me: u32, w: WriteAction) !void {
        const list = &r.drafts.items[me].writes;
        for (list.items) |*x| if (eql(x.name, w.name)) {
            // Two sites on one origin: closed to partners only when both say so.
            if (x.peer_callable != w.peer_callable) x.peer_callable = if (x.peer_callable == false) w.peer_callable else x.peer_callable;
            if (w.basis == .declared) x.basis = .declared;
            return;
        };
        try list.append(r.arena, w);
    }
};

// ---------------------------------------------------------------------------
// Graph analysis
// ---------------------------------------------------------------------------

const unreached = std.math.maxInt(u32);

const Bfs = struct {
    dist: []u32,
    /// The node this one was reached from.
    from: []u32,
    order: []u32,
};

const Graph = struct {
    arena: Allocator,
    origins: []const []const u8,
    /// Permitted calls only, each target once, in ascending order.
    out: []const []const u32,
    in: []const []const u32,

    fn bfs(g: Graph, adj: []const []const u32, start: u32, limit: u32) !Bfs {
        const dist = try g.arena.alloc(u32, g.origins.len);
        const from = try g.arena.alloc(u32, g.origins.len);
        @memset(dist, unreached);
        @memset(from, unreached);
        var queue: std.ArrayList(u32) = .empty;
        try queue.append(g.arena, start);
        dist[start] = 0;
        var head: usize = 0;
        while (head < queue.items.len) : (head += 1) {
            const u = queue.items[head];
            if (dist[u] == limit) continue;
            for (adj[u]) |v| {
                if (dist[v] != unreached) continue;
                dist[v] = dist[u] + 1;
                from[v] = u;
                try queue.append(g.arena, v);
            }
        }
        return .{ .dist = dist, .from = from, .order = queue.items };
    }

    /// Origins from `node` back to the search's start, or start to node when `reverse`.
    fn trail(g: Graph, b: Bfs, node: u32, reverse: bool) ![]const []const u8 {
        const path = try g.arena.alloc([]const u8, b.dist[node] + 1);
        var at = node;
        for (path) |*p| {
            p.* = g.origins[at];
            at = b.from[at];
        }
        if (reverse) std.mem.reverse([]const u8, path);
        return path;
    }

    /// Give each node the number of its strongly connected component.
    fn components(g: Graph) ![]u32 {
        const id = try g.arena.alloc(u32, g.origins.len);
        @memset(id, unreached);
        for (id, 0..) |x, i| {
            if (x != unreached) continue;
            const start: u32 = @intCast(i);
            id[i] = start;
            if (g.out[i].len == 0 or g.in[i].len == 0) continue;
            const down = try g.bfs(g.out, start, unreached - 1);
            const up = try g.bfs(g.in, start, unreached - 1);
            for (down.order) |v| if (up.dist[v] != unreached) {
                id[v] = start;
            };
        }
        return id;
    }
};

const CycleFinder = struct {
    g: Graph,
    found: std.ArrayList([]const u32) = .empty,
    covered: []bool,
    truncated: bool = false,

    /// Start each cycle at its lowest node, and drop repeats.
    fn add(c: *CycleFinder, nodes: []const u32) !void {
        const low = std.mem.findMin(u32, nodes);
        const own = try c.g.arena.dupe(u32, nodes);
        std.mem.rotate(u32, own, low);
        for (own) |n| c.covered[n] = true;
        for (c.found.items) |f| if (std.mem.eql(u32, f, own)) return;
        try c.found.append(c.g.arena, own);
    }

    /// Depth-first search with three colors. An edge to a gray node closes a cycle.
    fn dfs(c: *CycleFinder) !void {
        const a = c.g.arena;
        const Color = enum { white, gray, black };
        const color = try a.alloc(Color, c.g.origins.len);
        @memset(color, .white);
        const next = try a.alloc(u32, c.g.origins.len);
        @memset(next, 0);
        var stack: std.ArrayList(u32) = .empty;
        for (0..color.len) |root| {
            if (color[root] != .white) continue;
            color[root] = .gray;
            try stack.append(a, @intCast(root));
            while (stack.items.len > 0) {
                const u = stack.items[stack.items.len - 1];
                if (next[u] == c.g.out[u].len) {
                    color[u] = .black;
                    _ = stack.pop();
                    continue;
                }
                const v = c.g.out[u][next[u]];
                next[u] += 1;
                switch (color[v]) {
                    .black => {},
                    .white => {
                        color[v] = .gray;
                        try stack.append(a, v);
                    },
                    .gray => {
                        if (c.found.items.len >= max_dfs_cycles) {
                            c.truncated = true;
                            continue;
                        }
                        const at = std.mem.findScalar(u32, stack.items, v).?;
                        try c.add(stack.items[at..]);
                    },
                }
            }
        }
    }

    /// Back edges can miss a site whose only cycle runs through finished nodes. Give every
    /// site in a cyclic component at least one cycle: the shortest one through it.
    fn cover(c: *CycleFinder, in_cycle: []const bool) !void {
        for (in_cycle, 0..) |cyclic, i| {
            if (!cyclic or c.covered[i]) continue;
            const start: u32 = @intCast(i);
            const b = try c.g.bfs(c.g.out, start, unreached - 1);
            for (b.order) |u| {
                if (std.mem.findScalar(u32, c.g.out[u], start) == null) continue;
                const nodes = try c.g.arena.alloc(u32, b.dist[u] + 1);
                var at = u;
                var k = nodes.len;
                while (k > 0) {
                    k -= 1;
                    nodes[k] = at;
                    at = b.from[at];
                }
                try c.add(nodes);
                break;
            }
        }
    }
};

/// One private field at one site, on its way downstream under the name `as`.
const Carried = struct { node: u32, as: u32, hops: u32, parent: u32 };

/// Follow a field only through sites whose own rules pass it on, renames included. Returns the
/// states in breadth-first order, so the first state at a node is a shortest declared route.
fn followDeclared(g: Graph, fields: []const []const Field, names: *std.StringHashMapUnmanaged(u32), start: u32, name: []const u8) ![]const Carried {
    const intern = struct {
        fn f(a: Allocator, map: *std.StringHashMapUnmanaged(u32), s: []const u8) !u32 {
            const slot = try map.getOrPut(a, s);
            if (!slot.found_existing) slot.value_ptr.* = map.count() - 1;
            return slot.value_ptr.*;
        }
    }.f;
    const any = try intern(g.arena, names, "*");
    var seen: std.AutoHashMapUnmanaged(u64, void) = .empty;
    var queue: std.ArrayList(Carried) = .empty;
    try queue.append(g.arena, .{ .node = start, .as = try intern(g.arena, names, name), .hops = 0, .parent = unreached });
    var head: u32 = 0;
    while (head < queue.items.len) : (head += 1) {
        const at = queue.items[head];
        if (at.hops == max_hops) continue;
        for (fields[at.node]) |f| {
            const rule = try intern(g.arena, names, f.name);
            // At the source the rule must be the field's own, so "*" is followed on its own.
            const as = if (rule == at.as or (at.as == any and head > 0))
                try intern(g.arena, names, f.as)
            else if (rule == any and head > 0) at.as else continue;
            for (g.out[at.node]) |v| {
                if (v == start) continue;
                if ((try seen.getOrPut(g.arena, @as(u64, v) << 32 | as)).found_existing) continue;
                try queue.append(g.arena, .{ .node = v, .as = as, .hops = at.hops + 1, .parent = head });
            }
        }
    }
    return queue.items;
}

pub fn analyzeTopology(allocator: Allocator, sites: []const CrawledSite) Allocator.Error!TopologyReport {
    var arena_impl: std.heap.ArenaAllocator = .init(allocator);
    errdefer arena_impl.deinit();
    const a = arena_impl.allocator();

    var r: Reader = .{ .arena = a };
    for (sites) |s| try r.site(s);

    // Renumber nodes in origin order.
    const n = r.drafts.items.len;
    const order = try a.alloc(u32, n);
    for (order, 0..) |*o, i| o.* = @intCast(i);
    std.mem.sort(u32, order, r.drafts.items, struct {
        fn less(d: []const Draft, x: u32, y: u32) bool {
            return std.mem.lessThan(u8, d[x].origin, d[y].origin);
        }
    }.less);
    const rank = try a.alloc(u32, n);
    const origins = try a.alloc([]const u8, n);
    const fields = try a.alloc([]const Field, n);
    for (order, 0..) |old, i| {
        const d = &r.drafts.items[old];
        rank[old] = @intCast(i);
        origins[i] = d.origin;
        std.mem.sort(Field, d.fields.items, {}, struct {
            fn less(_: void, x: Field, y: Field) bool {
                return switch (std.mem.order(u8, x.name, y.name)) {
                    .lt => true,
                    .gt => false,
                    .eq => std.mem.lessThan(u8, x.as, y.as),
                };
            }
        }.less);
        fields[i] = d.fields.items;
        std.mem.sort(WriteAction, d.writes.items, {}, struct {
            fn less(_: void, x: WriteAction, y: WriteAction) bool {
                return std.mem.lessThan(u8, x.name, y.name);
            }
        }.less);
        std.mem.sort([]const u8, d.unreadable.items, {}, lessStr);
    }

    // Edges: sort, then merge repeats. One permitted mention makes the edge permitted.
    for (r.edges.items) |*e| {
        e.from = rank[e.from];
        e.to = rank[e.to];
    }
    std.mem.sort(RawEdge, r.edges.items, {}, struct {
        fn less(_: void, x: RawEdge, y: RawEdge) bool {
            if (x.from != y.from) return x.from < y.from;
            if (x.to != y.to) return x.to < y.to;
            if (x.kind != y.kind) return @backingInt(x.kind) < @backingInt(y.kind);
            return !x.blocked and y.blocked;
        }
    }.less);
    var edges: std.ArrayList(Edge) = .empty;
    const outs = try a.alloc(std.ArrayList(u32), n);
    const ins = try a.alloc(std.ArrayList(u32), n);
    @memset(outs, .empty);
    @memset(ins, .empty);
    for (r.edges.items, 0..) |e, i| {
        if (i > 0) {
            const p = r.edges.items[i - 1];
            if (p.from == e.from and p.to == e.to and p.kind == e.kind) continue;
        }
        try edges.append(a, .{ .from_origin = origins[e.from], .to_origin = origins[e.to], .kind = e.kind, .blocked = e.blocked });
        const list = &outs[e.from];
        if (e.blocked or (list.items.len > 0 and list.items[list.items.len - 1] == e.to)) continue;
        try list.append(a, e.to);
        try ins[e.to].append(a, e.from);
    }
    const out = try a.alloc([]const u32, n);
    const in = try a.alloc([]const u32, n);
    for (out, in, outs, ins) |*o, *i, ol, il| {
        o.* = ol.items;
        i.* = il.items;
    }
    const g: Graph = .{ .arena = a, .origins = origins, .out = out, .in = in };

    // Cycles
    const comp = try g.components();
    const in_cycle = try a.alloc(bool, n);
    for (in_cycle, 0..) |*c, i| c.* = std.mem.countScalar(u32, comp, comp[i]) > 1;
    var finder: CycleFinder = .{ .g = g, .covered = try a.alloc(bool, n) };
    @memset(finder.covered, false);
    try finder.dfs();
    try finder.cover(in_cycle);
    std.mem.sort([]const u32, finder.found.items, {}, struct {
        fn less(_: void, x: []const u32, y: []const u32) bool {
            return std.mem.order(u32, x, y) == .lt;
        }
    }.less);
    const cycles = try a.alloc(Cycle, finder.found.items.len);
    for (cycles, finder.found.items) |*c, nodes| {
        const names = try a.alloc([]const u8, nodes.len);
        for (names, nodes) |*x, i| x.* = origins[i];
        c.* = .{ .origins = names };
    }

    // Blast radius of write actions
    const gains_writes = try a.alloc(std.ArrayList(ReachableWrite), n);
    const gains_fields = try a.alloc(std.ArrayList(ExposedField), n);
    @memset(gains_writes, .empty);
    @memset(gains_fields, .empty);
    const report_sites = try a.alloc(Site, n);
    var blast: std.ArrayList(BlastRadius) = .empty;
    for (report_sites, order, 0..) |*s, old, i| {
        const d = r.drafts.items[old];
        var open_writes = false;
        for (d.writes.items) |w| open_writes = open_writes or w.peer_callable != false;
        const names = try a.alloc([]const u8, d.fields.items.len);
        var name_count: usize = 0;
        for (d.fields.items) |f| {
            if (name_count > 0 and eql(names[name_count - 1], f.name)) continue;
            names[name_count] = f.name;
            name_count += 1;
        }
        s.* = .{
            .origin = d.origin,
            .crawled = d.crawled,
            .has_manifest = d.has_manifest,
            .agent_count = d.agent_count,
            .write_actions = d.writes.items,
            .sly_data_fields = names[0..name_count],
            .open_peer_policy = d.open,
            .in_cycle = in_cycle[i],
            .write_bridge = open_writes and in[i].len > 0,
            .unreadable = d.unreadable.items,
            .ignored_refs = d.ignored,
        };
        if (d.writes.items.len == 0) continue;
        const b = try g.bfs(in, @intCast(i), max_hops);
        const reachers = try a.alloc(Reacher, b.order.len - 1);
        for (reachers, b.order[1..]) |*x, u| {
            x.* = .{ .origin = origins[u], .hops = b.dist[u], .path = try g.trail(b, u, false) };
            for (d.writes.items) |w| if (w.peer_callable != false) {
                try gains_writes[u].append(a, .{ .site_origin = d.origin, .action = w.name, .hops = b.dist[u] });
            };
        }
        try blast.append(a, .{ .target_origin = d.origin, .write_actions = d.writes.items, .reachable_by = reachers });
    }

    // Private context leaving each site
    var egress: std.ArrayList(SlyEgress) = .empty;
    var names: std.StringHashMapUnmanaged(u32) = .empty;
    for (report_sites, 0..) |s, i| {
        if (s.sly_data_fields.len == 0 or out[i].len == 0) continue;
        const b = try g.bfs(out, @intCast(i), max_hops);
        const first = try a.alloc(u32, n);
        for (s.sly_data_fields) |name| {
            const states = try followDeclared(g, fields, &names, @intCast(i), name);
            @memset(first, unreached);
            for (states, 0..) |st, k| if (first[st.node] == unreached) {
                first[st.node] = @intCast(k);
            };
            for (b.order[1..]) |v| {
                var x: SlyEgress = .{
                    .from_origin = s.origin,
                    .to_origin = origins[v],
                    .field = name,
                    .hops = b.dist[v],
                    .relay = .undeclared,
                    .path = undefined,
                };
                if (first[v] != unreached) {
                    var at = first[v];
                    x.hops = states[at].hops;
                    x.relay = if (x.hops == 1) .direct else .declared;
                    const path = try a.alloc([]const u8, x.hops + 1);
                    var k = path.len;
                    while (k > 0) {
                        k -= 1;
                        path[k] = origins[states[at].node];
                        at = states[at].parent;
                    }
                    x.path = path;
                } else x.path = try g.trail(b, v, true);
                try egress.append(a, x);
                try gains_fields[v].append(a, .{ .site_origin = s.origin, .field = name, .hops = x.hops, .relay = x.relay });
            }
        }
    }

    var compromise: std.ArrayList(Compromise) = .empty;
    for (origins, gains_writes, gains_fields) |origin, w, f| {
        if (w.items.len + f.items.len == 0) continue;
        try compromise.append(a, .{ .origin = origin, .reachable_writes = w.items, .exposed_sly_data = f.items });
    }

    return .{
        .sites = report_sites,
        .edges = edges.items,
        .cycles = cycles,
        .cycles_truncated = finder.truncated,
        .blast_radius = blast.items,
        .sly_data_egress = egress.items,
        .compromise = compromise.items,
        .arena = arena_impl,
    };
}

/// Analyze a JSON array of `CrawledSite` objects. Each file may be a string or inline JSON.
pub fn analyzeTopologyJson(allocator: Allocator, input_json: []const u8) !TopologyReport {
    var arena_impl: std.heap.ArenaAllocator = .init(allocator);
    defer arena_impl.deinit();
    const a = arena_impl.allocator();
    const v = std.json.parseFromSliceLeaky(Value, a, input_json, .{ .duplicate_field_behavior = .use_last }) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidTopologyInput,
    };
    if (v != .array) return error.InvalidTopologyInput;
    const sites = try a.alloc(CrawledSite, v.array.items.len);
    for (sites, v.array.items) |*s, item| {
        if (item != .object) return error.InvalidTopologyInput;
        s.* = .{
            .site_url = getStr(item.object, "site_url") orelse "",
            .manifest_json = try fileText(a, item.object, "manifest_json"),
            .links_json = try fileText(a, item.object, "links_json"),
            .network_json = try fileText(a, item.object, "network_json"),
        };
    }
    return analyzeTopology(allocator, sites);
}

fn fileText(a: Allocator, o: ObjectMap, key: []const u8) ![]const u8 {
    const v = o.get(key) orelse return "";
    return switch (v) {
        .null => "",
        .string => |s| s,
        else => std.json.Stringify.valueAlloc(a, v, .{}),
    };
}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------

/// Serialize as `awb.topology/1`. The caller owns the result.
pub fn topologyToJson(allocator: Allocator, report: *const TopologyReport) ![]u8 {
    return std.json.Stringify.valueAlloc(allocator, .{
        .schema = schema,
        .max_hops = max_hops,
        .sites = report.sites,
        .edges = report.edges,
        .cycles = report.cycles,
        .cycles_truncated = report.cycles_truncated,
        .blast_radius = report.blast_radius,
        .sly_data_egress = report.sly_data_egress,
        .compromise = report.compromise,
    }, .{});
}

// ---------------------------------------------------------------------------
// SVG
// ---------------------------------------------------------------------------
//
// Layout: columns by breadth-first depth. A breadth-first edge never skips a column, so every
// forward edge stays in the gap between two columns. Backward edges that span more than one
// column run through the gaps and a lane under the graph, so no line crosses a card.
// All coordinates are integers.

const c_canvas = "#ffffff";
const c_card = "#faf9f5";
const c_safe = "#165d53";
const c_write = "#9a5b13";
const c_cycle = "#b42318";
const c_unknown = "#596269";
const c_text = "#171b1e";
const c_muted = "#596269";
const c_rule = "#e2dfd7";

const card_w = 240;
const card_h = 88;
const row_gap = 28;
const gutter = 128;
const margin = 32;
const header_h = 92;
const min_width = 880;

const Look = enum {
    safe,
    write,
    cycle,
    unknown,

    fn color(l: Look) []const u8 {
        return switch (l) {
            .safe => c_safe,
            .write => c_write,
            .cycle => c_cycle,
            .unknown => c_unknown,
        };
    }
};

fn lookOf(s: Site) Look {
    if (s.in_cycle) return .cycle;
    if (s.write_bridge) return .write;
    // Pine claims that the files were read and show no exposure; do not claim it otherwise.
    if (!s.crawled or !s.has_manifest or s.unreadable.len > 0 or s.open_peer_policy) return .unknown;
    return .safe;
}

const Pos = struct { x: i32 = 0, y: i32 = 0, col: u32 = 0 };

/// All edges from one site to another, drawn as one line.
const Line = struct { from: u32, to: u32, edges: []const Edge, look: Look, blocked: bool, kind: EdgeKind };

const Layout = struct {
    pos: []Pos,
    width: i32,
    /// Bottom of the columns, where the lanes start.
    lanes_y: i32,
    legend_y: i32,
};

fn isLongBack(pos: []const Pos, l: Line) bool {
    return pos[l.from].col > pos[l.to].col + 1;
}

fn layOut(a: Allocator, n: usize, lines: []const Line) !Layout {
    const pos = try a.alloc(Pos, n);
    @memset(pos, .{});
    const linked = try a.alloc(bool, n);
    const has_in = try a.alloc(bool, n);
    @memset(linked, false);
    @memset(has_in, false);
    for (lines) |l| {
        linked[l.from] = true;
        linked[l.to] = true;
        has_in[l.to] = true;
    }

    // Seeds: sites that nobody calls, then one site for each part that is all cycles. They must
    // start together, or an edge between two searches could skip a column.
    const seen = try a.alloc(bool, n);
    @memset(seen, false);
    var seeds: std.ArrayList(u32) = .empty;
    var queue: std.ArrayList(u32) = .empty;
    for ([_]bool{ false, true }) |cyclic| for (0..n) |i| {
        if (!linked[i] or seen[i] or has_in[i] != cyclic) continue;
        seen[i] = true;
        try seeds.append(a, @intCast(i));
        queue.clearRetainingCapacity();
        try queue.append(a, @intCast(i));
        try spread(a, lines, &queue, seen, null);
    };
    @memset(seen, false);
    queue.clearRetainingCapacity();
    for (seeds.items) |s| {
        seen[s] = true;
        try queue.append(a, s);
    }
    try spread(a, lines, &queue, seen, pos);

    var cols: u32 = 0;
    const heights = try a.alloc(i32, n + 1);
    @memset(heights, 0);
    for (queue.items) |i| {
        cols = @max(cols, pos[i].col + 1);
        heights[pos[i].col] += 1; // Queue order keeps children in the order of their parents.
        pos[i].y = heights[pos[i].col] - 1;
    }
    var tallest: i32 = 0;
    for (heights) |h| tallest = @max(tallest, h);

    var lanes: i32 = 0;
    var right_gap = false;
    for (lines) |l| {
        if (isLongBack(pos, l)) lanes += 1;
        if ((pos[l.from].col == pos[l.to].col or isLongBack(pos, l)) and pos[l.from].col + 1 == cols) right_gap = true;
    }
    const step = card_w + gutter;
    const content = @as(i32, @intCast(cols)) * step - (if (right_gap) @as(i32, 0) else gutter);
    const width = @max(min_width, content + 2 * margin);
    const left = @divTrunc(width - @max(content, 0), 2);
    for (queue.items) |i| {
        const p = &pos[i];
        const slack = @divTrunc((tallest - heights[p.col]) * (card_h + row_gap), 2);
        p.x = left + @as(i32, @intCast(p.col)) * step;
        p.y = header_h + slack + p.y * (card_h + row_gap);
    }

    var y: i32 = header_h + tallest * (card_h + row_gap);
    const lanes_y = y - row_gap + 14;
    if (lanes > 0) y += lanes * 10;

    // Sites with no edges go in a grid under the graph.
    const per_row: i32 = @divTrunc(width - 2 * margin + 24, card_w + 24);
    var k: i32 = 0;
    for (pos, linked) |*p, in_graph| {
        if (in_graph) continue;
        p.x = margin + @mod(k, per_row) * (card_w + 24);
        p.y = y + @divTrunc(k, per_row) * (card_h + row_gap);
        k += 1;
    }
    y += @divTrunc(k + per_row - 1, per_row) * (card_h + row_gap);
    if (n == 0) y += 48;
    return .{ .pos = pos, .width = width, .lanes_y = lanes_y, .legend_y = y + 4 };
}

/// Breadth-first search over drawn lines, which are sorted by their source.
fn spread(a: Allocator, lines: []const Line, queue: *std.ArrayList(u32), seen: []bool, pos: ?[]Pos) !void {
    var head: usize = 0;
    while (head < queue.items.len) : (head += 1) {
        const u = queue.items[head];
        const start = std.sort.lowerBound(Line, lines, u, struct {
            fn order(key: u32, l: Line) std.math.Order {
                return std.math.order(key, l.from);
            }
        }.order);
        for (lines[start..]) |l| {
            if (l.from != u) break;
            if (seen[l.to]) continue;
            seen[l.to] = true;
            if (pos) |p| p[l.to].col = p[u].col + 1;
            try queue.append(a, l.to);
        }
    }
}

/// Write text for XML content or a quoted attribute. Characters that XML forbids, and controls
/// that could reorder a label, become U+FFFD.
fn writeXml(w: *std.Io.Writer, s: []const u8) !void {
    var it: LossyUtf8 = .{ .bytes = s };
    while (it.next()) |cp| try writeXmlChar(w, cp);
}

fn writeXmlChar(w: *std.Io.Writer, cp: u21) !void {
    switch (cp) {
        '&' => try w.writeAll("&amp;"),
        '<' => try w.writeAll("&lt;"),
        '>' => try w.writeAll("&gt;"),
        '"' => try w.writeAll("&quot;"),
        '\'' => try w.writeAll("&#39;"),
        0...0x1f, 0x7f...0x9f, 0x200e, 0x200f, 0x202a...0x202e, 0x2066...0x2069, 0xfffe, 0xffff => try w.writeAll("\u{fffd}"),
        else => try w.printUnicodeCodepoint(cp),
    }
}

/// Write at most `max` columns, ending in "…" when cut. Other scripts may be double width.
fn writeCut(w: *std.Io.Writer, s: []const u8, max: usize) !void {
    var total: usize = 0;
    var it: LossyUtf8 = .{ .bytes = s };
    while (it.next()) |cp| total += columns(cp);
    if (total <= max) return writeXml(w, s);
    var used: usize = 0;
    it = .{ .bytes = s };
    while (it.next()) |cp| {
        used += columns(cp);
        if (used > max - 1) break;
        try writeXmlChar(w, cp);
    }
    try w.writeAll("…");
}

fn columns(cp: u21) usize {
    return if (cp < 0x1100) 1 else 2;
}

fn plural(n: usize) []const u8 {
    return if (n == 1) "" else "s";
}

/// Render the graph as a standalone SVG in the light palette of `src/ui_app.zig`. The caller owns the result.
pub fn renderTopologySvg(allocator: Allocator, report: *const TopologyReport) Allocator.Error![]u8 {
    var arena_impl: std.heap.ArenaAllocator = .init(allocator);
    defer arena_impl.deinit();
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    draw(arena_impl.allocator(), &out.writer, report) catch return error.OutOfMemory; // The only failure an allocating writer has.
    return out.toOwnedSlice();
}

fn draw(a: Allocator, w: *std.Io.Writer, report: *const TopologyReport) !void {
    const sites = report.sites;

    // How far each site is from a write bridge, to color the calls that lead to one.
    const reached_by = try a.alloc(usize, sites.len);
    @memset(reached_by, 0);
    const leads = try a.alloc(bool, sites.len);
    @memset(leads, false);
    var bridges: usize = 0;
    for (report.blast_radius) |b| {
        const t = report.siteIndex(b.target_origin).?;
        reached_by[t] = b.reachable_by.len;
        if (!sites[t].write_bridge) continue;
        bridges += 1;
        leads[t] = true;
        for (b.reachable_by) |r| if (r.hops < max_hops) {
            leads[report.siteIndex(r.origin).?] = true;
        };
    }

    // A call is part of a cycle when it joins two sites of one component. In terms of the
    // report: both are cyclic, and the callee can reach the caller.
    var lines: std.ArrayList(Line) = .empty;
    var i: usize = 0;
    while (i < report.edges.len) {
        const first = report.edges[i];
        var end = i + 1;
        while (end < report.edges.len and eql(report.edges[end].from_origin, first.from_origin) and
            eql(report.edges[end].to_origin, first.to_origin)) end += 1;
        var line: Line = .{
            .from = @intCast(report.siteIndex(first.from_origin).?),
            .to = @intCast(report.siteIndex(first.to_origin).?),
            .edges = report.edges[i..end],
            .look = .safe,
            .blocked = true,
            .kind = first.kind,
        };
        for (line.edges) |e| if (!e.blocked) {
            line.blocked = false;
            line.kind = e.kind; // The last kind is the most concrete one.
        };
        line.look = if (line.blocked) .unknown else if (leads[line.to]) .write else .safe;
        try lines.append(a, line);
        i = end;
    }
    try markCycleLines(a, sites, lines.items);

    const lay = try layOut(a, sites.len, lines.items);
    const height = lay.legend_y + 118;

    try w.print("<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {d} {d}\" width=\"{d}\" height=\"{d}\" role=\"img\" " ++
        "font-family=\"ui-monospace, SFMono-Regular, Menlo, Consolas, monospace\">\n", .{ lay.width, height, lay.width, height });
    try w.writeAll("<title>Peer topology and blast radius</title>\n<defs>\n");
    for (std.enums.values(Look)) |l| {
        try w.print("<marker id=\"ap-topo-{s}\" viewBox=\"0 0 8 8\" refX=\"7\" refY=\"4\" markerWidth=\"8\" markerHeight=\"8\" " ++
            "markerUnits=\"userSpaceOnUse\" orient=\"auto\"><path d=\"M0 0L8 4L0 8z\" fill=\"{s}\"/></marker>\n", .{ @tagName(l), l.color() });
    }
    try w.print("</defs>\n<rect width=\"{d}\" height=\"{d}\" fill=\"{s}\"/>\n", .{ lay.width, height, c_canvas });
    try w.print("<text x=\"{d}\" y=\"40\" font-size=\"16\" font-weight=\"600\" fill=\"{s}\">Peer topology and blast radius</text>\n", .{ margin, c_text });
    try w.print("<text x=\"{d}\" y=\"62\" font-size=\"12\" fill=\"{s}\">{d} origin{s} · {d} edge{s} · {d}{s} cycle{s} · {d} write bridge{s} · {d} private-field path{s}</text>\n", .{
        margin,                             c_muted,
        sites.len,                          plural(sites.len),
        report.edges.len,                   plural(report.edges.len),
        report.cycles.len,                  if (report.cycles_truncated) "+" else "",
        plural(report.cycles.len),          bridges,
        plural(bridges),                    report.sly_data_egress.len,
        plural(report.sly_data_egress.len),
    });
    if (sites.len == 0) {
        try w.print("<text x=\"{d}\" y=\"{d}\" font-size=\"13\" fill=\"{s}\">No sites were supplied.</text>\n", .{ margin, header_h + 24, c_muted });
    }

    var lane: i32 = 0;
    for (lines.items, 0..) |l, k| try drawLine(w, sites, lay, l, @intCast(k), &lane);
    for (sites, lay.pos, reached_by) |s, p, reach| try drawCard(w, s, p, reach);
    try drawLegend(w, lay);
    try w.writeAll("</svg>\n");
}

fn markCycleLines(a: Allocator, sites: []const Site, lines: []Line) !void {
    const seen = try a.alloc(bool, sites.len);
    var queue: std.ArrayList(u32) = .empty;
    var open: std.ArrayList(Line) = .empty;
    for (lines) |l| if (!l.blocked and sites[l.from].in_cycle and sites[l.to].in_cycle) try open.append(a, l);
    for (sites, 0..) |s, i| {
        if (!s.in_cycle) continue;
        // Everything this site reaches; a direct caller among those closes a cycle with it.
        @memset(seen, false);
        seen[i] = true;
        queue.clearRetainingCapacity();
        try queue.append(a, @intCast(i));
        try spread(a, open.items, &queue, seen, null);
        for (lines) |*l| if (l.to == i and !l.blocked and seen[l.from]) {
            l.look = .cycle;
        };
    }
}

fn drawLine(w: *std.Io.Writer, sites: []const Site, lay: Layout, l: Line, k: i32, lane: *i32) !void {
    const p = lay.pos[l.from];
    const q = lay.pos[l.to];
    try w.print("<path fill=\"none\" stroke=\"{s}\" stroke-width=\"1.5\"", .{l.look.color()});
    try writeDash(w, l.kind, l.blocked);
    try w.print(" marker-end=\"url(#ap-topo-{s})\" d=\"", .{@tagName(l.look)});
    const right = p.x + card_w;
    if (q.col == p.col + 1) {
        const y1 = p.y + 32;
        const y2 = q.y + 32;
        const mid = @divTrunc(right + q.x, 2);
        try w.print("M{d} {d}C{d} {d} {d} {d} {d} {d}", .{ right, y1, mid, y1, mid, y2, q.x - 2, y2 });
    } else if (q.col == p.col) {
        // Out and back on the right-hand side.
        const bulge = right + 36 + @mod(k, 5) * 12;
        try w.print("M{d} {d}C{d} {d} {d} {d} {d} {d}", .{ right, p.y + 44, bulge, p.y + 44, bulge, q.y + 56, right + 2, q.y + 56 });
    } else if (p.col == q.col + 1) {
        const target = q.x + card_w + 2;
        const mid = @divTrunc(p.x + target, 2);
        try w.print("M{d} {d}C{d} {d} {d} {d} {d} {d}", .{ p.x, p.y + 64, mid, p.y + 64, mid, q.y + 64, target, q.y + 64 });
    } else {
        const shift = 20 + @mod(lane.*, 8) * 8;
        const y = lay.lanes_y + lane.* * 10;
        lane.* += 1;
        try w.print("M{d} {d}H{d}V{d}H{d}V{d}H{d}", .{ right, p.y + 74, right + shift, y, q.x + card_w + shift, q.y + 74, q.x + card_w + 2 });
    }
    try w.writeAll("\"><title>");
    try writeXml(w, sites[l.from].origin);
    try w.writeAll(" → ");
    try writeXml(w, sites[l.to].origin);
    for (l.edges, 0..) |e, n| {
        try w.print("{s}{s}{s}", .{ if (n == 0) ": " else ", ", @tagName(e.kind), if (e.blocked) " (refused by policy)" else "" });
    }
    try w.writeAll("</title></path>\n");
}

fn writeDash(w: *std.Io.Writer, kind: EdgeKind, blocked: bool) !void {
    if (blocked) return w.writeAll(" stroke-dasharray=\"1 7\"");
    switch (kind) {
        .peer_ref => {},
        .link => try w.writeAll(" stroke-dasharray=\"9 4\""),
        .peer_policy => try w.writeAll(" stroke-dasharray=\"3 3\""),
    }
}

/// A different shape for each state, so that color is not the only cue.
fn drawMark(w: *std.Io.Writer, look: Look, x: i32, y: i32) !void {
    const c = look.color();
    switch (look) {
        .safe => try w.print("<circle cx=\"{d}\" cy=\"{d}\" r=\"4\" fill=\"{s}\"/>", .{ x, y, c }),
        .write => try w.print("<path d=\"M{d} {d}l5 5l-5 5l-5 -5z\" fill=\"{s}\"/>", .{ x, y - 5, c }),
        .cycle => try w.print("<circle cx=\"{d}\" cy=\"{d}\" r=\"3.5\" fill=\"none\" stroke=\"{s}\" stroke-width=\"2\"/>", .{ x, y, c }),
        .unknown => try w.print("<path d=\"M{d} {d}h8\" stroke=\"{s}\" stroke-width=\"2\"/>", .{ x - 4, y, c }),
    }
}

fn drawCard(w: *std.Io.Writer, s: Site, p: Pos, reach: usize) !void {
    const look = lookOf(s);
    try w.writeAll("<g><title>");
    try writeXml(w, s.origin);
    for (s.write_actions, 0..) |x, k| {
        try w.writeAll(if (k == 0) "\nWrite actions: " else ", ");
        try writeXml(w, x.name);
        if (x.peer_callable == false) try w.writeAll(" (closed to partners)");
    }
    for (s.sly_data_fields, 0..) |x, k| {
        try w.writeAll(if (k == 0) "\nPrivate fields passed on: " else ", ");
        try writeXml(w, x);
    }
    try w.print("</title>\n<rect x=\"{d}\" y=\"{d}\" width=\"{d}\" height=\"{d}\" rx=\"6\" fill=\"{s}\" stroke=\"{s}\" stroke-width=\"1.5\"{s}/>\n", .{
        p.x, p.y, card_w, card_h, c_card, look.color(), if (look == .unknown) " stroke-dasharray=\"5 4\"" else "",
    });
    try w.print("<text x=\"{d}\" y=\"{d}\" font-size=\"12\" font-weight=\"600\" fill=\"{s}\">", .{ p.x + 14, p.y + 26, c_text });
    const label = if (std.mem.startsWith(u8, s.origin, "https://")) s.origin["https://".len..] else s.origin;
    try writeCut(w, label, 28);
    try w.print("</text>\n<text x=\"{d}\" y=\"{d}\" font-size=\"11\" fill=\"{s}\">", .{ p.x + 14, p.y + 48, c_muted });
    if (s.crawled) {
        const writes = s.write_actions.len;
        const fields = s.sly_data_fields.len;
        try w.print("{d} agent{s} · {d} write{s} · {d} private", .{ s.agent_count, plural(s.agent_count), writes, plural(writes), fields });
    } else try w.writeAll("Named by other sites");
    try w.writeAll("</text>\n");
    try drawMark(w, look, p.x + 19, p.y + 68);
    try w.print("\n<text x=\"{d}\" y=\"{d}\" font-size=\"11\" fill=\"{s}\">", .{ p.x + 31, p.y + 72, c_text });
    switch (look) {
        .cycle => if (s.write_bridge) try w.print("In cycle, write reached by {d}", .{reach}) else try w.writeAll("In a delegation cycle"),
        .write => try w.print("Write bridge, reached by {d}", .{reach}),
        .unknown => try w.writeAll(if (!s.crawled)
            "Not crawled"
        else if (s.unreadable.len > 0)
            "A file could not be read"
        else if (!s.has_manifest)
            "No manifest supplied"
        else
            "Open policy, reach unknown"),
        .safe => try w.writeAll("No exposed write or cycle"),
    }
    try w.writeAll("</text>\n</g>\n");
}

fn drawLegend(w: *std.Io.Writer, lay: Layout) !void {
    const y = lay.legend_y;
    try w.print("<path d=\"M{d} {d}H{d}\" stroke=\"{s}\"/>\n<g font-size=\"11\" fill=\"{s}\">\n", .{ margin, y, lay.width - margin, c_rule, c_muted });
    const states = [_]struct { Look, []const u8 }{
        .{ .safe, "No exposed write or cycle" },
        .{ .write, "Write bridge" },
        .{ .cycle, "In a cycle" },
        .{ .unknown, "Unknown" },
    };
    const step = 208;
    for (states, 0..) |s, k| {
        const x = margin + @as(i32, @intCast(k)) * step;
        try drawMark(w, s[0], x + 12, y + 28);
        try w.print("<text x=\"{d}\" y=\"{d}\">{s}</text>\n", .{ x + 32, y + 32, s[1] });
    }
    const kinds = [_]struct { EdgeKind, bool, []const u8 }{
        .{ .peer_ref, false, "Agent calls partner" },
        .{ .link, false, "Link binding" },
        .{ .peer_policy, false, "Allowed by policy" },
        .{ .peer_ref, true, "Refused by policy" },
    };
    for (kinds, 0..) |s, k| {
        const x = margin + @as(i32, @intCast(k)) * step;
        try w.print("<path d=\"M{d} {d}h24\" fill=\"none\" stroke=\"{s}\" stroke-width=\"1.5\"", .{ x, y + 54, c_muted });
        try writeDash(w, s[0], s[1]);
        try w.print("/><text x=\"{d}\" y=\"{d}\">{s}</text>\n", .{ x + 32, y + 58, s[2] });
    }
    try w.print("<text x=\"{d}\" y=\"{d}\">Arrows point from caller to callee. Amber calls lead to a write bridge within {d} hops; red calls are part of a cycle.</text>\n</g>\n", .{ margin, y + 86, max_hops });
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

fn peerManifest(comptime peer: []const u8, comptime rest: []const u8) []const u8 {
    return "{\"allowed_peers\":[\"" ++ peer ++ "\"]" ++ rest ++ "}";
}

fn slyNetwork(comptime rule: []const u8) []const u8 {
    return "{\"tools\":[{\"name\":\"desk\",\"instructions\":\"x\",\"allow\":{\"to_downstream\":{\"sly_data\":" ++ rule ++ "}}}]}";
}

const book = ",\"site_actions\":[{\"name\":\"book_trip\",\"effect\":\"write\"}]";
const site_a = "https://a.example";
const site_b = "https://b.example";
const site_c = "https://c.example";
const site_d = "https://d.example";

const chain = [_]CrawledSite{
    .{ .site_url = site_a ++ "/", .manifest_json = peerManifest(site_b, "") },
    .{ .site_url = site_b ++ "/", .manifest_json = peerManifest(site_c, "") },
    .{ .site_url = site_c ++ "/", .manifest_json = "{\"allowed_peers\":[]" ++ book ++ "}" },
};

fn expectPath(want: []const []const u8, got: []const []const u8) !void {
    try testing.expectEqual(want.len, got.len);
    for (want, got) |x, y| try testing.expectEqualStrings(x, y);
}

fn siteOf(r: *const TopologyReport, origin: []const u8) Site {
    return r.sites[r.siteIndex(origin).?];
}

/// Check that every tag closes, so that a stray "<" or quote in a label would show.
fn expectWellFormed(svg: []const u8) !void {
    try testing.expect(std.unicode.utf8ValidateSlice(svg));
    var stack: std.ArrayList([]const u8) = .empty;
    defer stack.deinit(testing.allocator);
    var i: usize = 0;
    while (std.mem.findScalarPos(u8, svg, i, '<')) |lt| {
        const gt = std.mem.findScalarPos(u8, svg, lt, '>').?;
        const tag = svg[lt + 1 .. gt];
        i = gt + 1;
        try testing.expect(std.mem.countScalar(u8, tag, '"') % 2 == 0);
        try testing.expect(std.mem.findScalar(u8, tag, '<') == null);
        if (tag[0] == '/') {
            try testing.expectEqualStrings(stack.pop().?, tag[1..]);
        } else if (tag[tag.len - 1] != '/') {
            try stack.append(testing.allocator, tag[0 .. std.mem.findScalar(u8, tag, ' ') orelse tag.len]);
        }
    }
    try testing.expectEqual(0, stack.items.len);
}

test "empty input" {
    var r = try analyzeTopology(testing.allocator, &.{});
    defer r.deinit();
    try testing.expectEqual(0, r.sites.len);
    const json = try topologyToJson(testing.allocator, &r);
    defer testing.allocator.free(json);
    try testing.expect(std.mem.startsWith(u8, json, "{\"schema\":\"awb.topology/1\""));
    const svg = try renderTopologySvg(testing.allocator, &r);
    defer testing.allocator.free(svg);
    try expectWellFormed(svg);
    try testing.expect(std.mem.find(u8, svg, "No sites were supplied.") != null);
    try testing.expect(std.mem.find(u8, svg, "fill=\"#ffffff\"/>") != null);
}

test "a single isolated site is safe only when its manifest was read" {
    var r = try analyzeTopology(testing.allocator, &.{.{ .site_url = site_a, .manifest_json = "{" ++ book[1..] ++ "}" }});
    defer r.deinit();
    try testing.expectEqual(1, r.sites.len);
    try testing.expectEqual(0, r.edges.len + r.cycles.len + r.compromise.len);
    // A write action that nobody reaches still gets an entry, with no reachers.
    try testing.expectEqual(0, r.blast_radius[0].reachable_by.len);
    try testing.expectEqual(Look.safe, lookOf(r.sites[0]));

    var bare = try analyzeTopology(testing.allocator, &.{.{ .site_url = site_a }});
    defer bare.deinit();
    try testing.expectEqual(Look.unknown, lookOf(bare.sites[0]));
    var broken = try analyzeTopology(testing.allocator, &.{.{ .site_url = site_a, .manifest_json = "<html>", .links_json = "[1]" }});
    defer broken.deinit();
    try testing.expectEqual(2, broken.sites[0].unreadable.len);
}

test "a chain exposes the last site's write action to every upstream site" {
    var r = try analyzeTopology(testing.allocator, &chain);
    defer r.deinit();
    try testing.expectEqual(2, r.edges.len);
    try testing.expectEqual(0, r.cycles.len);
    try testing.expectEqual(1, r.blast_radius.len);
    const b = r.blast_radius[0];
    try testing.expectEqualStrings(site_c, b.target_origin);
    try testing.expectEqualStrings("book_trip", b.write_actions[0].name);
    try testing.expectEqual(2, b.reachable_by.len);
    try testing.expectEqual(1, b.reachable_by[0].hops);
    try expectPath(&.{ site_b, site_c }, b.reachable_by[0].path);
    try testing.expectEqual(2, b.reachable_by[1].hops);
    try expectPath(&.{ site_a, site_b, site_c }, b.reachable_by[1].path);
    try testing.expect(siteOf(&r, site_c).write_bridge and !siteOf(&r, site_b).write_bridge);
    // The compromise view answers the same question from the attacker's side.
    try testing.expectEqual(2, r.compromise.len);
    try testing.expectEqualStrings(site_a, r.compromise[0].origin);
    try testing.expectEqualStrings("book_trip", r.compromise[0].reachable_writes[0].action);
}

test "reachability stops after eight hops" {
    var sites: [10]CrawledSite = undefined;
    inline for (&sites, 0..) |*s, i| s.* = .{
        .site_url = std.fmt.comptimePrint("https://s{d}.example", .{i}),
        .manifest_json = if (i == 9) "{" ++ book[1..] ++ "}" else peerManifest(std.fmt.comptimePrint("https://s{d}.example", .{i + 1}), ""),
    };
    var r = try analyzeTopology(testing.allocator, &sites);
    defer r.deinit();
    const by = r.blast_radius[0].reachable_by;
    try testing.expectEqual(8, by.len);
    try testing.expectEqualStrings("https://s1.example", by[7].origin);
    try testing.expectEqual(8, by[7].hops);
}

test "a two-site cycle is found once, and neither site reaches itself" {
    var r = try analyzeTopology(testing.allocator, &.{
        .{ .site_url = site_a, .manifest_json = peerManifest(site_b, book) },
        .{ .site_url = site_b, .manifest_json = peerManifest(site_a, "") },
        .{ .site_url = site_c, .manifest_json = peerManifest(site_a, "") },
    });
    defer r.deinit();
    try testing.expectEqual(1, r.cycles.len);
    try expectPath(&.{ site_a, site_b }, r.cycles[0].origins);
    try testing.expect(siteOf(&r, site_a).in_cycle and siteOf(&r, site_b).in_cycle);
    try testing.expect(!siteOf(&r, site_c).in_cycle);
    for (r.blast_radius[0].reachable_by) |x| try testing.expect(!eql(x.origin, site_a));
    try testing.expectEqual(2, r.blast_radius[0].reachable_by.len);
}

test "a diamond is not a cycle, and a cycle hidden from back edges is still reported" {
    var diamond = try analyzeTopology(testing.allocator, &.{
        .{ .site_url = site_a, .manifest_json = "{\"allowed_peers\":[\"" ++ site_b ++ "\",\"" ++ site_c ++ "\"]}" },
        .{ .site_url = site_b, .manifest_json = peerManifest(site_d, "") },
        .{ .site_url = site_c, .manifest_json = peerManifest(site_d, "") },
    });
    defer diamond.deinit();
    try testing.expectEqual(0, diamond.cycles.len);

    // a -> b -> a, and a -> c -> b. When the search enters c, b is already finished.
    var r = try analyzeTopology(testing.allocator, &.{
        .{ .site_url = site_a, .manifest_json = "{\"allowed_peers\":[\"" ++ site_b ++ "\",\"" ++ site_c ++ "\"]}" },
        .{ .site_url = site_b, .manifest_json = peerManifest(site_a, "") },
        .{ .site_url = site_c, .manifest_json = peerManifest(site_b, "") },
    });
    defer r.deinit();
    try testing.expectEqual(2, r.cycles.len);
    try expectPath(&.{ site_a, site_b }, r.cycles[0].origins);
    try expectPath(&.{ site_a, site_c, site_b }, r.cycles[1].origins);
}

test "sly_data paths tell declared relays from undeclared ones and follow renames" {
    var r = try analyzeTopology(testing.allocator, &.{
        .{ .site_url = site_a, .manifest_json = peerManifest(site_b, ""), .network_json = slyNetwork("{\"trip\":\"code\",\"email\":true,\"off\":false}") },
        .{ .site_url = site_b, .manifest_json = peerManifest(site_c, ""), .network_json = slyNetwork("[\"code\"]") },
    });
    defer r.deinit();
    const Row = struct { []const u8, []const u8, []const u8, u32, Relay };
    const want = [_]Row{
        .{ site_a, site_b, "email", 1, .direct },
        .{ site_a, site_c, "email", 2, .undeclared },
        .{ site_a, site_b, "trip", 1, .direct },
        .{ site_a, site_c, "trip", 2, .declared },
        .{ site_b, site_c, "code", 1, .direct },
    };
    try testing.expectEqual(want.len, r.sly_data_egress.len);
    for (want, r.sly_data_egress) |x, e| {
        try testing.expectEqualStrings(x[0], e.from_origin);
        try testing.expectEqualStrings(x[1], e.to_origin);
        try testing.expectEqualStrings(x[2], e.field);
        try testing.expectEqual(x[3], e.hops);
        try testing.expectEqual(x[4], e.relay);
        try testing.expectEqual(x[3] + 1, e.path.len);
    }
    // c was never crawled, but a compromise of it still exposes three fields.
    const c = r.compromise[r.compromise.len - 1];
    try testing.expectEqualStrings(site_c, c.origin);
    try testing.expectEqual(3, c.exposed_sly_data.len);
}

test "an open sly_data rule passes every field, and a denied one passes none" {
    var r = try analyzeTopology(testing.allocator, &.{
        .{ .site_url = site_a, .manifest_json = peerManifest(site_b, ""), .network_json = slyNetwork("[\"code\"]") },
        .{ .site_url = site_b, .manifest_json = peerManifest(site_c, ""), .network_json = slyNetwork("true") },
        .{ .site_url = site_c, .manifest_json = peerManifest(site_d, ""), .network_json = slyNetwork("false") },
    });
    defer r.deinit();
    try testing.expectEqual(0, siteOf(&r, site_c).sly_data_fields.len);
    try testing.expectEqualStrings("*", siteOf(&r, site_b).sly_data_fields[0]);
    const e = r.sly_data_egress;
    try testing.expectEqual(5, e.len);
    try testing.expectEqual(Relay.declared, e[1].relay); // a's code to c, through b
    try testing.expectEqual(Relay.undeclared, e[2].relay); // and to d, through c
}

test "edges come from policy, links and agent tools; refused calls carry no reach" {
    var r = try analyzeTopology(testing.allocator, &.{
        .{
            .site_url = site_a ++ "/app/",
            .manifest_json = "{\"allowed_peers\":[\"HTTPS://B.example:443\",\"not a url\"],\"peer_policy\":{\"mode\":\"closed\",\"deny_origins\":[\"https://x.example\"]}}",
            .links_json = "{\"$schema\":\"https://schema.example/x\",\"version\":1,\"networks\":{\"desk\":{\"c\":\"https://c.example/agents/c\",\"x\":\"https://x.example/agents/x\"}}}",
            .network_json =
            \\{"tools":[{"name":"desk","instructions":"x","tools":["helper","https://b.example/n","https://d.example/n",
            \\  "https://a.example/other","https://tools.example/mcp",{"url":"https://t.example/mcp"}]},{"name":"helper","class":"H"}]}
            ,
        },
        .{ .site_url = site_d, .manifest_json = "{" ++ book[1..] ++ "}" },
    });
    defer r.deinit();
    const Row = struct { []const u8, EdgeKind, bool };
    const want = [_]Row{
        .{ site_b, .peer_policy, false },
        .{ site_b, .peer_ref, false },
        .{ site_c, .link, false },
        .{ site_d, .peer_ref, true },
        .{ "https://x.example", .link, true },
    };
    try testing.expectEqual(want.len, r.edges.len);
    for (want, r.edges) |x, e| {
        try testing.expectEqualStrings(x[0], e.to_origin);
        try testing.expectEqual(x[1], e.kind);
        try testing.expectEqual(x[2], e.blocked);
    }
    try testing.expectEqual(0, r.blast_radius[0].reachable_by.len);
    try testing.expectEqual(1, siteOf(&r, site_a).agent_count);
    try testing.expectEqual(1, siteOf(&r, site_a).ignored_refs);
}

test "write actions: a stated effect outranks the name" {
    var r = try analyzeTopology(testing.allocator, &.{
        .{ .site_url = site_a, .manifest_json = peerManifest(site_b, "") },
        .{ .site_url = site_b, .manifest_json =
        \\{"site_actions":[
        \\  {"name":"apply_diff","effect":"read"},{"name":"save_report","effect":"irreversible","peer_callable":false},
        \\  {"name":"ping","writes":true,"peer_callable":false},{"name":"get_order"},{"name":"cancelOrder","peer_callable":false}],
        \\ "actions":{"agentTools":["apply_diff","save_report","list_posts","settings"]}}
        },
    });
    defer r.deinit();
    const w = siteOf(&r, site_b).write_actions;
    try testing.expectEqual(3, w.len);
    try testing.expectEqualStrings("cancelOrder", w[0].name);
    try testing.expect(w[0].basis == .name and w[2].basis == .declared);
    // Every write is closed to partners: a reaches the site, but gains nothing from it.
    try testing.expectEqual(1, r.blast_radius[0].reachable_by.len);
    try testing.expect(!siteOf(&r, site_b).write_bridge);
    try testing.expectEqual(0, r.compromise.len);
    try testing.expect(nameSuggestsWrite("website_book_trip") and !nameSuggestsWrite("website_find_trips"));
}

test "markup and control characters in labels are escaped" {
    var r = try analyzeTopology(testing.allocator, &.{
        .{ .site_url = "<script>alert('x')</script>&\"\x01\xff", .manifest_json =
        \\{"allowed_peers":["https://b.example&'x"],"site_actions":[{"name":"\"/><script>\u0000\u202e","writes":true}]}
        },
        .{ .site_url = "https://evil.example/\"><script>", .network_json = slyNetwork("[\"</title><script>\"]") },
    });
    defer r.deinit();
    const svg = try renderTopologySvg(testing.allocator, &r);
    defer testing.allocator.free(svg);
    try expectWellFormed(svg);
    try testing.expect(std.mem.find(u8, svg, "<script") == null);
    try testing.expect(std.mem.find(u8, svg, "&lt;script&gt;alert(&#39;x&#39;)") != null);
    try testing.expect(std.mem.findScalar(u8, svg, 1) == null and std.mem.findScalar(u8, svg, 0) == null);
    try testing.expect(std.mem.find(u8, svg, "\u{202e}") == null);
    const json = try topologyToJson(testing.allocator, &r);
    defer testing.allocator.free(json);
    try testing.expect(try std.json.validate(testing.allocator, json));
}

test "JSON output parses and holds every section" {
    var r = try analyzeTopology(testing.allocator, &chain);
    defer r.deinit();
    const json = try topologyToJson(testing.allocator, &r);
    defer testing.allocator.free(json);
    var p = try std.json.parseFromSlice(Value, testing.allocator, json, .{});
    defer p.deinit();
    const o = p.value.object;
    try testing.expectEqualStrings(schema, o.get("schema").?.string);
    try testing.expectEqual(3, o.get("sites").?.array.items.len);
    try testing.expectEqualStrings("peer_policy", o.get("edges").?.array.items[0].object.get("kind").?.string);
    try testing.expectEqualStrings(site_c, o.get("blast_radius").?.array.items[0].object.get("target_origin").?.string);
    for ([_][]const u8{ "cycles", "sly_data_egress", "compromise" }) |key| try testing.expect(o.get(key).? == .array);
}

test "JSON input: strings, inline files, and rejected shapes" {
    var r = try analyzeTopologyJson(testing.allocator,
        \\[{"site_url":"https://a.example","manifest_json":"{\"allowed_peers\":[\"https://b.example\"]}","links_json":null},
        \\ {"site_url":"https://b.example","manifest_json":{"site_actions":[{"name":"x","writes":true}]}}]
    );
    defer r.deinit();
    try testing.expectEqual(1, r.blast_radius[0].reachable_by.len);
    for ([_][]const u8{ "", "{}", "[1]", "[{]" }) |bad| {
        try testing.expectError(error.InvalidTopologyInput, analyzeTopologyJson(testing.allocator, bad));
    }
}

/// Columns, a same-column call, short and long back calls, a refused call and a lone site.
const busy = [_]CrawledSite{
    .{ .site_url = site_a, .manifest_json = "{\"allowed_peers\":[\"" ++ site_b ++ "\",\"" ++ site_c ++ "\"]}", .network_json = slyNetwork("[\"trip\"]") },
    .{ .site_url = site_b, .manifest_json = "{\"allowed_peers\":[\"" ++ site_c ++ "\",\"" ++ site_d ++ "\"]}", .links_json = "{\"networks\":{\"n\":{\"d\":\"" ++ site_d ++ "/n\"}}}" },
    .{ .site_url = site_c, .manifest_json = peerManifest(site_d, book) },
    .{ .site_url = site_d, .manifest_json = peerManifest("https://e.example", book) },
    .{ .site_url = "https://e.example", .manifest_json = "{\"allowed_peers\":[\"" ++ site_b ++ "\"],\"peer_policy\":{\"deny_origins\":[\"" ++ site_c ++ "\"]}}", .links_json = "{\"c\":\"" ++ site_c ++ "/n\"}" },
    .{ .site_url = "https://lone.example", .manifest_json = "{}" },
};

test "output is byte-exact across runs and does not depend on input order" {
    var reversed = busy;
    std.mem.reverse(CrawledSite, &reversed);
    var out: [3][2][]u8 = undefined;
    for ([_][]const CrawledSite{ &busy, &busy, &reversed }, &out) |sites, *o| {
        var r = try analyzeTopology(testing.allocator, sites);
        defer r.deinit();
        o.* = .{ try topologyToJson(testing.allocator, &r), try renderTopologySvg(testing.allocator, &r) };
    }
    defer for (out) |o| for (o) |s| testing.allocator.free(s);
    for (out[1..]) |o| for (o, out[0]) |x, y| try testing.expectEqualStrings(y, x);
    try expectWellFormed(out[0][1]);
    for ([_][]const u8{ c_canvas, c_card, c_safe, c_write, c_cycle, "marker-end=\"url(#ap-topo-cycle)\"" }) |s| {
        try testing.expect(std.mem.find(u8, out[0][1], s) != null);
    }
}

test "layout: cards never overlap and no call skips a column forward" {
    var r = try analyzeTopology(testing.allocator, &busy);
    defer r.deinit();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var lines: std.ArrayList(Line) = .empty;
    for (r.edges) |e| try lines.append(a, .{
        .from = @intCast(r.siteIndex(e.from_origin).?),
        .to = @intCast(r.siteIndex(e.to_origin).?),
        .edges = &.{},
        .look = .safe,
        .blocked = false,
        .kind = e.kind,
    });
    const lay = try layOut(a, r.sites.len, lines.items);
    for (lines.items) |l| try testing.expect(lay.pos[l.to].col <= lay.pos[l.from].col + 1);
    for (lay.pos, 0..) |p, i| {
        try testing.expect(p.x >= 0 and p.x + card_w <= lay.width and p.y + card_h <= lay.legend_y);
        for (lay.pos[i + 1 ..]) |q| {
            try testing.expect(@abs(p.x - q.x) >= card_w or @abs(p.y - q.y) >= card_h);
        }
    }
}

test "two sites on one origin are merged" {
    var r = try analyzeTopology(testing.allocator, &.{
        .{ .site_url = site_a ++ "/one/", .manifest_json = peerManifest(site_b, "") },
        .{ .site_url = site_a ++ "/two/", .manifest_json = peerManifest(site_a, book) },
    });
    defer r.deinit();
    try testing.expectEqual(2, r.sites.len);
    try testing.expectEqual(1, r.edges.len);
    try testing.expectEqual(1, siteOf(&r, site_a).write_actions.len);
}

fn runAll(gpa: Allocator, sites: []const CrawledSite) !void {
    var r = try analyzeTopology(gpa, sites);
    defer r.deinit();
    gpa.free(try topologyToJson(gpa, &r));
    gpa.free(try renderTopologySvg(gpa, &r));
}

test "running out of memory leaks nothing" {
    try testing.checkAllAllocationFailures(testing.allocator, runAll, .{@as([]const CrawledSite, &busy)});
}
