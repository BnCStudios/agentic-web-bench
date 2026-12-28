//! Secret-blind BYOK vault: key isolation, consent cards and per-origin caps.
//!
//! Invariants:
//!  - The visitor's key is handed out only for the single origin it is pinned to.
//!  - Text that leaves the page is refused if it carries the key, or a token that
//!    looks like a provider credential, in any of the encodings listed at `scan`.
//!  - Every write, peer contact and MCP operation needs a single-use approval
//!    bound to its kind, full URL, name, purpose, arguments and estimated spend.
//!  - Requests and spend are capped per origin; authorised but not yet recorded
//!    work counts against the caps.
//!
//! No OS, libc or clock dependency. All vault state lives in fixed-size buffers;
//! only scrubbed text and consent cards are allocated.

const std = @import("std");
const model = @import("model.zig");
const Allocator = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const ConsentRequest = model.ConsentRequest;
pub const OriginBudget = model.OriginBudget;

pub const redaction = "[REDACTED]";
pub const min_key_len = 8;
pub const max_key_len = 512;
pub const max_origins = 32;
pub const max_consents = 16;

const max_host_len = 253;
const max_origin_len = "https://".len + max_host_len + ":65535".len;

/// `local_write` saves a file on the visitor's device. It has no address and no origin caps, but
/// needs the same single-use approval as every other write.
pub const ActionKind = enum(u8) { read_local, irreversible_write, peer_contact, mcp_discovery, mcp_call, local_write };

/// What a consent card shows as the destination of a `local_write`.
pub const local_destination = "This device (downloads folder)";

/// One action an agent wants to take. Slices are only borrowed during the call.
pub const ActionRequest = struct {
    kind: ActionKind,
    /// Full destination URL. Empty for `local_write`, and may be empty for `read_local`.
    target_url: []const u8 = "",
    action_name: []const u8,
    purpose: []const u8 = "",
    args_json: []const u8 = "{}",
    estimated_spend_micro_usd: u64 = 0,
};

pub const GateDecision = union(enum) {
    /// Authorised, and reserved against the origin's caps. Call
    /// `recordOriginUsage` exactly once afterwards, even if the request failed.
    allow,
    deny_budget: []const u8,
    deny_origin: []const u8,
    deny_secret_leak: []const u8,
    /// Strings are owned by the caller; release with `deinit`.
    require_consent: model.ConsentRequest,

    pub fn deinit(self: GateDecision, allocator: Allocator) void {
        switch (self) {
            .require_consent => |req| {
                allocator.free(req.destination_origin);
                allocator.free(req.action_name);
                allocator.free(req.purpose);
                allocator.free(req.sanitized_args_json);
            },
            else => {},
        }
    }
};

/// The visitor's key, pinned to one origin. Read it only through
/// `Vault.keyForAttachment`; do not copy the slot.
pub const KeySlot = struct {
    key_buf: [max_key_len]u8 = @splat(0),
    key_len: usize = 0,
    origin_buf: [max_origin_len]u8 = @splat(0),
    origin_len: usize = 0,

    /// Canonical pinned origin, or "" when no key is set.
    pub fn selectedRouterOrigin(self: *const KeySlot) []const u8 {
        return self.origin_buf[0..self.origin_len];
    }

    fn secret(self: *const KeySlot) ?[]const u8 {
        return if (self.key_len == 0) null else self.key_buf[0..self.key_len];
    }

    /// Keeps `{f}` formatting from printing the key.
    pub fn format(_: KeySlot, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll(redaction);
    }

    /// Keeps `std.json` serialisation from printing the key.
    pub fn jsonStringify(_: KeySlot, jw: anytype) !void {
        try jw.write(redaction);
    }
};

const BudgetSlot = struct {
    origin_buf: [max_origin_len]u8 = @splat(0),
    origin_len: usize = 0,
    requests_used: u16 = 0,
    requests_cap: u16 = default_budget.requests_cap,
    spend_used: u64 = 0,
    spend_cap: u64 = default_budget.spend_micro_usd_cap,
    /// Requests authorised by `evaluateAction` but not yet recorded.
    in_flight: u16 = 0,
    /// Estimated spend of in-flight requests. Released only when none remain,
    /// because a recorded amount cannot be matched to a particular estimate.
    reserved_spend: u64 = 0,

    const default_budget: model.OriginBudget = .{ .origin = "" };

    fn origin(self: *const BudgetSlot) []const u8 {
        return self.origin_buf[0..self.origin_len];
    }

    fn requestsCommitted(self: BudgetSlot) u16 {
        return self.requests_used +| self.in_flight;
    }
};

const ConsentState = enum { empty, pending, approved };

const ConsentSlot = struct {
    id: u64 = 0,
    state: ConsentState = .empty,
    digest: [Sha256.digest_length]u8 = @splat(0),
};

pub const Vault = struct {
    slot: KeySlot = .{},
    budgets: [max_origins]BudgetSlot = @splat(.{}),
    budget_count: usize = 0,
    consents: [max_consents]ConsentSlot = @splat(.{}),
    next_consent_id: u64 = 1,

    pub fn init() Vault {
        return .{};
    }

    pub fn deinit(self: *Vault) void {
        self.clearKey();
        self.* = .{};
    }

    // ---- key handling ----

    /// Stores `key`, pinned to the origin of `router_origin` (any path is ignored).
    /// Plain HTTP is accepted only for loopback routers. On error the previously
    /// stored key is unchanged.
    pub fn setKey(self: *Vault, key: []const u8, router_origin: []const u8) !void {
        if (key.len < min_key_len) return error.KeyTooShort;
        if (key.len > max_key_len) return error.KeyTooLong;
        for (key) |c| if (c <= ' ' or c >= 0x7f) return error.InvalidKey;
        // Such a key could match the redaction marker itself.
        if (std.ascii.findIgnoreCase(key, "REDACTED") != null) return error.InvalidKey;

        const parsed = parseUrl(router_origin) orelse return error.InvalidOrigin;
        if (!parsed.https and !parsed.isLoopback()) return error.InsecureRouterOrigin;

        self.clearKey();
        @memcpy(self.slot.key_buf[0..key.len], key);
        self.slot.key_len = key.len;
        self.slot.origin_len = parsed.canonical(&self.slot.origin_buf).len;
    }

    pub fn clearKey(self: *Vault) void {
        std.crypto.secureZero(u8, &self.slot.key_buf);
        std.crypto.secureZero(u8, &self.slot.origin_buf);
        self.slot.key_len = 0;
        self.slot.origin_len = 0;
    }

    /// True only if `target_url` is on the pinned origin, carries no secret, and
    /// has no nested URL that an open redirect could follow. Call again for every
    /// redirect hop.
    pub fn authorizeKeyAttachment(self: *const Vault, target_url: []const u8) bool {
        if (self.slot.key_len == 0) return false;
        const parsed = parseUrl(target_url) orelse return false;
        var buf: [max_origin_len]u8 = undefined;
        if (!std.mem.eql(u8, parsed.canonical(&buf), self.slot.selectedRouterOrigin())) return false;
        if (hasNestedUrl(target_url[parsed.origin_len..])) return false;
        return self.assertNoKeyLeak(target_url);
    }

    /// The only way to read the key: null unless `authorizeKeyAttachment` holds.
    /// Put the result in a request header and do not retain it.
    pub fn keyForAttachment(self: *const Vault, target_url: []const u8) ?[]const u8 {
        return if (self.authorizeKeyAttachment(target_url)) self.slot.secret() else null;
    }

    /// True if `text` contains neither the key (or a fragment of it) nor a known
    /// credential pattern. See `scan` for the encodings covered.
    pub fn assertNoKeyLeak(self: *const Vault, text: []const u8) bool {
        return !scan(self.slot.secret(), text, null);
    }

    /// Copy of `input` with everything `assertNoKeyLeak` objects to replaced by
    /// `[REDACTED]`. The result always passes `assertNoKeyLeak`.
    pub fn scrubSecrets(self: *const Vault, allocator: Allocator, input: []const u8) ![]u8 {
        return scrub(self.slot.secret(), allocator, input);
    }

    // ---- consent and budget gate ----

    /// Decides whether `action` may proceed. Checks run in a fixed order:
    /// secrets, destination, caps, consent.
    pub fn evaluateAction(self: *Vault, allocator: Allocator, action: ActionRequest) !GateDecision {
        // Deny reasons are fixed strings so that they can never echo a secret.
        if (!self.assertNoKeyLeak(action.target_url)) return .{ .deny_secret_leak = "secret detected in destination URL" };
        if (!self.assertNoKeyLeak(action.args_json)) return .{ .deny_secret_leak = "secret detected in action arguments" };
        if (!self.assertNoKeyLeak(action.action_name)) return .{ .deny_secret_leak = "secret detected in action name" };
        if (!self.assertNoKeyLeak(action.purpose)) return .{ .deny_secret_leak = "secret detected in action purpose" };

        if (action.kind == .read_local and action.target_url.len == 0) return .allow;
        if (action.kind == .local_write) return self.evaluateLocalWrite(allocator, action);

        const parsed = parseUrl(action.target_url) orelse
            return .{ .deny_origin = "destination is not a valid http(s) URL" };
        var origin_buf: [max_origin_len]u8 = undefined;
        const origin = parsed.canonical(&origin_buf);

        // Otherwise labelling a request `read_local` would bypass consent.
        if (action.kind == .read_local and !std.mem.eql(u8, origin, self.slot.selectedRouterOrigin()))
            return .{ .deny_origin = "local read may only contact the selected router" };

        const estimate = action.estimated_spend_micro_usd;
        const budget: BudgetSlot = if (self.findBudget(origin)) |b| b.* else .{};
        if (budget.requestsCommitted() >= budget.requests_cap)
            return .{ .deny_budget = "origin request cap reached" };
        if (budget.spend_used +| budget.reserved_spend +| estimate > budget.spend_cap)
            return .{ .deny_budget = "origin spend cap would be exceeded" };

        const digest = actionDigest(action);
        const existing: ?*ConsentSlot = if (action.kind == .read_local) null else self.findConsent(digest);

        if (action.kind == .read_local or (existing != null and existing.?.state == .approved)) {
            const slot = self.budgetFor(origin) catch
                return .{ .deny_budget = "too many distinct origins in this session" };
            slot.in_flight += 1;
            slot.reserved_spend +|= estimate;
            if (existing) |consent| consent.* = .{};
            return .allow;
        }

        return self.askConsent(allocator, action, digest, origin, budget);
    }

    fn evaluateLocalWrite(self: *Vault, allocator: Allocator, action: ActionRequest) !GateDecision {
        if (action.target_url.len != 0) return .{ .deny_origin = "a local write has no destination URL" };
        const digest = actionDigest(action);
        if (self.findConsent(digest)) |consent| if (consent.state == .approved) {
            consent.* = .{};
            return .allow;
        };
        return self.askConsent(allocator, action, digest, local_destination, .{ .requests_cap = 1 });
    }

    /// Returns the card for `action`, and reuses its entry while one is pending.
    fn askConsent(
        self: *Vault,
        allocator: Allocator,
        action: ActionRequest,
        digest: [Sha256.digest_length]u8,
        shown_destination: []const u8,
        budget: BudgetSlot,
    ) !GateDecision {
        // Allocate before touching the table, so failure leaves no orphan entry.
        const destination = try allocator.dupe(u8, shown_destination);
        errdefer allocator.free(destination);
        const name = try self.scrubSecrets(allocator, action.action_name);
        errdefer allocator.free(name);
        const purpose = try self.scrubSecrets(allocator, action.purpose);
        errdefer allocator.free(purpose);
        const args = try self.scrubSecrets(allocator, action.args_json);
        errdefer allocator.free(args);

        const consent = self.findConsent(digest) orelse try self.newConsent(digest);
        return .{ .require_consent = .{
            .id = consent.id,
            .kind = switch (action.kind) {
                .read_local => unreachable,
                .irreversible_write, .local_write => .irreversible_write,
                .peer_contact => .peer_contact,
                .mcp_discovery => .mcp_discovery,
                .mcp_call => .mcp_call,
            },
            .destination_origin = destination,
            .action_name = name,
            .purpose = purpose,
            .sanitized_args_json = args,
            .origin_requests_used = budget.requestsCommitted(),
            .origin_requests_cap = budget.requests_cap,
            .estimated_spend_micro_usd = action.estimated_spend_micro_usd,
            .spend_cap_micro_usd = budget.spend_cap,
        } };
    }

    /// Approves a pending card. The approval is consumed by the next
    /// `evaluateAction` for the identical action. False if the id is not pending.
    pub fn approveConsent(self: *Vault, consent_id: u64) bool {
        for (&self.consents) |*c| {
            if (c.state == .pending and c.id == consent_id) {
                c.state = .approved;
                return true;
            }
        }
        return false;
    }

    /// Rejects a pending card, or revokes an approval that has not been used.
    /// False if the id is not live.
    pub fn denyConsent(self: *Vault, consent_id: u64) bool {
        for (&self.consents) |*c| {
            if (c.state != .empty and c.id == consent_id) {
                c.* = .{};
                return true;
            }
        }
        return false;
    }

    /// Sets the caps for an origin. Usage already recorded is kept.
    pub fn setOriginBudget(self: *Vault, origin: []const u8, requests_cap: u16, spend_cap_micro_usd: u64) !void {
        const slot = try self.budgetForUrl(origin);
        slot.requests_cap = requests_cap;
        slot.spend_cap = spend_cap_micro_usd;
    }

    /// Records one completed (or failed) request and its actual cost.
    pub fn recordOriginUsage(self: *Vault, origin: []const u8, spend_micro_usd: u64) !void {
        const slot = try self.budgetForUrl(origin);
        slot.requests_used +|= 1;
        slot.spend_used +|= spend_micro_usd;
        slot.in_flight -|= 1;
        if (slot.in_flight == 0) slot.reserved_spend = 0;
    }

    /// Current counters for an origin, including in-flight reservations. The
    /// returned `origin` borrows from `url`. Null if `url` is malformed.
    pub fn originBudget(self: *Vault, url: []const u8) ?model.OriginBudget {
        const parsed = parseUrl(url) orelse return null;
        var buf: [max_origin_len]u8 = undefined;
        const b: BudgetSlot = if (self.findBudget(parsed.canonical(&buf))) |s| s.* else .{};
        return .{
            .origin = url[0..parsed.origin_len],
            .requests_used = b.requestsCommitted(),
            .requests_cap = b.requests_cap,
            .spend_micro_usd_used = b.spend_used +| b.reserved_spend,
            .spend_micro_usd_cap = b.spend_cap,
        };
    }

    fn findBudget(self: *Vault, canonical_origin: []const u8) ?*BudgetSlot {
        for (self.budgets[0..self.budget_count]) |*b| {
            if (std.mem.eql(u8, b.origin(), canonical_origin)) return b;
        }
        return null;
    }

    fn budgetFor(self: *Vault, canonical_origin: []const u8) error{TooManyOrigins}!*BudgetSlot {
        if (self.findBudget(canonical_origin)) |b| return b;
        if (self.budget_count == max_origins) return error.TooManyOrigins;
        const slot = &self.budgets[self.budget_count];
        self.budget_count += 1;
        slot.* = .{ .origin_len = canonical_origin.len };
        @memcpy(slot.origin_buf[0..canonical_origin.len], canonical_origin);
        return slot;
    }

    fn budgetForUrl(self: *Vault, url: []const u8) error{ TooManyOrigins, InvalidOrigin }!*BudgetSlot {
        const parsed = parseUrl(url) orelse return error.InvalidOrigin;
        var buf: [max_origin_len]u8 = undefined;
        return self.budgetFor(parsed.canonical(&buf));
    }

    fn findConsent(self: *Vault, digest: [Sha256.digest_length]u8) ?*ConsentSlot {
        for (&self.consents) |*c| {
            if (c.state != .empty and std.mem.eql(u8, &c.digest, &digest)) return c;
        }
        return null;
    }

    /// When the table is full the oldest unanswered card is dropped (its id stops
    /// working). Approvals are never evicted.
    fn newConsent(self: *Vault, digest: [Sha256.digest_length]u8) error{TooManyApprovals}!*ConsentSlot {
        var chosen: ?*ConsentSlot = null;
        for (&self.consents) |*c| switch (c.state) {
            .empty => {
                chosen = c;
                break;
            },
            .pending => if (chosen == null or c.id < chosen.?.id) {
                chosen = c;
            },
            .approved => {},
        };
        const slot = chosen orelse return error.TooManyApprovals;
        slot.* = .{ .id = self.next_consent_id, .state = .pending, .digest = digest };
        self.next_consent_id += 1;
        return slot;
    }
};

/// Collision-resistant identity of everything the visitor is asked to approve.
/// Each field is length-prefixed so bytes cannot move between fields.
fn actionDigest(action: ActionRequest) [Sha256.digest_length]u8 {
    var h = Sha256.init(.{});
    var n: [8]u8 = undefined;
    h.update(&.{@backingInt(action.kind)});
    std.mem.writeInt(u64, &n, action.estimated_spend_micro_usd, .little);
    h.update(&n);
    for ([_][]const u8{ action.target_url, action.action_name, action.purpose, action.args_json }) |field| {
        std.mem.writeInt(u64, &n, field.len, .little);
        h.update(&n);
        h.update(field);
    }
    var out: [Sha256.digest_length]u8 = undefined;
    h.final(&out);
    return out;
}

/// Serialises a consent card. All agent-supplied text, including the arguments,
/// is emitted as JSON strings so it cannot alter the card's structure, and is
/// scrubbed for credential patterns again in case the card was not built by a vault.
pub fn consentToJson(allocator: Allocator, req: model.ConsentRequest) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.print(allocator, "{{\"id\":{d},\"kind\":\"{s}\"", .{ req.id, @tagName(req.kind) });
    const fields = [_]struct { []const u8, []const u8 }{
        .{ "destination_origin", req.destination_origin },
        .{ "action_name", req.action_name },
        .{ "purpose", req.purpose },
        .{ "sanitized_args_json", req.sanitized_args_json },
    };
    for (fields) |field| {
        const clean = try scrub(null, allocator, field[1]);
        defer allocator.free(clean);
        try out.print(allocator, ",\"{s}\":\"", .{field[0]});
        try appendJsonEscaped(&out, allocator, clean);
        try out.append(allocator, '"');
    }
    try out.print(allocator, ",\"origin_requests_used\":{d},\"origin_requests_cap\":{d}" ++
        ",\"estimated_spend_micro_usd\":{d},\"spend_cap_micro_usd\":{d}}}", .{
        req.origin_requests_used,
        req.origin_requests_cap,
        req.estimated_spend_micro_usd,
        req.spend_cap_micro_usd,
    });
    return out.toOwnedSlice(allocator);
}

fn appendJsonEscaped(out: *std.ArrayList(u8), allocator: Allocator, text: []const u8) !void {
    var i: usize = 0;
    while (i < text.len) {
        const c = text[i];
        if (c == '"' or c == '\\') {
            try out.appendSlice(allocator, &.{ '\\', c });
        } else if (c < 0x20 or c == 0x7f) {
            try out.print(allocator, "\\u{x:0>4}", .{c});
        } else if (c < 0x80) {
            try out.append(allocator, c);
        } else if (utf8At(text, i)) |u| {
            try out.appendSlice(allocator, text[i..u.next]);
            i = u.next;
            continue;
        } else {
            try out.appendSlice(allocator, "\\ufffd");
        }
        i += 1;
    }
}

// ---- origins ----

const ParsedUrl = struct {
    https: bool,
    host: []const u8,
    port: ?u16,
    /// Length of the `scheme://host[:port]` prefix of the input.
    origin_len: usize,

    /// Lower-cased origin without a default port.
    fn canonical(self: ParsedUrl, buf: *[max_origin_len]u8) []const u8 {
        const scheme: []const u8 = if (self.https) "https://" else "http://";
        @memcpy(buf[0..scheme.len], scheme);
        const host = std.ascii.lowerString(buf[scheme.len..], self.host);
        const len = scheme.len + host.len;
        const default_port: u16 = if (self.https) 443 else 80;
        const port = self.port orelse default_port;
        if (port == default_port) return buf[0..len];
        const suffix = std.fmt.bufPrint(buf[len..], ":{d}", .{port}) catch unreachable;
        return buf[0 .. len + suffix.len];
    }

    fn isLoopback(self: ParsedUrl) bool {
        return std.ascii.eqlIgnoreCase(self.host, "localhost") or
            (isIpv4(self.host) and std.mem.startsWith(u8, self.host, "127."));
    }
};

/// Lower-cased origin of `url` without a default port, or null where `extractOrigin` is null.
pub fn canonicalOrigin(allocator: Allocator, url: []const u8) Allocator.Error!?[]u8 {
    const parsed = parseUrl(url) orelse return null;
    var buf: [max_origin_len]u8 = undefined;
    return try allocator.dupe(u8, parsed.canonical(&buf));
}

/// Whether `url` is on this computer, where plain http is acceptable.
pub fn isLoopbackUrl(url: []const u8) bool {
    return if (parseUrl(url)) |parsed| parsed.isLoopback() else false;
}

/// Returns the `scheme://host[:port]` prefix of an absolute http(s) URL, or null.
/// Anything browsers may interpret differently from this parser is refused:
/// userinfo, backslashes, whitespace, control bytes, non-ASCII or percent-encoded
/// hosts, IPv6 literals, and non-canonical IPv4 or port spellings.
pub fn extractOrigin(url: []const u8) ?[]const u8 {
    const parsed = parseUrl(url) orelse return null;
    return url[0..parsed.origin_len];
}

fn parseUrl(url: []const u8) ?ParsedUrl {
    for (url) |c| if (c <= ' ' or c == 0x7f) return null;
    const https = std.ascii.startsWithIgnoreCase(url, "https://");
    if (!https and !std.ascii.startsWithIgnoreCase(url, "http://")) return null;
    const start: usize = if (https) "https://".len else "http://".len;
    const end = std.mem.findAny(u8, url[start..], "/?#") orelse url.len - start;
    const authority = url[start..][0..end];

    var host = authority;
    var port: ?u16 = null;
    if (std.mem.findScalar(u8, authority, ':')) |colon| {
        host = authority[0..colon];
        const digits = authority[colon + 1 ..];
        if (digits.len == 0 or digits.len > 5 or digits[0] == '0') return null;
        for (digits) |c| if (!std.ascii.isDigit(c)) return null;
        port = std.fmt.parseInt(u16, digits, 10) catch return null;
    }
    if (!isValidHost(host)) return null;
    return .{ .https = https, .host = host, .port = port, .origin_len = start + end };
}

fn isValidHost(host: []const u8) bool {
    if (host.len == 0 or host.len > max_host_len) return false;
    var last: []const u8 = "";
    var labels = std.mem.splitScalar(u8, host, '.');
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > 63) return false;
        for (label) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
        last = label;
    }
    // Browsers parse a host whose last label is numeric as IPv4 (`127.1`, `0x7f.1`).
    const numeric = for (last) |c| {
        if (!std.ascii.isDigit(c)) break false;
    } else true;
    if (numeric or std.ascii.startsWithIgnoreCase(last, "0x")) return isIpv4(host);
    return true;
}

fn isIpv4(host: []const u8) bool {
    var count: usize = 0;
    var labels = std.mem.splitScalar(u8, host, '.');
    while (labels.next()) |label| : (count += 1) {
        if (label.len == 0 or label.len > 3 or (label.len > 1 and label[0] == '0')) return false;
        for (label) |c| if (!std.ascii.isDigit(c)) return false;
        _ = std.fmt.parseInt(u8, label, 10) catch return false;
    }
    return count == 4;
}

/// Detects `//` or a backslash equivalent after the origin, at any encoding
/// depth: the shape of every absolute or scheme-relative redirect target.
fn hasNestedUrl(rest: []const u8) bool {
    for (0..max_decode_depth + 1) |depth| {
        var prev_slash = false;
        var i: usize = 0;
        while (i < rest.len) {
            const c = decode(rest, i, depth);
            const slash = c.cp == '/' or c.cp == '\\';
            if (slash and prev_slash) return true;
            prev_slash = slash;
            i = c.next;
        }
    }
    return false;
}

// ---- layered decoding ----

const max_decode_depth = 3;

/// One decoded character and the index of the raw byte following it.
const Char = struct { cp: u21, next: usize };

/// Decodes the character at `i`, undoing up to `depth` nested layers of percent,
/// backslash and numeric HTML-entity encoding, in any mixture.
fn decode(text: []const u8, i: usize, depth: usize) Char {
    // No layer changes a character that cannot begin an escape.
    const plain = text[i] < 0x80 and text[i] != '%' and text[i] != '\\' and text[i] != '&';
    if (depth == 0 or plain) {
        if (text[i] < 0x80) return .{ .cp = text[i], .next = i + 1 };
        const u = utf8At(text, i) orelse return .{ .cp = 0xfffd, .next = i + 1 };
        return .{ .cp = foldFullwidth(u.cp), .next = u.next };
    }
    const c = decode(text, i, depth - 1);
    return switch (c.cp) {
        '%' => decodePercent(text, c.next, depth - 1),
        '\\' => decodeBackslash(text, c.next, depth - 1),
        '&' => decodeEntity(text, c.next, depth - 1),
        else => null,
    } orelse c;
}

fn utf8At(text: []const u8, i: usize) ?Char {
    const len = std.unicode.utf8ByteSequenceLength(text[i]) catch return null;
    if (i + len > text.len) return null;
    const cp = std.unicode.utf8Decode(text[i..][0..len]) catch return null;
    return .{ .cp = cp, .next = i + len };
}

fn foldFullwidth(cp: u21) u21 {
    return if (cp >= 0xff01 and cp <= 0xff5e) cp - 0xff01 + '!' else cp;
}

/// Decodes the escape whose `%` precedes `start`, joining a run of escapes that
/// spells one multi-byte UTF-8 character.
fn decodePercent(text: []const u8, start: usize, depth: usize) ?Char {
    const lead = decodeHex(text, start, depth, 2, 2) orelse return null;
    const len = std.unicode.utf8ByteSequenceLength(@intCast(lead.cp)) catch return lead;
    var bytes: [4]u8 = undefined;
    bytes[0] = @intCast(lead.cp);
    var end = lead.next;
    for (bytes[1..len]) |*b| {
        const percent = matchLiteral(text, end, depth, "%", false) orelse return lead;
        const c = decodeHex(text, percent, depth, 2, 2) orelse return lead;
        b.* = @intCast(c.cp);
        end = c.next;
    }
    const cp = std.unicode.utf8Decode(bytes[0..len]) catch return lead;
    return .{ .cp = foldFullwidth(cp), .next = end };
}

fn decodeHex(text: []const u8, start: usize, depth: usize, min: usize, max: usize) ?Char {
    return decodeDigits(text, start, depth, min, max, 16);
}

fn decodeDigits(text: []const u8, start: usize, depth: usize, min: usize, max: usize, base: u8) ?Char {
    var value: u32 = 0;
    var count: usize = 0;
    var i = start;
    while (count < max and i < text.len) : (count += 1) {
        const c = decode(text, i, depth);
        if (c.cp >= 0x80) break;
        const digit = std.fmt.charToDigit(@intCast(c.cp), base) catch break;
        value = value * base + digit;
        i = c.next;
    }
    if (count < min or value > 0x10ffff) return null;
    return .{ .cp = foldFullwidth(@intCast(value)), .next = i };
}

fn decodeBackslash(text: []const u8, start: usize, depth: usize) ?Char {
    if (start >= text.len) return null;
    const c = decode(text, start, depth);
    switch (c.cp) {
        'n', 'r', 't' => return .{ .cp = '\n', .next = c.next },
        'x' => return decodeHex(text, c.next, depth, 2, 2),
        'u' => {
            if (c.next < text.len and decode(text, c.next, depth).cp == '{') {
                const open = decode(text, c.next, depth);
                const v = decodeHex(text, open.next, depth, 1, 6) orelse return null;
                if (v.next >= text.len) return null;
                const close = decode(text, v.next, depth);
                return if (close.cp == '}') .{ .cp = v.cp, .next = close.next } else null;
            }
            return decodeHex(text, c.next, depth, 4, 4);
        },
        '!'...'/', ':'...'@', '['...'`', '{'...'~' => return c,
        else => return null,
    }
}

fn decodeEntity(text: []const u8, start: usize, depth: usize) ?Char {
    if (matchLiteral(text, start, depth, "amp;", false)) |end| return .{ .cp = '&', .next = end };
    const hash = matchLiteral(text, start, depth, "#", false) orelse return null;
    const v = if (matchLiteral(text, hash, depth, "x", true)) |hex|
        decodeDigits(text, hex, depth, 1, 6, 16)
    else
        decodeDigits(text, hash, depth, 1, 7, 10);
    const value = v orelse return null;
    // Browsers accept a missing semicolon.
    return .{ .cp = value.cp, .next = matchLiteral(text, value.next, depth, ";", false) orelse value.next };
}

fn isSpace(cp: u21) bool {
    return cp == ' ' or (cp >= '\t' and cp <= '\r') or cp == 0xa0;
}

fn isInvisible(cp: u21) bool {
    return switch (cp) {
        0xad, 0x200b...0x200f, 0x2060...0x2064, 0xfeff => true,
        else => false,
    };
}

/// Next character that is not invisible (nor whitespace, if `skip_space`).
fn nextVisible(text: []const u8, start: usize, depth: usize, skip_space: bool) ?Char {
    var i = start;
    while (i < text.len) {
        const c = decode(text, i, depth);
        if (!isInvisible(c.cp) and !(skip_space and isSpace(c.cp))) return c;
        i = c.next;
    }
    return null;
}

/// Index just past `literal` if it occurs at `start`.
fn matchLiteral(text: []const u8, start: usize, depth: usize, literal: []const u8, ignore_case: bool) ?usize {
    var i = start;
    for (literal) |want| {
        const c = nextVisible(text, i, depth, false) orelse return null;
        if (c.cp >= 0x80) return null;
        const got: u8 = @intCast(c.cp);
        if (got != want and !(ignore_case and std.ascii.toLower(got) == want)) return null;
        i = c.next;
    }
    return i;
}

// ---- secret detection ----

/// Reports whether `text` holds a secret. With a `mask` (same length as `text`)
/// every offending byte is marked; without one, returns at the first hit.
///
/// Covered: any 8 consecutive characters of the key, in any letter case, as plain
/// text, hex, or base64/base64url at any alignment; plus known credential patterns.
/// Each may additionally be percent-, backslash- or entity-encoded up to three
/// layers deep, written full-width, or broken up by whitespace (key only) or
/// zero-width characters. Ciphers, compression, reversal and fragments shorter than
/// 8 characters are out of scope.
fn scan(key: ?[]const u8, text: []const u8, mask: ?[]bool) bool {
    var found = false;
    var pairs: PairSet = if (key) |k| .init(k) else .{};
    defer std.crypto.secureZero(u128, &pairs.rows);
    // Deeper layers read the same as layer 0 when nothing is escaped.
    const depths: usize = if (std.mem.findAny(u8, text, "%\\&") == null) 1 else max_decode_depth + 1;
    for (0..depths) |depth| {
        if (key) |k| {
            for (0..text.len) |i| {
                const end = matchKey(k, &pairs, text, i, depth) orelse continue;
                found = true;
                @memset((mask orelse return true)[i..end], true);
            }
        }
        var i: usize = 0;
        var prev: u21 = 0;
        while (i < text.len) {
            const c = decode(text, i, depth);
            if (matchPattern(text, i, depth, c.cp, prev)) |span| {
                found = true;
                @memset((mask orelse return true)[span.start..span.end], true);
                i = span.end;
                prev = 0;
                continue;
            }
            if (!isInvisible(c.cp)) prev = c.cp;
            i = c.next;
        }
    }
    return found;
}

/// A representation of the key to search for. Characters are derived on demand
/// so that no encoded copy of the key is ever written to memory.
const KeyForm = union(enum) {
    raw,
    hex,
    /// Bit offset of the first whole base64 character within the key's first byte.
    base64: u3,

    const all = [_]KeyForm{ .raw, .hex, .{ .base64 = 0 }, .{ .base64 = 4 }, .{ .base64 = 2 } };

    fn len(form: KeyForm, key: []const u8) usize {
        return switch (form) {
            .raw => key.len,
            .hex => key.len * 2,
            .base64 => |shift| (key.len * 8 - shift) / 6,
        };
    }

    /// Fewest characters treated as a leak: what 8 key bytes always produce.
    fn window(form: KeyForm) usize {
        return switch (form) {
            .raw => 8,
            .hex => 16,
            .base64 => 10,
        };
    }

    /// The two spellings accepted for character `i` of this form.
    fn chars(form: KeyForm, key: []const u8, i: usize) [2]u8 {
        switch (form) {
            .raw => return .{ std.ascii.toLower(key[i]), std.ascii.toUpper(key[i]) },
            .hex => {
                const nibble = if (i % 2 == 0) key[i / 2] >> 4 else key[i / 2] & 0xf;
                return .{ std.fmt.digitToChar(nibble, .lower), std.fmt.digitToChar(nibble, .upper) };
            },
            .base64 => |shift| {
                const bit = shift + i * 6;
                const hi: u16 = key[bit / 8];
                const lo: u16 = if (bit / 8 + 1 < key.len) key[bit / 8 + 1] else 0;
                const sextet: u6 = @truncate((hi << 8 | lo) >> @intCast(10 - bit % 8));
                return .{ std.base64.standard_alphabet_chars[sextet], std.base64.url_safe_alphabet_chars[sextet] };
            },
        }
    }

    fn matches(form: KeyForm, key: []const u8, i: usize, cp: u21) bool {
        const accepted = form.chars(key, i);
        return cp == accepted[0] or cp == accepted[1];
    }
};

/// Every adjacent character pair in any form of the key. Lets `scan` dismiss
/// nearly all positions without comparing them to each key offset. Derived from
/// the key, so it must be wiped after use.
const PairSet = struct {
    rows: [128]u128 = @splat(0),

    fn init(key: []const u8) PairSet {
        var set: PairSet = .{};
        for (KeyForm.all) |form| {
            for (1..form.len(key)) |i| {
                const seconds = form.chars(key, i);
                for (form.chars(key, i - 1)) |first| {
                    for (seconds) |second| set.rows[first] |= @as(u128, 1) << @intCast(second);
                }
            }
        }
        return set;
    }

    fn contains(set: *const PairSet, first: u21, second: u21) bool {
        return first < 0x80 and second < 0x80 and set.rows[first] >> @intCast(second) & 1 == 1;
    }
};

/// End of the longest key fragment starting at `start`, if it is long enough.
fn matchKey(key: []const u8, pairs: *const PairSet, text: []const u8, start: usize, depth: usize) ?usize {
    const first = decode(text, start, depth);
    const second = nextVisible(text, first.next, depth, true) orelse return null;
    if (!pairs.contains(first.cp, second.cp)) return null;
    var best: ?usize = null;
    for (KeyForm.all) |form| {
        const len = form.len(key);
        const window = form.window();
        for (0..len - window + 1) |offset| {
            if (!form.matches(key, offset, first.cp)) continue;
            var end = first.next;
            var n: usize = 1;
            while (offset + n < len) : (n += 1) {
                const c = nextVisible(text, end, depth, true) orelse break;
                if (!form.matches(key, offset + n, c.cp)) break;
                end = c.next;
            }
            if (n >= window) best = @max(best orelse 0, end);
        }
    }
    return best;
}

const Span = struct { start: usize, end: usize };

const TokenPrefix = struct {
    text: []const u8,
    /// The prefix also begins ordinary identifiers (`hf_hub_download`), so demand
    /// 16 unbroken letters/digits after it instead of any 8 token characters.
    long_run: bool = false,
    /// The prefix occurs inside ordinary words ("risk-", "task-").
    word_like: bool = false,
};

const token_prefixes = [_]TokenPrefix{
    .{ .text = "sk-", .word_like = true },
    .{ .text = "otari-" },
    .{ .text = "AIza" },
    .{ .text = "AKIA" },
    .{ .text = "ghp_" },
    .{ .text = "gho_" },
    .{ .text = "ghu_" },
    .{ .text = "ghs_" },
    .{ .text = "ghr_" },
    .{ .text = "github_pat_" },
    .{ .text = "glpat-" },
    .{ .text = "xoxb-" },
    .{ .text = "xoxp-" },
    .{ .text = "sk_live_" },
    .{ .text = "sk_test_" },
    .{ .text = "gsk_", .long_run = true },
    .{ .text = "hf_", .long_run = true },
    .{ .text = "xai-", .long_run = true },
};

/// Matched anywhere, so `x-api-key` and `OPENAI_API_KEY` are covered too.
const secret_fields = [_][]const u8{ "api-key", "api_key", "apikey", "authorization", "access_token", "client_secret" };

/// `first` is the already decoded character at `start`, `prev` the one before it.
fn matchPattern(text: []const u8, start: usize, depth: usize, first: u21, prev: u21) ?Span {
    const in_word = prev < 0x80 and std.ascii.isAlphanumeric(@intCast(prev));

    for (token_prefixes) |p| {
        if (first != p.text[0]) continue;
        const after = matchLiteral(text, start, depth, p.text, false) orelse continue;
        const inside_word = p.word_like and in_word;
        // Inside a word ("task-<id>") only a random-looking mixed-case run counts.
        if (inside_word or p.long_run) {
            const run = tokenTail(text, after, depth, isAlphanumeric);
            if (run.len < 16) continue;
            if (inside_word and !(run.has_digit and run.has_upper and run.has_lower)) continue;
        }
        const tail = tokenTail(text, after, depth, isTokenChar);
        if (tail.len >= 8) return .{ .start = start, .end = tail.end };
    }

    if (!in_word and (first | 0x20) == 'b') bearer: {
        const after = matchLiteral(text, start, depth, "bearer", true) orelse break :bearer;
        const sep = nextVisible(text, after, depth, false) orelse break :bearer;
        if (!isSpace(sep.cp) and sep.cp != '+' and sep.cp != ':' and sep.cp != '=') break :bearer;
        const tail = tokenTail(text, startOf(text, sep.next, depth), depth, isBearerChar);
        if (tail.len >= 8 or (tail.len >= 4 and tail.has_digit)) return .{ .start = start, .end = tail.end };
    }

    for (secret_fields) |name| {
        if (first | 0x20 != name[0]) continue;
        const after = matchLiteral(text, start, depth, name, true) orelse continue;
        return matchFieldValue(text, after, depth);
    }
    return null;
}

/// Index of the first visible, non-space character at or after `start`.
fn startOf(text: []const u8, start: usize, depth: usize) usize {
    var i = start;
    while (i < text.len) {
        const c = decode(text, i, depth);
        if (!isInvisible(c.cp) and !isSpace(c.cp)) break;
        i = c.next;
    }
    return i;
}

const Tail = struct { end: usize, len: usize = 0, has_digit: bool = false, has_upper: bool = false, has_lower: bool = false };

/// Measures the run of characters accepted by `accept` from `start` on.
fn tokenTail(text: []const u8, start: usize, depth: usize, accept: *const fn (u8) bool) Tail {
    var tail: Tail = .{ .end = start };
    while (nextVisible(text, tail.end, depth, false)) |c| {
        if (c.cp >= 0x80 or !accept(@intCast(c.cp))) break;
        switch (c.cp) {
            '0'...'9' => tail.has_digit = true,
            'A'...'Z' => tail.has_upper = true,
            'a'...'z' => tail.has_lower = true,
            else => {},
        }
        tail.len += 1;
        tail.end = c.next;
    }
    return tail;
}

fn isAlphanumeric(c: u8) bool {
    return std.ascii.isAlphanumeric(c);
}

fn isTokenChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '-' or c == '_';
}

fn isBearerChar(c: u8) bool {
    return isTokenChar(c) or c == '.' or c == '~' or c == '+' or c == '/' or c == '=';
}

fn isValueChar(c: u8) bool {
    return c > ' ' and c < 0x7f and std.mem.findScalar(u8, "\"'`\\,;&<>{}[]()", c) == null;
}

/// Matches `: value` or `= value` after a secret field name, with optional quotes
/// around either side. The name itself is left readable.
fn matchFieldValue(text: []const u8, after_name: usize, depth: usize) ?Span {
    var i = after_name;
    var separated = false;
    while (i < text.len) {
        const c = decode(text, i, depth);
        switch (c.cp) {
            ':', '=' => separated = true,
            '"', '\'', '`' => {},
            '+' => if (!separated) return null,
            else => if (!isSpace(c.cp) and !isInvisible(c.cp)) break,
        }
        i = c.next;
    }
    if (!separated) return null;

    var value = tokenTail(text, i, depth, isValueChar);
    for ([_][]const u8{ "bearer", "basic", "token", "digest" }) |scheme| {
        if (value.len != scheme.len or matchLiteral(text, i, depth, scheme, true) == null) continue;
        const credential = tokenTail(text, startOf(text, value.end, depth), depth, isValueChar);
        if (credential.len == 0) return null;
        value.end = credential.end;
        return .{ .start = i, .end = value.end };
    }
    for ([_][]const u8{ "null", "true", "false", "none", "undefined" }) |word| {
        if (value.len == word.len and matchLiteral(text, i, depth, word, true) != null) return null;
    }
    return if (value.len >= 4) .{ .start = i, .end = value.end } else null;
}

fn scrub(key: ?[]const u8, allocator: Allocator, input: []const u8) Allocator.Error![]u8 {
    var current = try allocator.dupe(u8, input);
    errdefer allocator.free(current);
    // One pass normally suffices. Re-check, because redacting one secret can
    // change how its surroundings read.
    for (0..4) |_| {
        const mask = try allocator.alloc(bool, current.len);
        defer allocator.free(mask);
        @memset(mask, false);
        if (!scan(key, current, mask)) return current;

        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        for (current, mask, 0..) |c, secret, i| {
            if (!secret) {
                try out.append(allocator, c);
            } else if (i == 0 or !mask[i - 1]) {
                try out.appendSlice(allocator, redaction);
            }
        }
        const next = try out.toOwnedSlice(allocator);
        allocator.free(current);
        current = next;
    }
    if (!scan(key, current, null)) return current;
    const blank = try allocator.dupe(u8, redaction);
    allocator.free(current);
    return blank;
}

// ---- tests ----

const testing = std.testing;
const test_key = "sk-test-Zq7Kp2Vw9Xr4Tn6Bm1Hd";
/// Matches no provider pattern, so only exact-key detection can catch it.
const plain_key = "Zq7Kp2Vw9Xr4+Tn6/Bm1Hd_Qy8";
const router = "https://api.openai.com";

fn testVault() !Vault {
    var v = Vault.init();
    try v.setKey(plain_key, router);
    return v;
}

/// Asserts that `text` is refused, and that scrubbing it removes every secret.
fn expectCaught(v: *const Vault, text: []const u8) !void {
    errdefer std.debug.print("not caught: {s}\n", .{text});
    try testing.expect(!v.assertNoKeyLeak(text));
    const clean = try v.scrubSecrets(testing.allocator, text);
    defer testing.allocator.free(clean);
    try testing.expect(std.mem.find(u8, clean, redaction) != null);
    try testing.expect(v.assertNoKeyLeak(clean));
}

fn expectClean(v: *const Vault, text: []const u8) !void {
    errdefer std.debug.print("false positive: {s}\n", .{text});
    try testing.expect(v.assertNoKeyLeak(text));
    const same = try v.scrubSecrets(testing.allocator, text);
    defer testing.allocator.free(same);
    try testing.expectEqualStrings(text, same);
}

fn expectScrubbed(v: *const Vault, want: []const u8, input: []const u8) !void {
    const got = try v.scrubSecrets(testing.allocator, input);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(want, got);
}

fn evaluate(v: *Vault, action: ActionRequest) !GateDecision {
    return v.evaluateAction(testing.allocator, action);
}

/// Expects a consent card, frees it and returns its id.
fn expectAsks(v: *Vault, action: ActionRequest) !u64 {
    const d = try evaluate(v, action);
    defer d.deinit(testing.allocator);
    try testing.expect(d == .require_consent);
    return d.require_consent.id;
}

fn expectDecision(v: *Vault, want: std.meta.Tag(GateDecision), action: ActionRequest) !void {
    const d = try evaluate(v, action);
    defer d.deinit(testing.allocator);
    try testing.expectEqual(want, std.meta.activeTag(d));
}

const sample_write: ActionRequest = .{
    .kind = .irreversible_write,
    .target_url = "https://shop.example/orders",
    .action_name = "place_order",
    .purpose = "Buy one ticket",
    .args_json = "{\"qty\":1}",
};

test "vault key attaches only to the pinned router origin" {
    var v = try testVault();
    for ([_][]const u8{
        "https://api.openai.com",
        "https://api.openai.com/v1/chat/completions",
        "https://api.openai.com:443/v1?stream=true",
        "HTTPS://API.OpenAI.com/v1",
    }) |url| {
        try testing.expect(v.authorizeKeyAttachment(url));
        try testing.expectEqualStrings(plain_key, v.keyForAttachment(url).?);
    }
}

test "vault key attachment rejects spoofed, downgraded and redirecting URLs" {
    var v = try testVault();
    for ([_][]const u8{
        "https://api.openai.com.attacker.tld/v1",
        "https://api.openai.com@attacker.tld/v1",
        "https://api.openai.com:443@attacker.tld/v1",
        "https://user:pw@api.openai.com/v1",
        "https://evil.api.openai.com/v1",
        "https://openai.com/v1",
        "https://api.openai.com:8443/v1",
        "http://api.openai.com/v1",
        "http://api.openai.com:443/v1",
        "https://attacker.tld\\@api.openai.com/v1",
        "https://attacker.tld\\.api.openai.com/v1",
        "https://attacker.tld/https://api.openai.com/v1",
        "https://attacker.tld#https://api.openai.com",
        "https://api.openai.com./v1",
        "https://api.openai.com%2eattacker.tld/v1",
        "https://api.openai.com\t.attacker.tld/v1",
        " https://api.openai.com/v1",
        "//api.openai.com/v1",
        "javascript://api.openai.com/v1",
        "https:api.openai.com",
        "",
        // Open-redirect shapes on the right origin.
        "https://api.openai.com/redirect?to=https://attacker.tld",
        "https://api.openai.com/redirect?to=https%3A%2F%2Fattacker.tld",
        "https://api.openai.com/redirect?to=https%253A%252F%252Fattacker.tld",
        "https://api.openai.com//attacker.tld",
        "https://api.openai.com/\\attacker.tld",
        // The key itself in the query string.
        "https://api.openai.com/v1?k=" ++ plain_key,
    }) |url| {
        errdefer std.debug.print("authorised: {s}\n", .{url});
        try testing.expect(!v.authorizeKeyAttachment(url));
        try testing.expect(v.keyForAttachment(url) == null);
    }
    var empty = Vault.init();
    try testing.expect(!empty.authorizeKeyAttachment(router));
}

test "vault setKey validates input and keeps the old key on failure" {
    var v = try testVault();
    try testing.expectError(error.KeyTooShort, v.setKey("short", router));
    const long: [max_key_len + 1]u8 = @splat('k');
    try testing.expectError(error.KeyTooLong, v.setKey(&long, router));
    try testing.expectError(error.InvalidKey, v.setKey("abcdefgh\r\nX-Evil: 1", router));
    try testing.expectError(error.InvalidKey, v.setKey("xxREDACTEDxx", router));
    try testing.expectError(error.InvalidOrigin, v.setKey(test_key, "https://a@b.example"));
    try testing.expectError(error.InsecureRouterOrigin, v.setKey(test_key, "http://router.example"));
    try testing.expectError(error.InsecureRouterOrigin, v.setKey(test_key, "http://127.evil.example"));
    try testing.expectEqualStrings(plain_key, v.keyForAttachment(router).?);

    try v.setKey(test_key, "http://localhost:4000/v1");
    try testing.expectEqualStrings("http://localhost:4000", v.slot.selectedRouterOrigin());
    try testing.expect(!v.authorizeKeyAttachment(router));
    try testing.expect(v.authorizeKeyAttachment("http://localhost:4000/v1/chat"));
}

test "vault extractOrigin parses strictly" {
    const cases = [_]struct { []const u8, ?[]const u8 }{
        .{ "https://host.example:8443/path?q#f", "https://host.example:8443" },
        .{ "http://127.0.0.1:80", "http://127.0.0.1:80" },
        .{ "https://host.example?x=a@b", "https://host.example" },
        .{ "https://", null },
        .{ "https:///path", null },
        .{ "https://a..b/", null },
        .{ "https://host:/", null },
        .{ "https://host:0443/", null },
        .{ "https://host:65536/", null },
        .{ "https://host:12:34/", null },
        .{ "https://user@host/", null },
        .{ "https://127.1/", null },
        .{ "https://0x7f.0x1/", null },
        .{ "https://2130706433/", null },
        .{ "https://256.0.0.1/", null },
        .{ "https://[::1]/", null },
        .{ "https://h\xc3\xb6st.example/", null },
        .{ "ftp://host/", null },
        .{ "host.example/path", null },
    };
    for (cases) |c| {
        errdefer std.debug.print("case: {s}\n", .{c[0]});
        try testing.expectEqualDeep(c[1], extractOrigin(c[0]));
    }
}

test "vault catches the raw key and fragments of it" {
    var v = try testVault();
    try expectCaught(&v, plain_key);
    try expectCaught(&v, "prefix" ++ plain_key ++ "suffix");
    for (0..plain_key.len - 8 + 1) |i| try expectCaught(&v, plain_key[i..][0..8]);
    try expectScrubbed(&v, "a=[REDACTED]&b=1", "a=" ++ plain_key ++ "&b=1");
    // Lower-cased, as in a hostname; line-wrapped; and split by a zero-width space.
    var lower: [plain_key.len]u8 = undefined;
    try expectCaught(&v, std.ascii.lowerString(&lower, plain_key));
    try expectCaught(&v, plain_key[0..5] ++ "\r\n  " ++ plain_key[5..10]);
    try expectCaught(&v, plain_key[0..5] ++ "\u{200b}" ++ plain_key[5..10]);
}

test "vault catches percent, JSON, entity and full-width encodings of the key" {
    var v = try testVault();
    var all: [4][2048]u8 = undefined;
    var len: [4]usize = @splat(0);
    for (plain_key) |c| {
        const parts = .{
            try std.fmt.bufPrint(all[0][len[0]..], "%{X:0>2}", .{c}),
            try std.fmt.bufPrint(all[1][len[1]..], "\\u{x:0>4}", .{c}),
            try std.fmt.bufPrint(all[2][len[2]..], "&#{d};", .{c}),
            try std.fmt.bufPrint(all[3][len[3]..], "{u}", .{@as(u21, c) - '!' + 0xff01}),
        };
        inline for (parts, 0..) |p, i| len[i] += p.len;
    }
    for (&all, len) |*buf, n| {
        try expectCaught(&v, buf[0..n]);
        // Percent-encode twice more on top.
        var twice: [8192]u8 = undefined;
        const once = percentEncode(&twice, buf[0..n]);
        try expectCaught(&v, once);
        var thrice: [32768]u8 = undefined;
        try expectCaught(&v, percentEncode(&thrice, once));
    }
    try expectCaught(&v, "Zq7Kp2Vw9Xr4%2BTn6%2FBm1Hd%5FQy8");
    try expectCaught(&v, "Zq7Kp2Vw9Xr4%252BTn6%252FBm1Hd");
    try expectCaught(&v, "Zq7Kp%E2%80%8B2Vw9Xr4"); // Percent-encoded zero-width space.
    try expectCaught(&v, "Zq7K\\u{70}2V\\x779Xr4");
}

fn percentEncode(buf: []u8, text: []const u8) []const u8 {
    var n: usize = 0;
    for (text) |c| {
        if (std.ascii.isAlphanumeric(c)) {
            buf[n] = c;
            n += 1;
        } else {
            n += (std.fmt.bufPrint(buf[n..], "%{X:0>2}", .{c}) catch unreachable).len;
        }
    }
    return buf[0..n];
}

test "vault catches base64 and hex of the key at every alignment" {
    var v = try testVault();
    var buf: [256]u8 = undefined;
    inline for (.{ "", "u", "u:", "u:p", "user" }) |lead| {
        const plain = lead ++ plain_key ++ "!!";
        try expectCaught(&v, std.base64.standard.Encoder.encode(&buf, plain));
        try expectCaught(&v, std.base64.url_safe_no_pad.Encoder.encode(&buf, plain));
    }
    // Any 8-byte fragment, encoded on its own.
    for (0..plain_key.len - 8 + 1) |i| {
        try expectCaught(&v, std.base64.standard.Encoder.encode(&buf, plain_key[i..][0..8]));
    }
    try expectCaught(&v, &std.fmt.bytesToHex(plain_key, .lower));
    try expectCaught(&v, &std.fmt.bytesToHex(plain_key, .upper));
}

test "vault catches the key under random mixed encodings" {
    var prng = std.Random.DefaultPrng.init(0x5eed);
    const r = prng.random();
    const charset = std.base64.url_safe_alphabet_chars ++ "+/=.~%&\\\"";
    for (0..3000) |_| {
        var key_buf: [64]u8 = undefined;
        const key = key_buf[0..r.intRangeAtMost(usize, min_key_len, key_buf.len)];
        for (key) |*c| c.* = charset[r.uintLessThan(usize, charset.len)];
        var v = Vault.init();
        try v.setKey(key, router);

        var text: std.ArrayList(u8) = .empty;
        defer text.deinit(testing.allocator);
        for (0..r.uintLessThan(usize, 20)) |_| try text.append(testing.allocator, r.intRangeAtMost(u8, 'g', 'z'));
        try text.append(testing.allocator, ' ');
        for (key) |c| {
            // Characters that start an escape must be escaped when encodings mix.
            const special = c == '%' or c == '&' or c == '\\';
            switch (r.uintLessThan(u8, 6)) {
                0 => try text.print(testing.allocator, "%{x:0>2}", .{c}),
                1 => try text.print(testing.allocator, "%25{X:0>2}", .{c}),
                2 => try text.print(testing.allocator, "\\u{x:0>4}", .{c}),
                3 => try text.print(testing.allocator, "&#x{x};", .{c}),
                else => if (special)
                    try text.print(testing.allocator, "%{X:0>2}", .{c})
                else
                    try text.append(testing.allocator, c),
            }
        }
        try text.appendSlice(testing.allocator, " tail");
        // "%25XX" needs two layers, and at two layers a decoded special character
        // may legitimately begin a new escape; keys without them must be caught.
        if (std.mem.findAny(u8, key, "%&\\") == null) try expectCaught(&v, text.items);
        try expectCaught(&v, key);
    }
}

test "vault catches provider credential patterns without a stored key" {
    var v = Vault.init();
    // Split literals keep repository secret scanners quiet.
    for ([_][]const u8{
        "sk-" ++ "test-abc12345",
        "sk" ++ "%2Dtest%2Dabc12345",
        "sk" ++ "\\u002dtest\\u002dabc12345",
        "x%3Dsk-" ++ "test-abc12345",
        "keysk-" ++ "Ab3dEf6hIj9kLm2nOp",
        "otari-" ++ "test-abc12345",
        "AIza" ++ "SyA1234567890abcdef",
        "gh" ++ "p_0123456789abcdefABCDEF",
        "github" ++ "_pat_0123456789abcdef",
        "AKIA" ++ "IOSFODNN7EXAMPLE",
        "Bearer abc.def.ghi12345",
        "bearer%20abcdefgh1234",
        "BEARER\tabcdefghij",
        "Bearer abc1",
        "x-api-key: hunter22",
        "X-API-Key:hunter22",
        "x-api-key%3A%20hunter22",
        "{\"x-api-key\":\"hunter22\"}",
        "{\\\"x-api-key\\\":\\\"hunter22\\\"}",
        "OPENAI_API_KEY=hunter22",
        "https://h.example/?api_key=hunter22&x=1",
        "Authorization: Basic dXNlcjpwdw==",
        "Authorization: Token ab",
    }) |text| try expectCaught(&v, text);

    try expectScrubbed(&v, "curl -H 'x-api-key: [REDACTED]' [REDACTED] ok", "curl -H 'x-api-key: hunter22' Bearer abcdefgh1 ok");
    try expectScrubbed(&v, "{\"Authorization\":\"[REDACTED]\",\"q\":1}", "{\"Authorization\":\"Bearer abcdefgh1\",\"q\":1}");
}

test "vault leaves ordinary text alone" {
    var v = try testVault();
    for ([_][]const u8{
        "",
        "risk-assessment-framework-2026 and task-list, disk-usage",
        "task-9f8a7b6c5d4e3f2a1b0c",
        "Keys usually start with sk- or AIza.",
        "hf_hub_download(repo)",
        "{\"api_key\":null,\"items\":[1,2,3]}",
        "{\"api_key\":{\"type\":\"string\"}}",
        "x-api-key: [REDACTED]",
        "Authorization: Bearer [REDACTED]",
        "https://shop.example/a%20b?q=100%25&r=%zz\\",
        "\xff\xfe invalid utf-8 \xe2\x82",
        "&#; &#x; %2 \\u12 \\x \\u{ \\u{41",
    }) |text| try expectClean(&v, text);
}

test "vault evaluateAction fails closed on a secret in any field" {
    var v = try testVault();
    const encoded = "Zq7Kp2Vw9Xr4%2BTn6%2FBm1Hd";
    var a = sample_write;
    a.target_url = "https://shop.example/?q=" ++ encoded;
    try expectDecision(&v, .deny_secret_leak, a);
    a = sample_write;
    a.args_json = "{\"note\":\"" ++ plain_key ++ "\"}";
    try expectDecision(&v, .deny_secret_leak, a);
    a = sample_write;
    a.action_name = plain_key;
    try expectDecision(&v, .deny_secret_leak, a);
    a = sample_write;
    a.purpose = "Peer payload: " ++ encoded;
    try expectDecision(&v, .deny_secret_leak, a);
    // Even a local read, and ahead of the origin and budget checks.
    try v.setOriginBudget("https://shop.example", 0, 0);
    try expectDecision(&v, .deny_secret_leak, a);
    try expectDecision(&v, .deny_secret_leak, .{ .kind = .read_local, .action_name = "trace", .args_json = plain_key });
}

test "vault irreversible write asks with a complete structured card (P4)" {
    var v = try testVault();
    try v.setOriginBudget("https://shop.example", 5, 900);
    try v.recordOriginUsage("https://shop.example", 100);
    var a = sample_write;
    a.estimated_spend_micro_usd = 70;
    const d = try evaluate(&v, a);
    defer d.deinit(testing.allocator);
    try testing.expectEqualDeep(GateDecision{ .require_consent = .{
        .id = 1,
        .kind = .irreversible_write,
        .destination_origin = "https://shop.example",
        .action_name = "place_order",
        .purpose = "Buy one ticket",
        .sanitized_args_json = "{\"qty\":1}",
        .origin_requests_used = 1,
        .origin_requests_cap = 5,
        .estimated_spend_micro_usd = 70,
        .spend_cap_micro_usd = 900,
    } }, d);
}

test "vault peer contact and MCP operations ask (P5, 3.1)" {
    var v = try testVault();
    inline for (.{ .peer_contact, .mcp_discovery, .mcp_call }) |kind| {
        const d = try evaluate(&v, .{
            .kind = kind,
            .target_url = "https://partner.example:8443/agent",
            .action_name = "contact",
            .purpose = "Ask partner for hotel rates",
        });
        defer d.deinit(testing.allocator);
        try testing.expectEqualStrings(@tagName(kind), @tagName(d.require_consent.kind));
        try testing.expectEqualStrings("https://partner.example:8443", d.require_consent.destination_origin);
        try testing.expectEqualStrings("Ask partner for hotel rates", d.require_consent.purpose);
    }
}

test "vault read_local cannot be used to reach another origin" {
    var v = try testVault();
    try expectDecision(&v, .allow, .{ .kind = .read_local, .action_name = "read_page" });
    try expectDecision(&v, .allow, .{ .kind = .read_local, .action_name = "list_models", .target_url = router ++ "/v1/models" });
    try expectDecision(&v, .deny_origin, .{ .kind = .read_local, .action_name = "x", .target_url = "https://evil.example/" });
    var a = sample_write;
    for ([_][]const u8{ "", "/relative", "https://shop.example@evil.example/" }) |url| {
        a.target_url = url;
        try expectDecision(&v, .deny_origin, a);
    }
}

test "vault local write needs one approval for each exact file" {
    var v = try testVault();
    var save: ActionRequest = .{ .kind = .local_write, .action_name = "save_audit_report", .args_json = "{\"file\":\"a.md\"}" };
    const asked = try v.evaluateAction(testing.allocator, save);
    defer asked.deinit(testing.allocator);
    try testing.expectEqualStrings(local_destination, asked.require_consent.destination_origin);
    try testing.expect(v.approveConsent(asked.require_consent.id));
    save.args_json = "{\"file\":\"b.md\"}";
    _ = try expectAsks(&v, save);
    save.args_json = "{\"file\":\"a.md\"}";
    try expectDecision(&v, .allow, save);
    _ = try expectAsks(&v, save);
    save.target_url = "https://evil.example/";
    try expectDecision(&v, .deny_origin, save);
}

test "vault approval is single-use" {
    var v = try testVault();
    const id = try expectAsks(&v, sample_write);
    try testing.expectEqual(id, try expectAsks(&v, sample_write)); // Same card while pending.
    try testing.expect(!v.approveConsent(id + 1));
    try testing.expect(v.approveConsent(id));
    try testing.expect(!v.approveConsent(id));
    try expectDecision(&v, .allow, sample_write);
    try testing.expect(try expectAsks(&v, sample_write) != id);
}

test "vault approval does not carry over to any changed field" {
    var v = try testVault();
    try testing.expect(v.approveConsent(try expectAsks(&v, sample_write)));
    var a = sample_write;
    a.args_json = "{\"qty\":2}";
    _ = try expectAsks(&v, a);
    a = sample_write;
    a.target_url = "https://other.example/orders";
    _ = try expectAsks(&v, a);
    a = sample_write;
    a.target_url = "https://shop.example/orders/all";
    _ = try expectAsks(&v, a);
    a = sample_write;
    a.kind = .mcp_call;
    _ = try expectAsks(&v, a);
    a = sample_write;
    a.action_name = "cancel_order";
    _ = try expectAsks(&v, a);
    a = sample_write;
    a.purpose = "Something else";
    _ = try expectAsks(&v, a);
    a = sample_write;
    a.estimated_spend_micro_usd = 1;
    _ = try expectAsks(&v, a);
    // Bytes moved from one field to the next are a different action.
    a = sample_write;
    a.action_name = "place_orderB";
    a.purpose = "uy one ticket";
    _ = try expectAsks(&v, a);
    // The original approval is still intact.
    try expectDecision(&v, .allow, sample_write);
}

test "vault denied or revoked consent does not authorise" {
    var v = try testVault();
    const id = try expectAsks(&v, sample_write);
    try testing.expect(v.denyConsent(id));
    try testing.expect(!v.denyConsent(id));
    try testing.expect(!v.approveConsent(id));
    const second = try expectAsks(&v, sample_write);
    try testing.expect(v.approveConsent(second));
    try testing.expect(v.denyConsent(second));
    _ = try expectAsks(&v, sample_write);
}

test "vault consent flood cannot evict an approval" {
    var v = try testVault();
    try testing.expect(v.approveConsent(try expectAsks(&v, sample_write)));
    var a = sample_write;
    var first: u64 = 0;
    for (0..max_consents * 3) |i| {
        var buf: [32]u8 = undefined;
        a.args_json = try std.fmt.bufPrint(&buf, "{{\"n\":{d}}}", .{i});
        const id = try expectAsks(&v, a);
        if (i == 0) first = id;
    }
    try testing.expect(!v.approveConsent(first)); // Evicted card is dead.
    try expectDecision(&v, .allow, sample_write);
}

test "vault request cap of 3 blocks request 4" {
    var v = try testVault();
    try v.setOriginBudget("https://shop.example", 3, 1_000_000);
    for (0..3) |_| {
        try testing.expect(v.approveConsent(try expectAsks(&v, sample_write)));
        try expectDecision(&v, .allow, sample_write);
        try v.recordOriginUsage("https://SHOP.example:443/x", 0); // Same origin, other spelling.
    }
    try expectDecision(&v, .deny_budget, sample_write);
    var other = sample_write;
    other.target_url = "https://other.example/";
    _ = try expectAsks(&v, other);
}

test "vault unrecorded requests still count against the caps" {
    var v = try testVault();
    const read: ActionRequest = .{ .kind = .read_local, .action_name = "infer", .target_url = router, .estimated_spend_micro_usd = 40 };
    try v.setOriginBudget(router, 3, 100);
    try expectDecision(&v, .allow, read);
    try expectDecision(&v, .allow, read);
    try expectDecision(&v, .deny_budget, read); // 40 + 40 reserved, 40 more is over 100.
    try v.recordOriginUsage(router, 10);
    try v.recordOriginUsage(router, 10);
    try expectDecision(&v, .allow, read); // Actual spend was only 20.
    try expectDecision(&v, .deny_budget, read); // Third request is in flight.
    try testing.expectEqual(@as(u16, 3), v.originBudget(router).?.requests_used);
}

test "vault spend cap blocks an over-budget request" {
    var v = try testVault();
    try v.setOriginBudget("https://shop.example", 10, 1000);
    try v.recordOriginUsage("https://shop.example", 900);
    var a = sample_write;
    a.estimated_spend_micro_usd = 100;
    const id = try expectAsks(&v, a);
    a.estimated_spend_micro_usd = 101;
    try expectDecision(&v, .deny_budget, a);
    a.estimated_spend_micro_usd = std.math.maxInt(u64);
    try expectDecision(&v, .deny_budget, a);
    // Approval does not override a cap reached in the meantime.
    a.estimated_spend_micro_usd = 100;
    try testing.expect(v.approveConsent(id));
    try v.recordOriginUsage("https://shop.example", 1);
    try expectDecision(&v, .deny_budget, a);
}

test "vault origin table is bounded and fails closed" {
    var v = try testVault();
    for (0..max_origins) |i| {
        var buf: [64]u8 = undefined;
        try v.setOriginBudget(try std.fmt.bufPrint(&buf, "https://h{d}.example", .{i}), 1, 1);
    }
    try testing.expectError(error.TooManyOrigins, v.recordOriginUsage("https://new.example", 1));
    try testing.expectError(error.InvalidOrigin, v.setOriginBudget("nonsense", 1, 1));
    try testing.expect(v.approveConsent(try expectAsks(&v, sample_write)));
    try expectDecision(&v, .deny_budget, sample_write);
}

test "vault clearKey zeroes the key buffer" {
    var v = try testVault();
    v.clearKey();
    try testing.expect(std.mem.allEqual(u8, &v.slot.key_buf, 0));
    try testing.expect(std.mem.allEqual(u8, &v.slot.origin_buf, 0));
    try testing.expect(!v.authorizeKeyAttachment(router));
    // A shorter replacement key leaves no residue of the longer one.
    try v.setKey(plain_key, router);
    try v.setKey("abcdefgh", router);
    try testing.expect(std.mem.allEqual(u8, v.slot.key_buf[8..], 0));
}

test "vault key slot does not print or serialise its key" {
    const v = try testVault();
    var buf: [4096]u8 = undefined;
    try testing.expectEqualStrings(redaction, try std.fmt.bufPrint(&buf, "{f}", .{v.slot}));
    const json = try std.json.Stringify.valueAlloc(testing.allocator, v.slot, .{});
    defer testing.allocator.free(json);
    try testing.expectEqualStrings("\"[REDACTED]\"", json);
}

test "vault consentToJson is valid, injection-proof and secret-free" {
    const hostile = "x\",\"id\":999,\"y\":\"\\\n\x01\xff \u{e9}";
    const json = try consentToJson(testing.allocator, .{
        .id = 7,
        .kind = .mcp_call,
        .destination_origin = "https://mcp.example",
        .action_name = hostile,
        .purpose = "use " ++ "sk-" ++ "test-abc12345 now",
        .sanitized_args_json = "{\"headers\":{\"x-api-key\":\"hunter22\"}}",
        .origin_requests_used = 1,
        .origin_requests_cap = 3,
        .estimated_spend_micro_usd = 20,
        .spend_cap_micro_usd = 50_000,
    });
    defer testing.allocator.free(json);
    try testing.expect(Vault.init().assertNoKeyLeak(json));
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json, .{});
    defer parsed.deinit();
    const o = parsed.value.object;
    try testing.expectEqual(@as(usize, 10), o.count());
    try testing.expectEqual(@as(i64, 7), o.get("id").?.integer);
    try testing.expectEqualStrings("mcp_call", o.get("kind").?.string);
    try testing.expectEqualStrings("x\",\"id\":999,\"y\":\"\\\n\x01\u{fffd} \u{e9}", o.get("action_name").?.string);
    try testing.expectEqualStrings("use [REDACTED] now", o.get("purpose").?.string);
    try testing.expectEqualStrings("{\"headers\":{\"x-api-key\":\"[REDACTED]\"}}", o.get("sanitized_args_json").?.string);
    try testing.expectEqual(@as(i64, 50_000), o.get("spend_cap_micro_usd").?.integer);
}

test "vault survives allocation failure without leaking or authorising" {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(allocator: Allocator) !void {
            var v = try testVault();
            const d = v.evaluateAction(allocator, sample_write) catch |err| {
                for (v.consents) |c| try testing.expect(c.state == .empty);
                return err;
            };
            defer d.deinit(allocator);
            allocator.free(try consentToJson(allocator, d.require_consent));
            allocator.free(try v.scrubSecrets(allocator, "a " ++ plain_key ++ " b"));
        }
    }.run, .{});
}
