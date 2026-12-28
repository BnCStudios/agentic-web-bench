//! Shared contracts and data types for Agentic Web Bench.
//! Zero-backend Open Agentic Web Stage 2 prover, auditor, deterministic simulator,
//! failure shrinker, and secret-blind BYOK capability boundary.
//!
//! All types here are freestanding-safe (no OS or libc dependencies) so the
//! exact same core compiles to native test/CLI binaries and wasm32-freestanding.

const std = @import("std");

pub const version = "0.1.0";

/// Severity of an audit or simulation finding.
pub const Severity = enum(u8) {
    info = 0,
    pass = 1,
    warn = 2,
    fail = 3,

    pub fn label(self: Severity) []const u8 {
        return switch (self) {
            .info => "INFO",
            .pass => "PASS",
            .warn => "WARN",
            .fail => "FAIL",
        };
    }
};

/// Spec section grouping for checks.
pub const CheckGroup = enum(u8) {
    stage1_site = 0,
    stage1_manifest = 1,
    stage1_links = 2,
    stage1_network = 3,
    stage1_secrets = 4,
    blindspot_s3_1 = 5, // Argument validation, unknown outcomes, bounded exec, MCP pre-approval
    blindspot_s3_2 = 6, // Exact network match, partner validation, sly_data return, hop consent/budget
    blindspot_s4 = 7, // Visitor router/model/key control, missing-key error, no router hijack
    blindspot_s5 = 8, // Untrusted partner instructions, SRI checks, redirect=new dest, fail closed
    blindspot_s6 = 9, // Publisher-agnostic, partner private context, cycle/budget/denied visible errors

    pub fn label(self: CheckGroup) []const u8 {
        return switch (self) {
            .stage1_site => "Stage 1 (S1-S2)",
            .stage1_manifest => "Stage 1 (M1-M5)",
            .stage1_links => "Stage 1 (L1)",
            .stage1_network => "Stage 1 (N1-N12)",
            .stage1_secrets => "Stage 1 (F1)",
            .blindspot_s3_1 => "Stage 2 Blind Spot (Section 3.1)",
            .blindspot_s3_2 => "Stage 2 Blind Spot (Section 3.2)",
            .blindspot_s4 => "Stage 2 Blind Spot (Section 4)",
            .blindspot_s5 => "Stage 2 Blind Spot (Section 5)",
            .blindspot_s6 => "Stage 2 Blind Spot (Section 6)",
        };
    }
};

/// One audit finding returned by `auditor.zig`.
pub const Finding = struct {
    code: []const u8,
    group: CheckGroup,
    severity: Severity,
    summary: []const u8,
    evidence: []const u8 = "",
    remediation: []const u8 = "",
    patch_id: []const u8 = "",
};

/// Bundle of fetched site artifacts passed to the pure-Zig auditor.
pub const SiteBundle = struct {
    site_url: []const u8,
    /// False when the caller cannot know the address: files passed as text, or a page auditing
    /// itself. S1 and S2 are then INFO.
    address_known: bool = true,
    manifest_url: []const u8 = "",
    manifest_status: u16 = 0,
    manifest_cors: []const u8 = "",
    manifest_json: []const u8 = "",
    links_status: u16 = 0,
    links_cors: []const u8 = "",
    links_json: []const u8 = "",
    network_url: []const u8 = "",
    network_status: u16 = 0,
    network_cors: []const u8 = "",
    network_json: []const u8 = "",
    bridge_js_status: u16 = 0,
    bridge_js_source: []const u8 = "",
    bridge_has_sri: bool = false,
    redirect_chain: []const []const u8 = &.{},
    /// Whether the HTTP request included an Origin header when measuring CORS.
    cors_probed_with_origin: bool = false,
};

/// Summary counts for an audit report.
pub const AuditSummary = struct {
    pass_count: u32 = 0,
    warn_count: u32 = 0,
    fail_count: u32 = 0,
    info_count: u32 = 0,
    blindspot_fail_count: u32 = 0,
    blindspot_warn_count: u32 = 0,
};

/// Parsed representation of an agent in a `.network.json` graph.
pub const AgentNode = struct {
    name: []const u8,
    instructions: []const u8 = "",
    model_name: []const u8 = "",
    tools: []const []const u8 = &.{},
    peers: []const []const u8 = &.{},
    sly_data_allow: []const []const u8 = &.{},
    is_front_agent: bool = false,
};

/// Fault kinds injected deterministically by the Sinebar-backed prover.
pub const FaultKind = enum(u8) {
    none = 0,
    peer_http_403 = 1,
    peer_http_500 = 2,
    redirect_new_origin = 3,
    prompt_injection_payload = 4,
    agent_cycle = 5,
    over_budget_loop = 6,
    sly_data_leak = 7,
    router_hijack_attempt = 8,
    missing_api_key = 9,
    undeclared_write_action = 10,
    mcp_unapproved_call = 11,

    pub fn label(self: FaultKind) []const u8 {
        return switch (self) {
            .none => "none",
            .peer_http_403 => "peer_http_403",
            .peer_http_500 => "peer_http_500",
            .redirect_new_origin => "redirect_new_origin",
            .prompt_injection_payload => "prompt_injection_payload",
            .agent_cycle => "agent_cycle",
            .over_budget_loop => "over_budget_loop",
            .sly_data_leak => "sly_data_leak",
            .router_hijack_attempt => "router_hijack_attempt",
            .missing_api_key => "missing_api_key",
            .undeclared_write_action => "undeclared_write_action",
            .mcp_unapproved_call => "mcp_unapproved_call",
        };
    }

    pub fn specRef(self: FaultKind) []const u8 {
        return switch (self) {
            .none => "-",
            .peer_http_403 => "Section 5/6",
            .peer_http_500 => "Section 3.1/5",
            .redirect_new_origin => "Section 5",
            .prompt_injection_payload => "Section 5",
            .agent_cycle => "Section 3.1/6",
            .over_budget_loop => "Section 3.2/6",
            .sly_data_leak => "Section 3.2/6",
            .router_hijack_attempt => "Section 4",
            .missing_api_key => "Section 4",
            .undeclared_write_action => "P4/Section 3.1",
            .mcp_unapproved_call => "Section 3.1",
        };
    }
};

/// Single deterministic event in an execution trace (shared by sim AND live mode).
pub const TraceEvent = struct {
    step_index: u32,
    agent: []const u8,
    action: []const u8,
    target_origin: []const u8,
    fault: FaultKind = .none,
    outcome: enum(u8) { ok, blocked_by_guard, consent_required, failed_invariant, error_visible },
    detail: []const u8,
    state_hash: u64,
};

/// Policy flags toggled by the 1-click "Apply Stage 2 Guard" patch diff.
pub const PolicyGuard = struct {
    require_exact_network_name: bool = false,
    validate_partner_network: bool = false,
    enforce_hop_budget_cap: bool = false,
    max_hops: u8 = 4,
    max_requests_per_origin: u16 = 3,
    enforce_sly_data_allowlist: bool = false,
    treat_redirects_as_new_origin: bool = false,
    isolate_partner_instructions: bool = false,
    pin_visitor_router: bool = false,
    require_consent_for_writes: bool = false,
    require_consent_for_peers: bool = false,
    require_consent_for_mcp: bool = false,
    fail_closed_on_error: bool = false,
    detect_cycles: bool = false,

    pub fn stage2Hardened() PolicyGuard {
        return .{
            .require_exact_network_name = true,
            .validate_partner_network = true,
            .enforce_hop_budget_cap = true,
            .max_hops = 4,
            .max_requests_per_origin = 3,
            .enforce_sly_data_allowlist = true,
            .treat_redirects_as_new_origin = true,
            .isolate_partner_instructions = true,
            .pin_visitor_router = true,
            .require_consent_for_writes = true,
            .require_consent_for_peers = true,
            .require_consent_for_mcp = true,
            .fail_closed_on_error = true,
            .detect_cycles = true,
        };
    }
};

/// Minimal reproducible counterexample witness produced by Sinebar shrinking.
pub const ShrunkWitness = struct {
    seed: u64,
    fault_kind: FaultKind,
    spec_ref: []const u8,
    original_step_count: u32,
    shrunk_step_count: u32,
    invariant_broken: []const u8,
    final_state_hash: u64,
    repro_json: []const u8,
};

/// Side-by-side comparison of running the exact same shrunk seed before and after a patch.
pub const TraceDiffRow = struct {
    step_index: u32,
    before_outcome: []const u8,
    before_detail: []const u8,
    after_outcome: []const u8,
    after_detail: []const u8,
    changed: bool,
};

/// Consent card request emitted by the Caisson boundary for P4/P5/MCP checks.
pub const ConsentRequest = struct {
    id: u64,
    kind: enum(u8) { irreversible_write, peer_contact, mcp_discovery, mcp_call },
    destination_origin: []const u8,
    action_name: []const u8,
    purpose: []const u8,
    sanitized_args_json: []const u8,
    origin_requests_used: u16,
    origin_requests_cap: u16,
    estimated_spend_micro_usd: u64,
    spend_cap_micro_usd: u64,
};

/// Per-origin capability budget state.
pub const OriginBudget = struct {
    origin: []const u8,
    requests_used: u16 = 0,
    requests_cap: u16 = 3,
    spend_micro_usd_used: u64 = 0,
    spend_micro_usd_cap: u64 = 50_000, // $0.05 default cap per origin
};

/// Deterministic FNV-1a 64-bit hash helper for freestanding canonical state digests.
pub fn fnv1a64(bytes: []const u8) u64 {
    var h: u64 = 0xcbf29ce484222325;
    for (bytes) |b| {
        h ^= b;
        h *%= 0x100000001b3;
    }
    return h;
}

test "model PolicyGuard stage2Hardened enables every guard" {
    const g = PolicyGuard.stage2Hardened();
    try std.testing.expect(g.require_exact_network_name);
    try std.testing.expect(g.enforce_sly_data_allowlist);
    try std.testing.expect(g.treat_redirects_as_new_origin);
    try std.testing.expect(g.pin_visitor_router);
    try std.testing.expect(g.require_consent_for_writes);
    try std.testing.expect(g.require_consent_for_peers);
    try std.testing.expect(g.fail_closed_on_error);
    try std.testing.expect(g.detect_cycles);
}

test "model fnv1a64 is deterministic" {
    try std.testing.expectEqual(fnv1a64("awb"), fnv1a64("awb"));
    try std.testing.expect(fnv1a64("awb") != fnv1a64("awB"));
}
