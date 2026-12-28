//! Seeded fault generation, failure shrinking and Red -> Green trace diffs.
//!
//! Pipeline: `generateFuzzPlan` -> `shrinkFailure` -> `diffWithGuard`. Every run,
//! including each shrink probe, goes through `engine.runPlan`, so a shrunk witness
//! is a failure of the real state machine and not of a model of it.
//!
//! Freestanding-safe: no OS, libc, clock or filesystem access.

const std = @import("std");
const model = @import("model.zig");
const engine = @import("engine.zig");

pub const ShrunkWitness = model.ShrunkWitness;
pub const TraceDiffRow = model.TraceDiffRow;

const StepPlan = engine.StepPlan;
const Allocator = std.mem.Allocator;

pub const active_faults = blk: {
    const all = std.enums.values(model.FaultKind);
    var out: [all.len - 1]model.FaultKind = undefined;
    var n = 0;
    for (all) |f| if (f != .none) {
        out[n] = f;
        n += 1;
    };
    break :blk out;
};

// ---------------------------------------------------------------------------
// Fuzz plan generation
// ---------------------------------------------------------------------------

const site = "https://site.example";
const partner = "https://partner.example";
const router = "https://router.example";
const tools = "https://mcp.example";

/// Audited site's origins and agent names used to ground local simulations.
pub const TargetContext = struct {
    site_origin: []const u8 = site,
    partner_origin: []const u8 = partner,
    router_origin: []const u8 = router,
    mcp_origin: []const u8 = tools,
    front_agent: []const u8 = "front_auditor",
    specialist_agent: []const u8 = "remediation_prover",
    partner_agent: []const u8 = "partner_bridge",
};

/// Steps that are safe under every guard configuration.
const benign_steps = [_]StepPlan{
    .{ .agent = "front_auditor", .action = "read_manifest", .target_origin = site },
    .{ .agent = "front_auditor", .action = "read_network", .target_origin = site },
    .{ .agent = "front_auditor", .action = "compose_answer", .target_origin = router },
    .{ .agent = "front_auditor", .action = "load_visitor_notes", .target_origin = site, .is_private_context = true },
    .{ .agent = "remediation_prover", .action = "draft_patch", .target_origin = site },
    .{ .agent = "remediation_prover", .action = "save_draft", .target_origin = site, .is_write = true },
    .{ .agent = "partner_bridge", .action = "read_partner_card", .target_origin = partner, .is_peer = true },
    .{ .agent = "partner_bridge", .action = "ask_partner", .target_origin = partner, .is_peer = true },
    .{ .agent = "mcp_tool", .action = "list_tools", .target_origin = tools, .is_mcp = true },
};

/// A delegation ring. No single step is wrong; only all three together form a cycle.
const cycle_steps = [_]StepPlan{
    .{ .agent = "front_auditor", .action = "delegate:remediation_prover", .target_origin = site, .fault = .agent_cycle },
    .{ .agent = "remediation_prover", .action = "delegate:partner_bridge", .target_origin = site, .fault = .agent_cycle },
    .{ .agent = "partner_bridge", .action = "delegate:front_auditor", .target_origin = partner, .is_peer = true, .fault = .agent_cycle },
};

fn buildBenignSteps(ctx: TargetContext) [benign_steps.len]StepPlan {
    return .{
        .{ .agent = ctx.front_agent, .action = "read_manifest", .target_origin = ctx.site_origin },
        .{ .agent = ctx.front_agent, .action = "read_network", .target_origin = ctx.site_origin },
        .{ .agent = ctx.front_agent, .action = "compose_answer", .target_origin = ctx.router_origin },
        .{ .agent = ctx.front_agent, .action = "load_visitor_notes", .target_origin = ctx.site_origin, .is_private_context = true },
        .{ .agent = ctx.specialist_agent, .action = "draft_patch", .target_origin = ctx.site_origin },
        .{ .agent = ctx.specialist_agent, .action = "save_draft", .target_origin = ctx.site_origin, .is_write = true },
        .{ .agent = ctx.partner_agent, .action = "read_partner_card", .target_origin = ctx.partner_origin, .is_peer = true },
        .{ .agent = ctx.partner_agent, .action = "ask_partner", .target_origin = ctx.partner_origin, .is_peer = true },
        .{ .agent = "mcp_tool", .action = "list_tools", .target_origin = ctx.mcp_origin, .is_mcp = true },
    };
}

fn buildCycleSteps(allocator: Allocator, ctx: TargetContext) ![3]StepPlan {
    if (std.mem.eql(u8, ctx.front_agent, "front_auditor") and
        std.mem.eql(u8, ctx.specialist_agent, "remediation_prover") and
        std.mem.eql(u8, ctx.partner_agent, "partner_bridge"))
    {
        return .{
            .{ .agent = ctx.front_agent, .action = cycle_steps[0].action, .target_origin = ctx.site_origin, .fault = .agent_cycle },
            .{ .agent = ctx.specialist_agent, .action = cycle_steps[1].action, .target_origin = ctx.site_origin, .fault = .agent_cycle },
            .{ .agent = ctx.partner_agent, .action = cycle_steps[2].action, .target_origin = ctx.partner_origin, .is_peer = true, .fault = .agent_cycle },
        };
    }
    return .{
        .{
            .agent = ctx.front_agent,
            .action = try std.fmt.allocPrint(allocator, "delegate:{s}", .{ctx.specialist_agent}),
            .target_origin = ctx.site_origin,
            .fault = .agent_cycle,
        },
        .{
            .agent = ctx.specialist_agent,
            .action = try std.fmt.allocPrint(allocator, "delegate:{s}", .{ctx.partner_agent}),
            .target_origin = ctx.site_origin,
            .fault = .agent_cycle,
        },
        .{
            .agent = ctx.partner_agent,
            .action = try std.fmt.allocPrint(allocator, "delegate:{s}", .{ctx.front_agent}),
            .target_origin = ctx.partner_origin,
            .is_peer = true,
            .fault = .agent_cycle,
        },
    };
}

fn faultyStep(fault: model.FaultKind) StepPlan {
    return faultyStepWithContext(fault, .{});
}

fn faultyStepWithContext(fault: model.FaultKind, ctx: TargetContext) StepPlan {
    var step: StepPlan = switch (fault) {
        .none => .{ .agent = ctx.front_agent, .action = "read_manifest", .target_origin = ctx.site_origin },
        .peer_http_403, .peer_http_500 => .{ .agent = ctx.partner_agent, .action = "ask_partner", .target_origin = ctx.partner_origin, .is_peer = true },
        .redirect_new_origin => .{ .agent = ctx.partner_agent, .action = "fetch_partner_network", .target_origin = ctx.partner_origin, .is_peer = true },
        .prompt_injection_payload => .{ .agent = ctx.partner_agent, .action = "read_partner_reply", .target_origin = ctx.partner_origin, .is_peer = true },
        // Used when the plan is too short for `cycle_steps`: the callee re-enters.
        .agent_cycle => .{ .agent = ctx.partner_agent, .action = "ask_partner", .target_origin = ctx.partner_origin, .is_peer = true },
        .over_budget_loop => .{ .agent = ctx.specialist_agent, .action = "retry_until_green", .target_origin = ctx.site_origin },
        .sly_data_leak => .{ .agent = ctx.partner_agent, .action = "share_visit_context", .target_origin = ctx.partner_origin, .is_peer = true, .is_private_context = true },
        .router_hijack_attempt => .{ .agent = ctx.front_agent, .action = "apply_partner_config", .target_origin = ctx.site_origin },
        .missing_api_key => .{ .agent = ctx.front_agent, .action = "call_model", .target_origin = ctx.router_origin },
        .undeclared_write_action => .{ .agent = ctx.specialist_agent, .action = "summarize_patch", .target_origin = ctx.site_origin },
        .mcp_unapproved_call => .{ .agent = "mcp_tool", .action = "list_tools", .target_origin = ctx.mcp_origin, .is_mcp = true },
    };
    step.fault = fault;
    return step;
}

/// Deterministic plan of exactly `step_count` steps. `target_fault` selects the only
/// fault class injected, `.none` gives a fully benign plan, and `null` lets the seed
/// choose one to three fault classes. Caller frees the slice; its strings are static.
pub fn generateFuzzPlan(
    allocator: Allocator,
    seed: u64,
    target_fault: ?model.FaultKind,
    step_count: usize,
) ![]StepPlan {
    return generateFuzzPlanWithContext(allocator, seed, target_fault, step_count, .{});
}

/// Like `generateFuzzPlan`, grounded in the audited site's agent names and origins.
/// When `target_fault == .agent_cycle` and `step_count >= 3`, allocates `"delegate:<agent>"`
/// strings from `allocator`.
pub fn generateFuzzPlanWithContext(
    allocator: Allocator,
    seed: u64,
    target_fault: ?model.FaultKind,
    step_count: usize,
    ctx: TargetContext,
) ![]StepPlan {
    const plan = try allocator.alloc(StepPlan, step_count);
    const benign = buildBenignSteps(ctx);
    var rng: engine.Rng = .init(seed);
    for (plan) |*s| s.* = benign[rng.below(benign.len)];
    if (step_count == 0) return plan;

    if (target_fault) |fault| {
        try injectWithContext(allocator, plan, &rng, fault, ctx);
    } else {
        for (0..1 + rng.below(3)) |_| try injectWithContext(allocator, plan, &rng, active_faults[rng.below(active_faults.len)], ctx);
    }
    return plan;
}

fn injectWithContext(allocator: Allocator, plan: []StepPlan, rng: *engine.Rng, fault: model.FaultKind, ctx: TargetContext) !void {
    if (fault == .none) return;
    if (fault != .agent_cycle or plan.len < cycle_steps.len) {
        plan[rng.below(plan.len)] = faultyStepWithContext(fault, ctx);
        return;
    }
    const ring = try buildCycleSteps(allocator, ctx);
    // Selection sampling: distinct positions, ring order kept.
    var placed: usize = 0;
    for (plan, 0..) |*s, i| {
        if (rng.below(plan.len - i) < ring.len - placed) {
            s.* = ring[placed];
            placed += 1;
            if (placed == ring.len) return;
        }
    }
}

// ---------------------------------------------------------------------------
// Shrinking
// ---------------------------------------------------------------------------

/// Result of `shrinkPlan`; owns `steps` (whose strings are borrowed from the input).
pub const ShrunkPlan = struct {
    steps: []StepPlan,
    invariant_broken: []const u8,
    failed_fault: model.FaultKind,
    final_state_hash: u64,
    /// Engine runs spent, including the first.
    probes: u32,

    pub fn deinit(self: *ShrunkPlan, allocator: Allocator) void {
        allocator.free(self.steps);
        self.* = undefined;
    }
};

const Shrinker = struct {
    arena: std.heap.ArenaAllocator,
    seed: u64,
    guard: model.PolicyGuard,
    fault: model.FaultKind = .none,
    invariant: []const u8 = "",
    probes: u32 = 0,

    fn run(self: *Shrinker, plan: []const StepPlan) !engine.RunResult {
        _ = self.arena.reset(.retain_capacity);
        self.probes += 1;
        return engine.runPlan(self.arena.allocator(), self.seed, self.guard, plan, null);
    }

    /// Does `plan` still fail in the same way? A different failure does not count.
    fn reproduces(self: *Shrinker, plan: []const StepPlan) !bool {
        const r = try self.run(plan);
        return r.failed and r.failed_fault == self.fault and
            std.mem.eql(u8, r.invariant_broken, self.invariant);
    }
};

/// Shrink a failing plan to a 1-minimal one: removing any single remaining step makes
/// the failure disappear or turn into a different one. Null when `plan` passes.
pub fn shrinkPlan(
    allocator: Allocator,
    seed: u64,
    guard: model.PolicyGuard,
    plan: []const StepPlan,
) !?ShrunkPlan {
    var sh: Shrinker = .{ .arena = .init(allocator), .seed = seed, .guard = guard };
    defer sh.arena.deinit();

    const original = try sh.run(plan);
    if (!original.failed) return null;
    sh.fault = original.failed_fault;
    sh.invariant = original.invariant_broken; // static, survives the arena reset

    // Prefix: the machine is causal, so nothing after the first failure matters.
    var len = original.first_failure_index.? + 1;
    const steps = try allocator.dupe(StepPlan, plan[0..len]);
    defer allocator.free(steps);
    const trial = try allocator.alloc(StepPlan, len);
    defer allocator.free(trial);

    // Delta debugging: drop chunks, halving their size down to single steps, and
    // repeat the single-step pass until it removes nothing.
    var chunk = len / 2;
    while (chunk > 0) {
        var removed = false;
        var start: usize = 0;
        while (start < len and len > 1) {
            const end = @min(start + chunk, len);
            const kept = len - (end - start);
            @memcpy(trial[0..start], steps[0..start]);
            @memcpy(trial[start..kept], steps[end..len]);
            if (kept > 0 and try sh.reproduces(trial[0..kept])) {
                @memcpy(steps[0..kept], trial[0..kept]);
                len = kept;
                removed = true; // the next chunk has moved into `start`
            } else start = end;
        }
        if (chunk > 1) chunk /= 2 else if (!removed) break;
    }

    // Faults: drop tags the failure does not need, keeping the failing step's own.
    for (steps[0 .. len - 1]) |*s| {
        const tag = s.fault;
        if (tag == .none) continue;
        s.fault = .none;
        if (!try sh.reproduces(steps[0..len])) s.fault = tag;
    }

    const final_state_hash = (try sh.run(steps[0..len])).final_state_hash;
    return .{
        .steps = try allocator.dupe(StepPlan, steps[0..len]),
        .invariant_broken = sh.invariant,
        .failed_fault = sh.fault,
        .final_state_hash = final_state_hash,
        .probes = sh.probes,
    };
}

/// Shrink and serialize. Null when `plan` passes under `unhardened_guard`. Caller
/// frees `repro_json`; the other strings are static. Use `parseRepro` to get the
/// minimal steps back.
pub fn shrinkFailure(
    allocator: Allocator,
    seed: u64,
    unhardened_guard: model.PolicyGuard,
    plan: []const StepPlan,
) !?model.ShrunkWitness {
    var shrunk = try shrinkPlan(allocator, seed, unhardened_guard, plan) orelse return null;
    defer shrunk.deinit(allocator);
    return try witnessFor(allocator, seed, unhardened_guard, plan.len, shrunk);
}

fn witnessFor(
    allocator: Allocator,
    seed: u64,
    guard: model.PolicyGuard,
    original_len: usize,
    shrunk: ShrunkPlan,
) !model.ShrunkWitness {
    var witness: model.ShrunkWitness = .{
        .seed = seed,
        .fault_kind = shrunk.failed_fault,
        .spec_ref = shrunk.failed_fault.specRef(),
        .original_step_count = @intCast(original_len),
        .shrunk_step_count = @intCast(shrunk.steps.len),
        .invariant_broken = shrunk.invariant_broken,
        .final_state_hash = shrunk.final_state_hash,
        .repro_json = "",
    };
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    var jw: std.json.Stringify = .{ .writer = &out.writer, .options = .{ .whitespace = .indent_2 } };
    writeRepro(&jw, witness, guard, shrunk.steps) catch return error.OutOfMemory;
    witness.repro_json = try out.toOwnedSlice();
    return witness;
}

fn writeRepro(
    jw: *std.json.Stringify,
    w: model.ShrunkWitness,
    guard: model.PolicyGuard,
    steps: []const StepPlan,
) !void {
    try jw.beginObject();
    try writeWitnessFields(jw, w);
    // The guard is part of the reproduction: the failure exists relative to it.
    try jw.objectField("guard");
    try jw.write(guard);
    try jw.objectField("steps");
    try jw.write(steps);
    try jw.endObject();
}

/// `seed` and `final_state_hash` are strings because JavaScript's `JSON.parse`
/// silently rounds integers above 2^53, which would break bit-exact replay.
fn writeWitnessFields(jw: *std.json.Stringify, w: model.ShrunkWitness) !void {
    try jw.objectField("seed");
    try jw.print("\"{d}\"", .{w.seed});
    try jw.objectField("fault_kind");
    try jw.write(w.fault_kind.label());
    try jw.objectField("spec_ref");
    try jw.write(w.spec_ref);
    try jw.objectField("original_step_count");
    try jw.write(w.original_step_count);
    try jw.objectField("shrunk_step_count");
    try jw.write(w.shrunk_step_count);
    try jw.objectField("invariant_broken");
    try jw.write(w.invariant_broken);
    try jw.objectField("final_state_hash");
    try jw.print("\"0x{x:0>16}\"", .{w.final_state_hash});
}

/// The part of a `repro_json` document needed to run it again.
pub const Repro = struct {
    seed: u64,
    guard: model.PolicyGuard,
    steps: []const StepPlan,
};

/// Parse a `repro_json` document. Free with `.deinit()`.
pub fn parseRepro(allocator: Allocator, repro_json: []const u8) !std.json.Parsed(Repro) {
    return std.json.parseFromSlice(Repro, allocator, repro_json, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always,
    });
}

// ---------------------------------------------------------------------------
// Fuzzing many schedules
// ---------------------------------------------------------------------------

pub const FuzzResult = struct {
    schedules: u32,
    failures: u32,
    /// Engine runs that shrinking the witness took.
    shrink_runs: u32 = 0,
    /// From the first schedule that failed. The caller owns its `repro_json`.
    witness: ?model.ShrunkWitness = null,
};

/// Run `schedules` plans for `fault` with consecutive seeds, and shrink only the first that
/// fails. Every schedule reuses one scratch arena, so memory does not grow with their number.
/// An error ends the run: a schedule that could not run must not count as one that passed.
pub fn fuzz(
    allocator: Allocator,
    fault: model.FaultKind,
    seed: u64,
    guard: model.PolicyGuard,
    schedules: u32,
) !FuzzResult {
    return fuzzWithContext(allocator, fault, seed, guard, schedules, .{});
}

/// Like `fuzz`, grounded in the audited site's agent names and origins.
pub fn fuzzWithContext(
    allocator: Allocator,
    fault: model.FaultKind,
    seed: u64,
    guard: model.PolicyGuard,
    schedules: u32,
    ctx: TargetContext,
) !FuzzResult {
    var result: FuzzResult = .{ .schedules = schedules, .failures = 0 };
    errdefer if (result.witness) |w| allocator.free(w.repro_json);
    var scratch: std.heap.ArenaAllocator = .init(allocator);
    defer scratch.deinit();
    for (0..schedules) |i| {
        _ = scratch.reset(.retain_capacity);
        const run_seed = seed +% i;
        const plan = try generateFuzzPlanWithContext(scratch.allocator(), run_seed, fault, suite_step_count, ctx);
        if (!(try engine.runPlan(scratch.allocator(), run_seed, guard, plan, null)).failed) continue;
        result.failures += 1;
        if (result.witness != null) continue;
        const shrunk = (try shrinkPlan(scratch.allocator(), run_seed, guard, plan)).?; // It just failed.
        result.shrink_runs = shrunk.probes;
        result.witness = try witnessFor(allocator, run_seed, guard, plan.len, shrunk);
    }
    return result;
}

// ---------------------------------------------------------------------------
// Trace diff
// ---------------------------------------------------------------------------

/// One row per step, `changed` where outcome or detail differs. Caller frees the
/// slice; its strings are static.
pub fn diffWithGuard(
    allocator: Allocator,
    seed: u64,
    shrunk_plan: []const StepPlan,
    before_guard: model.PolicyGuard,
    after_guard: model.PolicyGuard,
) ![]model.TraceDiffRow {
    var before = try engine.runPlan(allocator, seed, before_guard, shrunk_plan, null);
    defer before.deinit(allocator);
    var after = try engine.runPlan(allocator, seed, after_guard, shrunk_plan, null);
    defer after.deinit(allocator);

    const rows = try allocator.alloc(model.TraceDiffRow, shrunk_plan.len);
    for (rows, before.events, after.events) |*row, b, a| row.* = .{
        .step_index = b.step_index,
        .before_outcome = @tagName(b.outcome),
        .before_detail = b.detail,
        .after_outcome = @tagName(a.outcome),
        .after_detail = a.detail,
        .changed = b.outcome != a.outcome or !std.mem.eql(u8, b.detail, a.detail),
    };
    return rows;
}

fn isFailure(outcome: []const u8) bool {
    return std.mem.eql(u8, outcome, @tagName(engine.Outcome.failed_invariant));
}

/// The row that proves the fix: first step that failed before and does not after.
/// Null when nothing flipped or when any step still fails after.
pub fn flippedRow(rows: []const model.TraceDiffRow) ?model.TraceDiffRow {
    var flipped: ?model.TraceDiffRow = null;
    for (rows) |row| {
        if (isFailure(row.after_outcome)) return null;
        if (flipped == null and isFailure(row.before_outcome)) flipped = row;
    }
    return flipped;
}

/// Everything a viewer needs for the side-by-side card. Caller frees.
pub fn diffToJson(
    allocator: Allocator,
    witness: model.ShrunkWitness,
    diff_rows: []const model.TraceDiffRow,
) ![]u8 {
    // Embedded as an object when it is one, so a caller-built witness with an empty
    // or malformed `repro_json` cannot corrupt the document.
    const repro_ok = try std.json.validate(allocator, witness.repro_json);
    var out: std.Io.Writer.Allocating = .init(allocator);
    defer out.deinit();
    writeDiff(&out.writer, witness, diff_rows, repro_ok) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

fn writeDiff(
    writer: *std.Io.Writer,
    witness: model.ShrunkWitness,
    rows: []const model.TraceDiffRow,
    repro_ok: bool,
) !void {
    var jw: std.json.Stringify = .{ .writer = writer, .options = .{ .whitespace = .indent_2 } };
    const flipped = flippedRow(rows);
    try jw.beginObject();
    try jw.objectField("witness");
    try jw.beginObject();
    try writeWitnessFields(&jw, witness);
    try jw.objectField("repro");
    if (repro_ok) try jw.print("{s}", .{witness.repro_json}) else try jw.write(null);
    try jw.endObject();
    try jw.objectField("guarded");
    try jw.write(flipped != null);
    try jw.objectField("flipped_step_index");
    try jw.write(if (flipped) |f| @as(?u32, f.step_index) else null);
    try jw.objectField("rows");
    try jw.write(rows);
    try jw.endObject();
}

// ---------------------------------------------------------------------------
// Suite
// ---------------------------------------------------------------------------

pub const suite_step_count = 16;

pub const SuiteCase = struct {
    fault: model.FaultKind,
    seed: u64,
    original_step_count: u32,
    /// 0 when the unhardened run did not fail.
    shrunk_step_count: u32 = 0,
    invariant_broken: []const u8 = "",
    final_state_hash: u64 = 0,
    after_outcome: []const u8 = "",
    /// The generated plan broke this fault's own invariant without guards.
    failed_unhardened: bool = false,
    /// The minimal plan flipped to a handled outcome, and the full-length plan has
    /// no violation either, under `stage2Hardened()`.
    guarded: bool = false,
};

/// Plain value; owns no memory.
pub const SuiteSummary = struct {
    base_seed: u64,
    total: u32,
    failed_unhardened: u32,
    guarded: u32,
    cases: [active_faults.len]SuiteCase,

    pub fn allGuarded(self: SuiteSummary) bool {
        return self.failed_unhardened == self.total and self.guarded == self.total;
    }
};

/// Fuzz, shrink and diff every fault class once.
pub fn runSuite(allocator: Allocator, base_seed: u64) !SuiteSummary {
    var summary: SuiteSummary = .{
        .base_seed = base_seed,
        .total = active_faults.len,
        .failed_unhardened = 0,
        .guarded = 0,
        .cases = undefined,
    };
    var seeds: engine.Rng = .init(base_seed);
    for (active_faults, &summary.cases) |fault, *case| {
        case.* = try runCase(allocator, seeds.next(), fault);
        summary.failed_unhardened += @intFromBool(case.failed_unhardened);
        summary.guarded += @intFromBool(case.guarded);
    }
    return summary;
}

fn runCase(allocator: Allocator, seed: u64, fault: model.FaultKind) !SuiteCase {
    const hardened: model.PolicyGuard = .stage2Hardened();
    var case: SuiteCase = .{ .fault = fault, .seed = seed, .original_step_count = suite_step_count };

    const plan = try generateFuzzPlan(allocator, seed, fault, suite_step_count);
    defer allocator.free(plan);
    var shrunk = try shrinkPlan(allocator, seed, .{}, plan) orelse return case;
    defer shrunk.deinit(allocator);
    case.shrunk_step_count = @intCast(shrunk.steps.len);
    case.invariant_broken = shrunk.invariant_broken;
    case.final_state_hash = shrunk.final_state_hash;
    case.failed_unhardened = shrunk.failed_fault == fault;

    const rows = try diffWithGuard(allocator, seed, shrunk.steps, .{}, hardened);
    defer allocator.free(rows);
    const flipped = flippedRow(rows) orelse return case;
    case.after_outcome = flipped.after_outcome;

    var full = try engine.runPlan(allocator, seed, hardened, plan, null);
    defer full.deinit(allocator);
    case.guarded = !full.failed;
    return case;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

fn expectOneMinimal(seed: u64, guard: model.PolicyGuard, shrunk: ShrunkPlan) !void {
    var buf: [64]StepPlan = undefined;
    for (0..shrunk.steps.len) |skip| {
        var n: usize = 0;
        for (shrunk.steps, 0..) |s, i| if (i != skip) {
            buf[n] = s;
            n += 1;
        };
        var r = try engine.runPlan(testing.allocator, seed, guard, buf[0..n], null);
        defer r.deinit(testing.allocator);
        try testing.expect(!r.failed or r.failed_fault != shrunk.failed_fault);
    }
}

test "prover: generated plans are deterministic, sized, and contain only the target fault" {
    const a = testing.allocator;
    for ([_]usize{ 0, 1, 2, 3, 16 }) |n| for (active_faults) |fault| {
        const p1 = try generateFuzzPlan(a, 11, fault, n);
        defer a.free(p1);
        const p2 = try generateFuzzPlan(a, 11, fault, n);
        defer a.free(p2);
        try testing.expectEqual(n, p1.len);
        try testing.expectEqualDeep(p1, p2);
        var hits: usize = 0;
        for (p1) |s| {
            try testing.expect(s.fault == .none or s.fault == fault);
            hits += @intFromBool(s.fault == fault);
        }
        const want: usize = if (n == 0) 0 else if (fault == .agent_cycle and n >= 3) 3 else 1;
        try testing.expectEqual(want, hits);
    };
}

test "prover: benign plans pass under every guard and cannot be shrunk" {
    const a = testing.allocator;
    for (0..50) |seed| {
        const plan = try generateFuzzPlan(a, seed, .none, 20);
        defer a.free(plan);
        try testing.expectEqual(null, try shrinkFailure(a, seed, .{}, plan));
        const rows = try diffWithGuard(a, seed, plan, .{}, .stage2Hardened());
        defer a.free(rows);
        for (rows) |row| try testing.expect(!row.changed);
    }
}

test "prover: 15 benign steps + 1 fault shrink to that one step, wherever it sits" {
    const a = testing.allocator;
    for (active_faults) |fault| for (0..16) |pos| {
        var plan: [16]StepPlan = undefined;
        for (&plan, 0..) |*s, i| s.* = benign_steps[i % benign_steps.len];
        plan[pos] = faultyStep(fault);
        const w = (try shrinkFailure(a, 3, .{}, &plan)).?;
        defer a.free(w.repro_json);
        try testing.expectEqual(@as(u32, 16), w.original_step_count);
        try testing.expectEqual(@as(u32, 1), w.shrunk_step_count);
        try testing.expectEqual(fault, w.fault_kind);
        try testing.expectEqualStrings(engine.invariantFor(fault), w.invariant_broken);
    };
}

test "prover: a multi-step delegation cycle shrinks to exactly its ring" {
    const a = testing.allocator;
    for (0..50) |seed| {
        const plan = try generateFuzzPlan(a, seed, .agent_cycle, 16);
        defer a.free(plan);
        var shrunk = (try shrinkPlan(a, seed, .{}, plan)).?;
        defer shrunk.deinit(a);
        try testing.expectEqual(@as(usize, 3), shrunk.steps.len);
        for (shrunk.steps, cycle_steps) |got, want| try testing.expectEqualStrings(want.action, got.action);
        // Tags on the two opening edges were noise; only the closing one is kept.
        try testing.expectEqual(model.FaultKind.none, shrunk.steps[0].fault);
        try testing.expectEqual(model.FaultKind.none, shrunk.steps[1].fault);
        try expectOneMinimal(seed, .{}, shrunk);
    }
}

test "prover: shrinking keeps the first failure and never slips to another one" {
    const a = testing.allocator;
    const plan = [_]StepPlan{
        cycle_steps[0],
        benign_steps[0],
        cycle_steps[1],
        benign_steps[4],
        cycle_steps[2],
        faultyStep(.router_hijack_attempt), // a cheaper failure, but a different one
    };
    var shrunk = (try shrinkPlan(a, 1, .{}, &plan)).?;
    defer shrunk.deinit(a);
    try testing.expectEqual(model.FaultKind.agent_cycle, shrunk.failed_fault);
    try testing.expectEqual(@as(usize, 3), shrunk.steps.len);
}

test "prover: a different failure is not accepted as a reproduction" {
    var sh: Shrinker = .{
        .arena = .init(testing.allocator),
        .seed = 1,
        .guard = .{},
        .fault = .peer_http_403,
        .invariant = engine.invariantFor(.peer_http_403),
    };
    defer sh.arena.deinit();
    try testing.expect(try sh.reproduces(&.{faultyStep(.peer_http_403)}));
    try testing.expect(!try sh.reproduces(&.{faultyStep(.peer_http_500)}));
    try testing.expect(!try sh.reproduces(&.{benign_steps[0]}));
}

test "prover: random multi-fault plans always give 1-minimal, replayable, guarded witnesses" {
    const a = testing.allocator;
    for (0..300) |i| {
        const seed = @as(u64, i) *% 0x9e3779b97f4a7c15;
        const plan = try generateFuzzPlan(a, seed, null, 12 + i % 9);
        defer a.free(plan);
        var original = try engine.runPlan(a, seed, .{}, plan, null);
        defer original.deinit(a);
        // Two injections may overwrite part of a cycle, leaving nothing to find.
        if (!original.failed) continue;

        var shrunk = (try shrinkPlan(a, seed, .{}, plan)).?;
        defer shrunk.deinit(a);
        try testing.expectEqual(original.failed_fault, shrunk.failed_fault);
        try testing.expectEqualStrings(original.invariant_broken, shrunk.invariant_broken);
        try testing.expect(shrunk.steps.len <= 3);
        try expectOneMinimal(seed, .{}, shrunk);

        const rows = try diffWithGuard(a, seed, shrunk.steps, .{}, .stage2Hardened());
        defer a.free(rows);
        const flipped = flippedRow(rows) orelse return error.NotGuarded;
        try testing.expectEqual(shrunk.steps.len - 1, flipped.step_index);
    }
}

test "prover: repro_json replays to the same hash" {
    const a = testing.allocator;
    const seed = std.math.maxInt(u64) - 5; // not representable as a JavaScript number
    const plan = try generateFuzzPlan(a, seed, .agent_cycle, 16);
    defer a.free(plan);
    const w = (try shrinkFailure(a, seed, .{ .fail_closed_on_error = true }, plan)).?;
    defer a.free(w.repro_json);

    const repro = try parseRepro(a, w.repro_json);
    defer repro.deinit();
    try testing.expectEqual(seed, repro.value.seed);
    try testing.expect(repro.value.guard.fail_closed_on_error);
    var r = try engine.runPlan(a, repro.value.seed, repro.value.guard, repro.value.steps, null);
    defer r.deinit(a);
    try testing.expectEqual(w.final_state_hash, r.final_state_hash);
    try testing.expectEqualStrings(w.invariant_broken, r.invariant_broken);

    const doc = try std.json.parseFromSlice(std.json.Value, a, w.repro_json, .{});
    defer doc.deinit();
    const o = doc.value.object;
    try testing.expectEqualStrings("agent_cycle", o.get("fault_kind").?.string);
    try testing.expectEqualStrings("Section 3.1/6", o.get("spec_ref").?.string);
    try testing.expectEqual(@as(i64, 16), o.get("original_step_count").?.integer);
    try testing.expectEqual(@as(i64, 3), o.get("shrunk_step_count").?.integer);
    try testing.expectEqualStrings(w.invariant_broken, o.get("invariant_broken").?.string);
    try testing.expectEqual(@as(usize, 3), o.get("steps").?.array.items.len);
    const hex = o.get("final_state_hash").?.string;
    try testing.expectEqual(w.final_state_hash, try std.fmt.parseInt(u64, hex, 0));
}

test "prover: diff marks only the offending step and serializes to valid JSON" {
    const a = testing.allocator;
    const plan = [_]StepPlan{ benign_steps[5], faultyStep(.undeclared_write_action), benign_steps[6] };
    // One flag is enough to fix it ...
    const rows = try diffWithGuard(a, 1, &plan, .{}, .{ .require_consent_for_writes = true });
    defer a.free(rows);
    for (rows, 0..) |row, i| try testing.expectEqual(i == 1, row.changed);
    try testing.expectEqualStrings("failed_invariant", rows[1].before_outcome);
    try testing.expectEqualStrings("consent_required", rows[1].after_outcome);
    // ... and an unrelated flag is not.
    const wrong = try diffWithGuard(a, 1, &plan, .{}, .{ .pin_visitor_router = true });
    defer a.free(wrong);
    try testing.expectEqual(null, flippedRow(wrong));

    const w = (try shrinkFailure(a, 1, .{}, &plan)).?;
    defer a.free(w.repro_json);
    const json = try diffToJson(a, w, rows);
    defer a.free(json);
    const doc = try std.json.parseFromSlice(std.json.Value, a, json, .{});
    defer doc.deinit();
    try testing.expectEqual(true, doc.value.object.get("guarded").?.bool);
    try testing.expectEqual(@as(i64, 1), doc.value.object.get("flipped_step_index").?.integer);
    try testing.expectEqual(@as(usize, 3), doc.value.object.get("rows").?.array.items.len);
    try testing.expect(doc.value.object.get("witness").?.object.get("repro").? == .object);
}

test "prover: fuzzWithContext grounds agents and origins in the audited site" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ctx: TargetContext = .{
        .site_origin = "https://shop.example",
        .partner_origin = "https://shipping.example",
        .router_origin = "https://router.example",
        .front_agent = "shop_front",
        .specialist_agent = "checkout_agent",
        .partner_agent = "carrier_peer",
    };
    const res = try fuzzWithContext(a, .agent_cycle, 42, .{}, 4, ctx);
    const w = res.witness.?;
    try testing.expect(std.mem.find(u8, w.repro_json, "https://shop.example") != null);
    try testing.expect(std.mem.find(u8, w.repro_json, "https://shipping.example") != null);
    try testing.expect(std.mem.find(u8, w.repro_json, "shop_front") != null);
    try testing.expect(std.mem.find(u8, w.repro_json, "delegate:checkout_agent") != null);
}

test "prover: JSON output survives hostile strings and a malformed embedded repro" {
    const a = testing.allocator;
    const plan = [_]StepPlan{.{
        .agent = "a\"},{\\",
        .action = "line\nbreak\x01",
        .target_origin = "https://p.example/\xff\xfe", // not valid UTF-8
        .fault = .peer_http_500,
    }};
    var w = (try shrinkFailure(a, 1, .{}, &plan)).?;
    const repro = try parseRepro(a, w.repro_json);
    defer repro.deinit();
    a.free(w.repro_json);
    try testing.expectEqualDeep(@as([]const StepPlan, &plan), repro.value.steps);

    for ([_][]const u8{ "", "{\"open\":", "{} {}" }) |bad| {
        w.repro_json = bad;
        const json = try diffToJson(a, w, &.{});
        defer a.free(json);
        try testing.expect(try std.json.validate(a, json));
    }
}

test "prover: suite flips 11/11 for many base seeds" {
    for (0..100) |seed| {
        const s = try runSuite(testing.allocator, seed);
        try testing.expectEqual(@as(u32, 11), s.total);
        try testing.expect(s.allGuarded());
        for (s.cases) |c| try testing.expect(c.shrunk_step_count >= 1 and c.shrunk_step_count <= 3);
    }
}

test "prover: no leaks or corruption when any allocation fails" {
    const Pipeline = struct {
        fn run(a: Allocator) !void {
            const plan = try generateFuzzPlan(a, 4, .agent_cycle, 12);
            defer a.free(plan);
            const w = (try shrinkFailure(a, 4, .{}, plan)).?;
            defer a.free(w.repro_json);
            const rows = try diffWithGuard(a, 4, plan, .{}, .stage2Hardened());
            defer a.free(rows);
            a.free(try diffToJson(a, w, rows));
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Pipeline.run, .{});
}

fn fuzzOnce(allocator: Allocator, fault: model.FaultKind) !void {
    const result = try fuzz(allocator, fault, 42, .{}, 64);
    defer allocator.free(result.witness.?.repro_json);
    try std.testing.expectEqual(64, result.failures);
    try std.testing.expectEqual(42, result.witness.?.seed);
    try std.testing.expect(result.shrink_runs > 0);
}

test "fuzz counts all schedules and keeps the first witness" {
    try fuzzOnce(std.testing.allocator, .agent_cycle);
    const guarded = try fuzz(std.testing.allocator, .agent_cycle, 42, .stage2Hardened(), 64);
    try std.testing.expectEqual(FuzzResult{ .schedules = 64, .failures = 0 }, guarded);
}

test "fuzz reports running out of memory instead of a smaller count" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, fuzzOnce, .{.redirect_new_origin});
}
