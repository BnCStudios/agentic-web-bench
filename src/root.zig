//! Agentic Web Bench root module.
//! Exports the freestanding core shared across native unit tests, CLI tools,
//! and the browser wasm32-freestanding runtime.

pub const model = @import("model.zig");

// Worker modules (merged from parallel fleet branches)
pub const auditor = @import("auditor.zig");
pub const engine = @import("engine.zig");
pub const prover = @import("prover.zig");
pub const vault = @import("vault.zig");
pub const policy_script = @import("policy_script.zig");
pub const topology = @import("topology.zig");
pub const site_actions = @import("site_actions.zig");
pub const ui_fragments = @import("ui_fragments.zig");

test {
    _ = model;
    _ = auditor;
    _ = engine;
    _ = prover;
    _ = vault;
    _ = policy_script;
    _ = topology;
    _ = site_actions;
    _ = ui_fragments;
}
