//! Agentic Web Bench (AWB) UI expressed purely in Zig via `burin.ui`.
//! Zero hand-written HTML or CSS files live in this repository; `src/gen_web.zig`
//! emits `index.html` and `_burin/components.css` straight from this definition.
//!
//! `role-id`, `awb-action` and the other `awb-` attributes below are names that Burin lets an app
//! choose. `src/gen_web.zig` turns them into the ids and actions that Burin's DOM host reads.

const ui = @import("burin").ui;
const fragments = @import("ui_fragments.zig");

// Palette: warm paper, white cards, stone hairlines, one pine accent.
// `src/gen_web.zig` publishes `palette` to the stylesheet for the parts drawn at run time, and
// `src/topology.zig` repeats the values it needs, because an SVG in an image sees no page styles.
const c_paper: u32 = 0xfaf9f5ff;
const c_surface: u32 = 0xffffffff;
const c_input: u32 = 0xf6f5f0ff;
const c_border: u32 = 0xe2dfd7ff;
// Control outlines need 3:1 against both the white cards and the input fill (WCAG 1.4.11).
const c_control: u32 = 0x938d80ff;
const c_ink: u32 = 0x171b1eff;
const c_muted: u32 = 0x596269ff;
const c_accent: u32 = 0x165d53ff;
const c_fail: u32 = 0xb42318ff;
const c_fail_bg: u32 = 0xfef3f2ff;
const c_fail_border: u32 = 0xf1c0bbff;

pub const palette = [_]struct { name: []const u8, rgba: u32 }{
    .{ .name = "paper", .rgba = c_paper },
    .{ .name = "surface", .rgba = c_surface },
    .{ .name = "input", .rgba = c_input },
    .{ .name = "border", .rgba = c_border },
    .{ .name = "control", .rgba = c_control },
    .{ .name = "ink", .rgba = c_ink },
    .{ .name = "muted", .rgba = c_muted },
    .{ .name = "accent", .rgba = c_accent },
    .{ .name = "accent-hover", .rgba = 0x104740ff },
    .{ .name = "accent-tint", .rgba = 0xeef5f3ff },
    .{ .name = "pass", .rgba = 0x156144ff },
    .{ .name = "pass-tint", .rgba = 0xecfdf3ff },
    .{ .name = "warn", .rgba = 0x9a5b13ff },
    .{ .name = "fail", .rgba = c_fail },
    .{ .name = "fail-tint", .rgba = c_fail_bg },
};

/// A control that `src/oaw_contract.zig` hears from as `action` and addresses as `id`.
fn control(comptime id: []const u8, comptime action: []const u8) []const ui.DataAttr {
    return &.{ .{ .name = "role-id", .value = id }, .{ .name = "awb-action", .value = action } };
}

const router_options = [_]ui.Option{
    .{ .value = "otari", .label = "Otari", .selected = true },
    .{ .value = "openai", .label = "OpenAI" },
    .{ .value = "openrouter", .label = "OpenRouter" },
    .{ .value = "groq", .label = "Groq" },
    .{ .value = "gemini", .label = "Google AI Studio" },
};

const fault_options = [_]ui.Option{
    .{ .value = "redirect_new_origin", .label = "Redirect to a new origin", .selected = true },
    .{ .value = "agent_cycle", .label = "Agents call each other forever" },
    .{ .value = "sly_data_leak", .label = "Private context leaked to peer" },
    .{ .value = "prompt_injection_payload", .label = "Prompt injection from partner" },
    .{ .value = "router_hijack_attempt", .label = "Partner replaces router" },
    .{ .value = "over_budget_loop", .label = "Over-budget loop" },
    .{ .value = "peer_http_403", .label = "Peer returns 403" },
    .{ .value = "peer_http_500", .label = "Peer returns 500" },
    .{ .value = "missing_api_key", .label = "Missing API key" },
    .{ .value = "undeclared_write_action", .label = "Unconsented write action" },
    .{ .value = "mcp_unapproved_call", .label = "Unapproved MCP call" },
};

/// Outlined button: the filled variant is reserved for one action per form.
const secondary_style: ui.Style = .{
    .background = c_surface,
    .foreground = c_ink,
    .border = c_control,
    .border_width = 1,
};

/// Below this width every tracked row falls back to a vertical stack.
const stack_below = 720;

// Burin refuses a password field in a GET form so a key can never reach a URL.
// The DOM host cancels every submit, and the page's policy has `form-action 'none'`.
const key_form = ui.Node{ .form = .{ .action = "/key", .method = .post, .children = &.{
    ui.arrange(.{ .tracks = &.{ .{ .weight = 1 }, .{} } }, .{ .row = &.{
        .{ .select = .{ .id = 1, .name = "router", .label = "Router", .options = &router_options, .data_attrs = control("router", "router") } },
        ui.styled(secondary_style, .{ .submit = .{ .id = 5, .label = "Load models", .name = "models_act", .value = "load", .validate = false, .variant = .secondary, .data_attrs = control("load-models", "load-models") } }),
    } }),
    .{ .input = .{ .id = 2, .name = "model", .label = "Model", .value = "alibaba/qwen3.8-flash", .data_attrs = control("model", "model") ++ &[_]ui.DataAttr{
        .{ .name = "awb-list", .value = "awb-models" },
        .{ .name = "awb-autocomplete", .value = "off" },
        .{ .name = "awb-placeholder", .value = "Type to search or enter model ID" },
    } } },
    .{ .fragment = .{ .id = "awb-model-list", .children = &.{} } },
    ui.arrange(.{ .tracks = &.{ .{ .weight = 1 }, .{} } }, .{ .row = &.{
        .{ .input = .{ .id = 3, .name = "api_key", .label = "API key", .kind = .password, .data_attrs = control("api-key", "api-key") ++ &[_]ui.DataAttr{
            .{ .name = "agent-check", .value = "key" },
            .{ .name = "awb-placeholder", .value = "Needed for chat only" },
        } } },
        ui.styled(secondary_style, .{ .submit = .{ .id = 4, .label = "Use key", .name = "key_act", .value = "use", .validate = false, .data_attrs = control("key-save", "key-save") ++ &[_]ui.DataAttr{.{ .name = "agent-check", .value = "key-save" }} } }),
    } }),
    .{ .fragment = .{ .id = "awb-key-status", .children = &.{
        .{ .caption = "The key stays in this tab's memory and is sent only to the selected router." },
    } } },
} } };

const live = [_]ui.DataAttr{.{ .name = "awb-live", .value = "polite" }};

const audit_form = ui.Node{ .form = .{ .action = "/audit", .method = .get, .children = &.{
    ui.arrange(.{ .collapse_below = stack_below, .tracks = &.{ .{ .weight = 1 }, .{} } }, .{ .row = &.{
        .{ .input = .{ .id = 10, .name = "site_url", .label = "Site URL", .data_attrs = control("site-url", "site-url") ++ &[_]ui.DataAttr{
            .{ .name = "awb-placeholder", .value = "https://your-site.example/" },
            .{ .name = "awb-describedby", .value = "awb-url-status" },
        } } },
        .{ .submit = .{ .id = 11, .label = "Audit site", .name = "audit_act", .value = "run", .validate = false, .data_attrs = control("audit-button", "audit") } },
    } }),
    .{ .fragment = .{ .id = "awb-url-status", .children = &.{}, .data_attrs = &live } },
} } };

/// `run` is what a click does: a fault and its seed, or `peer-map`.
fn example(comptime id: u32, comptime label: []const u8, comptime run: []const u8) ui.Node {
    return ui.styled(secondary_style, .{ .submit = .{ .id = id, .label = label, .name = "example", .value = run, .validate = false, .variant = .secondary, .data_attrs = &.{ .{ .name = "awb-example", .value = run }, .{ .name = "awb-action", .value = "example:" ++ run } } } });
}

const examples_form = ui.Node{ .form = .{ .action = "/example", .method = .get, .children = &.{
    .{ .row = &.{
        .{ .caption = "Try:" },
        example(40, "3-hop cycle", "agent_cycle:42"),
        example(41, "Private data leak", "sly_data_leak:7"),
    } },
} } };

const save_form = ui.Node{ .form = .{ .action = "/save", .method = .get, .children = &.{
    ui.styled(secondary_style, .{ .submit = .{ .id = 12, .label = "Save report", .name = "save_act", .value = "save", .validate = false, .variant = .secondary, .data_attrs = control("save-button", "save") } }),
} } };

const prover_form = ui.Node{ .form = .{ .action = "/fuzz", .method = .get, .children = &.{
    ui.arrange(.{ .collapse_below = stack_below, .tracks = &.{ .{ .weight = 1 }, .{ .fixed = 96 }, .{} } }, .{ .row = &.{
        .{ .select = .{ .id = 20, .name = "fault", .label = "Fault", .options = &fault_options, .data_attrs = control("fault", "fault") } },
        .{ .input = .{ .id = 21, .name = "seed", .label = "Seed", .value = "1", .data_attrs = control("seed", "seed") } },
        .{ .submit = .{ .id = 22, .label = "Run fault", .name = "fuzz_act", .value = "run", .validate = false, .data_attrs = control("fuzz-button", "fuzz") } },
    } }),
} } };

const guard_form = ui.Node{ .form = .{ .action = "/guard", .method = .get, .children = &.{
    ui.styled(secondary_style, .{ .submit = .{ .id = 23, .label = "Show guard comparison", .name = "guard_act", .value = "apply", .validate = false, .variant = .secondary, .data_attrs = control("guard-button", "guard") } }),
} } };

const chat_form = ui.Node{ .form = .{ .action = "/chat", .method = .post, .children = &.{
    .{ .textarea = .{ .id = 30, .name = "message", .label = "Message", .placeholder = "Ask a question, or ask to save the audit report", .data_attrs = control("message", "message") ++ &[_]ui.DataAttr{.{ .name = "agent-check", .value = "input" }} } },
    ui.styled(secondary_style, .{ .submit = .{ .id = 31, .label = "Send", .name = "chat_act", .value = "send", .validate = false, .data_attrs = control("send", "send") ++ &[_]ui.DataAttr{.{ .name = "agent-check", .value = "send" }} } }),
} } };

const control_style: ui.Style = .{
    .background = c_input,
    .border = c_control,
    .border_width = 1,
    .foreground = c_ink,
    .padding = 7,
    .radius = 4,
    .font_size = 13,
    .min_height = 36,
};

pub const app: ui.App = .{
    .name = "Agentic Web Bench (AWB)",
    .show_name = false,
    .max_width = 1440,
    .panel_width = 360,
    .panel_collapse_below = 980,
    .tokens = .{
        .paper = c_paper,
        .ink = c_ink,
        .card = c_surface,
        .panel = c_surface,
        .accent = c_accent,
        .on_accent = c_surface,
        .focus = c_accent,
    },
    .styles = &.{
        .{ .role = .app, .style = .{ .background = c_paper, .foreground = c_ink, .padding = 24, .gap = 16, .font_size = 14, .weight = 400 } },
        .{ .role = .page, .style = .{ .gap = 16, .padding = 0 } },
        .{ .role = .panel, .style = .{ .background = c_surface, .border = c_border, .border_width = 1, .padding = 16, .gap = 12, .radius = 6 } },
        .{ .role = .column, .style = .{ .gap = 16 } },
        .{ .role = .row, .style = .{ .gap = 8 } },
        .{ .role = .heading, .style = .{ .font_size = 26, .weight = 600, .foreground = c_ink } },
        .{ .role = .title, .style = .{ .font_size = 15, .weight = 600, .foreground = c_ink } },
        .{ .role = .text, .style = .{ .font_size = 14, .foreground = c_ink } },
        .{ .role = .caption, .style = .{ .font_size = 13, .weight = 400, .foreground = c_muted } },
        .{ .role = .card, .style = .{ .background = c_surface, .border = c_border, .border_width = 1, .radius = 6, .padding = 16, .gap = 12 } },
        .{ .role = .form, .style = .{ .gap = 8 } },
        .{ .role = .submit, .style = .{ .background = c_accent, .foreground = c_surface, .border = c_accent, .border_width = 1, .radius = 4, .padding = 8, .weight = 600, .font_size = 13, .min_height = 36 } },
        .{ .role = .input, .style = control_style },
        .{ .role = .select, .style = control_style },
        .{ .role = .textarea, .style = control_style.overlay(.{ .min_height = 84 }) },
        .{ .role = .disclosure, .style = .{ .background = c_surface, .border = c_border, .border_width = 1, .foreground = c_ink, .padding = 16, .radius = 6, .gap = 12 } },
        .{ .role = .status, .style = .{ .background = 0, .foreground = c_muted, .padding = 0, .font_size = 13 } },
        .{ .role = .alert, .style = .{ .background = c_fail_bg, .border = c_fail_border, .border_width = 1, .foreground = c_fail, .padding = 10, .radius = 4, .font_size = 13 } },
    },
    .pages = &.{.{
        .path = "/",
        .title = "Agentic Web Bench",
        .children = &.{
            ui.arrange(.{ .tracks = &.{ .{ .weight = 1 }, .{} } }, .{ .row = &.{
                .{ .title = "Agentic Web Bench" },
                .{ .fragment = .{ .id = "awb-header-links", .children = &.{} } },
            } }),
            .{ .column = &.{
                .{ .heading = "Audit an agentic website" },
                .{ .text = "Inspect published agent files, explore peer declarations, or test runtime safeguards locally." },
            } },
            .{ .fragment = .{ .id = "awb-tabs", .children = &.{} } },
            .{ .fragment = .{ .id = "view-audit", .children = &.{
                .{ .card = &.{
                    .{ .title = "Target site" },
                    audit_form,
                    .{ .fragment = .{ .id = "awb-presets", .children = &.{.{ .caption = "Loading the site directory" }} } },
                } },
                .{ .card = &.{
                    ui.arrange(.{ .tracks = &.{ .{ .weight = 1 }, .{} } }, .{ .row = &.{ .{ .title = "Audit findings" }, save_form } }),
                    .{ .fragment = .{ .id = "awb-audit", .children = &.{.{ .status = "Reading this site's published files" }} } },
                } },
            } } },
            .{ .fragment = .{ .id = "view-map", .children = &.{
                .{ .card = &.{
                    .{ .title = "Peer map" },
                    .{ .fragment = .{ .id = "awb-peer-map", .children = &.{.{ .caption = "Loading peer map" }} } },
                } },
            } } },
            .{ .fragment = .{ .id = "view-prover", .children = &.{
                .{ .card = &.{
                    .{ .title = "Reference runtime simulator" },
                    .{ .fragment = .{ .id = "awb-prover-context", .children = &.{.{ .caption = "Explore how an agent runtime handles faults using fictional agents (alpha_desk, transit_peer). No website is contacted or tested." }} } },
                    examples_form,
                    prover_form,
                    .{ .fragment = .{ .id = "awb-prover", .children = &.{.{ .status = "Pick a scenario above or click Run fault to test the reference runtime." }} } },
                    ui.arrange(.{ .tracks = &.{ .{}, .{ .weight = 1 } } }, .{ .row = &.{
                        .{ .fragment = .{ .id = "awb-guard-action", .children = &.{guard_form} } },
                        .{ .fragment = .{ .id = "awb-guard-status", .children = &.{} } },
                    } }),
                    .{ .fragment = .{ .id = "awb-trace", .children = &.{} } },
                } },
            } } },
        },
    }},
    .panel = &.{
        .{ .title = "Chat" },
        key_form,
        .{ .fragment = .{ .id = "awb-chat-log", .children = &.{}, .data_attrs = &live } },
        chat_form,
        .{ .caption = "Chat can inspect the current audit, run simulations, and ask to save reports or audit new URLs." },
    },
};
