// Agentic Web Bench (AWB) runtime bridge for Burin-generated UI.
// Zero HTML/CSS templates live in the repo; Burin emits index.html and
// _burin/components.css from src/ui_app.zig. This ES module loads ./awb.wasm,
// wires fetch()/BYOK router calls, mounts dynamic results into Burin's
// data-burin-region sections using Burin semantic markup + the palette from src/ui_app.zig,
// and handles P4/P5 consent dialogs.

import * as bridge from "./bridge-actions.js";

const HOME = location.origin;
const LOOPBACK = /^(localhost|127\.0\.0\.1|\[::1\])$/.test(location.hostname);
const qs = (sel) => document.querySelector(sel);
const byId = (id) => document.getElementById(id);

const THEME = {
  bg: "#faf9f5",
  surface: "#ffffff",
  codeBg: "#f6f5f0",
  border: "#e2dfd7",
  control: "#938d80",
  ink: "#171b1e",
  muted: "#596269",
  accent: "#165d53",
  accentHi: "#104740",
  accentBg: "#eef5f3",
  pass: "#156144",
  passBg: "#ecfdf3",
  warn: "#9a5b13",
  fail: "#b42318",
  failBg: "#fef3f2",
  mono: "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
};

// src/topology.zig draws its SVG for a dark canvas; map those colors onto this palette.
const MAP_COLORS = {
  "#0c0e0f": THEME.surface,
  "#121516": THEME.bg,
  "#3ecf8e": THEME.pass,
  "#e5a93c": THEME.warn,
  "#f0655b": THEME.fail,
  "#7d8783": THEME.muted,
  "#e8ecea": THEME.ink,
  "#9aa5a1": THEME.muted,
  "#262b2d": THEME.border,
};

function el(tag, text, attrs = {}) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  for (const [k, v] of Object.entries(attrs)) {
    if (v !== undefined && v !== null) node.setAttribute(k, String(v));
  }
  return node;
}

const tone = (sev) => `awb-${String(sev || "info").toLowerCase()}`;

function box(cls, ...children) {
  const node = el("div", null, { class: cls });
  node.append(...children);
  return node;
}

function codeBlock(text) {
  return el("pre", text, { class: "awb-code", tabindex: "0" });
}

function actionButton(label, variant = "secondary") {
  return el("button", label, { type: "button", class: `awb-btn awb-btn-${variant}` });
}

function injectRuntimeStyles() {
  if (byId("awb-runtime-styles")) return;
  const style = document.createElement("style");
  style.id = "awb-runtime-styles";
  style.textContent = `
    :root { color-scheme: light; background: ${THEME.bg}; scrollbar-color: #cfc9bc transparent; }
    .burin { overflow-wrap: break-word; font-variant-numeric: tabular-nums; }
    .burin h1 { letter-spacing: -0.025em; margin: 8px 0 0; }
    .burin h2 { letter-spacing: 0; }
    .burin small { letter-spacing: 0; line-height: 1.45; }
    .burin main > .row { align-items: baseline; padding-bottom: 12px; border-bottom: 1px solid ${THEME.border}; }
    .burin main > .column { gap: 8px; margin-bottom: 8px; }
    .burin main > .column > p { max-width: 76ch; color: ${THEME.muted}; }
    .burin article > small { max-width: 90ch; }
    .burin article, .burin aside { box-shadow: none; }
    .burin label { font-size: 12px; font-weight: 400; color: ${THEME.muted}; }
    .burin :is(select, input, textarea) { margin-top: 4px; }
    .burin :is(input, textarea)::placeholder { color: ${THEME.muted}; opacity: 1; }
    /* Selects carry 4px of native inset, so 8px here lines their text up with the 12px inputs. */
    .burin input { height: 36px; padding: 0 12px; }
    .burin select { height: 36px; padding: 0 8px; }
    .burin textarea { padding: 8px 12px; }
    .burin :is(input[name="model"], input[name="seed"], input[name="site_url"]) { font-family: ${THEME.mono}; }
    .burin article > .row { align-items: center; }
    .burin article { scroll-margin-top: 24px; }
    .burin form .row > button { align-self: flex-end; }
    .burin aside > h2 { font-family: inherit; }
    .burin button[type] { min-width: 0; height: 36px; padding: 0 14px; white-space: nowrap; line-height: 1; transition: background-color 120ms ease, border-color 120ms ease; }
    .burin button:hover { box-shadow: none; background: ${THEME.accentHi}; border-color: ${THEME.accentHi}; }
    .burin button:is([data-burin-style], .awb-btn-secondary):hover { background: ${THEME.accentBg}; border-color: ${THEME.accent}; }
    .burin button:disabled { opacity: 0.5; cursor: default; }
    .burin :focus-visible { outline: 2px solid ${THEME.accent}; outline-offset: 2px; }
    .burin summary { cursor: pointer; }
    .burin main > details > summary { font-size: 15px; font-weight: 600; }
    .burin main > details > section { margin-top: 12px; }
    .burin [data-burin-region] > :is(small, span) { display: block; font-size: 13px; line-height: 1.45; }

    .burin .awb-stack { display: flex; flex-direction: column; gap: 12px; }
    .burin .awb-line { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
    .burin .awb-muted { color: ${THEME.muted}; font-size: 13px; font-weight: 400; }
    .burin .awb-mono { font-family: ${THEME.mono}; font-size: 12px; }
    .burin .awb-pass { color: ${THEME.pass}; }
    .burin .awb-warn { color: ${THEME.warn}; }
    .burin .awb-fail { color: ${THEME.fail}; }
    .burin .awb-info { color: ${THEME.muted}; }

    .burin .awb-btn-secondary { background: ${THEME.surface}; color: ${THEME.ink}; border: 1px solid ${THEME.control}; }
    .burin input[aria-invalid="true"] { border-color: ${THEME.fail}; }
    .burin #awb-url-status:empty { margin-top: -8px; }

    .burin .awb-counts { display: flex; flex-wrap: wrap; gap: 16px; font-family: ${THEME.mono}; font-size: 13px; font-weight: 600; }
    .burin .awb-group { background: none; border: 0; border-top: 1px solid ${THEME.border}; border-radius: 0; padding: 0; min-height: 0; }
    .burin .awb-group > summary { padding: 9px 0; font-size: 13px; font-weight: 600; color: ${THEME.ink}; }
    .burin .awb-group > summary > span { margin-left: 8px; font-weight: 400; }
    .burin .awb-finding { display: grid; grid-template-columns: 44px 108px minmax(0, 1fr); gap: 12px; padding: 6px 0 6px 16px; font-size: 13px; }
    .burin .awb-finding > .awb-mono { line-height: 20px; }
    .burin .awb-finding p { font-size: 13px; }

    .burin .awb-headline { font-size: 15px; font-weight: 600; color: ${THEME.ink}; margin-right: 8px; }

    .burin .awb-table { width: 100%; border-collapse: collapse; table-layout: fixed; font-size: 14px; line-height: 20px; }
    .burin .awb-table :is(th, td) { padding: 8px 12px; border-bottom: 1px solid ${THEME.border}; text-align: left; vertical-align: top; }
    .burin .awb-table th { color: ${THEME.muted}; font-size: 12px; font-weight: 600; }
    .burin .awb-table :is(th, td):first-child { padding-left: 0; width: 28%; }
    .burin .awb-table td.awb-mono { font-size: 13px; }
    .burin .awb-table strong { display: block; font-weight: 600; }
    .burin .awb-table strong::first-letter { text-transform: uppercase; }
    .burin .awb-table .awb-cell-fail { background: ${THEME.failBg}; }
    .burin .awb-table .awb-cell-pass { background: ${THEME.passBg}; }
    .burin .awb-details { background: none; border: 0; border-radius: 0; padding: 0; min-height: 0; }
    .burin .awb-details > summary { font-size: 13px; color: ${THEME.muted}; }
    .burin .awb-details > .awb-code { margin-top: 8px; }
    .burin .awb-repro { position: relative; }
    .burin .awb-repro > .awb-details > summary { padding-right: 120px; font-size: 15px; font-weight: 600; line-height: 36px; color: ${THEME.ink}; }
    .burin .awb-repro > button { position: absolute; top: 0; right: 0; }
    .burin .awb-code { margin: 0; padding: 12px; max-height: 240px; overflow: auto; scrollbar-width: thin; border-radius: 4px; background: ${THEME.codeBg}; border: 1px solid ${THEME.border}; color: ${THEME.ink}; font-family: ${THEME.mono}; font-size: 12px; line-height: 1.5; white-space: pre-wrap; }

    .burin #awb-chat-log { display: flex; flex-direction: column; gap: 8px; max-height: 360px; padding: 12px 0; overflow-y: auto; border: solid ${THEME.border}; border-width: 1px 0; }
    .burin #awb-chat-log:empty { padding: 0; border-bottom-width: 0; }
    .burin .awb-msg { padding: 8px 12px; border-radius: 4px; border: 1px solid ${THEME.border}; background: ${THEME.surface}; font-size: 13px; white-space: pre-wrap; }
    .burin .awb-msg > small { display: block; font-size: 12px; }
    .burin .awb-msg-user { background: ${THEME.codeBg}; }

    #awb-consent::backdrop { background: rgba(23, 27, 30, 0.32); }
    .burin #awb-consent { width: min(560px, calc(100vw - 32px)); padding: 24px; background: ${THEME.surface}; color: ${THEME.ink}; border: 1px solid ${THEME.border}; border-radius: 6px; box-shadow: 0 8px 24px rgba(23, 27, 30, 0.12); }
    /* The dialog moves focus itself, which :focus-visible skips after a mouse click. */
    .burin #awb-consent button:focus { outline: 2px solid ${THEME.accent}; outline-offset: 2px; }
    .burin #awb-consent h2 { font-size: 18px; font-weight: 600; color: ${THEME.ink}; }
    .burin #awb-consent dl { display: grid; grid-template-columns: 88px minmax(0, 1fr); gap: 8px 16px; margin: 16px 0; font-size: 14px; }
    .burin #awb-consent dt { color: ${THEME.muted}; }
    .burin #awb-consent dd { margin: 0; overflow-wrap: anywhere; }
    .burin #awb-consent .awb-details { margin-top: 12px; }
    .burin #awb-consent .awb-actions { display: flex; justify-content: flex-end; gap: 12px; margin-top: 16px; }

    @media (min-width: 980px) {
      .burin .workspace > aside { position: sticky; top: 24px; max-height: calc(100vh - 48px); overflow-y: auto; }
      .burin #awb-chat-log { flex: 0 1 auto; max-height: none; }
    }
    @media (max-width: 719px) {
      .burin .awb-finding { grid-template-columns: 44px minmax(0, 1fr); }
      .burin .awb-finding > div { grid-column: 1 / -1; }
      .burin form .row > button { align-self: stretch; }
    }
    @media (prefers-reduced-motion: reduce) {
      .burin *, .burin *::before, .burin *::after { transition: none; animation: none; scroll-behavior: auto; }
    }
  `;
  document.head.append(style);
}

// ---------------------------------------------------------------- WASM engine

let engine = { audit: bridge.auditBundle, fuzz: bridge.fuzz, diff: null, policy: null, topologySvg: null };

async function startEngine() {
  const engineBadge = [...document.querySelectorAll(".badge")].find((n) => n.textContent.includes("Engine"));
  try {
    const resp = await fetch("./awb.wasm", { credentials: "omit" });
    if (!resp.ok) throw new Error(`awb.wasm HTTP ${resp.status}`);
    const { instance } = await WebAssembly.instantiate(await resp.arrayBuffer(), {});
    const w = instance.exports;
    if (w.ap_abi_version() !== 1) throw new Error("ABI mismatch");
    const callRaw = (name, input) => {
      w.ap_reset();
      const bytes = new TextEncoder().encode(typeof input === "string" ? input : JSON.stringify(input));
      const ptr = w.ap_alloc(bytes.length) >>> 0;
      if (!ptr) throw new Error("WASM out of memory");
      new Uint8Array(w.memory.buffer, ptr, bytes.length).set(bytes);
      const packed = BigInt.asUintN(64, w[name](ptr, bytes.length));
      const out = new Uint8Array(w.memory.buffer, Number(packed >> 32n), Number(packed & 0xffffffffn));
      return new TextDecoder().decode(out);
    };
    const callJson = (name) => (input) => JSON.parse(callRaw(name, input));
    engine = {
      audit: callJson("ap_audit"),
      fuzz: callJson("ap_fuzz"),
      diff: "ap_diff" in w ? callJson("ap_diff") : null,
      policy: "ap_eval_policy" in w ? callJson("ap_eval_policy") : null,
      topologySvg: "ap_topology_svg" in w ? (arr) => callRaw("ap_topology_svg", arr) : null,
    };
    if (engineBadge) {
      engineBadge.textContent = "Engine: WASM";
    }
  } catch (err) {
    if (engineBadge) {
      engineBadge.textContent = "Engine: JS";
    }
    console.warn("WASM fallback:", err.message);
  }
}

// ---------------------------------------------------------------- key & router

const PROVIDERS = [
  { id: "otari", name: "Otari", url: "https://api.otari.ai/api/v1", model: "alibaba/qwen3.8-flash" },
  { id: "openai", name: "OpenAI", url: "https://api.openai.com/v1", model: "gpt-5.5" },
  { id: "openrouter", name: "OpenRouter", url: "https://openrouter.ai/api/v1", model: "google/gemma-4-31b-it:free" },
  { id: "groq", name: "Groq", url: "https://api.groq.com/openai/v1", model: "openai/gpt-oss-120b" },
  { id: "gemini", name: "Google AI Studio", url: "https://generativelanguage.googleapis.com/v1beta/openai", model: "models/gemini-3.8-flash" },
  ...(LOOPBACK ? [{ id: "mock", name: "Local mock", url: new URL("./mock-router/v1", location.href).href, model: "mock" }] : []),
];

const session = { key: "" };
const state = { report: null, manifest: null, network: null, bundle: null, guard: bridge.openGuard(), fuzz: null, guarded: false, snapshot: null };

function currentProvider() {
  const id = qs('select[name="router"]')?.value || "otari";
  return PROVIDERS.find((p) => p.id === id) || PROVIDERS[0];
}

// ---------------------------------------------------------------- consent dialog (P4/P5)

function askConsent(req) {
  return new Promise((resolve) => {
    const dlg = el("dialog", null, { id: "awb-consent", "aria-labelledby": "awb-consent-title" });
    const meta = el("dl");
    const kv = (k, v) => meta.append(el("dt", k), el("dd", v));
    let args = {};
    try { args = JSON.parse(req.sanitized_args_json || "{}"); } catch {}
    const saving = req.action_name === "save_audit_report";
    if (saving) {
      kv("File", args.file);
      kv("Site", args.site);
      kv("Destination", req.destination_origin);
    } else {
      kv("Destination", req.destination_origin);
      if (args.site_url || args.network_url) kv("Address", args.site_url || args.network_url);
      kv("Approvals", `${req.origin_requests_used} of ${req.origin_requests_cap} used for this site`);
    }
    const technical = el("details", null, { class: "awb-details" });
    technical.append(el("summary", "Technical details"), codeBlock(`${req.action_name}\n${req.sanitized_args_json || "{}"}`));
    const deny = actionButton("Deny");
    const approve = actionButton("Approve once", "primary");
    const finish = (ok) => {
      dlg.close();
      dlg.remove();
      resolve(ok);
    };
    deny.addEventListener("click", () => finish(false));
    approve.addEventListener("click", (ev) => finish(ev.isTrusted === true));
    dlg.addEventListener("cancel", (ev) => {
      ev.preventDefault();
      finish(false);
    });

    dlg.append(
      el("h2", saving ? "Save audit report?" : "Contact this site?", { id: "awb-consent-title" }),
      meta,
      el("p", req.purpose),
      technical,
      box("awb-actions", deny, approve),
    );
    // Inside .burin so the dialog inherits the generated type and control styles.
    (qs(".burin") || document.body).append(dlg);
    dlg.showModal();
    deny.focus();
  });
}

// ---------------------------------------------------------------- UI rendering

const GROUPS = [
  ["Stage 1 file checks", (g) => g.startsWith("stage1")],
  ["§3.1 Runtime behavior", (g) => g === "blindspot_s3_1"],
  ["§3.2 Partner loading", (g) => g === "blindspot_s3_2"],
  ["§4 Router and key", (g) => g === "blindspot_s4"],
  ["§5 Untrusted input", (g) => g === "blindspot_s5"],
  ["§6 Interoperability", (g) => g === "blindspot_s6"],
  ["Other checks", () => true],
];
const SEVERITIES = ["FAIL", "WARN", "PASS", "INFO"];

function findingRow(f) {
  const detail = box("", el("p", f.summary || ""));
  if (f.severity === "FAIL" || f.severity === "WARN") detail.append(el("small", f.remediation || ""));
  return box("awb-finding", el("span", f.severity, { class: `awb-mono ${tone(f.severity)}` }), el("span", f.code || "check", { class: "awb-mono awb-muted" }), detail);
}

function renderAudit(report) {
  const host = byId("awb-audit");
  if (!host) return;
  const s = report.summary || {};
  const counts = box("awb-counts");
  for (const sev of SEVERITIES) {
    const n = s[`${sev.toLowerCase()}_count`] || 0;
    const muted = n === 0 && (sev === "FAIL" || sev === "WARN");
    counts.append(el("span", `${n} ${sev}`, { class: tone(muted ? "info" : sev) }));
  }
  const groups = GROUPS.map(([label]) => ({ label, items: [] }));
  for (const f of report.findings || []) groups[GROUPS.findIndex(([, match]) => match(String(f.group || "")))].items.push(f);
  const list = el("div");
  for (const { label, items } of groups) {
    if (!items.length) continue;
    const details = el("details", null, { class: "awb-group" });
    const summary = el("summary", label);
    const tally = SEVERITIES.map((sev) => [sev, items.filter((f) => f.severity === sev).length]).filter(([, n]) => n);
    summary.append(el("span", tally.map(([sev, n]) => `${n} ${sev.toLowerCase()}`).join(", "), { class: "awb-mono awb-muted" }));
    details.append(summary, ...items.map(findingRow));
    details.open = items.some((f) => f.severity === "FAIL" || f.severity === "WARN");
    list.append(details);
  }
  const own = report.site_url === new URL("./", location.href).href ? " (this site)" : "";
  host.replaceChildren(box("awb-stack", el("span", `${report.site_url || location.href}${own}. Reads published files only; the page itself is not run.`, { class: "awb-muted" }), counts, list));
}

const words = (value) => String(value || "").replaceAll("_", " ");

function traceTable(rows, guarded) {
  const table = el("table", null, { class: "awb-table" });
  const head = el("tr");
  head.append(el("th", "Step"), el("th", "Without guards"), el("th", "With guards"));
  const cell = (outcome, detail, changed) => {
    const failed = /fail|leak|broken|violat/i.test(outcome);
    if (!changed && outcome === "ok") return el("td", /^completed$/i.test(detail) ? "Completed" : detail);
    const td = el("td", null, { class: changed ? (failed ? "awb-cell-fail" : "awb-cell-pass") : "" });
    td.append(el("strong", words(outcome), { class: failed ? "awb-fail" : changed ? "awb-pass" : "" }), el("span", detail));
    return td;
  };
  const body = el("tbody");
  for (const r of rows) {
    const tr = el("tr");
    tr.append(el("td", `${r.step_index + 1} ${r.action}`, { class: "awb-mono" }), cell(r.before_outcome, r.before_detail, r.changed));
    if (guarded) tr.append(cell(r.after_outcome, r.after_detail, r.changed));
    else tr.append(el("td", "Not replayed yet", { class: "awb-muted" }));
    body.append(tr);
  }
  const thead = el("thead");
  thead.append(head);
  table.append(thead, body);
  return table;
}

function renderFuzz(result, guarded = false) {
  const host = byId("awb-prover");
  if (!host) return;
  state.fuzz = result;
  state.guarded = guarded;
  const w = result.witness;
  const guardButton = qs('[data-role-id="guard-button"]');
  if (guardButton) {
    guardButton.textContent = guarded ? "Remove guards" : "Replay with guards";
    guardButton.disabled = !w || !engine.diff;
  }
  const status = byId("awb-guard-status");
  const trace = byId("awb-trace");
  if (!w) {
    status?.replaceChildren();
    trace?.replaceChildren();
    host.replaceChildren(el("div", `No failure in ${result.schedules} schedules for ${words(result.fault_kind)}.`, { role: "status" }));
    return;
  }
  const diff = engine.diff ? engine.diff({ fault_kind: result.fault_kind, seed: Number(w.seed) || 1, after: bridge.stage2Guard() }) : null;
  const held = guarded && diff && !diff.after_broken;

  const steps = (n) => `${n} ${n === 1 ? "step" : "steps"}`;
  host.replaceChildren(box("awb-stack",
    box("awb-line", el("span", `${steps(w.original_step_count)} reduced to ${w.shrunk_step_count}`, { class: "awb-headline" }), el("span", `${result.shrink_runs} replays. ${result.failures} of ${result.schedules} schedules broke the rule.`, { class: "awb-muted" })),
    el("span", `Broken rule (${w.spec_ref}): ${w.invariant_broken}`, { class: "awb-muted" }),
  ));
  status?.replaceChildren();
  if (guarded) {
    status?.append(el("span", held ? "With guards on, the same trace no longer breaks the rule." : "The guards did not stop this fault.", { role: "status", class: held ? "awb-pass" : "awb-fail" }));
  }
  const out = box("awb-stack");
  if (diff) out.append(traceTable(diff.rows || [], guarded));

  const copy = actionButton("Copy JSON");
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(w.repro_json);
      copy.textContent = "Copied";
    } catch {
      copy.textContent = "Copy failed";
    }
    setTimeout(() => { copy.textContent = "Copy JSON"; }, 1500);
  });
  const repro = el("details", null, { class: "awb-details" });
  repro.append(el("summary", "Reproduction data"), codeBlock(w.repro_json));
  out.append(box("awb-repro", repro, copy));
  trace?.replaceChildren(out);
}

function reveal(node) {
  const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
  node?.scrollIntoView({ block: "start", behavior: calm ? "auto" : "smooth" });
}

function runScenario(fault, seed) {
  const select = qs('select[name="fault"]');
  const seedInput = qs('input[name="seed"]');
  if (select) select.value = fault;
  if (seedInput) seedInput.value = seed;
  renderFuzz(engine.fuzz({ fault_kind: fault, seed, guard: bridge.openGuard() }), true);
  reveal(byId("awb-prover")?.closest("article"));
}

function renderDirectory(snapshot) {
  const host = byId("awb-presets");
  if (!host) return;
  const out = box("awb-stack");

  if (snapshot && Array.isArray(snapshot.sites)) {
    const picker = el("select");
    picker.append(el("option", `${snapshot.sites.length} sites, checked ${snapshot.generated_at?.slice(0, 10) || "earlier"}`, { value: "" }));
    for (const site of snapshot.sites) {
      const label = site.status === 200 ? `${site.name} (${site.pass_count} pass, ${site.fail_count} fail)` : `${site.name} (offline)`;
      picker.append(el("option", label, { value: site.url }));
    }
    picker.addEventListener("change", () => {
      const input = qs('[data-role-id="site-url"]');
      if (input && picker.value) {
        input.value = picker.value;
        urlStatus();
      }
    });
    const field = el("label", "Or pick a listed site");
    field.append(picker);
    const n = snapshot;
    out.append(field, el("span", `Of ${n.total_listed} listed sites, ${n.reachable} were reachable, ${n.stage1_pass} pass the Stage 1 file checks and ${n.open_peer_policy} accept any peer.`, { class: "awb-muted" }));
  }
  host.replaceChildren(out);
}

function renderExamples() {
  const host = byId("awb-examples");
  if (!host) return;
  const cycle = actionButton("3-hop cycle");
  cycle.addEventListener("click", () => runScenario("agent_cycle", 42));
  const leak = actionButton("Private data leak");
  leak.addEventListener("click", () => runScenario("sly_data_leak", 7));
  const map = actionButton("Peer map");
  map.addEventListener("click", () => {
    const drawer = byId("awb-ecosystem")?.closest("details");
    if (drawer) drawer.open = true;
    reveal(drawer);
  });
  host.replaceChildren(box("awb-line", el("span", "Examples", { class: "awb-muted" }), cycle, leak, map));
}

function renderEcosystem() {
  const host = byId("awb-ecosystem");
  if (!host) return;
  const out = box("awb-stack",
    el("span", "GitHub Action for your CI", { class: "awb-muted" }),
    codeBlock(`- uses: BnCStudios/agentic-web-bench@v0.1.1\n  with:\n    url: "https://your-site.example/"`),
  );
  if (engine.topologySvg && state.snapshot?.topology_input?.length) {
    const svgText = engine.topologySvg(JSON.stringify(state.snapshot.topology_input.slice(0, 12)))
      .replace(/#[0-9a-f]{6}\b/g, (hex) => MAP_COLORS[hex] || hex);
    out.append(el("img", null, {
      alt: "Map of which listed sites can call each other",
      src: "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svgText),
      style: `max-width:100%;height:auto;border:1px solid ${THEME.border};border-radius:4px;background:${THEME.surface};`,
    }));
  }
  if (engine.policy && state.bundle) {
    const res = engine.policy({
      site_url: state.bundle.site_url || location.href,
      manifest_json: state.bundle.manifest_json || "",
      network_json: state.bundle.network_json || "",
      links_json: state.bundle.links_json || "",
      script: 'require_https\nmax_hops 4\nrequire_guard "pin_visitor_router"\nrequire_guard "detect_cycles"\nforbid_sly_data "api_key"\n',
    });
    const failed = (res.verdicts || []).filter((v) => !v.passed).map((v) => v.rule).join(", ");
    out.append(el("span", `Policy check: ${res.passed ? "PASS" : "FAIL"}, ${res.verdicts?.length || 0} rules${failed ? ` (failed: ${failed})` : ""}, fuel ${res.fuel_used} of 1024`, { role: "status", class: res.passed ? "awb-pass" : "awb-fail" }));
  }
  host.replaceChildren(out);
}

// ---------------------------------------------------------------- actions & chat

const actions = bridge.createActions({
  home: HOME,
  consent: askConsent,
  current: () => ({ report: state.report, manifest: state.manifest, guard: state.guard }),
  show: (kind, payload) => {
    if (kind === "audit") {
      state.report = payload.report;
      state.bundle = payload.bundle;
      renderAudit(payload.report);
    } else if (kind === "fuzz") {
      renderFuzz(payload.result, false);
    }
  },
  saveFile: (name, type, text) => {
    const a = el("a", "", { href: URL.createObjectURL(new Blob([text], { type })), download: name });
    document.body.append(a);
    a.click();
    a.remove();
  },
  engine,
});

function appendChat(who, text) {
  const log = byId("awb-chat-log");
  if (!log) return;
  const isUser = who === "You";
  log.append(box(isUser ? "awb-msg awb-msg-user" : "awb-msg", el("small", who), el("span", text)));
  log.scrollTop = log.scrollHeight;
}

/** Show audit progress or an error under the URL field; empty text clears it. */
function urlStatus(text = "", invalid = false) {
  const field = qs('[data-role-id="site-url"]');
  if (invalid) field?.setAttribute("aria-invalid", "true");
  else field?.removeAttribute("aria-invalid");
  byId("awb-url-status")?.replaceChildren(...(text ? [el("span", text, { class: invalid ? "awb-fail" : "awb-muted" })] : []));
}

function keyStatus(text) {
  byId("awb-key-status")?.replaceChildren(el("small", text, { role: "status" }));
}

async function sendChat(text) {
  appendChat("You", text);
  if (!session.key) {
    appendChat("AWB", "No API key set. Paste a key in the API key field and select Use key.");
    return;
  }
  const prov = currentProvider();
  const model = qs('input[name="model"]')?.value?.trim() || prov.model;
  const endpoint = `${prov.url.replace(/\/$/, "")}/chat/completions`;
  const targetOrigin = new URL(endpoint).origin;
  const body = JSON.stringify({
    model,
    messages: [
      { role: "system", content: state.network?.tools?.[0]?.instructions || "You are Agentic Web Bench's front auditor." },
      { role: "user", content: text },
    ],
    tools: [
      { type: "function", function: { name: "website_save_audit_report", description: "Save the current audit report to disk after visitor approval.", parameters: { type: "object", properties: { format: { type: "string", enum: ["json", "markdown"] } }, required: ["format"] } } },
    ],
  });
  const resp = await fetch(endpoint, {
    method: "POST",
    credentials: "omit",
    redirect: "error",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${session.key}` },
    body,
  }).catch(() => null);
  if (!resp) {
    appendChat("AWB", `Could not reach ${targetOrigin}. Nothing was answered.`);
    return;
  }
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    appendChat("AWB", `Router ${targetOrigin} answered HTTP ${resp.status}.`);
    return;
  }
  const msg = data.choices?.[0]?.message || {};
  if (Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0) {
    for (const tc of msg.tool_calls) {
      const fn = tc.function?.name || "";
      if (fn === "website_save_audit_report") {
        let args = { format: "markdown" };
        try { args = JSON.parse(tc.function.arguments || "{}"); } catch {}
        const res = await actions.invoke("save_audit_report", args);
        appendChat("AWB", res.reason || res.status);
      }
    }
  } else {
    appendChat("front_auditor", msg.content || "(empty response)");
  }
}

// ---------------------------------------------------------------- boot

async function boot() {
  injectRuntimeStyles();
  // Before the engine loads, so an early submit cannot navigate or post a key.
  document.addEventListener("submit", (ev) => ev.preventDefault());
  qs('[data-agent-check="key"]')?.setAttribute("placeholder", "Needed for chat only");
  qs('[data-role-id="site-url"]')?.setAttribute("placeholder", "https://your-site.example/");
  byId("awb-chat-log")?.setAttribute("aria-live", "polite");
  byId("awb-url-status")?.setAttribute("aria-live", "polite");
  qs('[data-role-id="site-url"]')?.setAttribute("aria-describedby", "awb-url-status");
  await startEngine();

  try {
    const [mResp, nResp, lResp] = await Promise.all([
      fetch("./agent-manifest.json"),
      fetch("./awb.network.json"),
      fetch("./links.json"),
    ]);
    const manifestJson = mResp.ok ? await mResp.text() : "";
    const networkJson = nResp.ok ? await nResp.text() : "";
    const linksJson = lResp.ok ? await lResp.text() : "";
    state.manifest = manifestJson ? JSON.parse(manifestJson) : null;
    state.network = networkJson ? JSON.parse(networkJson) : null;
    state.bundle = {
      site_url: new URL("./", location.href).href,
      manifest_url: new URL("./agent-manifest.json", location.href).href,
      manifest_status: mResp.status,
      manifest_cors: mResp.headers.get("access-control-allow-origin") || "*",
      manifest_json: manifestJson,
      links_status: lResp.status,
      links_cors: lResp.headers.get("access-control-allow-origin") || "*",
      links_json: linksJson,
      network_url: new URL("./awb.network.json", location.href).href,
      network_status: nResp.status,
      network_cors: nResp.headers.get("access-control-allow-origin") || "*",
      network_json: networkJson,
      cors_probed_with_origin: true,
    };
    state.report = engine.audit(state.bundle);
    renderAudit(state.report);
  } catch (err) {
    console.warn("Self-audit error:", err);
  }

  renderFuzz(engine.fuzz({ fault_kind: "redirect_new_origin", seed: 1, guard: bridge.openGuard() }), false);

  try {
    const sResp = await fetch("./directory-snapshot.json");
    if (sResp.ok) state.snapshot = await sResp.json();
  } catch {}
  renderDirectory(state.snapshot);
  renderEcosystem();
  renderExamples();

  qs('[data-agent-check="key-save"]')?.addEventListener("click", (ev) => {
    ev.preventDefault();
    const val = qs('[data-agent-check="key"]')?.value?.trim() || "";
    session.key = val;
    keyStatus(val ? `Key set. It stays in memory and goes only to ${new URL(currentProvider().url).host}.` : "No key set.");
  });

  qs('select[name="router"]')?.addEventListener("change", () => {
    const model = qs('input[name="model"]');
    if (model) model.value = currentProvider().model;
    // A key belongs to the router it was entered for.
    if (session.key) {
      session.key = "";
      const field = qs('[data-agent-check="key"]');
      if (field) field.value = "";
      keyStatus(`Router changed, so the key was cleared. Enter a key for ${new URL(currentProvider().url).host}.`);
    }
  });

  qs('[data-role-id="audit-button"]')?.addEventListener("click", async (ev) => {
    ev.preventDefault();
    const button = ev.currentTarget;
    const field = qs('[data-role-id="site-url"]');
    const raw = field?.value?.trim() || "";
    try {
      if (!raw) throw new Error("Enter a site URL");
      bridge.parseSiteUrl(raw, HOME);
    } catch (err) {
      urlStatus(`${err.message}.`, true);
      field?.focus();
      return;
    }
    urlStatus("Audit in progress");
    button.disabled = true;
    const res = await actions.invoke("audit_site_manifest", { site_url: raw });
    button.disabled = false;
    if (res.status === "succeeded") urlStatus();
    else urlStatus(res.reason || res.status, res.status === "error");
  });

  qs('[data-role-id="site-url"]')?.addEventListener("input", () => urlStatus());

  qs('[data-role-id="save-button"]')?.addEventListener("click", async (ev) => {
    ev.preventDefault();
    if (!state.report) return;
    const res = await actions.invoke("save_audit_report", { format: "markdown" });
    appendChat("AWB", res.reason || res.status);
  });

  qs('[data-role-id="fuzz-button"]')?.addEventListener("click", (ev) => {
    ev.preventDefault();
    const fault = qs('select[name="fault"]')?.value || "redirect_new_origin";
    const seed = Number(qs('input[name="seed"]')?.value || 1) || 1;
    renderFuzz(engine.fuzz({ fault_kind: fault, seed, guard: bridge.openGuard() }), false);
  });

  qs('[data-role-id="guard-button"]')?.addEventListener("click", (ev) => {
    ev.preventDefault();
    if (!state.fuzz) return;
    renderFuzz(state.fuzz, !state.guarded);
  });

  qs('[data-agent-check="send"]')?.addEventListener("click", async (ev) => {
    ev.preventDefault();
    const box = qs('[data-agent-check="input"]');
    const text = box?.value?.trim() || "";
    if (!text) return;
    box.value = "";
    await sendChat(text);
  });
}

boot();
