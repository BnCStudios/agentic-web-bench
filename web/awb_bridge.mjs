// Browser-only I/O for Agentic Web Bench: loads ./awb.wasm, calls fetch(), the clipboard,
// downloads and <dialog>, and binds events. The markup comes from Zig: src/ui_app.zig draws the
// page and src/ui_fragments.zig draws every result; styles come from src/gen_web.zig.

import * as bridge from "./bridge-actions.js";

const HOME = location.origin;
const HERE = new URL("./", location.href).href;
const LOOPBACK = /^(localhost|127\.0\.0\.1|\[::1\])$/.test(location.hostname);
const qs = (sel) => document.querySelector(sel);
const byId = (id) => document.getElementById(id);

const PROVIDERS = [
  { id: "otari", name: "Otari", url: "https://api.otari.ai/api/v1", model: "alibaba/qwen3.8-flash" },
  { id: "openai", name: "OpenAI", url: "https://api.openai.com/v1", model: "gpt-5.5" },
  { id: "openrouter", name: "OpenRouter", url: "https://openrouter.ai/api/v1", model: "google/gemma-4-31b-it:free" },
  { id: "groq", name: "Groq", url: "https://api.groq.com/openai/v1", model: "openai/gpt-oss-120b" },
  { id: "gemini", name: "Google AI Studio", url: "https://generativelanguage.googleapis.com/v1beta/openai", model: "models/gemini-3.8-flash" },
  ...(LOOPBACK ? [{ id: "mock", name: "Local mock", url: new URL("./mock-router/v1", location.href).href, model: "mock" }] : []),
];

const session = { key: "" };
const state = { report: null, manifest: null, network: null, bundle: null, fuzz: null, guarded: false };
const currentProvider = () => PROVIDERS.find((p) => p.id === qs('select[name="router"]')?.value) || PROVIDERS[0];

// ---------------------------------------------------------------- WASM engine

let engine = { audit: bridge.auditBundle, fuzz: bridge.fuzz };

async function startEngine() {
  const badge = qs(".badge");
  try {
    const resp = await fetch("./awb.wasm", { credentials: "omit" });
    if (!resp.ok) throw new Error(`awb.wasm HTTP ${resp.status}`);
    const { instance } = await WebAssembly.instantiate(await resp.arrayBuffer(), {});
    const w = instance.exports;
    if (w.ap_abi_version() !== 1) throw new Error("ABI mismatch");
    // Zig's JSON parser refuses the lone surrogates that untrusted text may hold.
    const wellFormed = (_, v) => (typeof v === "string" ? v.toWellFormed() : v);
    const callText = (name) => (input) => {
      w.ap_reset();
      const bytes = new TextEncoder().encode(JSON.stringify(input, wellFormed));
      const ptr = w.ap_alloc(bytes.length) >>> 0;
      if (!ptr) throw new Error("WASM out of memory");
      new Uint8Array(w.memory.buffer, ptr, bytes.length).set(bytes);
      const packed = BigInt.asUintN(64, w[name](ptr, bytes.length));
      return new TextDecoder().decode(new Uint8Array(w.memory.buffer, Number(packed >> 32n), Number(packed & 0xffffffffn)));
    };
    const callJson = (name) => (input) => JSON.parse(callText(name)(input));
    engine = {
      audit: callJson("ap_audit"),
      fuzz: callJson("ap_fuzz"),
      diff: callJson("ap_diff"),
      policy: callJson("ap_eval_policy"),
      topologySvg: callText("ap_topology_svg"),
      render: callText("ap_render"),
    };
    badge.textContent = "Engine: WASM";
  } catch (err) {
    badge.textContent = "Engine: not loaded";
    console.warn("awb.wasm did not load:", err.message);
  }
}

/** Draw one view of src/ui_fragments.zig, which escapes every value. */
function draw(view, data) {
  const tpl = document.createElement("template");
  try {
    tpl.innerHTML = engine.render({ view, ...data });
  } catch {
    tpl.content.append(data.text ?? "awb.wasm did not load, so this part cannot be shown.");
  }
  return tpl.content;
}

const show = (id, view, data) => byId(id)?.replaceChildren(draw(view, data));

// ---------------------------------------------------------------- consent dialog (P4/P5)

function askConsent(request) {
  return new Promise((resolve) => {
    const dlg = document.createElement("dialog");
    dlg.id = "awb-consent";
    dlg.setAttribute("aria-labelledby", "awb-consent-title");
    dlg.append(draw("consent", { request }));
    const deny = dlg.querySelector('[data-awb-consent="deny"]');
    const approve = dlg.querySelector('[data-awb-consent="approve"]');
    // A request that could not be shown was not approved.
    if (!deny || !approve) return resolve(false);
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
    // Inside .burin so the dialog inherits the generated type and control styles.
    qs(".burin").append(dlg);
    dlg.showModal();
    deny.focus();
  });
}

// ---------------------------------------------------------------- results

function showAudit({ report, bundle }) {
  state.report = report;
  state.bundle = bundle;
  show("awb-audit", "audit", { report, here: HERE });
}

function showFuzz(result, guarded) {
  state.fuzz = result;
  state.guarded = guarded;
  const witness = result.witness;
  const diff = witness && engine.diff ? engine.diff({ fault_kind: result.fault_kind, seed: Number(witness.seed) || 1, after: bridge.stage2Guard() }) : null;
  const button = qs('[data-role-id="guard-button"]');
  button.textContent = witness && guarded ? "Remove guards" : "Replay with guards";
  button.disabled = !diff;
  const data = { result, diff, guarded };
  show("awb-prover", "prover_summary", data);
  show("awb-guard-status", "guard_status", data);
  show("awb-trace", "trace", data);
}

const runFault = (fault, seed, guarded) => showFuzz(engine.fuzz({ fault_kind: fault, seed, guard: bridge.openGuard() }), guarded);

function reveal(node) {
  const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
  node?.scrollIntoView({ block: "start", behavior: calm ? "auto" : "smooth" });
}

function runExample(example) {
  if (example === "peer-map") {
    const drawer = byId("awb-peer-map").closest("details");
    drawer.open = true;
    reveal(drawer);
    return;
  }
  const [fault, seed] = example.split(":");
  qs('select[name="fault"]').value = fault;
  qs('input[name="seed"]').value = seed;
  runFault(fault, Number(seed), true);
  reveal(byId("awb-prover").closest("article"));
}

function showPeerMap(sites) {
  const policy = engine.policy && state.bundle && engine.policy({
    site_url: state.bundle.site_url,
    manifest_json: state.bundle.manifest_json,
    network_json: state.bundle.network_json,
    links_json: state.bundle.links_json,
    script: 'require_https\nmax_hops 4\nrequire_guard "pin_visitor_router"\nrequire_guard "detect_cycles"\nforbid_sly_data "api_key"\n',
  });
  show("awb-peer-map", "peer_map", { svg: engine.topologySvg && sites?.length ? engine.topologySvg(sites.slice(0, 12)) : "", policy });
}

async function copyRepro(button) {
  try {
    await navigator.clipboard.writeText(state.fuzz.witness.repro_json);
    button.textContent = "Copied";
  } catch {
    button.textContent = "Copy failed";
  }
  setTimeout(() => { button.textContent = "Copy JSON"; }, 1500);
}

// ---------------------------------------------------------------- actions & chat

const actions = bridge.createActions({
  home: HOME,
  consent: askConsent,
  current: () => ({ report: state.report, manifest: state.manifest }),
  show: (kind, payload) => {
    if (kind === "audit") showAudit(payload);
    else if (kind === "fuzz") showFuzz(payload.result, false);
  },
  saveFile: (name, type, text) => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type }));
    a.download = name;
    document.body.append(a);
    a.click();
    a.remove();
  },
  engine,
});

function appendChat(who, text) {
  const log = byId("awb-chat-log");
  log.append(draw("chat", { who, text }));
  log.scrollTop = log.scrollHeight;
}

/** One line of status text in a region; empty text clears it. */
function note(id, text, tag, attrs) {
  const line = document.createElement(tag);
  line.textContent = text;
  for (const [name, value] of Object.entries(attrs)) line.setAttribute(name, value);
  byId(id)?.replaceChildren(...(text ? [line] : []));
}

/** Show audit progress or an error under the URL field. */
function urlStatus(text = "", invalid = false) {
  const field = qs('[data-role-id="site-url"]');
  if (invalid) field.setAttribute("aria-invalid", "true");
  else field.removeAttribute("aria-invalid");
  note("awb-url-status", text, "span", { class: invalid ? "awb-fail" : "awb-muted" });
}

const keyStatus = (text) => note("awb-key-status", text, "small", { role: "status" });

async function saveReport(args) {
  const res = await actions.invoke("save_audit_report", args);
  appendChat("AWB", res.reason || res.status);
}

async function sendChat(text) {
  appendChat("You", text);
  if (!session.key) return appendChat("AWB", "No API key set. Paste a key in the API key field and select Use key.");
  const prov = currentProvider();
  const endpoint = `${prov.url.replace(/\/$/, "")}/chat/completions`;
  const targetOrigin = new URL(endpoint).origin;
  const resp = await fetch(endpoint, {
    method: "POST",
    credentials: "omit",
    redirect: "error",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${session.key}` },
    body: JSON.stringify({
      model: qs('input[name="model"]')?.value?.trim() || prov.model,
      messages: [
        { role: "system", content: state.network?.tools?.[0]?.instructions || "You are Agentic Web Bench's front auditor." },
        { role: "user", content: text },
      ],
      tools: [
        { type: "function", function: { name: "website_save_audit_report", description: "Save the current audit report to disk after visitor approval.", parameters: { type: "object", properties: { format: { type: "string", enum: ["json", "markdown"] } }, required: ["format"] } } },
      ],
    }),
  }).catch(() => null);
  if (!resp) return appendChat("AWB", `Could not reach ${targetOrigin}. Nothing was answered.`);
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) return appendChat("AWB", `Router ${targetOrigin} answered HTTP ${resp.status}.`);
  const msg = data.choices?.[0]?.message || {};
  if (!Array.isArray(msg.tool_calls) || msg.tool_calls.length === 0) return appendChat("front_auditor", msg.content || "(empty response)");
  for (const tc of msg.tool_calls) {
    if (tc.function?.name !== "website_save_audit_report") continue;
    let args = { format: "markdown" };
    try { args = JSON.parse(tc.function.arguments || "{}"); } catch {}
    await saveReport(args);
  }
}

// ---------------------------------------------------------------- events

function useKey() {
  session.key = qs('[data-agent-check="key"]').value.trim();
  keyStatus(session.key ? `Key set. It stays in memory and goes only to ${new URL(currentProvider().url).host}.` : "No key set.");
}

function changeRouter() {
  qs('input[name="model"]').value = currentProvider().model;
  // A key belongs to the router it was entered for.
  if (!session.key) return;
  session.key = "";
  qs('[data-agent-check="key"]').value = "";
  keyStatus(`Router changed, so the key was cleared. Enter a key for ${new URL(currentProvider().url).host}.`);
}

async function auditSite(button) {
  const field = qs('[data-role-id="site-url"]');
  const site_url = field.value.trim();
  try {
    if (!site_url) throw new Error("Enter a site URL");
    bridge.parseSiteUrl(site_url, HOME);
  } catch (err) {
    urlStatus(`${err.message}.`, true);
    field.focus();
    return;
  }
  urlStatus("Audit in progress");
  button.disabled = true;
  const res = await actions.invoke("audit_site_manifest", { site_url });
  button.disabled = false;
  if (res.status === "succeeded") urlStatus();
  else urlStatus(res.reason || res.status, res.status === "error");
}

const CLICKS = {
  '[data-agent-check="key-save"]': useKey,
  '[data-role-id="audit-button"]': auditSite,
  '[data-role-id="save-button"]': () => state.report && saveReport({ format: "markdown" }),
  '[data-role-id="fuzz-button"]': () => runFault(qs('select[name="fault"]').value, Number(qs('input[name="seed"]').value) || 1, false),
  '[data-role-id="guard-button"]': () => state.fuzz && showFuzz(state.fuzz, !state.guarded),
  "[data-awb-example]": (button) => runExample(button.dataset.awbExample),
  "[data-awb-copy]": copyRepro,
  '[data-agent-check="send"]': () => {
    const field = qs('[data-agent-check="input"]');
    const text = field.value.trim();
    field.value = "";
    return text && sendChat(text);
  },
};

function bindEvents() {
  document.addEventListener("click", (ev) => {
    const button = ev.target.closest?.("button");
    const match = button && Object.keys(CLICKS).find((sel) => button.matches(sel));
    if (!match) return;
    ev.preventDefault();
    CLICKS[match](button);
  });
  qs('select[name="router"]').addEventListener("change", changeRouter);
  qs('[data-role-id="site-url"]').addEventListener("input", () => urlStatus());
  byId("awb-presets").addEventListener("change", (ev) => {
    if (!ev.target.value) return;
    qs('[data-role-id="site-url"]').value = ev.target.value;
    urlStatus();
  });
}

// ---------------------------------------------------------------- boot

async function auditSelf() {
  const names = ["./agent-manifest.json", "./awb.network.json", "./links.json"];
  const [manifest, network, links] = await Promise.all(names.map(async (name) => {
    const resp = await fetch(name);
    return { url: new URL(name, HERE).href, status: resp.status, cors: resp.headers.get("access-control-allow-origin") || "*", json: resp.ok ? await resp.text() : "" };
  }));
  state.manifest = manifest.json ? JSON.parse(manifest.json) : null;
  state.network = network.json ? JSON.parse(network.json) : null;
  const bundle = {
    site_url: HERE,
    manifest_url: manifest.url, manifest_status: manifest.status, manifest_cors: manifest.cors, manifest_json: manifest.json,
    links_status: links.status, links_cors: links.cors, links_json: links.json,
    network_url: network.url, network_status: network.status, network_cors: network.cors, network_json: network.json,
    cors_probed_with_origin: true,
  };
  showAudit({ report: engine.audit(bundle), bundle });
}

async function boot() {
  // Before the engine loads, so an early submit cannot navigate or post a key.
  document.addEventListener("submit", (ev) => ev.preventDefault());
  const key = qs('[data-agent-check="key"]'), site = qs('[data-role-id="site-url"]');
  key.placeholder = "Needed for chat only";
  site.placeholder = "https://your-site.example/";
  site.setAttribute("aria-describedby", "awb-url-status");
  for (const id of ["awb-chat-log", "awb-url-status"]) byId(id).setAttribute("aria-live", "polite");
  await startEngine();
  await auditSelf().catch((err) => console.warn("Self-audit error:", err));
  runFault("redirect_new_origin", 1, false);
  const { topology_input: sites, ...snapshot } = await fetch("./directory-snapshot.json").then((r) => (r.ok ? r.json() : {})).catch(() => ({}));
  show("awb-presets", "directory", { snapshot });
  showPeerMap(sites);
  bindEvents();
}

boot();
