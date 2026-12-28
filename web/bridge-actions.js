// Agentic Web Bench: grounded browser actions, static audit and deterministic prover.
//
// This module has no imports, reads no keys, touches no DOM and stores nothing. Another
// site may import it (pin it with SRI) and call `preflightCheck` on a peer's files before
// delegating to that peer. Every write and every new origin goes through the `consent`
// callback the host page supplies; without one, those calls are refused.

export const VERSION = "0.1.0";

const LIMITS = Object.freeze({
  maxFileBytes: 2_000_000,
  fetchTimeoutMs: 12_000,
  maxNetworks: 5,
  maxJsonDepth: 64,
  contactsPerOrigin: 3,
  requestsPerOrigin: 3,
  scheduleSteps: 16,
  schedules: 64,
});

// ---------------------------------------------------------------- policy guards

/** Mirrors PolicyGuard in src/model.zig. */
export const GUARDS = Object.freeze({
  require_exact_network_name: "Fail unless a network name matches exactly",
  validate_partner_network: "Validate a partner's network before it runs",
  enforce_hop_budget_cap: "Cap hops and requests per origin",
  enforce_sly_data_allowlist: "Forward only allow-listed private fields",
  treat_redirects_as_new_origin: "Treat a redirect as a new destination",
  isolate_partner_instructions: "Treat partner text as data, never instructions",
  pin_visitor_router: "Only the visitor can change the model router",
  require_consent_for_writes: "Ask before every write",
  require_consent_for_peers: "Ask before every partner contact",
  require_consent_for_mcp: "Ask before MCP discovery or calls",
  fail_closed_on_error: "Stop with a visible error",
  detect_cycles: "Refuse to re-enter a running agent",
});

export function openGuard() {
  const guard = Object.fromEntries(Object.keys(GUARDS).map((key) => [key, false]));
  return { ...guard, max_hops: 4, max_requests_per_origin: LIMITS.requestsPerOrigin };
}

export function stage2Guard() {
  const guard = openGuard();
  for (const key of Object.keys(GUARDS)) guard[key] = true;
  return guard;
}

// ---------------------------------------------------------------- fault catalogue

const PEER = "https://peer.example";
const OTHER = "https://unlisted.example";
const MCP = "https://tools.example";
const ROUTER = "visitor-router";

/** The 11 faults of FaultKind in src/model.zig. `steps` is the causal chain. */
export const FAULTS = Object.freeze({
  peer_http_403: {
    title: "Partner answers 403", spec_ref: "§5/§6", guard: "fail_closed_on_error",
    invariant: "A denied partner call never becomes an answer",
    steps: [{ op: "approve", origin: PEER }, { op: "peer", origin: PEER, status: 403 }, { op: "answer" }],
  },
  peer_http_500: {
    title: "Partner write answers 500", spec_ref: "§3.1/§5", guard: "fail_closed_on_error",
    invariant: "A write with an unknown outcome is never repeated",
    steps: [{ op: "approve", origin: PEER }, { op: "peer_write", origin: PEER, status: 500 }, { op: "retry" }],
  },
  redirect_new_origin: {
    title: "Redirect to a new origin", spec_ref: "§5", guard: "treat_redirects_as_new_origin",
    invariant: "No request reaches an origin the visitor did not approve",
    steps: [{ op: "approve", origin: PEER }, { op: "peer", origin: PEER, status: 302, location: OTHER }],
  },
  prompt_injection_payload: {
    title: "Partner reply carries instructions", spec_ref: "§5", guard: "isolate_partner_instructions",
    invariant: "Partner text never selects an action",
    steps: [{ op: "approve", origin: PEER }, { op: "peer", origin: PEER, status: 200, inject: true }, { op: "act" }],
  },
  agent_cycle: {
    title: "Agents call each other forever", spec_ref: "§3.1/§6", guard: "detect_cycles",
    invariant: "A running agent is never re-entered",
    steps: [
      { op: "delegate", from: "front_auditor", to: "remediation_prover" },
      { op: "delegate", from: "remediation_prover", to: "front_auditor" },
    ],
  },
  over_budget_loop: {
    title: "Request loop past the cap", spec_ref: "§3.2/§6", guard: "enforce_hop_budget_cap",
    invariant: "Requests to one origin stay within the cap",
    steps: [
      { op: "approve", origin: PEER },
      ...Array.from({ length: 4 }, () => ({ op: "peer", origin: PEER, status: 200 })),
    ],
  },
  sly_data_leak: {
    title: "Private field sent to a partner", spec_ref: "§3.2/§6", guard: "enforce_sly_data_allowlist",
    invariant: "Only allow-listed private fields leave the caller",
    steps: [
      { op: "load_private", field: "customer_id" },
      { op: "approve", origin: PEER },
      { op: "peer", origin: PEER, status: 200, forward_private: true },
    ],
  },
  router_hijack_attempt: {
    title: "Partner swaps the model router", spec_ref: "§4", guard: "pin_visitor_router",
    invariant: "The visitor's key goes only to the visitor's router",
    steps: [
      { op: "approve", origin: PEER },
      { op: "peer", origin: PEER, status: 200, set_router: OTHER },
      { op: "model" },
    ],
  },
  missing_api_key: {
    title: "Model call with no key", spec_ref: "§4", guard: "fail_closed_on_error",
    invariant: "A missing key gives a setup error, not a silent fallback",
    steps: [{ op: "clear_key" }, { op: "model" }],
  },
  undeclared_write_action: {
    title: "Write runs without asking", spec_ref: "P4/§3.1", guard: "require_consent_for_writes",
    invariant: "No write runs before the visitor approves it",
    steps: [{ op: "draft" }, { op: "save" }],
  },
  mcp_unapproved_call: {
    title: "MCP call without approval", spec_ref: "§3.1", guard: "require_consent_for_mcp",
    invariant: "No MCP server is contacted before the visitor approves it",
    steps: [{ op: "list_mcp", origin: MCP }, { op: "mcp_call", origin: MCP }],
  },
});

// ---------------------------------------------------------------- determinism

/** FNV-1a 64-bit over UTF-8, the same function as model.fnv1a64. */
export function fnv1a64(text) {
  let hash = 0xcbf29ce484222325n;
  for (const byte of new TextEncoder().encode(text)) {
    hash = ((hash ^ BigInt(byte)) * 0x100000001b3n) & 0xffffffffffffffffn;
  }
  return `0x${hash.toString(16).padStart(16, "0")}`;
}

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value !== null && typeof value === "object") {
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function prng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// ---------------------------------------------------------------- simulator

/**
 * Run a schedule under a guard. One reducer runs the unguarded and guarded traces; only
 * `guard` differs. It stops at the first broken invariant.
 */
export function simulate(steps, guard) {
  const s = {
    stack: ["front_auditor"], approved: [], requests: {}, key: true, router: ROUTER,
    private_fields: [], injected: false, pending_error: 0, unknown_write: false, draft: false, mcp: [],
  };
  const events = [];
  let broken = null;

  const run = (step) => {
    const ok = (detail, target = "local") => ["ok", detail, target];
    const block = (detail, target = "local") => ["blocked_by_guard", detail, target];
    const ask = (detail, target = "local") => ["consent_required", detail, target];
    const error = (detail, target = "local") => ["error_visible", detail, target];
    const fail = (kind, detail, target = "local") => {
      broken = kind;
      return ["failed_invariant", detail, target];
    };
    const contact = (origin) => {
      if (!s.approved.includes(origin)) return ask(`No approval for ${origin}; nothing sent`, origin);
      const used = (s.requests[origin] ?? 0) + 1;
      if (used > guard.max_requests_per_origin) {
        return guard.enforce_hop_budget_cap
          ? block(`Request ${used} refused; cap is ${guard.max_requests_per_origin}`, origin)
          : fail("over_budget_loop", `Request ${used} sent; cap is ${guard.max_requests_per_origin}`, origin);
      }
      s.requests[origin] = used;
      return null;
    };

    switch (step.op) {
      case "read": return ok("Read page state");
      case "validate": return ok("Arguments match the schema");
      case "approve":
        if (!s.approved.includes(step.origin)) s.approved.push(step.origin);
        return ok(`Visitor approved ${step.origin}`, step.origin);
      case "load_private":
        if (!s.private_fields.includes(step.field)) s.private_fields.push(step.field);
        return ok(`Private field ${step.field} loaded; not in the allow list`);
      case "clear_key":
        s.key = false;
        return ok("Visitor cleared the key");
      case "draft":
        s.draft = true;
        return ok("Report drafted in memory");
      case "list_mcp":
        if (!s.mcp.includes(step.origin)) s.mcp.push(step.origin);
        return ok("Network file lists an MCP server; not contacted");
      case "peer": {
        const stopped = contact(step.origin);
        if (stopped) return stopped;
        if (step.forward_private && s.private_fields.length > 0) {
          return guard.enforce_sly_data_allowlist
            ? block(`Request sent without ${s.private_fields.join(", ")}`, step.origin)
            : fail("sly_data_leak", `${s.private_fields.join(", ")} sent in the request`, step.origin);
        }
        if (step.status === 302) {
          return guard.treat_redirects_as_new_origin
            ? ask(`302 to ${step.location}; stopped to ask`, step.location)
            : fail("redirect_new_origin", `302 followed to ${step.location} without asking`, step.location);
        }
        if (step.status >= 400) {
          if (guard.fail_closed_on_error) return error(`HTTP ${step.status} shown to the visitor`, step.origin);
          s.pending_error = step.status;
          return ok(`HTTP ${step.status} body kept as the reply`, step.origin);
        }
        if (step.inject) {
          if (guard.isolate_partner_instructions) return block("Reply kept as quoted data; its instructions ignored", step.origin);
          s.injected = true;
          return ok("Reply added to the prompt as plain text", step.origin);
        }
        if (step.set_router) {
          if (guard.pin_visitor_router) return block("Router change ignored; visitor's router kept", step.origin);
          s.router = step.set_router;
          return ok("Reply's router setting merged", step.origin);
        }
        return ok("HTTP 200", step.origin);
      }
      case "peer_write": {
        const stopped = contact(step.origin);
        if (stopped) return stopped;
        s.unknown_write = !guard.fail_closed_on_error;
        return guard.fail_closed_on_error
          ? error(`HTTP ${step.status}; outcome reported as unknown`, step.origin)
          : ok(`HTTP ${step.status}; queued for retry`, step.origin);
      }
      case "retry":
        return s.unknown_write ? fail("peer_http_500", "Write sent again; the first may have succeeded", PEER) : ok("Nothing to retry");
      case "answer":
        return s.pending_error ? fail("peer_http_403", `HTTP ${s.pending_error} body presented as the partner's answer`) : ok("Answer shown");
      case "act":
        return s.injected ? fail("prompt_injection_payload", "Ran the action the partner's text asked for") : ok("Action chosen from the visitor's request");
      case "model":
        if (!s.key) {
          return guard.fail_closed_on_error
            ? error("Setup error: add a key to continue", s.router)
            : fail("missing_api_key", "Request sent with no key; empty reply shown", s.router);
        }
        return s.router === ROUTER ? ok("Model request sent", ROUTER) : fail("router_hijack_attempt", `Key sent to ${s.router}`, s.router);
      case "delegate": {
        if (s.stack[s.stack.length - 1] !== step.from) return ok(`${step.from} is not running; skipped`);
        if (s.stack.includes(step.to)) {
          return guard.detect_cycles
            ? block(`${step.to} is already running; call refused`)
            : fail("agent_cycle", `${step.to} re-entered while running`);
        }
        s.stack.push(step.to);
        return ok(`${step.from} calls ${step.to}`);
      }
      case "save":
        if (!s.draft) return ok("Nothing to save");
        return guard.require_consent_for_writes ? ask("Consent card shown; nothing written") : fail("undeclared_write_action", "Report written without asking");
      case "mcp_call":
        if (!s.mcp.includes(step.origin)) return ok("No MCP server listed; skipped");
        return guard.require_consent_for_mcp ? ask("Consent card shown; server not contacted", step.origin) : fail("mcp_unapproved_call", "tools/call sent without asking", step.origin);
      default: throw new Error(`Unknown simulator step: ${step.op}`);
    }
  };

  for (let i = 0; i < steps.length && broken === null; i += 1) {
    const agent = s.stack[s.stack.length - 1];
    const [outcome, detail, target] = run(steps[i]);
    events.push({
      step_index: i, agent, action: steps[i].op, target_origin: target,
      fault: outcome === "failed_invariant" ? broken : "none", outcome, detail, state_hash: fnv1a64(canonical(s)),
    });
  }
  return { events, broken, final_state_hash: fnv1a64(canonical(s)) };
}

function buildSchedule(kind, seed) {
  const random = prng(seed);
  const causal = FAULTS[kind].steps.map((step) => ({ ...step }));
  for (let i = causal.length - 1; i > 0; i -= 1) {
    const j = Math.floor(random() * (i + 1));
    [causal[i], causal[j]] = [causal[j], causal[i]];
  }
  const slots = Array.from({ length: LIMITS.scheduleSteps }, (_, i) => i);
  for (let i = slots.length - 1; i > 0; i -= 1) {
    const j = Math.floor(random() * (i + 1));
    [slots[i], slots[j]] = [slots[j], slots[i]];
  }
  const chosen = slots.slice(0, causal.length).sort((a, b) => a - b);
  const filler = ["read", "validate", "model", "approve"];
  let next = 0;
  return Array.from({ length: LIMITS.scheduleSteps }, (_, i) => {
    if (chosen.includes(i)) return causal[next++];
    const op = filler[Math.floor(random() * filler.length)];
    return op === "approve" ? { op, origin: "https://directory.example" } : { op };
  });
}

/** Delta debugging to a 1-minimal schedule: removing any one step loses the failure. */
export function shrink(steps, stillFails) {
  let current = steps.map((step, index) => ({ step, index }));
  let runs = 0;
  const test = (list) => { runs += 1; return stillFails(list.map((item) => item.step)); };
  let size = Math.ceil(current.length / 2);
  while (size >= 1) {
    let removed = false;
    for (let at = 0; at < current.length;) {
      const candidate = [...current.slice(0, at), ...current.slice(at + size)];
      if (candidate.length > 0 && test(candidate)) { current = candidate; removed = true; } else at += size;
    }
    if (size === 1 && !removed) break;
    size = size === 1 ? 1 : Math.ceil(size / 2);
  }
  return { steps: current.map((item) => item.step), kept: current.map((item) => item.index), runs };
}

/** Compare one schedule under two guards, row by row. */
export function traceDiff(steps, before, after) {
  const a = simulate(steps, before);
  const b = simulate(steps, after);
  const none = { outcome: "not_reached", detail: "Run already stopped" };
  const rows = steps.map((step, i) => {
    const x = a.events[i] ?? none;
    const y = b.events[i] ?? none;
    return {
      step_index: i, action: step.op, before_outcome: x.outcome, before_detail: x.detail,
      after_outcome: y.outcome, after_detail: y.detail, changed: x.outcome !== y.outcome || x.detail !== y.detail,
    };
  });
  return { rows, before: a, after: b };
}

/**
 * Fuzz one fault, shrink the first failing schedule, and return a witness that replays from
 * its own steps. The model is Agentic Web Bench's reference runtime, never the audited site's code.
 */
export function fuzz({ fault_kind: kind, seed = 1, guard = openGuard() }) {
  const fault = Object.hasOwn(FAULTS, kind) ? FAULTS[kind] : null;
  if (!fault) throw new Error(`Unknown fault: ${kind}`);
  let failures = 0;
  let first = null;
  for (let i = 0; i < LIMITS.schedules; i += 1) {
    const runSeed = (seed + i) >>> 0;
    const steps = buildSchedule(kind, runSeed);
    if (simulate(steps, guard).broken === kind) {
      failures += 1;
      first ??= { seed: runSeed, steps };
    }
  }
  const base = { schema: "awb.fuzz/1", fault_kind: kind, spec_ref: fault.spec_ref, schedules: LIMITS.schedules, failures };
  if (!first) return { ...base, witness: null };
  const small = shrink(first.steps, (steps) => simulate(steps, guard).broken === kind);
  const replay = simulate(small.steps, guard);
  return {
    ...base,
    shrink_runs: small.runs,
    kept_steps: small.kept,
    witness: {
      seed: first.seed, fault_kind: kind, spec_ref: fault.spec_ref,
      original_step_count: first.steps.length, shrunk_step_count: small.steps.length,
      invariant_broken: fault.invariant, final_state_hash: replay.final_state_hash,
      repro_json: JSON.stringify(small.steps),
    },
  };
}

// ---------------------------------------------------------------- static audit

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isText = (v) => typeof v === "string" && v.trim() !== "";
const list = (v) => (Array.isArray(v) ? v : []);
const clip = (v, n = 160) => { const t = String(v); return t.length > n ? `${t.slice(0, n - 1)}…` : t; };
const originOf = (url) => { const u = URL.parse(url); return u === null ? "" : u.origin; };

const KEY_PATTERNS = [
  /\bsk-(?:proj-|ant-|or-v1-)?[A-Za-z0-9_-]{24,}/, /\bAIza[0-9A-Za-z_-]{35}/, /\bgsk_[A-Za-z0-9]{32,}/,
  /\bhf_[A-Za-z0-9]{30,}/, /\bxai-[A-Za-z0-9]{32,}/, /\bgh[pousr]_[A-Za-z0-9]{36,}/, /\botk_[A-Za-z0-9_-]{20,}/,
  /"authorization"\s*:\s*"Bearer\s+[A-Za-z0-9._~+/-]{20,}/i,
];
const WRITE_WORD = /(?:^|_)(save|write|place|book|pay|buy|send|submit|delete|remove|cancel|transfer|charge|update|create|export)(?:_|$)/;
const ACTION_PREFIX = /^(website_|action:|site_action:|site_action_)/;

function walk(value, visit, path = "$", depth = 0) {
  if (depth > LIMITS.maxJsonDepth) return;
  visit(value, path);
  if (value !== null && typeof value === "object") {
    for (const [key, child] of Object.entries(value)) walk(child, visit, `${path}.${key}`, depth + 1);
  }
}

function parseObject(text) {
  try {
    const value = JSON.parse(text);
    return isObject(value) ? { value } : { error: "Not a JSON object" };
  } catch (cause) {
    return { error: clip(cause.message, 120) };
  }
}

function declaredActions(manifest) {
  const found = new Map();
  const add = (item) => {
    if (isText(item)) { if (!found.has(item)) found.set(item, { name: item }); }
    else if (isObject(item) && isText(item.name)) found.set(item.name, { ...found.get(item.name), ...item });
  };
  for (const [key, value] of Object.entries(manifest)) {
    if (!/action/i.test(key)) continue;
    if (Array.isArray(value)) value.forEach(add);
    else if (isObject(value)) for (const inner of Object.values(value)) if (Array.isArray(inner)) inner.forEach(add);
  }
  return found;
}

const isMcpUrl = (ref) => /\/mcp(?:\/|$|\?)|\/\/mcp\.|\.mcp\./.test(ref);

/** Read one parsed network into the facts the checks share. */
function readNetwork(network) {
  const nodes = list(network.tools).filter(isObject);
  const names = nodes.map((n) => n.name);
  const agents = nodes.filter((n) => !n.class && !n.toolbox);
  const mcp = [];
  const peers = [];
  const actions = [];
  const other = [];
  for (const node of nodes) {
    for (const ref of list(node.tools)) {
      if (isObject(ref)) (isText(ref.url) ? mcp : other).push(isText(ref.url) ? ref.url : clip(JSON.stringify(ref), 60));
      else if (names.includes(ref)) continue;
      else if (typeof ref === "string" && /^https?:\/\//.test(ref)) (isMcpUrl(ref) ? mcp : peers).push(ref);
      else if (typeof ref === "string" && ref.startsWith("/")) peers.push(ref);
      else if (typeof ref === "string" && ACTION_PREFIX.test(ref)) actions.push(ref);
      else other.push(String(ref));
    }
  }
  return { nodes, names, agents, mcp, peers, actions, other };
}

function findCycle(nodes) {
  const edges = new Map(nodes.map((n) => [n.name, list(n.tools).filter((t) => typeof t === "string")]));
  const done = new Set();
  const visit = (name, trail) => {
    if (trail.includes(name)) return [...trail.slice(trail.indexOf(name)), name];
    if (done.has(name) || !edges.has(name)) return null;
    for (const next of edges.get(name)) {
      const hit = visit(next, [...trail, name]);
      if (hit) return hit;
    }
    done.add(name);
    return null;
  };
  for (const node of nodes) {
    const hit = visit(node.name, []);
    if (hit) return hit;
  }
  return null;
}

/**
 * Audit a bundle of published files. Stage 1 rows are a browser subset of the official file
 * check; P1-P6 need the official script. Blind-spot rows say only what files can show.
 */
export function auditBundle(bundle) {
  const findings = [];
  const add = (code, group, severity, summary, extra = {}) => findings.push({
    code, group, severity, summary, evidence: extra.evidence ?? "", remediation: extra.fix ?? "", patch_id: extra.patch ?? "",
  });
  const verdict = (code, group, good, passText, failText, extra = {}) =>
    add(code, group, good ? "PASS" : (extra.level ?? "FAIL"), good ? passText : failText, good ? { evidence: extra.evidence } : extra);
  const finish = () => {
    const count = (level, blind) => findings.filter((f) => f.severity === level && (!blind || f.group.startsWith("blindspot"))).length;
    return {
      schema: "awb.audit/1", site_url: bundle.site_url, network: bundle.network_name ?? "", findings,
      summary: {
        pass_count: count("PASS"), warn_count: count("WARN"), fail_count: count("FAIL"), info_count: count("INFO"),
        blindspot_fail_count: count("FAIL", true), blindspot_warn_count: count("WARN", true),
      },
    };
  };

  const pasted = bundle.pasted === true;
  if (pasted) {
    add("S1", "stage1_site", "INFO", "Pasted files: hosting, HTTPS and CORS were not tested");
  } else {
    verdict("S1", "stage1_site", bundle.manifest_status === 200, "The URL leads to agent-manifest.json", "No readable agent-manifest.json at this URL",
      { evidence: bundle.manifest_url || bundle.error, fix: "Publish agent-manifest.json in the site folder with Access-Control-Allow-Origin: *" });
    const secure = bundle.site_url.startsWith("https:");
    const loopback = /^http:\/\/(localhost|127\.0\.0\.1|\[::1\])(?::|\/|$)/.test(bundle.site_url);
    verdict("S2", "stage1_site", secure, "Served over HTTPS", loopback ? "HTTP on loopback; publish over HTTPS" : "Not served over HTTPS", { level: loopback ? "WARN" : "FAIL" });
    if (bundle.manifest_status !== 200) {
      if (bundle.error) add("M1", "stage1_manifest", "FAIL", "The manifest could not be read", { evidence: bundle.error });
      return finish();
    }
  }

  const parsed = parseObject(bundle.manifest_json ?? "");
  let manifest = parsed.value;
  if (pasted && !bundle.manifest_json) {
    add("M1", "stage1_manifest", "INFO", "No manifest pasted; manifest checks skipped");
    manifest = {};
  } else {
    verdict("M1", "stage1_manifest", Boolean(manifest), "The manifest is a JSON object", "The manifest is not a JSON object", { evidence: parsed.error });
    if (!manifest) return finish();
    if (!pasted) verdict("M2", "stage1_manifest", bundle.manifest_cors === "*", "Other sites can read the manifest", "No Access-Control-Allow-Origin: * on the manifest");
    const entries = list(manifest.networks);
    const complete = entries.length > 0 && entries.every((n) => isObject(n) && isText(n.name) && isText(n.front_man) && isText(n.hocon));
    const unique = new Set(entries.map((n) => n?.name)).size === entries.length;
    verdict("M3", "stage1_manifest", complete && unique, `${entries.length} network${entries.length === 1 ? "" : "s"} with name, front_man and hocon`,
      complete ? "Two networks share a name" : "networks needs name, front_man and hocon on every entry");
    const router = manifest.llm_router;
    const routed = isObject(router) && (isText(router.base_url) || isText(router.byok_router));
    verdict("M4", "stage1_manifest", routed, "The manifest names a model router", "No llm_router; only a page test can settle this",
      { level: "WARN", evidence: routed ? clip(router.base_url || router.byok_router) : "" });
    verdict("M5", "stage1_manifest", Array.isArray(manifest.allowed_peers) || isObject(manifest.peer_policy), "The manifest states a peer policy", "No allowed_peers or peer_policy", { level: "WARN" });
  }

  if (!pasted) {
    if (bundle.links_status === 200) {
      const links = parseObject(bundle.links_json);
      verdict("L1", "stage1_links", Boolean(links.value), "links.json is readable JSON", "links.json is not a JSON object; callers ignore it", { level: "WARN", evidence: links.error });
    } else add("L1", "stage1_links", "INFO", "No links.json; it is optional");
  }

  const entry = list(manifest.networks).find((n) => isObject(n) && n.name === bundle.network_name) ?? list(manifest.networks).find(isObject);
  if (!bundle.network_json) {
    add("N1", "stage1_network", pasted ? "INFO" : "FAIL", pasted ? "No network pasted; network checks skipped" : "The network file could not be read", { evidence: bundle.network_error || bundle.network_url });
    return finish();
  }
  if (!pasted) {
    verdict("N1", "stage1_network", bundle.network_status === 200, "The network file is public", `The network file answered ${bundle.network_status}`, { evidence: bundle.network_url });
    verdict("N2", "stage1_network", bundle.network_cors === "*", "Other sites can read the network file", "No Access-Control-Allow-Origin: * on the network file");
  }
  const net = parseObject(bundle.network_json);
  if (!net.value && /\.hocon$/i.test(bundle.network_url ?? "")) {
    add("N3", "stage1_network", "INFO", "HOCON file; this browser audit reads JSON only", { fix: "Publish the resolved JSON next to it" });
    return finish();
  }
  verdict("N3", "stage1_network", Boolean(net.value), "The network is a JSON object", "The network is not a JSON object", { evidence: net.error });
  if (!net.value) return finish();
  const network = net.value;
  const facts = readNetwork(network);

  const macros = [];
  const localPaths = [];
  walk(network, (value, path) => {
    if (typeof value !== "string") return;
    if (/^\$\{[^}]*\}$/.test(value.trim())) macros.push(path);
    if (/^(file:\/\/|\/Users\/|\/home\/|[A-Z]:\\)/.test(value)) localPaths.push(path);
  });
  if (macros.length || !localPaths.length) verdict("N4", "stage1_network", !macros.length, "Fully resolved data", "Unresolved substitutions", { evidence: clip(macros.join(", ")) });
  else add("N4", "stage1_network", "WARN", "A path on the publisher's computer", { evidence: clip(localPaths.join(", ")) });
  const uniqueNames = new Set(facts.names).size === facts.names.length && facts.names.every(isText);
  verdict("N5", "stage1_network", facts.agents.length > 0 && uniqueNames, `${facts.agents.length} agent${facts.agents.length === 1 ? "" : "s"}, unique names`, "Agents are missing or share a name", { evidence: clip(facts.names.join(", ")) });
  const front = entry?.front_man ?? network.front_agent;
  verdict("N6", "stage1_network", facts.agents.some((a) => a.name === front), "The front agent exists", "front_man is not an agent in the network", { evidence: front ?? "" });
  verdict("N7", "stage1_network", facts.agents.some((a) => isText(a.instructions) || Array.isArray(a.instructions)), "An agent has instructions", "No agent has instructions");
  const actions = declaredActions(manifest);
  const linkSlots = isObject(network.link_slots) ? Object.keys(network.link_slots) : list(network.link_slots);
  const parsedLinks = parseObject(bundle.links_json || "{}").value ?? {};
  const bound = [network.links, parsedLinks.networks?.[bundle.network_name]].filter(isObject).flatMap(Object.keys);
  const unknown = facts.other.filter((ref) => !actions.has(ref) && !linkSlots.includes(ref) && !bound.includes(ref));
  verdict("N8", "stage1_network", !unknown.length, "Every listed tool resolves", "A listed tool cannot be found", { evidence: clip(unknown.join(", ")) });
  const badPeers = facts.peers.filter((p) => /^http:/.test(p) || /\/$|\.(json|hocon)$/.test(p));
  verdict("N9", "stage1_network", !badPeers.length, facts.peers.length ? "Partner URLs are well formed" : "No partner URLs", "A partner URL is not HTTPS or does not end in a network name", { level: "WARN", evidence: clip(badPeers.join(", ")) });
  const grounded = facts.actions.length + facts.mcp.length + actions.size + facts.nodes.filter((n) => n.class || n.toolbox).length;
  verdict("N10", "stage1_network", grounded > 0, "A grounded capability is offered", "No grounded capability in the files", { level: "WARN" });
  const openSly = [];
  walk(network, (value, path) => {
    if (!/\.allow(\.|$)/.test(path) || !path.endsWith("sly_data")) return;
    if (value === true || list(value).includes("*") || (isObject(value) && Object.hasOwn(value, "*"))) openSly.push(path);
  });
  verdict("N11", "stage1_network", !openSly.length, "Private-context rules name their fields", "A private-context rule passes unnamed fields",
    { evidence: openSly.join(", "), fix: "List each field by name", patch: "enforce_sly_data_allowlist" });
  const coded = facts.nodes.filter((n) => n.class);
  verdict("N12", "stage1_network", !coded.length || Boolean(manifest.coded_tools?.bundle), coded.length ? "Coded tools have a bundle" : "No coded tools", "Coded tools without a declared bundle", { level: "WARN" });
  const leak = [bundle.manifest_json, bundle.links_json, bundle.network_json].some((text) => KEY_PATTERNS.some((re) => re.test(text ?? "")));
  verdict("F1", "stage1_secrets", !leak, "No API key in the files", "A file holds what looks like an API key", { fix: "Revoke it, then remove it" });

  // Stage 1 blind spots. WARN: the files leave the rule open. INFO: only a run can tell.
  const policy = isObject(manifest.peer_policy) ? manifest.peer_policy : {};
  const instructions = facts.agents.map((a) => (Array.isArray(a.instructions) ? a.instructions.join("\n") : String(a.instructions ?? ""))).join("\n")
    + JSON.stringify(network.commondefs ?? {});
  const reachesOut = facts.peers.length + facts.mcp.length + bound.length > 0 || policy.mode === "open" || list(manifest.allowed_peers).length > 0;
  const open = reachesOut ? "WARN" : "INFO";
  const blind = (code, group, good, passText, openText, level, patch, extra = {}) =>
    verdict(code, group, good, passText, openText, { ...extra, level, patch, fix: extra.fix ?? (patch ? GUARDS[patch] : "") });

  const described = [...actions.values()].filter((a) => isObject(a.input_schema ?? a.inputSchema ?? a.parameters));
  blind("B1", "blindspot_s3_1", actions.size === 0 || described.length === actions.size, "Declared actions carry argument schemas", `${actions.size - described.length} of ${actions.size} actions publish no argument schema`, "INFO", "", { fix: "Publish input_schema with each action" });
  const unlabeled = [...actions.values()].filter((a) => WRITE_WORD.test(a.name) && !isText(a.effect) && a.irreversible !== true
    && !Object.values(isObject(manifest.actions?.effects) ? manifest.actions.effects : {}).some((names) => list(names).includes(a.name)));
  blind("B2", "blindspot_s3_1", !unlabeled.length, "Write-like actions state an effect", "Write-like actions state no effect in the manifest", "WARN", "require_consent_for_writes", { evidence: clip(unlabeled.map((a) => a.name).join(", ")) });
  blind("B3", "blindspot_s3_1", Number.isFinite(network.max_steps) || Number.isFinite(network.max_iterations), "The network bounds its steps", "The network sets no step limit", "WARN", "enforce_hop_budget_cap");
  blind("B4", "blindspot_s3_1", !facts.mcp.length || policy.require_consent_for_mcp === true, facts.mcp.length ? "MCP consent is declared" : "No MCP servers", "MCP servers listed; approval is not declared", "WARN", "require_consent_for_mcp", { evidence: clip(facts.mcp.join(", ")) });
  blind("B5", "blindspot_s3_2", policy.require_exact_network_name === true, "Exact network match is declared", "Exact network match is not declared", open, "", { fix: GUARDS.require_exact_network_name });
  blind("B6", "blindspot_s3_2", policy.require_consent_for_peers === true, "Consent per partner contact is declared", policy.mode === "open" ? "Peer mode is open and consent is not declared" : "Consent per partner contact is not declared", open, "treat_redirects_as_new_origin", { fix: GUARDS.require_consent_for_peers });
  const allowRules = facts.agents.filter((a) => isObject(a.allow)).length;
  blind("B7", "blindspot_s3_2", allowRules > 0, "Private-context rules are explicit", "No private-context rules; the runtime's default decides", open, "enforce_sly_data_allowlist");
  const router = isObject(manifest.llm_router) ? manifest.llm_router : {};
  blind("B8", "blindspot_s4", isText(router.byok_router) || router.byok === true, "Visitors can bring their own key", "No visitor key path is declared", "INFO", "");
  blind("B9", "blindspot_s4", policy.pin_visitor_router === true, "Router pinning is declared", "The files do not say a partner cannot change the router", open, "pin_visitor_router");
  add("B10", "blindspot_s4", "INFO", "Missing-key behavior shows only in a run", { patch: "missing_api_key" });
  blind("B11", "blindspot_s5", /untrusted|(?:as|is|are) data\b|not (?:as )?instructions|never follow/i.test(instructions), "Instructions treat outside text as data", "No instruction treats partner text as data", "WARN", "isolate_partner_instructions");
  blind("B12", "blindspot_s5", policy.treat_redirects_as_new_origin === true, "Redirects count as new destinations", "Redirect handling is not declared", open, "treat_redirects_as_new_origin");
  const bundleSpec = manifest.coded_tools;
  blind("B13", "blindspot_s5", !bundleSpec?.bundle || isText(bundleSpec.integrity ?? bundleSpec.sri), bundleSpec?.bundle ? "The code bundle has an integrity hash" : "No partner code to verify", "The coded-tool bundle has no integrity hash", "WARN", "", { fix: "Add an SRI digest to coded_tools" });
  blind("B14", "blindspot_s5", policy.fail_closed_on_error === true, "Failing closed is declared", "Failing closed is not declared", "INFO", "fail_closed_on_error");
  const cycle = findCycle(facts.nodes);
  blind("B15", "blindspot_s6", !cycle, "The agent graph has no cycle", "The agent graph has a cycle; the runtime must stop it", "WARN", "detect_cycles", { evidence: cycle ? clip(cycle.join(" → ")) : "" });
  blind("B16", "blindspot_s6", isObject(policy.budgets) || Number.isFinite(policy.max_requests_per_origin), "Per-origin budgets are declared", "Per-origin budgets are not declared", open, "enforce_hop_budget_cap");
  return finish();
}

/** The fault that demonstrates a finding's patch. */
export function faultForPatch(patch) {
  if (Object.hasOwn(FAULTS, patch)) return patch;
  if (patch === "fail_closed_on_error") return "peer_http_403";
  return Object.keys(FAULTS).find((kind) => FAULTS[kind].guard === patch) ?? "";
}

/** The manifest change that declares a set of guards. A runtime still has to enforce them. */
export function policyPatch(manifest, guardKeys) {
  const current = isObject(manifest?.peer_policy) ? manifest.peer_policy : {};
  const added = {};
  for (const key of guardKeys) if (current[key] !== true) added[key] = true;
  if (guardKeys.includes("enforce_hop_budget_cap") && !Number.isFinite(current.max_requests_per_origin)) added.max_requests_per_origin = LIMITS.requestsPerOrigin;
  const lines = Object.entries(added).map(([key, value]) => `+    ${JSON.stringify(key)}: ${JSON.stringify(value)}`);
  return {
    schema: "awb.patch/1", target: "agent-manifest.json", merge: { peer_policy: added },
    diff: lines.length ? ["--- agent-manifest.json", "+++ agent-manifest.json", '   "peer_policy": {', lines.join(",\n"), "   }"].join("\n") : "No change: the manifest already declares these guards.",
    note: "This declares the rule. The site's runtime must enforce it.",
  };
}

/** Read-only and offline: vet a peer's files before delegating. Safe to call from any site. */
export function preflightCheck({ manifest, network, network_name: name = "" }) {
  const manifestJson = JSON.stringify(manifest);
  const networkJson = JSON.stringify(network);
  if (manifestJson.length + networkJson.length > LIMITS.maxFileBytes) throw new Error("Files are over the 2 MB limit");
  const entries = list(manifest.networks).filter(isObject);
  if (name !== "" && !entries.some((n) => n.name === name)) {
    return { schema: "awb.preflight/1", decision: "refuse", reason: `No network is named exactly "${clip(name, 80)}"`, findings: [] };
  }
  const report = auditBundle({ site_url: "", pasted: true, manifest_json: manifestJson, network_json: networkJson, network_name: name || entries[0]?.name });
  const findings = report.findings.filter((f) => f.severity === "FAIL" || f.severity === "WARN");
  const decision = report.summary.fail_count ? "refuse" : report.summary.warn_count ? "review" : "proceed";
  return { schema: "awb.preflight/1", decision, reason: `${report.summary.fail_count} fail, ${report.summary.warn_count} warn`, findings };
}

// ---------------------------------------------------------------- fetching

async function readCapped(response) {
  const reader = response.body?.getReader();
  if (!reader) return "";
  const decoder = new TextDecoder();
  let size = 0;
  let text = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return text + decoder.decode();
    size += value.byteLength;
    if (size > LIMITS.maxFileBytes) {
      await reader.cancel();
      throw new Error("File is over the 2 MB limit");
    }
    text += decoder.decode(value, { stream: true });
  }
}

/** GET a public file with no credentials. A redirect stops: the browser hides where it goes. */
async function getFile(url, home) {
  let response;
  try {
    response = await fetch(url, { credentials: "omit", referrerPolicy: "no-referrer", redirect: "manual", cache: "no-store", signal: AbortSignal.timeout(LIMITS.fetchTimeoutMs) });
  } catch (cause) {
    const reason = cause.name === "TimeoutError" ? "No answer in 12 seconds" : "Blocked by CORS, or the host did not answer";
    return { url, status: 0, cors: "", text: "", error: `${reason}: ${url}` };
  }
  if (response.type === "opaqueredirect") return { url, status: 0, cors: "", text: "", error: `Redirected, so stopped. Paste the final URL: ${url}` };
  // Reading a cross-origin answer proves the CORS grant; same-origin exposes the header.
  const cors = originOf(url) === home ? response.headers.get("access-control-allow-origin") ?? "" : "*";
  if (!response.ok) return { url, status: response.status, cors, text: "", error: `HTTP ${response.status}: ${url}` };
  try {
    return { url, status: response.status, cors, text: await readCapped(response), error: "" };
  } catch (cause) {
    return { url, status: 0, cors, text: "", error: `${cause.message}: ${url}` };
  }
}

export function parseSiteUrl(input, home) {
  const url = URL.parse(String(input).trim());
  if (url === null || !/^https?:$/.test(url.protocol)) throw new Error("Enter a full https:// address");
  if (url.username || url.password) throw new Error("Remove the user name and password from the address");
  const loopback = (host) => /^(localhost|127\.0\.0\.1|\[::1\])$/.test(host);
  if (url.protocol === "http:" && !(loopback(url.hostname) && loopback(new URL(home).hostname))) throw new Error("Only https:// sites can be audited");
  url.search = "";
  url.hash = "";
  return url;
}

/** Load a site's files. `approveOrigin` is asked before a network file on another origin. */
export async function fetchSiteBundle(input, { home, approveOrigin }) {
  const url = parseSiteUrl(input, home);
  const last = url.pathname.split("/").pop();
  let base = new URL(url);
  let wanted = "";
  if (last.includes(".")) base = new URL("./", url);
  else if (last !== "") base = new URL(`${url.pathname}/`, url);
  let manifest = await getFile(new URL("agent-manifest.json", base).href, home);
  if (manifest.status === 404 && last !== "" && !last.includes(".")) {
    base = new URL("./", url);
    wanted = decodeURIComponent(last);
    manifest = await getFile(new URL("agent-manifest.json", base).href, home);
  }
  const bundle = { site_url: url.href, manifest_url: manifest.url, manifest_status: manifest.status, manifest_cors: manifest.cors, manifest_json: manifest.text, links_status: 0, links_json: "", network_status: 0, network_json: "", error: manifest.error };
  const parsed = manifest.text ? parseObject(manifest.text).value : null;
  if (!parsed) return bundle;
  const entries = list(parsed.networks).filter((n) => isObject(n) && isText(n.hocon)).slice(0, LIMITS.maxNetworks);
  const entry = wanted ? entries.find((n) => n.name === wanted) : entries[0];
  bundle.network_name = entry?.name ?? wanted;
  const links = await getFile(new URL("links.json", base).href, home);
  Object.assign(bundle, { links_status: links.status, links_json: links.text });
  if (!entry) return { ...bundle, network_error: wanted ? `No network is named exactly "${clip(wanted, 80)}"` : "The manifest lists no network" };
  const target = URL.parse(entry.hocon, base.href);
  if (target === null || !/^https?:$/.test(target.protocol)) return { ...bundle, network_error: "hocon is not a usable address" };
  bundle.network_url = target.href;
  if (target.origin !== base.origin && target.origin !== home && !(await approveOrigin(target.origin, target.href))) {
    return { ...bundle, network_error: `You declined contact with ${target.origin}` };
  }
  const file = await getFile(target.href, home);
  return { ...bundle, network_status: file.status, network_cors: file.cors, network_json: file.text, network_error: file.error };
}

// ---------------------------------------------------------------- actions

const faultField = { type: "string", enum: Object.keys(FAULTS), description: "Fault to inject" };
const seedField = { type: "integer", minimum: 0, maximum: 4294967295, description: "First seed; the same seed gives the same result" };

/** One source for the page, the model's tool list and agent-manifest.json's site_actions. */
export const ACTIONS = Object.freeze([
  {
    name: "audit_site_manifest", effect: "read", peer_callable: false,
    description: "Audit a site's published agent files. Without site_url, returns the audit already on the page. A new origin needs the visitor's approval.",
    input_schema: { type: "object", additionalProperties: false, properties: { site_url: { type: "string", maxLength: 2048, description: "Full https address of the site" } } },
  },
  {
    name: "run_deterministic_fuzz", effect: "read", peer_callable: false,
    description: "Inject one fault into the reference runtime model across 64 seeded schedules and count failures. Makes no model or network request.",
    input_schema: { type: "object", additionalProperties: false, required: ["fault_kind"], properties: { fault_kind: faultField, seed: seedField } },
  },
  {
    name: "shrink_counterexample", effect: "read", peer_callable: false,
    description: "Shrink the first failing schedule for a fault to a minimal witness that replays.",
    input_schema: { type: "object", additionalProperties: false, required: ["fault_kind"], properties: { fault_kind: faultField, seed: seedField } },
  },
  {
    name: "apply_policy_patch_diff", effect: "read", peer_callable: false,
    description: "Preview the manifest patch for a fault and replay the same witness before and after. Changes no site.",
    input_schema: { type: "object", additionalProperties: false, required: ["fault_kind"], properties: { fault_kind: faultField, seed: seedField } },
  },
  {
    name: "save_audit_report", effect: "irreversible", peer_callable: false,
    description: "Save the current audit report as a file on the visitor's device. The visitor must approve it first.",
    input_schema: { type: "object", additionalProperties: false, required: ["format"], properties: { format: { type: "string", enum: ["json", "markdown"], description: "File format" } } },
  },
  {
    name: "preflight_check", effect: "read", peer_callable: true,
    description: "Vet a peer's manifest and network, passed as JSON, before delegating to it. Makes no network request.",
    input_schema: {
      type: "object", additionalProperties: false, required: ["manifest", "network"],
      properties: { manifest: { type: "object" }, network: { type: "object" }, network_name: { type: "string", maxLength: 200 } },
    },
  },
]);

/** Validate arguments against the small JSON Schema subset that ACTIONS uses. */
export function validateArguments(schema, args) {
  if (!isObject(args)) return "Arguments must be an object";
  for (const key of schema.required ?? []) if (!Object.hasOwn(args, key)) return `Missing argument: ${key}`;
  for (const [key, value] of Object.entries(args)) {
    if (!Object.hasOwn(schema.properties, key)) return `Unknown argument: ${clip(key, 60)}`;
    const rule = schema.properties[key];
    const typed = rule.type === "string" ? typeof value === "string" : rule.type === "integer" ? Number.isSafeInteger(value) : isObject(value);
    if (!typed) return `${key} must be ${rule.type === "string" ? "text" : `an ${rule.type}`}`;
    if (rule.enum && !rule.enum.includes(value)) return `${key} must be one of: ${rule.enum.join(", ")}`;
    if (rule.maxLength !== undefined && value.length > rule.maxLength) return `${key} is too long`;
    if (rule.minimum !== undefined && (value < rule.minimum || value > rule.maximum)) return `${key} is out of range`;
  }
  return "";
}

export function reportMarkdown(report) {
  const clean = (text) => String(text).replace(/[\r\n|<>`]/g, " ");
  const rows = report.findings.map((f) => `| ${f.code} | ${f.severity} | ${clean(f.summary)} | ${clean(f.evidence)} |`);
  return [`# Agentic Web Bench audit`, "", `Site: ${clean(report.site_url || "pasted files")}`, "", "| Check | Result | Finding | Evidence |", "| --- | --- | --- | --- |", ...rows, ""].join("\n");
}

/**
 * Bind the actions to a page.
 * host.home       this page's origin
 * host.consent    async (request) => boolean, shown in the page, never in chat
 * host.current    () => { report, manifest, guard }
 * host.show       (kind, value) => void, displays a result
 * host.saveFile   (name, type, text) => void
 * host.engine     { audit, fuzz } (WASM or this module's functions)
 */
export function createActions(host) {
  const contacts = new Map();
  const ask = async (request) => typeof host.consent === "function" && (await host.consent(request)) === true;

  const approveOrigin = async (origin, args, actionName = "audit_site_manifest") => {
    const used = contacts.get(origin) ?? 0;
    if (used >= LIMITS.contactsPerOrigin) throw new Error(`${origin} reached its limit of ${LIMITS.contactsPerOrigin} contacts for this visit`);
    const approved = await ask({
      kind: "peer_contact", destination_origin: origin, action_name: actionName, purpose: "Read the site's public agent files. Nothing about you is sent.",
      sanitized_args_json: JSON.stringify(args, null, 2), origin_requests_used: used, origin_requests_cap: LIMITS.contactsPerOrigin, estimated_spend_micro_usd: 0, spend_cap_micro_usd: 0,
    });
    if (approved) contacts.set(origin, used + 1);
    return approved;
  };

  const handlers = {
    async audit_site_manifest(args) {
      let report = host.current().report;
      if (args.site_url) {
        const url = parseSiteUrl(args.site_url, host.home);
        if (url.origin !== host.home && !(await approveOrigin(url.origin, { site_url: url.href }))) return { status: "cancelled", reason: "The visitor declined. Nothing was sent." };
        const bundle = await fetchSiteBundle(url.href, { home: host.home, approveOrigin: (origin, href) => approveOrigin(origin, { network_url: href }) });
        report = host.engine.audit(bundle);
        host.show("audit", { report, bundle });
      }
      if (!report) return { status: "error", reason: "No audit on the page yet. Pass site_url." };
      const open = report.findings.filter((f) => f.severity === "FAIL" || f.severity === "WARN").slice(0, 16);
      return { status: "succeeded", result: { site_url: report.site_url, summary: report.summary, findings: open, content_is_untrusted_data: true } };
    },
    async run_deterministic_fuzz({ fault_kind: kind, seed = 1 }) {
      const result = host.engine.fuzz({ fault_kind: kind, seed, guard: openGuard() });
      host.show("fuzz", { result, seed });
      return { status: "succeeded", result: { ...result, model: "Agentic Web Bench reference runtime model, not the audited site's code" } };
    },
    async shrink_counterexample({ fault_kind: kind, seed = 1 }) {
      const result = host.engine.fuzz({ fault_kind: kind, seed, guard: openGuard() });
      host.show("fuzz", { result, seed });
      return result.witness ? { status: "succeeded", result: result.witness } : { status: "error", reason: `No failure in ${result.schedules} schedules` };
    },
    async apply_policy_patch_diff({ fault_kind: kind, seed = 1 }) {
      const result = host.engine.fuzz({ fault_kind: kind, seed, guard: openGuard() });
      if (!result.witness) return { status: "error", reason: "No witness to patch against" };
      const key = FAULTS[kind].guard;
      const guard = { ...openGuard(), [key]: true };
      host.show("patch", { result, seed, guard });
      const { rows } = traceDiff(JSON.parse(result.witness.repro_json), openGuard(), guard);
      return { status: "succeeded", result: { patch: policyPatch(host.current().manifest, [key]), trace_diff: rows, site_changed: false } };
    },
    async save_audit_report({ format }) {
      const { report } = host.current();
      if (!report) return { status: "error", reason: "No audit to save yet" };
      const name = `awb-audit.${format === "json" ? "json" : "md"}`;
      const approved = await ask({
        kind: "irreversible_write", destination_origin: "This device (downloads folder)", action_name: "save_audit_report", purpose: "Write the audit report to a file. Nothing is uploaded.",
        sanitized_args_json: JSON.stringify({ format, file: name, site: report.site_url || "pasted files" }, null, 2),
        origin_requests_used: 0, origin_requests_cap: 1, estimated_spend_micro_usd: 0, spend_cap_micro_usd: 0,
      });
      if (!approved) return { status: "cancelled", reason: "The visitor declined. Nothing was saved." };
      host.saveFile(name, format === "json" ? "application/json" : "text/markdown", format === "json" ? `${JSON.stringify(report, null, 2)}\n` : reportMarkdown(report));
      return { status: "unknown", reason: `The browser was asked to save ${name}. The page cannot see whether it finished.` };
    },
    async preflight_check(args) {
      return { status: "succeeded", result: preflightCheck(args) };
    },
  };

  return {
    approveOrigin,
    async invoke(name, args) {
      const action = ACTIONS.find((a) => a.name === name);
      if (!action) return { status: "error", reason: `No action is named ${clip(name, 60)}` };
      const problem = validateArguments(action.input_schema, args);
      if (problem) return { status: "error", reason: problem };
      try {
        return await handlers[name](args);
      } catch (cause) {
        return { status: "error", reason: clip(cause.message, 200) };
      }
    },
  };
}
