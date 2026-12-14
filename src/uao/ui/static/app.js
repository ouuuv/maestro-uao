// UAO admin console (Work ID UAO-X05-001, ADR-0013, ADR-0025).
// Security rules checked by tests/distributed/test_ui_api.py: the DOM is built with textContent/attributes only
// (no innerHTML, no eval), the token lives in sessionStorage only (never localStorage or cookies), and every
// request goes to API v1 on the same origin. Authorization is decided by the control plane, never here.
import { MESSAGES } from "./i18n.js";

// Every API call the console can make. The test checks each entry against the control-plane router.
export const ENDPOINTS = Object.freeze({
  whoami: ["GET", "/v1/whoami"],
  cluster: ["GET", "/v1/cluster"],
  nodes: ["GET", "/v1/nodes"],
  drain: ["POST", "/v1/admin/nodes/{node_id}/drain"],
  workflows: ["GET", "/v1/workflows"],
  workflow: ["GET", "/v1/workflows/{wid}"],
  pause: ["POST", "/v1/workflows/{wid}/pause"],
  resume: ["POST", "/v1/workflows/{wid}/resume"],
  cancel: ["POST", "/v1/workflows/{wid}/cancel"],
  approvals: ["GET", "/v1/approvals"],
  decide: ["POST", "/v1/approvals/{aid}/decide"],
  dlq: ["GET", "/v1/dlq"],
  replay: ["POST", "/v1/dlq/{dl_id}/replay"],
  audit: ["GET", "/v1/audit"],
  auditVerify: ["GET", "/v1/audit/verify"],
});

const TOKEN_KEY = "uao.token";
const LANG_KEY = "uao.lang";
const TERMINAL = new Set(["SUCCEEDED", "FAILED", "CANCELED"]);
const AUDIT_PAGE = 100;

let lang = sessionStorage.getItem(LANG_KEY) === "en" ? "en" : "ar";
let current = "overview";
let me = null;
let selectedWf = null;

const $ = (id) => document.getElementById(id);

export function t(key, vars = {}) {
  const s = MESSAGES[lang]?.[key] ?? MESSAGES.ar[key] ?? key;
  return s.replace(/\{(\w+)\}/g, (_, k) => (k in vars ? String(vars[k]) : ""));
}

function el(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "text") n.textContent = String(v);
    else if (k === "on") for (const [ev, fn] of Object.entries(v)) n.addEventListener(ev, fn);
    else n.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children) {
    if (c !== null && c !== undefined) n.append(c instanceof Node ? c : String(c));
  }
  return n;
}

class ApiError extends Error {
  constructor(status, code, message) {
    super(message || code);
    this.status = status;
    this.code = code;
  }
}

async function api(name, params = {}, { body, query } = {}) {
  const [method, pattern] = ENDPOINTS[name];
  let path = pattern.replace(/\{(\w+)\}/g, (_, k) => encodeURIComponent(String(params[k])));
  if (query) {
    const qs = new URLSearchParams(Object.entries(query).filter(([, v]) => v !== "" && v !== null && v !== undefined));
    if (qs.toString()) path += "?" + qs.toString();
  }
  const headers = { Accept: "application/json" };
  const token = sessionStorage.getItem(TOKEN_KEY);
  if (token) headers.Authorization = "Bearer " + token;
  if (method !== "GET") headers["Content-Type"] = "application/json";
  let r;
  try {
    r = await fetch(path, {
      method, headers, body: method === "GET" ? undefined : JSON.stringify(body || {}),
      credentials: "omit", cache: "no-store", redirect: "error",
    });
  } catch {
    throw new ApiError(0, "network", t("err_network"));
  }
  let payload = null;
  try {
    payload = await r.json();
  } catch {
    payload = null;
  }
  if (!r.ok) throw new ApiError(r.status, payload?.error || "error", payload?.message || payload?.error || r.statusText);
  return payload;
}

// ------------------------------------------------------------------ feedback (live regions)
function say(msg) {
  $("alert").textContent = "";
  $("status").textContent = msg;
}

function fail(e) {
  $("status").textContent = "";
  if (e.status === 401) {
    signOut();
    $("alert").textContent = t("err_auth");
    return;
  }
  if (e.status === 403) $("alert").textContent = t("err_forbidden", { msg: e.message });
  else if (e.status === 0) $("alert").textContent = t("err_network");
  else $("alert").textContent = t("err_generic", { status: e.status ?? "?", msg: e.message });
}

async function run(what, fn) {
  try {
    await fn();
    say(t("done", { what }));
    return true;
  } catch (e) {
    fail(e);
    return false;
  }
}

// ------------------------------------------------------------------ rendering helpers
function time(ts) {
  if (!ts) return "—";
  const iso = new Date(Number(ts) * 1000).toISOString();
  return el("time", { datetime: iso, text: iso.replace("T", " ").slice(0, 19) + "Z" });
}

function badge(status) {
  return el("span", { class: "badge badge-" + String(status || "").toLowerCase(), text: status || "—" });
}

function button(labelKey, nameKey, id, fn, cls) {
  // the accessible name contains the visible label (WCAG 2.5.3) plus the row identifier
  return el("button", { type: "button", class: cls, "aria-label": t(nameKey, { id }), on: { click: fn } }, t(labelKey));
}

function table(caption, cols, rows, render) {
  if (!rows || !rows.length) return el("p", { class: "empty", text: t("empty") });
  const head = el("thead", {}, el("tr", {}, ...cols.map((c) => el("th", { scope: "col", text: t(c) }))));
  const body = el("tbody", {}, ...rows.map((r) => el("tr", {}, ...render(r).map((cell) => el("td", {}, cell)))));
  return el("div", { class: "table-wrap", role: "region", "aria-label": caption, tabindex: "0" },
    el("table", {}, el("caption", { text: caption }), head, body));
}

// ------------------------------------------------------------------ views
const VIEWS = {
  async overview() {
    const c = await api("cluster");
    const owners = [...new Set(c.partitions.map((p) => p.owner).filter(Boolean))].join(", ") || "—";
    const owned = c.partitions.filter((p) => p.owner && p.lease_until > c.now).length;
    $("overview-body").replaceChildren(
      table(t("members"), ["col_member", "col_address", "col_version", "col_last_seen"], c.members,
        (m) => [m.member_id, m.address, m.version, time(m.last_seen)]),
      el("h3", { text: t("partitions") }),
      el("p", { id: "partitions-summary", text: t("partitions_summary", { held: owned, total: c.partitions.length, owners }) }),
    );
  },

  async nodes() {
    const rows = await api("nodes");
    $("nodes-body").replaceChildren(table(t("tab_nodes"),
      ["col_node", "col_tenant", "col_pool", "col_status", "col_capabilities", "col_running", "col_heartbeat", "col_actions"],
      rows, (n) => [n.node_id, n.tenant_id, n.pool, badge(n.status), (n.capabilities || []).join(", "),
        `${n.running ?? 0}/${n.max_concurrency ?? "?"}`, time(n.last_heartbeat),
        n.status === "ACTIVE" ? button("drain", "action_drain", n.node_id, () => drainNode(n.node_id), "danger") : "—"]));
  },

  async workflows() {
    const rows = await api("workflows", {}, { query: { status: $("wf-status").value, limit: 100 } });
    $("workflows-body").replaceChildren(table(t("tab_workflows"),
      ["col_workflow", "col_tenant", "col_name", "col_status", "col_updated", "col_actions"],
      rows, (w) => [w.workflow_id, w.tenant_id, w.name || "—", badge(w.status), time(w.updated_at),
        button("details", "action_details", w.workflow_id, () => showWorkflow(w.workflow_id, true))]));
    if (selectedWf) await showWorkflow(selectedWf.workflow_id, false);
  },

  async approvals() {
    const rows = await api("approvals", {}, { query: { status: "PENDING" } });
    $("approvals-body").replaceChildren(table(t("tab_approvals"),
      ["col_id", "col_tenant", "col_subject", "col_required", "col_reason", "col_created", "col_actions"],
      rows, (a) => [a.approval_id, a.tenant_id, `${a.subject_type} ${a.subject_id}`,
        `${a.required?.count ?? 1} × ${(a.required?.roles || []).join(" / ")}`, a.reason || "—", time(a.created_at),
        el("span", { class: "row-actions" },
          button("approve", "action_approve", a.approval_id, () => decide(a, "approve")),
          button("reject", "action_reject", a.approval_id, () => decide(a, "reject"), "danger"))]));
  },

  async dlq() {
    const rows = await api("dlq", {}, { query: { status: "OPEN" } });
    $("dlq-body").replaceChildren(table(t("tab_dlq"),
      ["col_id", "col_source", "col_tenant", "col_error", "col_created", "col_actions"],
      rows, (d) => [String(d.id), `${d.source} ${d.ref_id}`, d.tenant_id || "—", d.error || "—", time(d.created_at),
        button("replay", "action_replay", String(d.id), () => replay(d.id))]));
  },

  async audit() {
    // the latest page: verify returns the record count, the list is ordered by seq
    const v = await api("auditVerify");
    showAuditResult(v);
    const rows = await api("audit", {}, { query: { after: Math.max(0, (v.records || 0) - AUDIT_PAGE), limit: AUDIT_PAGE } });
    $("audit-body").replaceChildren(table(t("tab_audit"),
      ["col_seq", "col_at", "col_tenant", "col_actor", "col_action", "col_target"],
      rows.slice().reverse(), (r) => [String(r.seq), time(r.at), r.tenant_id || "—", r.actor, r.action, r.target || "—"]));
  },
};

function showAuditResult(v) {
  $("audit-result").textContent = v.ok ? t("audit_ok", { n: v.records }) : t("audit_broken", { at: v.broken_at });
  $("audit-result").className = v.ok ? "ok" : "bad";
}

async function load(name) {
  say(t("loading"));
  try {
    await VIEWS[name]();
    say(t("loaded", { what: t("tab_" + name) }));
  } catch (e) {
    fail(e);
  }
}

// ------------------------------------------------------------------ actions (the server authorizes each one)
async function drainNode(id) {
  if (!window.confirm(t("confirm_drain", { id }))) return;
  if (await run(t("action_drain", { id }), () => api("drain", { node_id: id }))) await VIEWS.nodes();
}

async function showWorkflow(wid, focus) {
  try {
    const w = await api("workflow", { wid });
    selectedWf = w;
    $("wf-detail").hidden = false;
    $("wf-detail-heading").textContent = t("wf_detail", { name: w.name || w.workflow_id, status: w.status });
    $("wf-pause").disabled = w.status !== "RUNNING";
    $("wf-resume").disabled = w.status !== "PAUSED";
    $("wf-cancel").disabled = TERMINAL.has(w.status);
    $("wf-tasks").replaceChildren(table(t("tasks_caption"),
      ["col_task", "col_name", "col_capability", "col_status", "col_attempts"],
      w.tasks || [], (x) => [x.task_id, x.name, x.capability, badge(x.status), String(x.attempts ?? 0)]));
    if (focus) $("wf-detail-heading").focus();
  } catch (e) {
    fail(e);
  }
}

async function controlWf(action) {
  const w = selectedWf;
  if (!w) return;
  if (action === "cancel" && !window.confirm(t("confirm_cancel", { id: w.workflow_id }))) return;
  const ok = await run(t("action_" + action, { id: w.workflow_id }),
    () => api(action, { wid: w.workflow_id }, { body: { reason: $("wf-reason").value } }));
  if (ok) {
    await showWorkflow(w.workflow_id, false);
    await VIEWS.workflows();
  }
}

async function decide(a, decision) {
  if (decision === "reject" && !window.confirm(t("confirm_reject", { id: a.approval_id }))) return;
  const ok = await run(t("action_" + decision, { id: a.approval_id }), () => api("decide", { aid: a.approval_id },
    { body: { decision, command_hash: a.command_hash, note: $("approval-note").value } }));
  if (ok) await VIEWS.approvals();
}

async function replay(id) {
  if (!window.confirm(t("confirm_replay", { id }))) return;
  if (await run(t("action_replay", { id }), () => api("replay", { dl_id: id }))) await VIEWS.dlq();
}

// ------------------------------------------------------------------ tabs (WAI-ARIA tabs pattern)
function tabs() {
  return [...document.querySelectorAll('[role="tab"]')];
}

function selectTab(name, focus) {
  for (const b of tabs()) {
    const on = b.id === "tab-" + name;
    b.setAttribute("aria-selected", String(on));
    b.tabIndex = on ? 0 : -1;
    $(b.getAttribute("aria-controls")).hidden = !on;
    if (on && focus) b.focus();
  }
  current = name;
  load(name);
}

function onTabKey(ev) {
  const list = tabs();
  const i = list.indexOf(document.activeElement);
  if (i < 0) return;
  const rtl = document.documentElement.dir === "rtl";
  const next = { ArrowRight: rtl ? -1 : 1, ArrowLeft: rtl ? 1 : -1 }[ev.key];
  let j = null;
  if (next !== undefined) j = (i + next + list.length) % list.length;
  else if (ev.key === "Home") j = 0;
  else if (ev.key === "End") j = list.length - 1;
  if (j === null) return;
  ev.preventDefault();
  selectTab(list[j].id.slice(4), true);
}

// ------------------------------------------------------------------ i18n, session
function applyLanguage() {
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  for (const n of document.querySelectorAll("[data-i18n]")) n.textContent = t(n.dataset.i18n);
  $("lang").setAttribute("lang", lang === "ar" ? "en" : "ar");
  if (me) $("who").textContent = t("signed_in_as", { id: me.id, tenant: me.tenant_id });
}

function signOut() {
  sessionStorage.removeItem(TOKEN_KEY);
  me = null;
  selectedWf = null;
  $("who").textContent = "";
  $("logout").hidden = true;
  $("app-view").hidden = true;
  $("login-view").hidden = false;
  $("wf-detail").hidden = true;
  $("token").focus();
}

async function enter() {
  try {
    me = await api("whoami");
  } catch (e) {
    sessionStorage.removeItem(TOKEN_KEY);
    fail(e);
    return;
  }
  $("who").textContent = t("signed_in_as", { id: me.id, tenant: me.tenant_id });
  $("login-view").hidden = true;
  $("app-view").hidden = false;
  $("logout").hidden = false;
  selectTab(current, true);
}

function init() {
  applyLanguage();
  $("login-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const v = $("token").value.trim();
    if (!v) {
      $("alert").textContent = t("err_token_required");
      $("token").focus();
      return;
    }
    sessionStorage.setItem(TOKEN_KEY, v);
    $("token").value = "";
    enter();
  });
  $("logout").addEventListener("click", () => {
    signOut();
    say(t("logout"));
  });
  $("lang").addEventListener("click", () => {
    lang = lang === "ar" ? "en" : "ar";
    sessionStorage.setItem(LANG_KEY, lang);
    applyLanguage();
    if (me) load(current);
  });
  $("tabs").addEventListener("keydown", onTabKey);
  for (const b of tabs()) b.addEventListener("click", () => selectTab(b.id.slice(4), false));
  for (const b of document.querySelectorAll("[data-refresh]")) b.addEventListener("click", () => load(b.dataset.refresh));
  $("wf-status").addEventListener("change", () => load("workflows"));
  $("wf-pause").addEventListener("click", () => controlWf("pause"));
  $("wf-resume").addEventListener("click", () => controlWf("resume"));
  $("wf-cancel").addEventListener("click", () => controlWf("cancel"));
  $("audit-verify").addEventListener("click", () => run(t("verify_audit"), async () => showAuditResult(await api("auditVerify"))));
  if (sessionStorage.getItem(TOKEN_KEY)) enter();
  else $("token").focus();
}

init();
