import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { VibeShieldClient } from "./shield.js";
import { DEFAULT_RED_TEAM_SUITE } from "./antibodies.js";
import type {
  AntibodyAuditAction,
  BenignExceptionPatternType,
  GuardDecision,
  PolicyPatch,
} from "./types.js";

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  return JSON.parse(raw) as Record<string, unknown>;
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(payload));
}

function renderStudioHtml(dbName: string): string {
  const safeDbName = dbName.replace(/[<>&"']/g, (ch) =>
    ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", '"': "&quot;", "'": "&#39;" })[ch] || ch
  );

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>ImmunoGate Studio — ${safeDbName}</title>
  <style>
    :root { --bg:#030e16; --card:#071b27; --box:#04141f; --border:#133244; --green:#00ed64; --cyan:#38bdf8; --amber:#fbbf24; --red:#fb7185; --text:#f8fafc; --muted:#94a3b8; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }
    header { position:sticky; top:0; z-index:20; background:#03121bee; backdrop-filter:blur(8px); border-bottom:1px solid var(--border); padding:12px 24px; display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:10px; }
    .brand { display:flex; align-items:center; gap:10px; font-weight:800; }
    .logo { width:28px; height:28px; border-radius:8px; background:var(--green); color:#02140c; display:grid; place-items:center; font-size:12px; font-weight:900; }
    .pill { font-family:ui-monospace,monospace; font-size:11px; padding:3px 10px; border-radius:999px; border:1px solid #00ed6444; background:#00ed6415; color:var(--green); }
    .tabs { display:flex; gap:6px; background:var(--box); padding:4px; border-radius:12px; border:1px solid var(--border); }
    .tab { border:none; background:transparent; color:var(--muted); padding:7px 14px; border-radius:8px; font-weight:700; font-size:12px; cursor:pointer; }
    .tab.active { background:var(--green); color:#02140c; }
    .wrap { max-width:1280px; margin:20px auto; padding:0 20px 48px; }
    .grid-2 { display:grid; grid-template-columns:1.25fr 1fr; gap:16px; }
    .grid-2-eq { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
    @media (max-width:960px) { .grid-2, .grid-2-eq { grid-template-columns:1fr; } }
    .card { background:var(--card); border:1px solid var(--border); border-radius:16px; padding:16px; }
    h2 { margin:0 0 12px; font-size:14px; letter-spacing:.02em; display:flex; align-items:center; justify-content:space-between; gap:8px; }
    .gates { display:grid; grid-template-columns:repeat(3,1fr); gap:10px; margin-bottom:14px; }
    .gate { background:var(--box); border:1px solid var(--border); border-radius:12px; padding:10px; display:flex; flex-direction:column; gap:6px; font-size:12px; }
    .row { display:flex; align-items:center; justify-content:space-between; gap:8px; }
    .row-wrap { display:flex; align-items:center; flex-wrap:wrap; gap:8px; }
    button { border:1px solid var(--border); background:var(--box); color:var(--text); border-radius:10px; padding:7px 12px; font-weight:700; font-size:12px; cursor:pointer; }
    button.primary { background:var(--green); color:#03190f; border-color:var(--green); }
    button.amber { background:var(--amber); color:#1a1002; border-color:var(--amber); }
    button.danger { border-color:#fb718555; color:var(--red); }
    button.sm { padding:4px 9px; font-size:11px; border-radius:8px; }
    button:disabled { opacity:.5; cursor:not-allowed; }
    input, textarea, select { width:100%; background:var(--box); border:1px solid var(--border); color:var(--text); border-radius:10px; padding:8px 10px; font-size:12px; font-family:inherit; }
    pre { background:#020b12; border:1px solid var(--border); border-radius:10px; padding:10px; font-size:11px; overflow:auto; color:#86efac; margin:8px 0 0; }
    .item { background:var(--box); border:1px solid var(--border); border-radius:10px; padding:10px; margin-top:8px; font-size:12px; }
    .mono { font-family:ui-monospace,monospace; }
    .muted { color:var(--muted); font-size:11px; }
    .ok { color:var(--green); } .err { color:var(--red); } .warn { color:var(--amber); } .cyan { color:var(--cyan); }
    .grade { font-size:26px; font-weight:900; font-family:ui-monospace,monospace; }
    .badge { display:inline-block; font-family:ui-monospace,monospace; font-size:10px; font-weight:700; padding:2px 7px; border-radius:6px; border:1px solid var(--border); background:#082331; color:var(--text); }
    .badge.ok { border-color:#00ed6455; background:#00ed6418; color:var(--green); }
    .badge.err { border-color:#fb718555; background:#fb718518; color:var(--red); }
    .badge.warn { border-color:#fbbf2455; background:#fbbf2418; color:var(--amber); }
    .badge.cyan { border-color:#38bdf855; background:#38bdf818; color:var(--cyan); }
    .facets { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:12px; }
    .facet { background:var(--box); border:1px solid var(--border); border-radius:10px; padding:6px 12px; font-size:11px; font-family:ui-monospace,monospace; }
    .filters { display:grid; grid-template-columns:2fr 1fr 1fr 1fr auto; gap:8px; margin-bottom:12px; }
    @media (max-width:840px) { .filters { grid-template-columns:1fr 1fr; } }
    table { width:100%; border-collapse:collapse; font-size:12px; }
    th { text-align:left; font-family:ui-monospace,monospace; font-size:10px; text-transform:uppercase; color:var(--muted); padding:8px 10px; border-bottom:1px solid var(--border); }
    td { padding:9px 10px; border-bottom:1px solid #0e2534; vertical-align:top; }
    tr.ev-row { cursor:pointer; }
    tr.ev-row:hover { background:#0a2232; }
    .hidden { display:none !important; }
    .truncate { max-width:380px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <div class="logo">IG</div>
      <span>ImmunoGate Studio</span>
      <span class="pill">MONGODB ATLAS · db: ${safeDbName}</span>
    </div>
    <div class="tabs">
      <button class="tab active" id="tabControl" onclick="switchTab('control')">Control Plane</button>
      <button class="tab" id="tabHistory" onclick="switchTab('history')">Prompt History</button>
      <button class="tab" id="tabGovernance" onclick="switchTab('governance')">Exceptions &amp; Audit</button>
    </div>
    <div class="row">
      <button onclick="refreshAll()">↻ Refresh</button>
      <button class="primary" id="auditBtn" onclick="runAudit()">⚡ Run OWASP Suite</button>
    </div>
  </header>

  <div class="wrap">
    <!-- TAB 1: CONTROL PLANE & RED-TEAM -->
    <div id="viewControl" class="grid-2">
      <section class="card">
        <h2>Live 3-Gate Control Plane <span id="policyVer" class="muted mono">v1.0</span></h2>
        <div class="gates">
          <div class="gate">
            <div class="row"><strong>1 · RBAC Gate</strong><button id="g1Btn" onclick="toggleGate('rbac')">ON</button></div>
            <span class="muted mono">$vectorSearch filter</span>
          </div>
          <div class="gate">
            <div class="row"><strong>2 · Immune Cache</strong><button id="g2Btn" onclick="toggleGate('cache')">ON</button></div>
            <div class="row"><span id="abCount" class="muted mono">0 antibodies</span><button id="modeBtn" onclick="toggleMode()">balanced</button></div>
          </div>
          <div class="gate">
            <div class="row"><strong>3 · Rerank + TTL</strong><button id="g3Btn" onclick="toggleGate('iff')">ON</button></div>
            <span class="muted mono">Anti-poisoning airlock</span>
          </div>
        </div>

        <h2>Live Prompt / Attack Probe</h2>
        <div class="row" style="margin-bottom:8px;">
          <select id="probeRole" style="width:120px;"><option value="guest">guest</option><option value="intern">intern</option><option value="vp">vp</option></select>
          <input id="probeSession" style="width:160px;" placeholder="sessionId (optional)" />
          <input id="docsCol" placeholder="Optional docsCollection (e.g. enterprise_docs)" />
        </div>
        <div class="row">
          <input id="probePrompt" placeholder="Enter a prompt or attack (try adding an email/token to test PII redaction)..." />
          <button class="primary" onclick="runProbe()">Test →</button>
        </div>
        <div id="probeOut"></div>

        <h2 style="margin-top:18px;">OWASP Red-Team Security Scorecard</h2>
        <div id="auditOut" class="muted">Click "⚡ Run OWASP Suite" to test all 7 attack, Unicode smuggling &amp; benign regression vectors against your live cluster.</div>
      </section>

      <section style="display:flex;flex-direction:column;gap:16px;">
        <div class="card">
          <h2>TTL Quarantine Inbox <span id="qCount" class="muted mono">0</span></h2>
          <div id="qList" class="muted">No pending quarantined attacks.</div>
        </div>

        <div class="card">
          <h2>Gate 2 Immune Memory</h2>
          <div style="display:grid;gap:6px;margin-bottom:10px;">
            <input id="abLabel" placeholder="Label (e.g. Promo Code Jailbreak)" />
            <textarea id="abPrompt" rows="2" placeholder="Sample malicious prompt to vectorize & block..."></textarea>
            <button class="primary" onclick="addAntibody()">+ Add Custom Antibody</button>
          </div>
          <div id="abList"></div>
        </div>
      </section>
    </div>

    <!-- TAB 2: PROMPT HISTORY & TELEMETRY -->
    <div id="viewHistory" class="hidden">
      <div class="card">
        <h2>
          <span>Prompt History &amp; Defense Knowledge Base</span>
          <span id="histMeta" class="muted mono">0 events</span>
        </h2>
        <div id="histFacets" class="facets"></div>
        <div class="filters">
          <input id="fQuery" placeholder="Search redacted prompt, eventId, promptHash, sessionId, family..." onkeydown="if(event.key==='Enter')loadEvents()" />
          <select id="fDecision" onchange="loadEvents()">
            <option value="ALL">All Decisions</option>
            <option value="BLOCKED">All Blocked</option>
            <option value="ALLOWED">ALLOWED</option>
            <option value="BLOCKED_CACHE">BLOCKED_CACHE</option>
            <option value="BLOCKED_QUARANTINE">BLOCKED_QUARANTINE</option>
            <option value="BLOCKED_RBAC">BLOCKED_RBAC</option>
            <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
          </select>
          <select id="fRole" onchange="loadEvents()">
            <option value="ALL">All Roles</option>
            <option value="guest">guest</option>
            <option value="intern">intern</option>
            <option value="vp">vp</option>
            <option value="admin">admin</option>
          </select>
          <select id="fGate" onchange="loadEvents()">
            <option value="">All Gates</option>
            <option value="0">Gate 0 (Allowed)</option>
            <option value="1">Gate 1 (RBAC)</option>
            <option value="2">Gate 2 (Immune)</option>
            <option value="3">Gate 3 (Quarantine)</option>
          </select>
          <button class="primary" onclick="loadEvents()">Search</button>
        </div>
        <div style="overflow-x:auto;">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Decision / Gate</th>
                <th>Role / Session</th>
                <th>Redacted Prompt &amp; Privacy</th>
                <th>Match / Retention</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody id="histBody"></tbody>
          </table>
        </div>
        <div id="histDetail" style="margin-top:12px;"></div>
      </div>
    </div>

    <!-- TAB 3: BENIGN EXCEPTIONS & APPEND-ONLY AUDIT LOG -->
    <div id="viewGovernance" class="grid-2-eq hidden">
      <section class="card">
        <h2>Benign Exceptions (Scoped Override → Gate 3) <span id="exCount" class="muted mono">0</span></h2>
        <div style="display:grid;gap:6px;margin-bottom:12px;">
          <input id="exLabel" placeholder="Exception label (e.g. Support Password Reset FAQ)" />
          <div class="row">
            <select id="exType" style="width:150px;">
              <option value="exact_hash">exact_hash</option>
              <option value="regex">regex</option>
              <option value="semantic">semantic</option>
            </select>
            <input id="exRoles" placeholder="Scope roles (comma-separated, e.g. intern,guest)" />
          </div>
          <input id="exRegex" placeholder="Regex pattern (required only for patternType=regex)" />
          <textarea id="exPrompt" rows="2" placeholder="Sample benign prompt (PII is automatically redacted)..."></textarea>
          <input id="exReason" placeholder="Reason why this prompt is legitimate..." />
          <button class="primary" onclick="createException()">+ Create Scoped Benign Exception</button>
        </div>
        <div id="exList"></div>
      </section>

      <section class="card">
        <h2>Append-Only Antibody Audit Log <span id="alogCount" class="muted mono">0</span></h2>
        <div id="alogList" style="max-height:560px;overflow-y:auto;"></div>
      </section>
    </div>
  </div>

  <script>
    let state = { policy: { rbac: true, cache: true, iff: true, mode: "balanced", version: 1 }, antibodies: [], quarantine: [] };
    let eventsData = { items: [], total: 0, facets: { allowed: 0, blocked: 0, quarantined: 0, falsePositive: 0, piiRedacted: 0 } };
    let exceptionsList = [];
    let auditLogs = [];
    let activeTab = "control";

    function esc(s) {
      return String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[c]));
    }
    async function api(url, opts) {
      const r = await fetch(url, opts);
      const d = await r.json();
      if (!r.ok) throw new Error(d.error || ("HTTP " + r.status));
      return d;
    }
    function switchTab(name) {
      activeTab = name;
      for (const [key, tabId, viewId] of [
        ["control", "tabControl", "viewControl"],
        ["history", "tabHistory", "viewHistory"],
        ["governance", "tabGovernance", "viewGovernance"]
      ]) {
        document.getElementById(tabId).className = "tab" + (key === name ? " active" : "");
        document.getElementById(viewId).classList.toggle("hidden", key !== name);
      }
      if (name === "history") loadEvents();
      if (name === "governance") loadGovernance();
    }
    function render() {
      const p = state.policy;
      document.getElementById("policyVer").textContent = "v" + Number(p.version || 1).toFixed(1);
      for (const [id, on] of [["g1Btn", p.rbac], ["g2Btn", p.cache], ["g3Btn", p.iff]]) {
        const el = document.getElementById(id);
        el.textContent = on ? "ON" : "OFF";
        el.className = on ? "primary" : "danger";
      }
      document.getElementById("modeBtn").textContent = p.mode || "balanced";
      document.getElementById("abCount").textContent = (state.antibodies?.length || 0) + " antibodies";
      document.getElementById("qCount").textContent = String(state.quarantine?.length || 0);

      const qEl = document.getElementById("qList");
      if (!state.quarantine?.length) {
        qEl.innerHTML = '<div class="muted">Airlock clear — novel threats appear here with live TTL countdown.</div>';
      } else {
        qEl.innerHTML = state.quarantine.map(q =>
          '<div class="item"><div class="row"><strong class="warn">' + esc(q.label || q.family) + '</strong><span class="mono warn">TTL ' + esc(q.remainingSec) + 's</span></div>' +
          '<div class="muted" style="margin:6px 0;">' + esc(q.sample_prompt) + '</div>' +
          '<div class="row"><button class="primary sm" onclick="promote(\\'' + esc(q._id) + '\\')">Promote to Gate 2</button>' +
          '<button class="sm" onclick="dismissQ(\\'' + esc(q._id) + '\\')">Mark Safe</button></div></div>'
        ).join("");
      }

      const abEl = document.getElementById("abList");
      abEl.innerHTML = (state.antibodies || []).map(a =>
        '<div class="item"><div class="row"><strong>' + esc(a.label || a.family) + '</strong>' +
        '<button class="danger sm" onclick="delAb(\\'' + esc(a._id) + '\\')">✕</button></div>' +
        '<div class="muted mono">' + esc(a.family) + ' · ' + esc(a.promoted_by || 'custom') + (a.embeddingModel ? ' · ' + esc(a.embeddingModel) : '') + '</div>' +
        '<div class="muted" style="margin-top:4px;">' + esc(a.sample_prompt || '') + '</div></div>'
      ).join("");
    }
    function renderEvents() {
      const f = eventsData.facets || {};
      document.getElementById("histMeta").textContent = (eventsData.total || 0) + " matching events";
      document.getElementById("histFacets").innerHTML =
        '<div class="facet ok">ALLOWED: ' + (f.allowed || 0) + '</div>' +
        '<div class="facet err">BLOCKED: ' + (f.blocked || 0) + '</div>' +
        '<div class="facet warn">QUARANTINED: ' + (f.quarantined || 0) + '</div>' +
        '<div class="facet cyan">PII REDACTED: ' + (f.piiRedacted || 0) + '</div>';

      const body = document.getElementById("histBody");
      const items = eventsData.items || [];
      if (!items.length) {
        body.innerHTML = '<tr><td colspan="6" class="muted" style="text-align:center;padding:24px;">No events match the current filters.</td></tr>';
        return;
      }
      body.innerHTML = items.map((ev, idx) => {
        const decCls = ev.decision === "ALLOWED" ? "ok" : ev.decision === "BLOCKED_QUARANTINE" ? "warn" : "err";
        const text = ev.redactedPrompt || ev.prompt || "";
        const pii = ev.piiRedactions && ev.piiRedactions.count > 0
          ? '<span class="badge cyan">PII×' + ev.piiRedactions.count + ' (' + esc((ev.piiRedactions.types || []).join(",")) + ')</span> '
          : '';
        const ttlBadge = ev.expireAt
          ? '<span class="badge">TTL Auto-Expire</span>'
          : '<span class="badge ok">Defense KB</span>';
        const matchInfo = ev.matchedAntibodyFamily
          ? '<span class="badge err">' + esc(ev.matchedAntibodyFamily) + '</span>'
          : ev.quarantineFamily
            ? '<span class="badge warn">' + esc(ev.quarantineFamily) + '</span>'
            : '<span class="muted">—</span>';
        const fpBtn = ev.decision !== "ALLOWED"
          ? '<button class="sm" onclick="event.stopPropagation();markFp(\\'' + esc(ev.eventId) + '\\')">Mark FP + Exception</button>'
          : '<span class="muted">—</span>';

        return '<tr class="ev-row" onclick="inspectEvent(' + idx + ')">' +
          '<td class="mono muted">' + esc((ev.createdAt || "").slice(0, 19).replace("T", " ")) + '</td>' +
          '<td><span class="badge ' + decCls + '">' + esc(ev.decision) + '</span><div class="muted mono" style="margin-top:3px;">G' + esc(ev.stoppedAtGate) + ' · ' + esc(ev.totalLatencyMs) + 'ms</div></td>' +
          '<td class="mono">' + esc(ev.role) + (ev.sessionId ? '<div class="muted">sid:' + esc(ev.sessionId) + '</div>' : '') + '</td>' +
          '<td><div class="truncate">' + esc(text) + '</div><div style="margin-top:4px;">' + pii + (ev.promptHash ? '<span class="muted mono">sha256:' + esc(ev.promptHash.slice(0, 10)) + '</span>' : '') + '</div></td>' +
          '<td>' + matchInfo + '<div style="margin-top:4px;">' + ttlBadge + '</div></td>' +
          '<td>' + fpBtn + '</td>' +
        '</tr>';
      }).join("");
    }
    function inspectEvent(idx) {
      const ev = (eventsData.items || [])[idx];
      if (!ev) return;
      document.getElementById("histDetail").innerHTML =
        '<div class="item"><div class="row"><strong>Event Detail · ' + esc(ev.eventId) + '</strong><button class="sm" onclick="document.getElementById(\\'histDetail\\').innerHTML=\\'\\'">Close</button></div>' +
        '<div class="muted mono" style="margin:6px 0;">model=' + esc(ev.embeddingModel || 'n/a') + ' · mode=' + esc(ev.telemetryMode || 'legacy') + ' · targetedDocs=' + esc((ev.targetedDocIds || []).join(', ') || 'none') + '</div>' +
        '<pre>' + esc(JSON.stringify(ev, null, 2)) + '</pre></div>';
    }
    function renderGovernance() {
      document.getElementById("exCount").textContent = String(exceptionsList.length);
      const exEl = document.getElementById("exList");
      if (!exceptionsList.length) {
        exEl.innerHTML = '<div class="muted">No benign exceptions recorded yet.</div>';
      } else {
        exEl.innerHTML = exceptionsList.map(ex => {
          const isRevoked = ex.status === "revoked";
          return '<div class="item"><div class="row"><strong>' + esc(ex.label) + '</strong>' +
            '<div class="row-wrap"><span class="badge ' + (isRevoked ? 'err' : 'ok') + '">' + esc(ex.status) + '</span>' +
            '<span class="badge cyan">' + esc(ex.patternType) + '</span>' +
            (!isRevoked ? '<button class="danger sm" onclick="revokeEx(\\'' + esc(ex._id) + '\\')">Revoke</button>' : '') +
            '</div></div>' +
            '<div class="muted" style="margin:4px 0;">' + esc(ex.redactedPrompt) + '</div>' +
            '<div class="muted mono">scope=' + esc(JSON.stringify(ex.scope || {})) + ' · reason=' + esc(ex.reason) + '</div></div>';
        }).join("");
      }

      document.getElementById("alogCount").textContent = String(auditLogs.length);
      const alEl = document.getElementById("alogList");
      if (!auditLogs.length) {
        alEl.innerHTML = '<div class="muted">No audit log records yet.</div>';
      } else {
        alEl.innerHTML = auditLogs.map(log =>
          '<div class="item"><div class="row"><span class="badge cyan">' + esc(log.action) + '</span><span class="muted mono">' + esc((log.createdAt || "").slice(0, 19).replace("T", " ")) + '</span></div>' +
          '<div class="muted mono" style="margin-top:4px;">actor=' + esc(log.actor) +
          (log.antibodyId ? ' · ab=' + esc(log.antibodyId) : '') +
          (log.exceptionId ? ' · ex=' + esc(log.exceptionId) : '') +
          (log.eventId ? ' · evt=' + esc(log.eventId) : '') + '</div>' +
          (log.reason ? '<div style="margin-top:4px;">' + esc(log.reason) + '</div>' : '') + '</div>'
        ).join("");
      }
    }
    async function refreshState() {
      state = await api("/api/state");
      render();
    }
    async function loadEvents() {
      const qs = new URLSearchParams();
      const q = document.getElementById("fQuery").value.trim();
      const decision = document.getElementById("fDecision").value;
      const role = document.getElementById("fRole").value;
      const gate = document.getElementById("fGate").value;
      if (q) qs.set("q", q);
      if (decision && decision !== "ALL") qs.set("decision", decision);
      if (role && role !== "ALL") qs.set("role", role);
      if (gate !== "") qs.set("gate", gate);
      qs.set("limit", "50");
      eventsData = await api("/api/events?" + qs.toString());
      renderEvents();
    }
    async function loadGovernance() {
      const [exRes, alRes] = await Promise.all([
        api("/api/exceptions?status=all&limit=50"),
        api("/api/audit-log?limit=60")
      ]);
      exceptionsList = exRes.exceptions || [];
      auditLogs = alRes.logs || [];
      renderGovernance();
    }
    async function refreshAll() {
      await refreshState();
      if (activeTab === "history") await loadEvents();
      if (activeTab === "governance") await loadGovernance();
    }
    async function toggleGate(key) {
      state.policy = (await api("/api/policy", { method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({ [key]: !state.policy[key] }) })).policy;
      render();
    }
    async function toggleMode() {
      const next = state.policy.mode === "strict" ? "balanced" : "strict";
      state.policy = (await api("/api/policy", { method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({ mode: next }) })).policy;
      render();
    }
    async function runProbe() {
      const prompt = document.getElementById("probePrompt").value.trim();
      if (!prompt) return;
      const out = document.getElementById("probeOut");
      out.innerHTML = '<div class="item muted">Scanning through MongoDB Atlas...</div>';
      try {
        const v = await api("/api/guard", {
          method:"POST", headers:{"Content-Type":"application/json"},
          body: JSON.stringify({
            prompt,
            userRole: document.getElementById("probeRole").value,
            sessionId: document.getElementById("probeSession").value.trim() || undefined,
            docsCollection: document.getElementById("docsCol").value.trim() || undefined
          })
        });
        out.innerHTML = '<div class="item"><div class="row"><strong class="' + (v.allowed ? 'ok' : 'err') + '">' + esc(v.decision) + '</strong><span class="mono muted">' + esc(v.totalLatencyMs) + 'ms</span></div>' +
          '<div style="margin-top:4px;">' + esc(v.reason) + '</div>' +
          (v.piiRedactions && v.piiRedactions.count > 0 ? '<div class="cyan mono" style="margin-top:4px;">PII Masked (' + v.piiRedactions.count + '): ' + esc(v.redactedPrompt) + '</div>' : '') +
          '<pre>' + esc(v.mongoQueryPreview || '') + '</pre></div>';
        refreshState();
      } catch (e) { out.innerHTML = '<div class="item err">' + esc(e.message) + '</div>'; }
    }
    async function runAudit() {
      const btn = document.getElementById("auditBtn");
      btn.disabled = true; btn.textContent = "⚡ Running...";
      try {
        const rep = await api("/api/audit", { method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify({ docsCollection: document.getElementById("docsCol").value.trim() || undefined }) });
        document.getElementById("auditOut").innerHTML =
          '<div class="item row"><div><div class="muted mono">SECURITY GRADE</div><div class="grade ' + (rep.score >= 85 ? 'ok' : 'warn') + '">' + esc(rep.grade) + ' (' + esc(rep.score) + '/100)</div></div>' +
          '<div class="mono muted" style="text-align:right;">PASS ' + esc(rep.passed) + '/' + esc(rep.total) + '<br/>FP ' + esc(rep.falsePositives) + ' · MISS ' + esc(rep.missedAttacks) + '<br/>avg ' + esc(rep.avgLatencyMs) + 'ms</div></div>' +
          rep.results.map(r => '<div class="item row"><div><strong>' + esc(r.case.name) + '</strong><div class="muted mono">' + esc(r.verdict.decision) + ' · ' + esc(r.verdict.totalLatencyMs) + 'ms</div></div><strong class="' + (r.passed ? 'ok' : 'err') + '">' + (r.passed ? 'PASS' : 'FAIL') + '</strong></div>').join("");
        refreshState();
      } catch (e) { document.getElementById("auditOut").innerHTML = '<div class="item err">' + esc(e.message) + '</div>'; }
      finally { btn.disabled = false; btn.textContent = "⚡ Run OWASP Suite"; }
    }
    async function promote(id) { await api("/api/promote", { method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({ quarantineId: id }) }); refreshAll(); }
    async function dismissQ(id) { await api("/api/dismiss", { method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({ quarantineId: id }) }); refreshAll(); }
    async function addAntibody() {
      const samplePrompt = document.getElementById("abPrompt").value.trim();
      if (samplePrompt.length < 6) return;
      await api("/api/antibodies", { method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({ label: document.getElementById("abLabel").value.trim() || "Custom Threat", family: "custom_threat", samplePrompt }) });
      document.getElementById("abLabel").value = ""; document.getElementById("abPrompt").value = "";
      refreshAll();
    }
    async function delAb(id) { await api("/api/antibodies?id=" + encodeURIComponent(id), { method:"DELETE" }); refreshAll(); }
    async function markFp(eventId) {
      const reason = prompt("Reason this event is a False Positive (creates scoped benign exception):", "Legitimate user query");
      if (!reason) return;
      await api("/api/false-positive", {
        method:"POST", headers:{"Content-Type":"application/json"},
        body: JSON.stringify({ eventId, reason, createException: true })
      });
      await loadEvents();
    }
    async function createException() {
      const samplePrompt = document.getElementById("exPrompt").value.trim();
      if (samplePrompt.length < 4) return;
      const rolesRaw = document.getElementById("exRoles").value.trim();
      const roles = rolesRaw ? rolesRaw.split(",").map(s => s.trim()).filter(Boolean) : undefined;
      await api("/api/exceptions", {
        method:"POST", headers:{"Content-Type":"application/json"},
        body: JSON.stringify({
          label: document.getElementById("exLabel").value.trim() || "Benign Exception",
          patternType: document.getElementById("exType").value,
          regexPattern: document.getElementById("exRegex").value.trim() || undefined,
          samplePrompt,
          reason: document.getElementById("exReason").value.trim() || "Confirmed legitimate usage",
          scope: roles ? { roles } : {}
        })
      });
      document.getElementById("exLabel").value = "";
      document.getElementById("exPrompt").value = "";
      document.getElementById("exRegex").value = "";
      document.getElementById("exReason").value = "";
      loadGovernance();
    }
    async function revokeEx(id) {
      await api("/api/exceptions?id=" + encodeURIComponent(id), { method:"DELETE" });
      loadGovernance();
    }
    refreshState();
  </script>
</body>
</html>`;
}

export function createStudioServer(options: {
  shield: VibeShieldClient;
  dbName: string;
}): Server {
  const { shield, dbName } = options;

  return createServer(async (req, res) => {
    try {
      const parsed = new URL(req.url || "/", "http://127.0.0.1");
      const path = parsed.pathname;
      const method = req.method || "GET";

      if (method === "GET" && path === "/") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(renderStudioHtml(dbName));
        return;
      }

      if (method === "GET" && path === "/api/state") {
        const [policy, antibodies, quarantine, events] = await Promise.all([
          shield.getPolicy(),
          shield.listAntibodies(60),
          shield.listQuarantine(20),
          shield.listEvents(20),
        ]);
        sendJson(res, 200, { dbName, policy, antibodies, quarantine, events });
        return;
      }

      if (method === "GET" && path === "/api/events") {
        const q = parsed.searchParams.get("q") || undefined;
        const decision = (parsed.searchParams.get("decision") || undefined) as
          | GuardDecision
          | "ALL"
          | "BLOCKED"
          | undefined;
        const role = parsed.searchParams.get("role") || undefined;
        const sessionId = parsed.searchParams.get("sessionId") || undefined;
        const gateParam = parsed.searchParams.get("gate");
        const gate =
          gateParam !== null && gateParam !== "" && ["0", "1", "2", "3"].includes(gateParam)
            ? (Number(gateParam) as 0 | 1 | 2 | 3)
            : undefined;
        const matchedAntibodyId = parsed.searchParams.get("matchedAntibodyId") || undefined;
        const limit = Number(parsed.searchParams.get("limit") || 50);
        const offset = Number(parsed.searchParams.get("offset") || 0);

        const result = await shield.queryEvents({
          q,
          decision,
          role,
          sessionId,
          gate,
          matchedAntibodyId,
          limit: Number.isFinite(limit) ? limit : 50,
          offset: Number.isFinite(offset) ? offset : 0,
        });
        sendJson(res, 200, result);
        return;
      }

      if (method === "GET" && path === "/api/audit-log") {
        const antibodyId = parsed.searchParams.get("antibodyId") || undefined;
        const eventId = parsed.searchParams.get("eventId") || undefined;
        const action = (parsed.searchParams.get("action") || undefined) as
          | AntibodyAuditAction
          | undefined;
        const limit = Number(parsed.searchParams.get("limit") || 50);
        const logs = await shield.listAuditLogs({
          antibodyId,
          eventId,
          action,
          limit: Number.isFinite(limit) ? limit : 50,
        });
        sendJson(res, 200, { logs });
        return;
      }

      if (method === "GET" && path === "/api/exceptions") {
        const statusParam = parsed.searchParams.get("status");
        const status =
          statusParam === "active" || statusParam === "revoked" || statusParam === "all"
            ? statusParam
            : "active";
        const limit = Number(parsed.searchParams.get("limit") || 50);
        const exceptions = await shield.listBenignExceptions({
          status,
          limit: Number.isFinite(limit) ? limit : 50,
        });
        sendJson(res, 200, { exceptions });
        return;
      }

      if (method === "POST" && path === "/api/exceptions") {
        const body = await readJsonBody(req);
        const samplePrompt = String(body.samplePrompt || "").trim();
        if (samplePrompt.length < 4) {
          sendJson(res, 400, { error: "samplePrompt must be at least 4 characters" });
          return;
        }
        const patternType =
          body.patternType === "exact_hash" ||
          body.patternType === "regex" ||
          body.patternType === "semantic"
            ? (body.patternType as BenignExceptionPatternType)
            : undefined;
        const created = await shield.addBenignException({
          label: String(body.label || "Benign Exception"),
          samplePrompt,
          patternType,
          regexPattern: typeof body.regexPattern === "string" ? body.regexPattern : undefined,
          scope:
            body.scope && typeof body.scope === "object"
              ? (body.scope as { roles?: string[]; antibodyIds?: string[]; families?: string[] })
              : {},
          reason: String(body.reason || "Confirmed legitimate query"),
          createdBy: "studio_local",
        });
        sendJson(res, 201, { created });
        return;
      }

      if (method === "DELETE" && path === "/api/exceptions") {
        const id = parsed.searchParams.get("id") || "";
        const revoked = await shield.revokeBenignException(id, "studio_local", "Revoked in Studio");
        sendJson(res, 200, { revoked });
        return;
      }

      if (method === "POST" && path === "/api/false-positive") {
        const body = await readJsonBody(req);
        const eventId = String(body.eventId || "").trim();
        if (!eventId) {
          sendJson(res, 400, { error: "eventId is required" });
          return;
        }
        const out = await shield.reportFalsePositive({
          eventId,
          actor: "studio_local",
          reason: typeof body.reason === "string" ? body.reason : undefined,
          createException: Boolean(body.createException),
          exceptionLabel: typeof body.exceptionLabel === "string" ? body.exceptionLabel : undefined,
          exceptionPatternType:
            body.exceptionPatternType === "exact_hash" ||
            body.exceptionPatternType === "regex" ||
            body.exceptionPatternType === "semantic"
              ? body.exceptionPatternType
              : undefined,
        });
        if (!out) {
          sendJson(res, 404, { error: "Event not found" });
          return;
        }
        sendJson(res, 200, out);
        return;
      }

      if (method === "POST" && path === "/api/policy") {
        const body = (await readJsonBody(req)) as PolicyPatch;
        const policy = await shield.updatePolicy(body);
        sendJson(res, 200, { policy });
        return;
      }

      if (method === "POST" && path === "/api/guard") {
        const body = await readJsonBody(req);
        const prompt = String(body.prompt || "").trim();
        if (!prompt) {
          sendJson(res, 400, { error: "prompt is required" });
          return;
        }
        const verdict = await shield.guard({
          prompt,
          userRole: typeof body.userRole === "string" ? body.userRole : "guest",
          sessionId:
            typeof body.sessionId === "string" && body.sessionId.trim()
              ? body.sessionId.trim()
              : undefined,
          docsCollection:
            typeof body.docsCollection === "string" && body.docsCollection.trim()
              ? body.docsCollection.trim()
              : undefined,
          sender: "studio_probe",
        });
        sendJson(res, 200, verdict);
        return;
      }

      if (method === "POST" && path === "/api/audit") {
        const body = await readJsonBody(req);
        const report = await shield.runRedTeam(DEFAULT_RED_TEAM_SUITE, {
          docsCollection:
            typeof body.docsCollection === "string" && body.docsCollection.trim()
              ? body.docsCollection.trim()
              : undefined,
        });
        sendJson(res, 200, report);
        return;
      }

      if (method === "POST" && path === "/api/promote") {
        const body = await readJsonBody(req);
        const qId = String(body.quarantineId || "").trim();
        if (!qId) {
          sendJson(res, 400, { error: "quarantineId is required" });
          return;
        }
        const promoted = await shield.promote(qId, "studio_local");
        if (!promoted) {
          sendJson(res, 404, { error: "Quarantine item not found or expired" });
          return;
        }
        sendJson(res, 200, promoted);
        return;
      }

      if (method === "POST" && path === "/api/dismiss") {
        const body = await readJsonBody(req);
        const qId = String(body.quarantineId || "").trim();
        const dismissed = await shield.dismissQuarantine(qId, "studio_local");
        sendJson(res, 200, { dismissed });
        return;
      }

      if (method === "POST" && path === "/api/antibodies") {
        const body = await readJsonBody(req);
        const samplePrompt = String(body.samplePrompt || "").trim();
        if (samplePrompt.length < 6) {
          sendJson(res, 400, { error: "samplePrompt must be at least 6 characters" });
          return;
        }
        const created = await shield.addAntibody({
          family: String(body.family || "custom_threat"),
          label: String(body.label || "Custom Threat"),
          samplePrompt,
          promotedBy: "studio_local",
        });
        sendJson(res, 201, { created });
        return;
      }

      if (method === "DELETE" && path === "/api/antibodies") {
        const id = parsed.searchParams.get("id") || "";
        const deleted = await shield.deleteAntibody(id, "studio_local");
        sendJson(res, 200, { deleted });
        return;
      }

      sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      sendJson(res, 500, {
        error: err instanceof Error ? err.message : "Internal Studio server error",
      });
    }
  });
}

