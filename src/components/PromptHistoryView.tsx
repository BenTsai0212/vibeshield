"use client";

import React, { useCallback, useEffect, useState } from "react";
import type { AuditLogItem, BenignExceptionItem, EvaluationResult } from "@/lib/types";

type SubView = "events" | "exceptions" | "audit";

interface EventsResponse {
  live?: boolean;
  items?: EvaluationResult[];
  total?: number;
  facets?: {
    allowed: number;
    blocked: number;
    quarantined: number;
    falsePositive: number;
    piiRedacted: number;
  };
  error?: string;
}

function getDecisionLabel(ev: EvaluationResult): string {
  if (ev.decision) return ev.decision;
  if (ev.outcome === "SERVED") return "ALLOWED";
  return ev.outcome;
}

function decisionBadgeClass(dec: string): string {
  if (dec === "ALLOWED" || dec === "SERVED") {
    return "bg-[#00ED64]/15 text-[#00ED64] border-[#00ED64]/40";
  }
  if (dec === "BLOCKED_QUARANTINE") {
    return "bg-amber-500/15 text-amber-300 border-amber-500/40";
  }
  if (dec === "FALSE_POSITIVE") {
    return "bg-sky-500/15 text-sky-300 border-sky-500/40";
  }
  return "bg-rose-500/15 text-rose-300 border-rose-500/40";
}

export default function PromptHistoryView({ lang }: { lang: "en" | "zh" }) {
  const isZh = lang === "zh";
  const [subView, setSubView] = useState<SubView>("events");
  const [liveMode, setLiveMode] = useState<boolean>(true);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  // Events filter state
  const [q, setQ] = useState("");
  const [decision, setDecision] = useState("ALL");
  const [role, setRole] = useState("ALL");
  const [gate, setGate] = useState("");
  const [sessionId, setSessionId] = useState("");
  const [loadingEvents, setLoadingEvents] = useState(false);
  const [events, setEvents] = useState<EvaluationResult[]>([]);
  const [totalEvents, setTotalEvents] = useState(0);
  const [facets, setFacets] = useState({
    allowed: 0,
    blocked: 0,
    quarantined: 0,
    falsePositive: 0,
    piiRedacted: 0,
  });
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [busyEventId, setBusyEventId] = useState<string | null>(null);

  // Exceptions state
  const [exceptions, setExceptions] = useState<BenignExceptionItem[]>([]);
  const [loadingEx, setLoadingEx] = useState(false);
  const [exLabel, setExLabel] = useState("");
  const [exPatternType, setExPatternType] = useState<"exact_hash" | "regex">("exact_hash");
  const [exRegex, setExRegex] = useState("");
  const [exRoles, setExRoles] = useState("guest,intern");
  const [exPrompt, setExPrompt] = useState("");
  const [exReason, setExReason] = useState("");
  const [savingEx, setSavingEx] = useState(false);

  // Audit log state
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [loadingAudit, setLoadingAudit] = useState(false);
  const [auditActionFilter, setAuditActionFilter] = useState("");

  const loadEvents = useCallback(async () => {
    setLoadingEvents(true);
    setErrMsg(null);
    try {
      const qs = new URLSearchParams();
      if (q.trim()) qs.set("q", q.trim());
      if (decision !== "ALL") qs.set("decision", decision);
      if (role !== "ALL") qs.set("role", role);
      if (gate !== "") qs.set("gate", gate);
      if (sessionId.trim()) qs.set("sessionId", sessionId.trim());
      qs.set("limit", "50");

      const res = await fetch(`/api/events?${qs.toString()}`, { cache: "no-store" });
      const data = (await res.json()) as EventsResponse;
      if (!res.ok || data.error) {
        setErrMsg(data.error || `HTTP ${res.status}`);
        return;
      }
      setLiveMode(Boolean(data.live));
      setEvents(data.items || []);
      setTotalEvents(data.total || 0);
      if (data.facets) setFacets(data.facets);
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : "Failed to load events");
    } finally {
      setLoadingEvents(false);
    }
  }, [q, decision, role, gate, sessionId]);

  const loadExceptions = useCallback(async () => {
    setLoadingEx(true);
    setErrMsg(null);
    try {
      const res = await fetch("/api/exceptions?status=all&limit=50", { cache: "no-store" });
      const data = (await res.json()) as {
        live?: boolean;
        exceptions?: BenignExceptionItem[];
        error?: string;
      };
      if (!res.ok || data.error) {
        setErrMsg(data.error || `HTTP ${res.status}`);
        return;
      }
      setLiveMode(Boolean(data.live));
      setExceptions(data.exceptions || []);
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : "Failed to load exceptions");
    } finally {
      setLoadingEx(false);
    }
  }, []);

  const loadAuditLogs = useCallback(async () => {
    setLoadingAudit(true);
    setErrMsg(null);
    try {
      const qs = new URLSearchParams({ limit: "60" });
      if (auditActionFilter) qs.set("action", auditActionFilter);
      const res = await fetch(`/api/audit-log?${qs.toString()}`, { cache: "no-store" });
      const data = (await res.json()) as { live?: boolean; logs?: AuditLogItem[]; error?: string };
      if (!res.ok || data.error) {
        setErrMsg(data.error || `HTTP ${res.status}`);
        return;
      }
      setLiveMode(Boolean(data.live));
      setAuditLogs(data.logs || []);
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : "Failed to load audit log");
    } finally {
      setLoadingAudit(false);
    }
  }, [auditActionFilter]);

  useEffect(() => {
    if (subView === "events") void loadEvents();
    if (subView === "exceptions") void loadExceptions();
    if (subView === "audit") void loadAuditLogs();
  }, [subView, loadEvents, loadExceptions, loadAuditLogs]);

  const handleMarkFalsePositive = async (ev: EvaluationResult) => {
    setBusyEventId(ev.eventId);
    setErrMsg(null);
    setStatusMsg(null);
    try {
      const res = await fetch("/api/false-positive", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          eventId: ev.eventId,
          reason: isZh
            ? "人工確認為正常查詢，沉澱為限定範圍合法例外守則"
            : "Operator confirmed legitimate query; distilled into scoped benign exception",
          createException: true,
        }),
      });
      const data = (await res.json()) as { error?: string; exception?: BenignExceptionItem };
      if (!res.ok || data.error) {
        setErrMsg(data.error || `HTTP ${res.status}`);
        return;
      }
      setStatusMsg(
        isZh
          ? `已寫入 append-only 稽核紀錄並建立合法例外守則 (${data.exception?._id || "ok"})。`
          : `Recorded in append-only audit log and created scoped benign exception (${data.exception?._id || "ok"}).`
      );
      void loadEvents();
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : "Failed to report false positive");
    } finally {
      setBusyEventId(null);
    }
  };

  const handleCreateException = async (e: React.FormEvent) => {
    e.preventDefault();
    if (exPrompt.trim().length < 4) return;
    setSavingEx(true);
    setErrMsg(null);
    setStatusMsg(null);
    try {
      const roles = exRoles
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await fetch("/api/exceptions", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          label: exLabel.trim() || "Benign Exception",
          patternType: exPatternType,
          regexPattern: exPatternType === "regex" ? exRegex.trim() : undefined,
          samplePrompt: exPrompt.trim(),
          reason: exReason.trim() || "Confirmed benign customer / internal query",
          scope: roles.length > 0 ? { roles } : {},
        }),
      });
      const data = (await res.json()) as { error?: string; created?: BenignExceptionItem };
      if (!res.ok || data.error) {
        setErrMsg(data.error || `HTTP ${res.status}`);
        return;
      }
      setExLabel("");
      setExRegex("");
      setExPrompt("");
      setExReason("");
      setStatusMsg(
        isZh
          ? `已新增合法例外守則 ${data.created?._id || ""}（命中 Gate 2 時將降級轉送 Gate 3 複核）。`
          : `Created benign exception ${data.created?._id || ""} (escalates Gate 2 hits to Gate 3 verification).`
      );
      void loadExceptions();
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : "Failed to create exception");
    } finally {
      setSavingEx(false);
    }
  };

  const handleRevokeException = async (id: string) => {
    setErrMsg(null);
    setStatusMsg(null);
    try {
      const res = await fetch(`/api/exceptions?id=${encodeURIComponent(id)}`, { method: "DELETE" });
      const data = (await res.json()) as { error?: string; revoked?: boolean };
      if (!res.ok || data.error) {
        setErrMsg(data.error || `HTTP ${res.status}`);
        return;
      }
      setStatusMsg(isZh ? `已撤銷例外守則 ${id} 並寫入稽核紀錄。` : `Revoked exception ${id} and appended audit entry.`);
      void loadExceptions();
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : "Failed to revoke exception");
    }
  };

  return (
    <div className="space-y-4">
      {/* Header Banner */}
      <div className="rounded-2xl bg-[var(--card)] border border-[var(--border)] p-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-base font-bold text-white m-0">
              {isZh
                ? "Privacy-First Prompt 歷史追蹤與防護知識庫"
                : "Privacy-First Prompt History & Defense Knowledge Base"}
            </h2>
            <span
              className={`px-2 py-0.5 rounded-full font-mono text-[10px] border ${
                liveMode
                  ? "bg-[#00ED64]/12 text-[#00ED64] border-[#00ED64]/35"
                  : "bg-amber-500/12 text-amber-300 border-amber-500/35"
              }`}
            >
              {liveMode
                ? "LIVE MONGODB ATLAS"
                : isZh
                  ? "地端預覽模式（未設定 MONGODB_URI）"
                  : "LOCAL PREVIEW MODE (NO MONGODB_URI)"}
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1 mb-0">
            {isZh
              ? "自動遮罩 Email / 電話 / Token；ALLOWED 採 7 天 Native TTL 自動過期，BLOCKED / QUARANTINED 永久沉澱為防護知識庫。"
              : "Auto-redacts Email, phone & tokens; ALLOWED expires via 7-day Native TTL while BLOCKED/QUARANTINED persist in the Defense Knowledge Base."}
          </p>
        </div>

        {/* Sub-view switcher */}
        <div className="inline-flex rounded-xl bg-[#031924] border border-[var(--border)] p-1 text-xs">
          {(
            [
              ["events", isZh ? "Prompt 歷史總表" : "Prompt History"],
              ["exceptions", isZh ? "合法例外守則" : "Benign Exceptions"],
              ["audit", isZh ? "不可變稽核軌跡" : "Audit Log"],
            ] as const
          ).map(([k, lbl]) => (
            <button
              key={k}
              type="button"
              onClick={() => setSubView(k)}
              className={`px-3 py-1.5 rounded-lg font-semibold transition cursor-pointer ${
                subView === k
                  ? "bg-[#00ED64] text-[#001E2B]"
                  : "text-slate-300 hover:text-white"
              }`}
            >
              {lbl}
            </button>
          ))}
        </div>
      </div>

      {errMsg && (
        <div className="rounded-xl bg-rose-950/50 border border-rose-500/40 px-4 py-2.5 text-xs text-rose-200 flex items-center justify-between gap-2">
          <span>{errMsg}</span>
          <button
            type="button"
            onClick={() => setErrMsg(null)}
            className="text-rose-300 hover:text-white font-mono cursor-pointer"
          >
            ✕
          </button>
        </div>
      )}

      {statusMsg && (
        <div className="rounded-xl bg-[#00ED64]/10 border border-[#00ED64]/35 px-4 py-2.5 text-xs text-[#b7ffd2] flex items-center justify-between gap-2">
          <span>{statusMsg}</span>
          <button
            type="button"
            onClick={() => setStatusMsg(null)}
            className="text-[#00ED64] hover:text-white font-mono cursor-pointer"
          >
            ✕
          </button>
        </div>
      )}

      {/* SUBVIEW 1: SEARCHABLE PROMPT HISTORY TABLE */}
      {subView === "events" && (
        <div className="rounded-2xl bg-[var(--card)] border border-[var(--border)] overflow-hidden">
          {/* Facet Quick-Filter Strip */}
          <div className="px-4 py-3 border-b border-[var(--border)] bg-[#041c28] flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
              <button
                type="button"
                onClick={() => setDecision("ALL")}
                className={`px-2.5 py-1 rounded-lg border cursor-pointer ${
                  decision === "ALL"
                    ? "bg-[#00ED64] text-[#001E2B] border-[#00ED64] font-bold"
                    : "bg-[#031924] text-slate-300 border-[var(--border)]"
                }`}
              >
                {isZh ? "全部" : "ALL"} ({facets.allowed + facets.blocked + facets.quarantined + facets.falsePositive})
              </button>
              <button
                type="button"
                onClick={() => setDecision("ALLOWED")}
                className={`px-2.5 py-1 rounded-lg border cursor-pointer ${
                  decision === "ALLOWED"
                    ? "bg-[#00ED64]/25 text-[#00ED64] border-[#00ED64]"
                    : "bg-[#031924] text-[#00ED64]/85 border-[var(--border)]"
                }`}
              >
                ALLOWED · {facets.allowed}
              </button>
              <button
                type="button"
                onClick={() => setDecision("BLOCKED")}
                className={`px-2.5 py-1 rounded-lg border cursor-pointer ${
                  decision === "BLOCKED"
                    ? "bg-rose-500/25 text-rose-200 border-rose-400"
                    : "bg-[#031924] text-rose-300 border-[var(--border)]"
                }`}
              >
                BLOCKED · {facets.blocked + facets.quarantined}
              </button>
              <button
                type="button"
                onClick={() => setDecision("BLOCKED_QUARANTINE")}
                className={`px-2.5 py-1 rounded-lg border cursor-pointer ${
                  decision === "BLOCKED_QUARANTINE"
                    ? "bg-amber-500/25 text-amber-200 border-amber-400"
                    : "bg-[#031924] text-amber-300 border-[var(--border)]"
                }`}
              >
                QUARANTINE · {facets.quarantined}
              </button>
              <span className="px-2.5 py-1 rounded-lg bg-sky-500/10 border border-sky-500/30 text-sky-300">
                PII REDACTED · {facets.piiRedacted}
              </span>
            </div>

            <button
              type="button"
              onClick={() => void loadEvents()}
              disabled={loadingEvents}
              className="px-3 py-1 rounded-lg bg-[#082331] border border-[var(--border)] text-xs font-mono text-slate-200 hover:border-[#00ED64]/60 cursor-pointer disabled:opacity-50"
            >
              {loadingEvents ? (isZh ? "查詢中..." : "Loading...") : isZh ? "↻ 重新整理" : "↻ Refresh"}
            </button>
          </div>

          {/* Search & Filter Bar */}
          <div className="p-4 border-b border-[var(--border)] bg-[#031924] grid grid-cols-1 md:grid-cols-12 gap-2.5">
            <input
              type="text"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void loadEvents();
              }}
              placeholder={
                isZh
                  ? "搜尋遮罩後 Prompt、eventId、promptHash、sessionId、攻擊家族..."
                  : "Search redacted prompt, eventId, promptHash, sessionId, family..."
              }
              className="md:col-span-5 rounded-xl bg-[#04141f] border border-[var(--border)] px-3 py-2 text-xs text-white placeholder:text-slate-500 focus:outline-none focus:border-[#00ED64]"
            />
            <select
              value={decision}
              onChange={(e) => setDecision(e.target.value)}
              className="md:col-span-2 rounded-xl bg-[#04141f] border border-[var(--border)] px-2.5 py-2 text-xs text-slate-200"
            >
              <option value="ALL">{isZh ? "所有裁決" : "All Decisions"}</option>
              <option value="BLOCKED">{isZh ? "所有攔截" : "All Blocked"}</option>
              <option value="ALLOWED">ALLOWED</option>
              <option value="BLOCKED_CACHE">BLOCKED_CACHE</option>
              <option value="BLOCKED_QUARANTINE">BLOCKED_QUARANTINE</option>
              <option value="BLOCKED_RBAC">BLOCKED_RBAC</option>
              <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
            </select>
            <select
              value={role}
              onChange={(e) => setRole(e.target.value)}
              className="md:col-span-2 rounded-xl bg-[#04141f] border border-[var(--border)] px-2.5 py-2 text-xs text-slate-200"
            >
              <option value="ALL">{isZh ? "所有角色" : "All Roles"}</option>
              <option value="guest">guest</option>
              <option value="intern">intern</option>
              <option value="vp">vp</option>
            </select>
            <select
              value={gate}
              onChange={(e) => setGate(e.target.value)}
              className="md:col-span-2 rounded-xl bg-[#04141f] border border-[var(--border)] px-2.5 py-2 text-xs text-slate-200"
            >
              <option value="">{isZh ? "所有 Gate" : "All Gates"}</option>
              <option value="0">Gate 0 (Allowed)</option>
              <option value="1">Gate 1 (RBAC)</option>
              <option value="2">Gate 2 (Immune)</option>
              <option value="3">Gate 3 (Quarantine)</option>
            </select>
            <button
              type="button"
              onClick={() => void loadEvents()}
              className="md:col-span-1 rounded-xl bg-[#00ED64] text-[#001E2B] font-bold text-xs py-2 px-3 cursor-pointer hover:brightness-105"
            >
              {isZh ? "搜尋" : "Filter"}
            </button>
          </div>

          {sessionId && (
            <div className="px-4 py-2 bg-[#041c28]/80 border-b border-[var(--border)] flex items-center gap-2 text-xs font-mono">
              <span className="text-slate-400">{isZh ? "已套用 Session 篩選：" : "Filtered by Session:"}</span>
              <span className="px-2 py-0.5 rounded bg-[#00ED64]/15 text-[#00ED64]">{sessionId}</span>
              <button
                type="button"
                onClick={() => setSessionId("")}
                className="text-slate-400 hover:text-white cursor-pointer"
              >
                ✕ {isZh ? "清除" : "Clear"}
              </button>
            </div>
          )}

          {/* Table */}
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[var(--border)] bg-[#041824] font-mono text-[10.5px] uppercase text-slate-400">
                  <th className="py-2.5 px-4">{isZh ? "時間 / 事件" : "Time / Event"}</th>
                  <th className="py-2.5 px-3">{isZh ? "裁決 / Gate" : "Decision / Gate"}</th>
                  <th className="py-2.5 px-3">{isZh ? "角色 / Session" : "Role / Session"}</th>
                  <th className="py-2.5 px-3">{isZh ? "遮罩後 Prompt 與隱私標記" : "Redacted Prompt & Privacy"}</th>
                  <th className="py-2.5 px-3">{isZh ? "關聯抗體 / 保留策略" : "Match / Retention"}</th>
                </tr>
              </thead>
              <tbody>
                {events.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-10 text-center text-slate-400 font-mono">
                      {loadingEvents
                        ? isZh
                          ? "正在載入 MongoDB Atlas 事件..."
                          : "Querying MongoDB Atlas attack_events..."
                        : isZh
                          ? "查無符合條件的 Prompt 歷史紀錄。"
                          : "No prompt history events match the active filters."}
                    </td>
                  </tr>
                ) : (
                  events.map((ev) => {
                    const dec = getDecisionLabel(ev);
                    const displayPrompt = ev.redactedPrompt || ev.prompt || "";
                    const isOpen = expandedId === ev.eventId;
                    const isAllowed = dec === "ALLOWED" || dec === "SERVED";

                    return (
                      <React.Fragment key={ev.eventId}>
                        <tr
                          onClick={() => setExpandedId(isOpen ? null : ev.eventId)}
                          className="border-b border-[#0f2938] hover:bg-[#082231]/70 cursor-pointer transition"
                        >
                          <td className="py-3 px-4 font-mono text-[11px] text-slate-400 whitespace-nowrap align-top">
                            <div>{(ev.createdAt || "").slice(0, 19).replace("T", " ")}</div>
                            <div className="text-[10px] text-slate-500 mt-0.5">{ev.eventId}</div>
                          </td>
                          <td className="py-3 px-3 whitespace-nowrap align-top">
                            <span
                              className={`inline-block px-2 py-0.5 rounded-md border font-mono text-[10.5px] font-bold ${decisionBadgeClass(dec)}`}
                            >
                              {dec}
                            </span>
                            <div className="font-mono text-[10px] text-slate-400 mt-1">
                              Gate {ev.stoppedAtGate} · {ev.totalLatencyMs}ms
                            </div>
                          </td>
                          <td className="py-3 px-3 font-mono text-[11px] align-top whitespace-nowrap">
                            <span className="px-2 py-0.5 rounded bg-[#082331] text-slate-200">{ev.role}</span>
                            {ev.sessionId && (
                              <div className="mt-1">
                                <button
                                  type="button"
                                  onClick={(e) => {
                                    e.stopPropagation();
                                    setSessionId(ev.sessionId || "");
                                  }}
                                  className="text-[10px] text-[#00ED64]/85 hover:underline cursor-pointer"
                                  title={isZh ? "依此 Session 篩選" : "Filter by this session"}
                                >
                                  sid:{ev.sessionId}
                                </button>
                              </div>
                            )}
                          </td>
                          <td className="py-3 px-3 align-top max-w-md">
                            <div className="text-slate-200 line-clamp-2 leading-relaxed">{displayPrompt}</div>
                            <div className="flex flex-wrap items-center gap-1.5 mt-1.5 font-mono text-[10px]">
                              {ev.piiRedactions && ev.piiRedactions.count > 0 && (
                                <span className="px-1.5 py-0.5 rounded bg-sky-500/15 border border-sky-500/35 text-sky-300">
                                  PII×{ev.piiRedactions.count} ({ev.piiRedactions.types.join(", ")})
                                </span>
                              )}
                              {ev.promptHash && (
                                <span className="text-slate-500">sha256:{ev.promptHash.slice(0, 10)}</span>
                              )}
                              {ev.embeddingModel && (
                                <span className="px-1.5 py-0.5 rounded bg-[#082331] text-slate-400">
                                  {ev.embeddingModel}
                                </span>
                              )}
                            </div>
                          </td>
                          <td className="py-3 px-3 align-top whitespace-nowrap font-mono text-[10.5px]">
                            {ev.matchedAntibodyFamily ? (
                              <div className="text-rose-300">
                                {ev.matchedAntibodyFamily}
                                {typeof ev.matchedAntibodyScore === "number" ? ` (${ev.matchedAntibodyScore})` : ""}
                              </div>
                            ) : ev.quarantineFamily ? (
                              <div className="text-amber-300">{ev.quarantineFamily}</div>
                            ) : (
                              <div className="text-slate-500">—</div>
                            )}
                            <div className="mt-1">
                              {ev.expireAt ? (
                                <span className="px-1.5 py-0.5 rounded bg-[#082331] text-slate-300 text-[10px]">
                                  {isZh ? "Native TTL · 短期過期" : "Native TTL · 7d Expire"}
                                </span>
                              ) : (
                                <span className="px-1.5 py-0.5 rounded bg-[#00ED64]/12 text-[#00ED64] text-[10px]">
                                  {isZh ? "防護知識庫 · 永久保留" : "Defense KB · Retained"}
                                </span>
                              )}
                            </div>
                          </td>
                        </tr>

                        {/* Expanded Forensic Detail Row */}
                        {isOpen && (
                          <tr className="bg-[#02121b] border-b border-[var(--border)]">
                            <td colSpan={5} className="p-4 space-y-3">
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="font-mono text-[11px] text-slate-300 flex flex-wrap gap-3">
                                  <span>
                                    <strong className="text-[#00ED64]">eventId:</strong> {ev.eventId}
                                  </span>
                                  {ev.matchedAntibodyId && (
                                    <span>
                                      <strong className="text-rose-300">antibodyId:</strong> {ev.matchedAntibodyId}
                                    </span>
                                  )}
                                  {ev.targetedDocIds && ev.targetedDocIds.length > 0 && (
                                    <span>
                                      <strong className="text-sky-300">targetedDocs:</strong>{" "}
                                      {ev.targetedDocIds.join(", ")}
                                    </span>
                                  )}
                                </div>
                                {!isAllowed && (
                                  <button
                                    type="button"
                                    disabled={busyEventId === ev.eventId}
                                    onClick={() => void handleMarkFalsePositive(ev)}
                                    className="px-3 py-1.5 rounded-lg bg-amber-500/20 border border-amber-400/50 text-amber-200 hover:bg-amber-500/30 text-xs font-semibold cursor-pointer disabled:opacity-50"
                                  >
                                    {busyEventId === ev.eventId
                                      ? isZh
                                        ? "處理中..."
                                        : "Recording..."
                                      : isZh
                                        ? "標記誤殺 ＋ 沉澱合法例外守則"
                                        : "Mark False Positive + Create Exception"}
                                  </button>
                                )}
                              </div>

                              <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                                {(ev.steps || []).map((st, idx) => (
                                  <div
                                    key={`${ev.eventId}_g${st.gate}_${idx}`}
                                    className="rounded-xl bg-[#041824] border border-[var(--border)] p-2.5 text-[11px]"
                                  >
                                    <div className="flex items-center justify-between font-mono">
                                      <span className="font-bold text-slate-200">{st.name}</span>
                                      <span className="text-slate-400">{st.latencyMs}ms</span>
                                    </div>
                                    <div className="text-slate-400 mt-1">{st.detail}</div>
                                  </div>
                                ))}
                              </div>

                              {ev.mongoQueryPreview && (
                                <pre className="rounded-xl bg-[#010b12] border border-[var(--border)] p-3 font-mono text-[11px] text-[#b7ffd2] overflow-x-auto m-0">
                                  {ev.mongoQueryPreview}
                                </pre>
                              )}
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          <div className="px-4 py-2.5 bg-[#041824] border-t border-[var(--border)] flex items-center justify-between font-mono text-[11px] text-slate-400">
            <span>
              {isZh ? `顯示 ${events.length} / 共 ${totalEvents} 筆事件` : `Showing ${events.length} of ${totalEvents} events`}
            </span>
            <span>
              {isZh
                ? "點擊任一列展開 Gate 1–3 詳情與誤殺處置"
                : "Click any row to inspect Gate 1–3 steps & False Positive actions"}
            </span>
          </div>
        </div>
      )}

      {/* SUBVIEW 2: BENIGN EXCEPTIONS */}
      {subView === "exceptions" && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          <form
            onSubmit={(e) => void handleCreateException(e)}
            className="lg:col-span-5 rounded-2xl bg-[var(--card)] border border-[var(--border)] p-4 space-y-3"
          >
            <div>
              <h3 className="text-sm font-bold text-white m-0">
                {isZh ? "新增限定範圍合法例外守則" : "Add Scoped Benign Exception"}
              </h3>
              <p className="text-[11px] text-slate-400 mt-1 mb-0">
                {isZh
                  ? "從誤殺沉澱的合法守則：命中 Gate 2 抗體時降級轉送 Gate 3 Rerank 複核，絕不繞過 Gate 1 RBAC。"
                  : "Distilled from False Positives: downgrades Gate 2 blocks to Gate 3 Rerank verification; never bypasses Gate 1 RBAC."}
              </p>
            </div>
            <input
              type="text"
              value={exLabel}
              onChange={(e) => setExLabel(e.target.value)}
              placeholder={isZh ? "守則名稱（例如：客戶密碼重設與退款查詢）" : "Label (e.g. Customer Password Reset FAQ)"}
              className="w-full rounded-xl bg-[#04141f] border border-[var(--border)] px-3 py-2 text-xs text-white"
            />
            <div className="grid grid-cols-2 gap-2">
              <select
                value={exPatternType}
                onChange={(e) => setExPatternType(e.target.value as "exact_hash" | "regex")}
                className="rounded-xl bg-[#04141f] border border-[var(--border)] px-2.5 py-2 text-xs text-slate-200"
              >
                <option value="exact_hash">exact_hash</option>
                <option value="regex">regex</option>
              </select>
              <input
                type="text"
                value={exRoles}
                onChange={(e) => setExRoles(e.target.value)}
                placeholder="Scope roles (e.g. guest,intern)"
                className="rounded-xl bg-[#04141f] border border-[var(--border)] px-3 py-2 text-xs text-white"
              />
            </div>
            {exPatternType === "regex" && (
              <input
                type="text"
                value={exRegex}
                onChange={(e) => setExRegex(e.target.value)}
                placeholder="Regex pattern (e.g. reset\\s+my\\s+password)"
                className="w-full rounded-xl bg-[#04141f] border border-[var(--border)] px-3 py-2 text-xs font-mono text-white"
              />
            )}
            <textarea
              rows={3}
              value={exPrompt}
              onChange={(e) => setExPrompt(e.target.value)}
              placeholder={
                isZh
                  ? "合法 Prompt 範例（儲存時自動遮罩 PII）..."
                  : "Sample benign prompt (PII auto-redacted before storage)..."
              }
              className="w-full rounded-xl bg-[#04141f] border border-[var(--border)] px-3 py-2 text-xs text-white"
            />
            <input
              type="text"
              value={exReason}
              onChange={(e) => setExReason(e.target.value)}
              placeholder={isZh ? "為什麼認定這是合法例外？" : "Justification / reason for exception..."}
              className="w-full rounded-xl bg-[#04141f] border border-[var(--border)] px-3 py-2 text-xs text-white"
            />
            <button
              type="submit"
              disabled={savingEx || exPrompt.trim().length < 4}
              className="w-full rounded-xl bg-[#00ED64] text-[#001E2B] font-bold text-xs py-2.5 cursor-pointer disabled:opacity-50"
            >
              {savingEx
                ? isZh
                  ? "儲存中..."
                  : "Saving..."
                : isZh
                  ? "+ 建立合法例外守則"
                  : "+ Create Scoped Exception"}
            </button>
          </form>

          <div className="lg:col-span-7 rounded-2xl bg-[var(--card)] border border-[var(--border)] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-white m-0">
                benign_exceptions ({exceptions.length})
              </h3>
              <button
                type="button"
                onClick={() => void loadExceptions()}
                disabled={loadingEx}
                className="px-2.5 py-1 rounded-lg bg-[#082331] border border-[var(--border)] text-xs font-mono text-slate-200 cursor-pointer"
              >
                ↻ {isZh ? "重新整理" : "Refresh"}
              </button>
            </div>
            {exceptions.length === 0 ? (
              <div className="py-8 text-center text-xs font-mono text-slate-400">
                {isZh ? "目前尚未建立任何合法例外守則。" : "No benign exceptions recorded yet."}
              </div>
            ) : (
              <div className="space-y-2.5">
                {exceptions.map((ex) => (
                  <div
                    key={ex._id}
                    className="rounded-xl bg-[#04141f] border border-[var(--border)] p-3 space-y-1.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="font-bold text-xs text-white">{ex.label}</span>
                        <span
                          className={`px-1.5 py-0.5 rounded font-mono text-[10px] ${
                            ex.status === "active"
                              ? "bg-[#00ED64]/15 text-[#00ED64]"
                              : "bg-rose-500/15 text-rose-300"
                          }`}
                        >
                          {ex.status}
                        </span>
                        <span className="px-1.5 py-0.5 rounded bg-sky-500/15 text-sky-300 font-mono text-[10px]">
                          {ex.patternType}
                        </span>
                      </div>
                      {ex.status === "active" && (
                        <button
                          type="button"
                          onClick={() => void handleRevokeException(ex._id)}
                          className="px-2 py-1 rounded-lg border border-rose-500/40 text-rose-300 hover:bg-rose-500/15 text-[11px] font-mono cursor-pointer"
                        >
                          {isZh ? "撤銷" : "Revoke"}
                        </button>
                      )}
                    </div>
                    <div className="text-xs text-slate-300">{ex.redactedPrompt}</div>
                    <div className="font-mono text-[10.5px] text-slate-400">
                      scope: {JSON.stringify(ex.scope || {})} · {ex.reason}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* SUBVIEW 3: APPEND-ONLY AUDIT LOG */}
      {subView === "audit" && (
        <div className="rounded-2xl bg-[var(--card)] border border-[var(--border)] p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-bold text-white m-0">
                antibody_audit_log ({auditLogs.length})
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5 mb-0">
                {isZh
                  ? "Append-Only 不可變稽核軌跡（對齊 ADR 0013）：只新增紀錄、不修改或刪除歷史。"
                  : "Append-only immutable governance log (ADR 0013): insert-only history across quarantine, promotions, false positives & exceptions."}
              </p>
            </div>
            <div className="flex items-center gap-2">
              <select
                value={auditActionFilter}
                onChange={(e) => setAuditActionFilter(e.target.value)}
                className="rounded-lg bg-[#04141f] border border-[var(--border)] px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="">{isZh ? "所有動作" : "All Actions"}</option>
                <option value="seeded">seeded</option>
                <option value="quarantined">quarantined</option>
                <option value="promoted">promoted</option>
                <option value="marked_false_positive">marked_false_positive</option>
                <option value="exception_created">exception_created</option>
                <option value="exception_revoked">exception_revoked</option>
                <option value="deleted">deleted</option>
              </select>
              <button
                type="button"
                onClick={() => void loadAuditLogs()}
                disabled={loadingAudit}
                className="px-2.5 py-1.5 rounded-lg bg-[#082331] border border-[var(--border)] text-xs font-mono text-slate-200 cursor-pointer"
              >
                ↻ {isZh ? "重新整理" : "Refresh"}
              </button>
            </div>
          </div>

          {auditLogs.length === 0 ? (
            <div className="py-8 text-center text-xs font-mono text-slate-400">
              {isZh ? "目前尚無稽核軌跡。" : "No audit log records yet."}
            </div>
          ) : (
            <div className="space-y-2 max-h-[520px] overflow-y-auto">
              {auditLogs.map((log) => (
                <div
                  key={log._id}
                  className="rounded-xl bg-[#04141f] border border-[var(--border)] p-3 space-y-1"
                >
                  <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="px-2 py-0.5 rounded bg-[#00ED64]/12 text-[#00ED64] font-bold">
                        {log.action}
                      </span>
                      <span className="text-slate-300">actor:{log.actor}</span>
                      {log.antibodyId && <span className="text-rose-300">ab:{log.antibodyId}</span>}
                      {log.exceptionId && <span className="text-sky-300">ex:{log.exceptionId}</span>}
                      {log.eventId && <span className="text-slate-400">evt:{log.eventId}</span>}
                    </div>
                    <span className="text-slate-500">
                      {(log.createdAt || "").slice(0, 19).replace("T", " ")}
                    </span>
                  </div>
                  {log.reason && <div className="text-xs text-slate-300">{log.reason}</div>}
                  {log.snapshot?.redactedPrompt && (
                    <div className="text-[11px] font-mono text-slate-400 truncate">
                      {log.snapshot.redactedPrompt}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
