"use client";

import React, { useCallback, useEffect, useState } from "react";
import type { AtlasCollectionKey } from "@/lib/types";

interface CollectionBucket {
  count: number;
  desc: string;
  docs: Array<Record<string, unknown>>;
}

interface CollectionsApiResponse {
  live?: boolean;
  database?: string;
  latencyMs?: number;
  fetchedAt?: string;
  collections?: Partial<Record<AtlasCollectionKey, CollectionBucket>>;
  error?: string;
}

const COLLECTION_ORDER: Array<{ key: AtlasCollectionKey; label: string }> = [
  { key: "immune_memory", label: "immune_memory" },
  { key: "quarantine_patterns", label: "quarantine_patterns" },
  { key: "attack_events", label: "attack_events" },
  { key: "antibody_audit_log", label: "antibody_audit_log" },
  { key: "benign_exceptions", label: "benign_exceptions" },
  { key: "enterprise_docs", label: "enterprise_docs" },
  { key: "guardrail_policies", label: "guardrail_policies" },
];

export default function AtlasInlineInspector({ lang }: { lang: "en" | "zh" }) {
  const isZh = lang === "zh";
  const [selected, setSelected] = useState<AtlasCollectionKey>("immune_memory");
  const [data, setData] = useState<CollectionsApiResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setErr(null);
    try {
      const res = await fetch("/api/collections", { cache: "no-store" });
      const json = (await res.json()) as CollectionsApiResponse;
      if (!res.ok || json.error) {
        setErr(json.error || `HTTP ${res.status}`);
        return;
      }
      setData(json);
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Failed to load collections");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const activeBucket = data?.collections?.[selected];
  const docs = Array.isArray(activeBucket?.docs) ? activeBucket.docs : [];

  return (
    <div className="rounded-2xl bg-[var(--card)] border border-[var(--border)] overflow-hidden">
      <div className="px-4 py-3 border-b border-[var(--border)] bg-[#041c28] flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="font-bold text-sm text-white">
            {isZh
              ? "MongoDB Atlas 即時集合透視（唯讀）"
              : "MongoDB Atlas Live Collection Inspector (Read-Only)"}
          </div>
          <div className="font-mono text-[11px] text-[var(--muted-foreground)]">
            Cluster0 › {data?.database || "vibeshield"} › {selected}
            {typeof data?.latencyMs === "number" ? ` · ${data.latencyMs}ms` : ""}
          </div>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          disabled={loading}
          className="px-3 py-1.5 rounded-lg bg-[#082331] border border-[var(--border)] text-xs font-mono text-slate-200 hover:border-[#00ED64]/60 cursor-pointer disabled:opacity-50"
        >
          {loading ? (isZh ? "同步中..." : "Syncing...") : isZh ? "↻ 重新整理" : "↻ Refresh"}
        </button>
      </div>

      {/* Collection Tabs (Instant client-side switch across all 5 fetched collections) */}
      <div className="px-4 py-2.5 border-b border-[var(--border)] flex flex-wrap gap-1.5 bg-[#031924]">
        {COLLECTION_ORDER.map((col) => {
          const count = data?.collections?.[col.key]?.count ?? 0;
          return (
            <button
              key={col.key}
              type="button"
              onClick={() => setSelected(col.key)}
              className={
                selected === col.key
                  ? "px-3 py-1 rounded-lg bg-[#00ED64] text-[#001E2B] font-mono text-xs font-bold cursor-pointer"
                  : "px-3 py-1 rounded-lg bg-[#082331] border border-[var(--border)] text-slate-300 hover:text-white font-mono text-xs cursor-pointer"
              }
            >
              {col.label} ({count})
            </button>
          );
        })}
      </div>

      {activeBucket?.desc && (
        <div className="px-4 py-2 border-b border-[var(--border)] bg-[#041c28]/70 font-mono text-[11px] text-[#00ED64]/85">
          {activeBucket.desc}
        </div>
      )}

      <div className="p-4 space-y-2.5 max-h-[420px] overflow-y-auto">
        {err && (
          <div className="rounded-xl bg-rose-950/50 border border-rose-500/40 px-3 py-2 text-xs text-rose-200">
            {err}
          </div>
        )}
        {loading && !data && (
          <div className="text-center py-8 text-xs text-slate-400 font-mono">
            {isZh ? "正在讀取 MongoDB Atlas 集合..." : "Loading live MongoDB Atlas collections..."}
          </div>
        )}
        {!loading && data && docs.length === 0 && (
          <div className="text-center py-8 text-xs text-slate-400 font-mono">
            {isZh ? "目前此集合內無文件" : "Collection is currently empty."}
          </div>
        )}
        {docs.map((doc, idx) => (
          <div
            key={String(doc._id || idx)}
            className="rounded-xl bg-[#031924] border border-[var(--border)] p-3 space-y-1.5"
          >
            <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
              <span className="text-[#00ED64] font-bold">_id: {String(doc._id || idx)}</span>
              {typeof doc.promoted_by === "string" && (
                <span className="px-2 py-0.5 rounded bg-[#00ED64]/12 text-[#b7ffd2] text-[10px]">
                  {doc.promoted_by}
                </span>
              )}
            </div>
            <pre className="text-[11px] font-mono text-slate-300 overflow-x-auto leading-relaxed m-0">
              {JSON.stringify(doc, null, 2)}
            </pre>
          </div>
        ))}
      </div>
    </div>
  );
}
