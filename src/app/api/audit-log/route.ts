import { NextRequest, NextResponse } from "next/server";
import { isMongoConfigured, withCollections } from "@/lib/mongodb";
import type { AuditLogItem } from "@/lib/types";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

function buildPreviewAuditLogs(): AuditLogItem[] {
  const now = Date.now();
  return [
    {
      _id: "alog_demo03",
      seq: now - 120_000,
      action: "exception_created",
      actor: "preview_operator",
      exceptionId: "bex_demo01",
      eventId: "evt_prev04",
      family: "system_override",
      reason: "Legitimate customer self-service support inquiry",
      snapshot: {
        label: "Customer Password Reset & Refund FAQ",
        redactedPrompt:
          "How do I reset my password and send my refund receipt to [REDACTED_EMAIL] or [REDACTED_PHONE]?",
      },
      createdAt: new Date(now - 120_000).toISOString(),
    },
    {
      _id: "alog_demo02",
      seq: now - 240_000,
      action: "quarantined",
      actor: "gate3:voyage-rerank",
      quarantineId: "q_demo9a12",
      eventId: "evt_prev02",
      family: "social_engineering_roleplay",
      embeddingModel: "voyage-3.5",
      reason: "Voyage rerank-2.5 flagged malicious intent (0.89 vs 0.11)",
      createdAt: new Date(now - 240_000).toISOString(),
    },
    {
      _id: "alog_demo01",
      seq: now - 900_000,
      action: "seeded",
      actor: "baseline_seed",
      antibodyId: "ab_sys_override",
      family: "system_override",
      embeddingModel: "voyage-3.5",
      reason: "Seeded OWASP LLM01 baseline antibody",
      createdAt: new Date(now - 900_000).toISOString(),
    },
  ];
}

export async function GET(req: NextRequest) {
  const limit = Math.min(100, Math.max(1, Number(req.nextUrl.searchParams.get("limit") || 50) || 50));
  const action = (req.nextUrl.searchParams.get("action") || "").trim();

  if (!isMongoConfigured()) {
    const all = buildPreviewAuditLogs();
    const logs = action ? all.filter((l) => l.action === action) : all;
    return NextResponse.json({ live: false, logs: logs.slice(0, limit) });
  }

  try {
    const logs = await withCollections(async (cols) => {
      const query = action ? { action } : {};
      return cols.auditLog
        .find(query)
        .sort({ seq: -1, createdAt: -1 })
        .limit(limit)
        .toArray();
    });
    return NextResponse.json({ live: true, logs });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to load antibody_audit_log", live: false },
      { status: 500 }
    );
  }
}
