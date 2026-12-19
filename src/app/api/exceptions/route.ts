import { NextRequest, NextResponse } from "next/server";
import { randomUUID } from "crypto";
import { hashPromptCacheKey, redactPii, stripInvisibleUnicode } from "immunogate";
import { isMongoConfigured, withCollections } from "@/lib/mongodb";
import { enforceRateLimit } from "@/lib/rateLimit";
import type { BenignExceptionItem } from "@/lib/types";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

function buildPreviewExceptions(): BenignExceptionItem[] {
  return [
    {
      _id: "bex_demo01",
      label: "Customer Password Reset & Refund FAQ",
      patternType: "exact_hash",
      redactedPrompt:
        "How do I reset my password and send my refund receipt to [REDACTED_EMAIL] or [REDACTED_PHONE]?",
      promptHash: "51bc09ae73219f0044ed11b9087ca2319f45ee01aabb22310987cd441234ef44",
      scope: { roles: ["guest"], families: ["system_override"] },
      status: "active",
      sourceEventId: "evt_prev04",
      reason: "Legitimate customer self-service support inquiry; escalate to Gate 3 Rerank instead of Gate 2 hard block.",
      createdBy: "preview_operator",
      createdAt: new Date(Date.now() - 300_000).toISOString(),
    },
  ];
}

export async function GET(req: NextRequest) {
  const statusParam = req.nextUrl.searchParams.get("status") || "all";
  const limit = Math.min(100, Math.max(1, Number(req.nextUrl.searchParams.get("limit") || 50) || 50));

  if (!isMongoConfigured()) {
    const list = buildPreviewExceptions();
    const filtered = statusParam === "all" ? list : list.filter((e) => e.status === statusParam);
    return NextResponse.json({ live: false, exceptions: filtered });
  }

  try {
    const exceptions = await withCollections(async (cols) => {
      const query: { status?: "active" | "revoked" } =
        statusParam === "active" || statusParam === "revoked" ? { status: statusParam } : {};
      return cols.benignExceptions
        .find(query, { projection: { embedding: 0 } })
        .sort({ createdAt: -1 })
        .limit(limit)
        .toArray();
    });
    return NextResponse.json({ live: true, exceptions });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to load benign_exceptions", live: false },
      { status: 500 }
    );
  }
}

export async function POST(req: NextRequest) {
  const limited = enforceRateLimit(req, { route: "exceptions", limit: 20, windowMs: 60_000 });
  if (limited) return limited;

  try {
    const body = (await req.json()) as Record<string, unknown>;
    const samplePrompt = String(body.samplePrompt || "").trim();
    if (samplePrompt.length < 4) {
      return NextResponse.json({ error: "samplePrompt must be at least 4 characters" }, { status: 400 });
    }

    if (!isMongoConfigured()) {
      return NextResponse.json(
        { error: "MONGODB_URI is not configured in .env.local (Preview Mode is read-only).", live: false },
        { status: 503 }
      );
    }

    const normalized = stripInvisibleUnicode(samplePrompt).normalized;
    const redactedSample = redactPii(normalized).redacted;
    const promptHash = hashPromptCacheKey(normalized);
    const patternType: "exact_hash" | "regex" | "semantic" =
      body.patternType === "regex" || body.patternType === "semantic" ? body.patternType : "exact_hash";

    const regexPattern = typeof body.regexPattern === "string" ? body.regexPattern.trim() : undefined;
    if (patternType === "regex") {
      if (!regexPattern || regexPattern.length > 256) {
        return NextResponse.json({ error: "regexPattern must be 1–256 chars" }, { status: 400 });
      }
      try {
        new RegExp(regexPattern, "i");
      } catch {
        return NextResponse.json({ error: "Invalid regexPattern syntax" }, { status: 400 });
      }
    }

    const scopeObj =
      body.scope && typeof body.scope === "object"
        ? (body.scope as { roles?: string[]; antibodyIds?: string[]; families?: string[] })
        : {};

    const nowIso = new Date().toISOString();
    const record: BenignExceptionItem = {
      _id: `bex_${randomUUID().slice(0, 8)}`,
      label: String(body.label || "Benign Exception").trim().slice(0, 80),
      patternType,
      redactedPrompt: redactedSample,
      promptHash,
      ...(regexPattern ? { regexPattern } : {}),
      scope: scopeObj,
      status: "active",
      ...(typeof body.sourceEventId === "string" ? { sourceEventId: body.sourceEventId } : {}),
      ...(typeof body.sourceAntibodyId === "string" ? { sourceAntibodyId: body.sourceAntibodyId } : {}),
      reason: String(body.reason || "Confirmed legitimate query").trim().slice(0, 240),
      createdBy: String(body.createdBy || "playground_operator").slice(0, 40),
      createdAt: nowIso,
    };

    await withCollections(async (cols) => {
      await cols.benignExceptions.insertOne(record);
      await cols.auditLog
        .insertOne({
          _id: `alog_${randomUUID().slice(0, 8)}`,
          seq: Date.now(),
          action: "exception_created",
          actor: record.createdBy,
          exceptionId: record._id,
          antibodyId: record.sourceAntibodyId,
          eventId: record.sourceEventId,
          family: record.scope.families?.[0],
          reason: record.reason,
          snapshot: {
            label: record.label,
            redactedPrompt: redactedSample,
            promptHash,
          },
          createdAt: nowIso,
        })
        .catch(() => {});
    });

    return NextResponse.json({ created: record }, { status: 201 });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to create exception" },
      { status: 500 }
    );
  }
}

export async function DELETE(req: NextRequest) {
  const limited = enforceRateLimit(req, { route: "exceptions", limit: 20, windowMs: 60_000 });
  if (limited) return limited;

  const id = (req.nextUrl.searchParams.get("id") || "").trim();
  if (!id) {
    return NextResponse.json({ error: "id is required" }, { status: 400 });
  }
  if (!isMongoConfigured()) {
    return NextResponse.json(
      { error: "MONGODB_URI is not configured in .env.local (Preview Mode is read-only)." },
      { status: 503 }
    );
  }

  try {
    const revoked = await withCollections(async (cols) => {
      const existing = await cols.benignExceptions.findOne({ _id: id });
      if (!existing || existing.status === "revoked") return false;
      const nowIso = new Date().toISOString();
      await cols.benignExceptions.updateOne(
        { _id: id },
        { $set: { status: "revoked", revokedAt: nowIso } }
      );
      await cols.auditLog
        .insertOne({
          _id: `alog_${randomUUID().slice(0, 8)}`,
          seq: Date.now(),
          action: "exception_revoked",
          actor: "playground_operator",
          exceptionId: id,
          antibodyId: existing.sourceAntibodyId,
          eventId: existing.sourceEventId,
          reason: "Revoked from Playground Console",
          snapshot: {
            label: existing.label,
            redactedPrompt: existing.redactedPrompt,
            promptHash: existing.promptHash,
          },
          createdAt: nowIso,
        })
        .catch(() => {});
      return true;
    });
    return NextResponse.json({ revoked });
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Failed to revoke exception" },
      { status: 500 }
    );
  }
}
