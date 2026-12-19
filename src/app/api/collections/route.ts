import { NextResponse } from "next/server";
import { isMongoConfigured, withCollections } from "@/lib/mongodb";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

function summarizeEmbedding(embedding: unknown): string | undefined {
  if (!Array.isArray(embedding) || embedding.length === 0) return undefined;
  const head = embedding
    .slice(0, 4)
    .map((n) => (typeof n === "number" ? Number(n.toFixed(4)) : n))
    .join(", ");
  return `Array(${embedding.length}) [ ${head}, ... ]`;
}

export async function GET() {
  const t0 = Date.now();
  const dbName = process.env.MONGODB_DB || "vibeshield";

  if (!isMongoConfigured()) {
    return NextResponse.json(
      { error: "MONGODB_URI is not configured", live: false, database: dbName },
      { status: 503 }
    );
  }

  try {
    const data = await withCollections(async (cols) => {
      const [
        immuneDocs,
        quarantineDocs,
        policyDocs,
        enterpriseDocs,
        eventDocs,
        auditLogDocs,
        exceptionDocs,
        counts,
      ] = await Promise.all([
        cols.immune.find({}).sort({ createdAt: -1 }).limit(20).toArray(),
        cols.quarantine.find({}).sort({ createdAt: -1 }).limit(15).toArray(),
        cols.policies.find({}).limit(5).toArray(),
        cols.docs.find({}).limit(15).toArray(),
        cols.events.find({}).sort({ createdAt: -1 }).limit(15).toArray(),
        cols.auditLog.find({}).sort({ seq: -1, createdAt: -1 }).limit(20).toArray(),
        cols.benignExceptions.find({}).sort({ createdAt: -1 }).limit(20).toArray(),
        Promise.all([
          cols.immune.countDocuments(),
          cols.quarantine.countDocuments(),
          cols.policies.countDocuments(),
          cols.docs.countDocuments(),
          cols.events.countDocuments(),
          cols.auditLog.countDocuments(),
          cols.benignExceptions.countDocuments(),
        ]),
      ]);

      return {
        live: true,
        database: dbName,
        latencyMs: Date.now() - t0,
        fetchedAt: new Date().toISOString(),
        collections: {
          immune_memory: {
            count: counts[0],
            desc: "Gate 2 · Promoted attack vectors (Voyage voyage-3.5, 1024 dims)",
            docs: immuneDocs.map(({ embedding, ...rest }) => ({
              ...rest,
              embedding: summarizeEmbedding(embedding),
            })),
          },
          quarantine_patterns: {
            count: counts[1],
            desc: "Gate 3 · Native MongoDB TTL Index airlock (expireAfterSeconds: 0)",
            docs: quarantineDocs.map(({ embedding, ...rest }) => ({
              ...rest,
              embedding: summarizeEmbedding(embedding),
            })),
          },
          guardrail_policies: {
            count: counts[2],
            desc: "Control Plane · Live gate toggles hot-synced via Change Streams",
            docs: policyDocs,
          },
          enterprise_docs: {
            count: counts[3],
            desc: "Gate 1 · Enterprise knowledge base with deterministic access_tag RBAC",
            docs: enterpriseDocs.map(({ embedding, ...rest }) => ({
              ...rest,
              embedding: summarizeEmbedding(embedding),
            })),
          },
          attack_events: {
            count: counts[4],
            desc: "Prompt History & Defense KB · PII-redacted events with tiered Native TTL",
            docs: eventDocs,
          },
          antibody_audit_log: {
            count: counts[5],
            desc: "Append-Only Governance Log · Immutable lifecycle & False Positive trail (ADR 0013)",
            docs: auditLogDocs,
          },
          benign_exceptions: {
            count: counts[6],
            desc: "Scoped Benign Exceptions · Distilled from False Positives (escalate to Gate 3)",
            docs: exceptionDocs.map(({ embedding, ...rest }) => ({
              ...rest,
              ...(embedding ? { embedding: summarizeEmbedding(embedding) } : {}),
            })),
          },
        },
      };
    });

    return NextResponse.json(data);
  } catch (err) {
    const message = err instanceof Error ? err.message : "Failed to inspect Atlas collections";
    return NextResponse.json({ error: message, live: false }, { status: 500 });
  }
}
