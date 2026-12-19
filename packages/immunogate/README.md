# immunogate

**Self-Healing 3-Gate AI Security for MongoDB Atlas.**

Drop a 3-gate defense layer in front of your Next.js / TypeScript RAG & AI endpoints using **one database you already run (MongoDB Atlas)** — with pluggable **Voyage AI**, **OpenAI**, and **Google Gemini** support.

[![Live Playground](https://img.shields.io/badge/Live_Playground-immunogate.vercel.app-00ED64?style=flat-square&logo=vercel)](https://immunogate.vercel.app)
[![GitHub](https://img.shields.io/badge/GitHub-BenTsai0212%2Fimmunogate-181717?style=flat-square&logo=github)](https://github.com/BenTsai0212/immunogate)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](https://github.com/BenTsai0212/immunogate/blob/main/LICENSE)

---

## 60-Second Quickstart

```bash
# 1. Install ImmunoGate
npm install immunogate

# 2. Provision MongoDB collections, native TTL index, Atlas Vector Search indexes,
#    16 OWASP LLM01 starter antibodies & .cursorrules / AGENTS.md
npx immunogate init

# 3. Run the automated Red-Team & False-Positive benchmark
npx immunogate test

# 4. Launch your local Developer Red-Team Studio (http://localhost:4111)
npx immunogate studio
```

## 5-Line Next.js App Router Integration

```ts
import { createImmunoGate, wrapUntrustedContext } from "immunogate";
import { withImmunoGate } from "immunogate/next";

const gate = createImmunoGate({
  mongoUri: process.env.MONGODB_URI!,
  dbName: "my_rag_app",
});

export const POST = withImmunoGate(
  async (_req, { prompt, safeDocuments }) => {
    const context = wrapUntrustedContext(safeDocuments);
    return Response.json({ prompt, context });
  },
  { shield: gate, docsCollection: "knowledge_base", getRole: (req) => verifyJwtRole(req) }
);
```

## How the 3 MongoDB-Native Gates Work

1. **Gate 1 — Deterministic RBAC (`$vectorSearch` Pre-Filter + Chunk Scan):** Filters restricted documents at the MongoDB query layer before the LLM ever sees them, strips invisible Unicode smuggling (`U+E0000–U+E007F`), and scans retrieved chunks for indirect injection markers.
2. **Gate 2 — Semantic Immune Memory (`immune_memory`):** Blocks known and paraphrased jailbreaks via ~9ms Atlas vector lookup with **0 LLM tokens** (and supports reusing your RAG `queryVector` at zero extra embedding cost).
3. **Gate 3 — Rerank Rescue + Native TTL Airlock (`quarantine_patterns`):** Uses Voyage `rerank-2.5` (or Gemini/OpenAI fallback) to rescue innocent customers from false positives, while isolating novel exploits in a MongoDB native TTL index (`expireAfterSeconds: 0`) until a human promotes them via `gate.promote()` or `npx immunogate studio`.

## Privacy-First Prompt History & Defense Knowledge Base (`v1.1.0`)

All telemetry lives in the same MongoDB Atlas database with privacy by default:

```ts
const gate = createImmunoGate({
  mongoUri: process.env.MONGODB_URI!,
  telemetryMode: "redacted", // "blocked_only" | "redacted" (default) | "full"
  telemetry: {
    allowedTtlSec: 7 * 24 * 3600, // Native MongoDB TTL on ALLOWED events (7 days)
    blockedTtlSec: null,          // BLOCKED / QUARANTINED retained in Defense KB
  },
});
```

- **Automatic PII Redaction (`redactPii`):** Masks emails, phone numbers, API tokens/JWTs, and database connection URIs before writing to `attack_events` or `quarantine_patterns` (`prompt_cache` never stores raw plaintext prompts).
- **Tiered Native MongoDB TTL:** `ALLOWED` events auto-expire via `attack_events.expireAt` (`expireAfterSeconds: 0`); blocked and quarantined threats omit `expireAt` to persist in your Defense Knowledge Base.
- **Append-Only Governance (`antibody_audit_log`) & Scoped Exceptions (`benign_exceptions`):** Every quarantine, promotion, false-positive report, and exception lifecycle action is recorded append-only. Active scoped benign exceptions downgrade Gate 2 antibody hits to Gate 3 Rerank verification (and never bypass Gate 1 RBAC).
- **Searchable Studio History:** Launch `npx immunogate studio` to search/filter Prompt History by text, `promptHash`, `sessionId`, decision, role, or gate, manage `benign_exceptions`, and inspect `antibody_audit_log`.

## Documentation & Live Interactive Sandbox
- **Live Playground & Dev Studio:** https://immunogate.vercel.app
- **Full Documentation, Security Model & Examples:** https://github.com/BenTsai0212/immunogate

