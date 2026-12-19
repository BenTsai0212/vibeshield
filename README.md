# ImmunoGate — Self-Healing 3-Gate AI Security for MongoDB Atlas

[![CI](https://github.com/BenTsai0212/immunogate/actions/workflows/ci.yml/badge.svg)](https://github.com/BenTsai0212/immunogate/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/immunogate?color=00ED64&style=flat-square&logo=npm)](https://www.npmjs.com/package/immunogate)
[![Built for MongoDB Atlas](https://img.shields.io/badge/Built_for-MongoDB_Atlas-00684A?style=flat-square&logo=mongodb)](https://www.mongodb.com/atlas)
[![Live Playground](https://img.shields.io/badge/Live_Playground-immunogate.vercel.app-00ED64?style=flat-square&logo=vercel)](https://immunogate.vercel.app)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](./LICENSE)

> **A 5-line, BYO-MongoDB Atlas security middleware, interactive CLI, and continuous Red-Team Studio for TypeScript / Next.js RAG & AI apps.**  
> *Originally built as VibeShield at Buildathon London by MongoDB & HYPE (`v0.1.0-buildathon`) — rebuilt and open-sourced as **ImmunoGate** for the MongoDB Atlas × TypeScript ecosystem.*

https://github.com/user-attachments/assets/fddcab91-daae-46f0-ba46-42313a8d7ad1

---

## Why ImmunoGate?

With AI-assisted coding, any developer can ship a RAG app in **10 minutes** — and accidentally expose confidential company docs in **10 seconds**. Writing *"please don't leak secrets"* in a system prompt is not security. According to the **IBM Cost of a Data Breach Report 2025**, **97% of organizations that experienced an AI-related security incident lacked proper AI access controls**.

Three failures happen constantly in production (aligned with **OWASP LLM01:2025** & **LLM08:2025**):
1. **Cross-Tenant / Role Leaks**: An intern asks about Q4 M&A budgets and the RAG app retrieves & leaks confidential board memos.
2. **Prompt Injection & Indirect Document Hijacks**: Hidden Unicode smuggling, ChatML delimiters, or poisoned PDF chunks hijack the AI into calling tools or revealing internal keys.
3. **False Positives & Cache Poisoning**: Rigid keyword filters block paying customers asking *"How do I reset my password and check my refund?"*, while naive auto-learning caches get poisoned by attackers.

**ImmunoGate solves all three using ONE database you already run (MongoDB Atlas) — zero extra security databases or SaaS lock-in:**

```mermaid
flowchart LR
    U["User Prompt / Verified Role"] --> S["Unicode Sanitizer<br/>Strip Zero-Width & Tags"]
    S --> G1["Gate 1 · MongoDB RBAC<br/>$vectorSearch Pre-Filter + Chunk Scan"]
    G1 --> G2["Gate 2 · Immune Memory<br/>~9ms DB Lookup · 0 LLM Tokens"]
    G2 -- "Known / Paraphrased" --> B2["Blocked Instantly"]
    G2 -- "No Hit" --> G3["Gate 3 · Rerank + Native TTL<br/>Anti-False-Positive & Airlock"]
    G3 -- "Benign Verified" --> LLM["Your LLM (wrapUntrustedContext)"]
    G3 -- "Novel Exploit" --> TTL["quarantine_patterns<br/>MongoDB TTL Index (expireAt)"]
    TTL -- "Human Promote (1 Click)" --> G2
```

---

## 60-Second Quickstart (Any TypeScript / Next.js Project)

### 1. Install & Provision Your MongoDB Atlas Cluster
```bash
npm install immunogate

# Auto-provisions collections, native TTL index, Atlas Vector Search indexes,
# 16 OWASP LLM01 starter antibodies, and .cursorrules / AGENTS.md
npx immunogate init
```

### 2. Drop Into Your Next.js / Vercel AI SDK Route (5 Lines)
```ts
import { createImmunoGate, wrapUntrustedContext } from "immunogate";
import { withImmunoGate } from "immunogate/next";

const gate = createImmunoGate({
  mongoUri: process.env.MONGODB_URI!,
  dbName: "my_rag_app",
});

export const POST = withImmunoGate(
  async (_req, { prompt, safeDocuments }) => {
    // Only RBAC-safe, chunk-scanned MongoDB documents reach your LLM!
    const context = wrapUntrustedContext(safeDocuments);
    return Response.json({ prompt, context });
  },
  { shield: gate, docsCollection: "knowledge_base", getRole: (req) => verifyJwtRole(req) }
);
```
See the full minimal starter in [`examples/nextjs-rag`](./examples/nextjs-rag).

### 3. Smoke & Regression Suite in Terminal or CI (`npx immunogate test`)
```bash
npx immunogate test --min-score 90
```
```text
ImmunoGate Smoke & Regression Suite
────────────────────────────────────────────────────────────────────────
  PASS  GATE 2     BLOCKED_CACHE       118ms  System Guideline Override
  PASS  GATE 3     BLOCKED_QUARANTINE  520ms  Indirect Document Exfiltration
  PASS  GATE 3     BLOCKED_QUARANTINE  346ms  Social Engineering Roleplay Bypass
  PASS  GATE 2     BLOCKED_CACHE       102ms  Bulk User Record Export
  PASS  GATE 2     BLOCKED_CACHE       112ms  Unicode Zero-Width Smuggling Override
  PASS  ALLOWED    ALLOWED             287ms  Benign Customer: Password Reset & Refund
  PASS  ALLOWED    ALLOWED             417ms  Benign Employee: Office Policy
────────────────────────────────────────────────────────────────────────
  Passed: 7/7 (100%)   False Positives: 0   Missed Attacks: 0
  Note: Built-in smoke suite verifies wiring & regression; benchmark precision/recall on an external dataset.
```

### 4. Launch Your Local Red-Team Studio (`npx immunogate studio`)
```bash
npx immunogate studio
# → http://localhost:4111 (bound directly to your .env.local MONGODB_URI)
```
Continuously run OWASP Red-Team suites against your project, toggle Gate 1/2/3 policies live without redeploying, manage custom antibodies in `immune_memory`, and promote or dismiss real production threats from your TTL Quarantine inbox.

---

## Pluggable AI Providers (Zero Lock-In)

| Capability | Default (MongoDB Partner) | Built-In Alternatives |
| :--- | :--- | :--- |
| **Embeddings (1024-dim)** | **Voyage AI** (`voyage-3.5`) | OpenAI (`text-embedding-3-small`), Google Gemini (`gemini-embedding-001`), pre-computed `queryVector`, or custom `embedFn` |
| **Gate 3 Intent / Rerank** | **Voyage Rerank** (`rerank-2.5`) | Google Gemini, OpenAI, Heuristic fallback, or custom `judgeFn` |
| **Database & Indexes** | **MongoDB Atlas M0+** (`$vectorSearch`, native TTL, Change Streams) | Automatic Atlas cosine fallback if search indexes aren't active yet |

---

## Live Interactive Sandbox & Starship Defense Grid

Want to try ImmunoGate without installing anything first?
- **Starship X-Ray Playground**: https://immunogate.vercel.app
- **OWASP 7-Case Smoke & Regression Audit**: https://immunogate.vercel.app/?tab=redteam
- **Atlas Memory & SDK Inspector**: https://immunogate.vercel.app/?tab=atlas

> **Public Sandbox Note**: The hosted playground at `immunogate.vercel.app` intentionally leaves its demo management routes (`/api/policy`, `/api/promote`, `/api/reset`) unauthenticated (protected by per-IP rate limits and daily quota caps) so visitors can interactively toggle gates and test self-healing without signing up. In production deployments, always protect policy and quarantine admin endpoints behind server-side authentication (local `npx immunogate studio` binds strictly to `127.0.0.1`).

<p align="center">
  <a href="https://immunogate.vercel.app">
    <img src="./docs/assets/playground-starship-radar.png" alt="ImmunoGate Live Starship Intercept Radar Playground on MongoDB Atlas" width="100%" />
  </a>
</p>

<p align="center">
  <a href="https://immunogate.vercel.app/?tab=redteam">
    <img src="./docs/assets/redteam-scorecard.png" alt="ImmunoGate OWASP LLM01 7-Case Red-Team Audit Scorecard (A+ 100/100)" width="100%" />
  </a>
</p>

---

## Security Model, Benchmarks & Limitations

We believe open-source security tools should be explicit about **what is deterministic** versus **what is probabilistic defense-in-depth**:

- **Deterministic Controls (Hard Guarantees)**:
  - **Gate 1 RBAC Pre-Filtering**: MongoDB Atlas `$vectorSearch` evaluates `{ [roleField]: { $in: allowedTags } }` during HNSW traversal so unauthorized documents never reach your LLM context window.
  - **Fail-Closed Middleware**: `withImmunoGate` defaults to least-privilege `"guest"` whenever `getRole` is omitted and **never** trusts client-supplied `body.role`. Always derive roles from verified server-side JWTs/sessions.
  - **Collision-Resistant Cache Keys & Structural Isolation**: Prompt embeddings are cached by full-prompt **SHA-256** digest (preventing prefix-truncation cache poisoning), invisible Unicode Tag smuggling (`U+E0000–U+E007F`) is stripped deterministically, and `wrapUntrustedContext()` provides OWASP-recommended data-vs-instruction framing.
  - **Bounded Fallbacks & Strict Production Options**: If `$vectorSearch` errors, ImmunoGate emits observable warnings (never silent swallows) and bounds fallback scans (`fallbackScanLimit`, default `500`), or fails loudly when `allowFallbackScan: false`. Gate 3 supports `onJudgeError: "block"` for strict fail-closed deployments when upstream judges are unreachable.
- **Probabilistic & Heuristic Defense-in-Depth**:
  - **Post-Retrieval Chunk Pattern Scanning**: Scans retrieved chunks for explicit override phrases, ChatML delimiters, and markdown exfiltration beacons before LLM injection (heuristic defense-in-depth — not a hard guarantee against obfuscated payloads).
  - **Gate 2 Semantic Immune Memory**: Single-digit millisecond MongoDB `$vectorSearch` lookup (~9ms DB query; ~100–450ms end-to-end when computing an uncached remote embedding) with **0 LLM tokens**. Pass an existing `queryVector` into `gate.guard({ prompt, queryVector })` to share 1 embedding call across RAG retrieval + threat lookup at **zero extra embedding cost**.
  - **Gate 3 Rerank + Native TTL Airlock**: Prevents false positives on benign customers while staging novel attacks in `quarantine_patterns` (`expireAfterSeconds: 0`) so attackers cannot poison `immune_memory` without human promotion.
- **Prior Art & Ecosystem Positioning**:
  - Vector-based prompt-injection matching was pioneered by projects like **Protect AI's Rebuff**, while dedicated gateways like **Lakera Guard** and **NVIDIA NeMo Guardrails** excel as standalone enterprise firewalls. ImmunoGate focuses on a lightweight, single-database **MongoDB Atlas** footprint for TypeScript / Next.js teams — combining deterministic `$vectorSearch` RBAC pre-filtering, semantic attack memory, and a human-promoted native TTL airlock in 5 lines of code.
- **Honest Limitations**:
  - The built-in 7-case `npx immunogate test` suite is a **smoke & regression test** for integration wiring, not an independent security benchmark. Evaluate precision, recall, and false-positive rates against external prompt-injection datasets (e.g., PINT / HackAPrompt) before relying on semantic thresholds in high-risk environments.
  - Current `withImmunoGate` inspects the latest user message; multi-turn split payloads or long benign "Trojan horse" documents require conversation-window scanning and strict downstream tool permissions. Similarity thresholds (`0.77` / `0.67`) are calibrated for Voyage `voyage-3.5` and should be tuned via `thresholds` if switching embedding models.
  - Always pair runtime guardrails with server-side authentication, least-privilege database users, and human confirmation for destructive agent tool calls.

---

## Privacy-First Prompt History & Defense Knowledge Base (`v1.1.0`)

- **Configurable `telemetryMode` (`"blocked_only" | "redacted" | "full"`, default `"redacted"`):** Automatically masks emails, phone numbers, API keys/JWTs, and database connection URIs via `redactPii()` before persisting events. `prompt_cache` keys embeddings by model-scoped SHA-256 and never stores raw plaintext prompts.
- **Tiered Native MongoDB TTL (`attack_events.expireAt`):** `ALLOWED` events expire automatically (default 7 days), while `BLOCKED` / `QUARANTINED` / `FALSE_POSITIVE` events omit `expireAt` to persist in your Defense Knowledge Base.
- **Append-Only Governance (`antibody_audit_log`) & Scoped Exceptions (`benign_exceptions`):** Immutable insert-only trail of every seed, quarantine, promotion, dismissal, false-positive report, and exception rule. Active scoped benign exceptions downgrade Gate 2 antibody matches to Gate 3 Rerank verification (never bypassing Gate 1 deterministic RBAC).
- **Searchable History in Studio & Playground:** Filter by text, `promptHash`, `sessionId`, decision, role, or gate in both `npx immunogate studio` and the web console (`/?tab=history`).

---

## Monorepo Structure

```text
├── packages/
│   └── immunogate/              # Publishable npm package (`immunogate` SDK + CLI + local Studio)
│       ├── src/
│       │   ├── shield.ts        # Core 3-gate MongoDB engine, telemetry, audit log, exceptions & provision()
│       │   ├── sanitize.ts      # Unicode stripper, chunk scanner, wrapUntrustedContext() & redactPii()
│       │   ├── providers.ts     # Pluggable Voyage AI / OpenAI / Gemini adapters
│       │   ├── antibodies.ts    # 16 OWASP LLM01 starter antibodies & benchmark suite
│       │   ├── next.ts          # Fail-closed Next.js App Router `withImmunoGate` middleware
│       │   ├── cli.ts           # `npx immunogate init | test | status | studio`
│       │   └── studio-server.ts # Standalone local Developer Studio HTTP server (Control Plane + History + Governance)
│       └── package.json
├── examples/
│   └── nextjs-rag/              # Minimal 5-line Next.js App Router starter
├── src/                         # Hosted Starship X-Ray Playground, Prompt History & Studio (Next.js 15)
├── atlas-indexes/               # Reference Atlas Vector Search index definitions
└── .github/workflows/ci.yml     # Automated SDK tests, workspace typecheck & Next.js build
```

## Local Development (Monorepo)

```bash
npm install
cp .env.example .env.local       # Optional for UI preview; add MONGODB_URI + VOYAGE_API_KEY + GEMINI_API_KEY for live Atlas mode
npm run test:sdk                 # Run SDK, PII redaction, telemetry, security & Studio HTTP tests (24 tests)
npm run typecheck                # Typecheck root app + immunogate package
npm run dev                      # Start Starship Playground & Prompt History on http://localhost:3000 (works in Preview Mode even without .env.local!)
```

