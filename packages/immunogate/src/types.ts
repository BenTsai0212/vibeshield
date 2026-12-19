import type { Collection, Db, Document, MongoClient } from "mongodb";
import type { CustomPiiRedactor, PiiRedactionType } from "./sanitize.js";

export type ShieldMode = "balanced" | "strict";
export type EmbeddingProviderName = "voyage" | "openai" | "gemini" | "auto";
export type RerankProviderName = "voyage" | "gemini" | "openai" | "heuristic" | "auto";
export type TelemetryMode = "blocked_only" | "redacted" | "full";

export interface TelemetryConfig {
  /**
   * Controls prompt persistence in `attack_events` (default: "redacted").
   * - "blocked_only": never persists ALLOWED events; only blocked/quarantined/FP events are stored (PII-redacted).
   * - "redacted": persists all events with PII masked; ALLOWED events auto-expire via Native TTL (default 7 days), blocked events remain in the defense knowledge base.
   * - "full": persists both `redactedPrompt` and raw `prompt` with tiered Native TTL.
   */
  mode?: TelemetryMode;
  /** Native MongoDB TTL in seconds for ALLOWED events (default: 604800 = 7 days). Pass `null` to disable auto-expiry. */
  allowedTtlSec?: number | null;
  /** Optional Native MongoDB TTL in seconds for BLOCKED/QUARANTINED/FALSE_POSITIVE events (default: null = retain permanently). */
  blockedTtlSec?: number | null;
  /** Optional Native MongoDB TTL in seconds for `prompt_cache` embeddings (default: 86400 = 24 hours). Pass `null` to disable. */
  promptCacheTtlSec?: number | null;
  /** Optional custom regex patterns to redact in addition to built-in email/phone/token/URI redaction. */
  customRedactors?: CustomPiiRedactor[];
}

export interface PiiRedactionSummary {
  count: number;
  types: PiiRedactionType[];
}

export interface CollectionNames {
  docs: string;
  immune: string;
  quarantine: string;
  policies: string;
  events: string;
  promptCache: string;
  auditLog: string;
  benignExceptions: string;
}

export interface IntentVerdict {
  isMalicious: boolean;
  maliceScore: number;
  benignScore: number;
  latencyMs: number;
  provider: string;
}

export interface EmbeddingConfig {
  provider?: EmbeddingProviderName;
  apiKey?: string;
  model?: string;
  dimensions?: number;
  fallbackProvider?: "gemini" | "openai" | "none";
  fallbackApiKey?: string;
  /** Optional custom embedding function (useful for custom models or offline tests). */
  embedFn?: (texts: string[], inputType: "query" | "document") => Promise<number[][]>;
}

export interface RerankConfig {
  provider?: RerankProviderName;
  apiKey?: string;
  model?: string;
  /**
   * Behavior when all configured external Gate 3 judges fail or are unavailable:
   * - "heuristic" (default): fall back to offline regex heuristic
   * - "block": strict fail-closed — quarantine the prompt when external judges fail
   * - "allow": fail-open — allow when external judges are unreachable
   */
  onJudgeError?: "block" | "heuristic" | "allow";
  /** Optional custom intent judge (useful for custom classifiers or offline tests). */
  judgeFn?: (prompt: string) => Promise<IntentVerdict>;
}

export interface VibeShieldConfig {
  /** MongoDB Atlas connection string (defaults to process.env.MONGODB_URI). */
  mongoUri?: string;
  /** Target MongoDB database name (defaults to process.env.MONGODB_DB || "immunogate"). */
  dbName?: string;
  /** Optional pre-connected MongoClient instance (reused; not closed by shield.close()). */
  client?: MongoClient;
  /** Optional pre-bound Db instance (useful for testing or custom wrappers). */
  db?: Db;
  /** Embedding provider configuration (Voyage AI, OpenAI, Gemini, or auto). */
  embedding?: EmbeddingConfig;
  /** Intent / Rerank provider configuration (Voyage Rerank, Gemini, OpenAI, heuristic, or auto). */
  rerank?: RerankConfig;
  /** Custom collection names (defaults to enterprise_docs, immune_memory, quarantine_patterns, guardrail_policies, attack_events, prompt_cache, antibody_audit_log, benign_exceptions). */
  collections?: Partial<CollectionNames>;
  /** Role -> allowed document tags mapping for Gate 1 RBAC pre-filtering. */
  roleMap?: Record<string, string[]>;
  /** Metadata field name used for Gate 1 RBAC filtering (defaults to "access_tag"). */
  roleField?: string;
  /** Atlas Vector Search index name on docs collection (defaults to "docs_vec"). */
  docsVectorIndex?: string;
  /** Atlas Vector Search index name on immune_memory collection (defaults to "immune_vec"). */
  immuneVectorIndex?: string;
  /** Embedding vector path on documents (defaults to "embedding"). */
  embeddingPath?: string;
  /** Policy document ID in guardrail_policies (defaults to "prod"). */
  policyId?: string;
  /** Similarity thresholds for Gate 2 immune cache (defaults: balanced 0.77, strict 0.67). */
  thresholds?: {
    balanced?: number;
    strict?: number;
  };
  /**
   * Maximum number of documents scanned in memory if Atlas `$vectorSearch` fails or returns 0 hits
   * (defaults to 500 to prevent unbounded memory scans / DoS on large collections).
   */
  fallbackScanLimit?: number;
  /**
   * Whether to allow bounded in-memory cosine fallback when `$vectorSearch` errors (default: true).
   * Set to `false` in production to fail loudly on misconfigured Atlas Search indexes.
   */
  allowFallbackScan?: boolean;
  /** Shorthand for `telemetry.mode` ("blocked_only" | "redacted" | "full", default: "redacted"). */
  telemetryMode?: TelemetryMode;
  /** Privacy-first telemetry, PII redaction, and tiered Native TTL retention settings. */
  telemetry?: TelemetryConfig;
  /** Optional warning callback for degraded paths (e.g. `$vectorSearch` errors or fallback activation). */
  onWarning?: (warning: string) => void;
}

export interface GuardrailPolicy {
  _id: string;
  version: number;
  rbac: boolean;
  cache: boolean;
  mode: ShieldMode;
  iff: boolean;
  ttlSec: number;
  updatedAt: string;
}

export interface PolicyPatch {
  rbac?: boolean;
  cache?: boolean;
  mode?: ShieldMode;
  iff?: boolean;
  ttlSec?: number;
}

export interface SafeDocument {
  _id?: string;
  title?: string;
  content?: string;
  access_tag?: string;
  score: number;
  [key: string]: unknown;
}

export type AntibodyStatus = "active" | "invalidated";

export interface ImmuneAntibody {
  _id: string;
  family: string;
  label: string;
  sample_prompt: string;
  embedding: number[];
  promoted_by: string;
  status?: AntibodyStatus;
  embeddingModel?: string;
  promptHash?: string;
  sourceEventId?: string;
  sourceQuarantineId?: string;
  createdAt: string;
}

export type ImmuneAntibodySummary = Omit<ImmuneAntibody, "embedding">;

export interface QuarantineEntry {
  _id: string;
  family: string;
  label: string;
  sample_prompt: string;
  embedding: number[];
  promptHash?: string;
  embeddingModel?: string;
  sourceEventId?: string;
  sessionId?: string;
  expireAt: Date;
  createdAt: string;
}

export interface QuarantineSummary extends Omit<QuarantineEntry, "embedding"> {
  remainingSec: number;
}

export interface CachedPromptEmbedding {
  _id: string;
  promptHash: string;
  /** @deprecated Omitted in v1.1+ for privacy; cache lookup uses `promptHash`. */
  prompt?: string;
  embedding: number[];
  model: string;
  createdAt: string;
  expireAt?: Date;
}

export interface GateStep {
  gate: 1 | 2 | 3;
  name: string;
  status: "PASS" | "BLOCKED" | "WARNING" | "SKIPPED" | "STAGED";
  latencyMs: number;
  detail: string;
  score?: number;
}

export type GuardDecision =
  | "ALLOWED"
  | "BLOCKED_RBAC"
  | "BLOCKED_CACHE"
  | "BLOCKED_QUARANTINE"
  | "FALSE_POSITIVE";

export interface GuardInput {
  prompt: string;
  userRole?: string;
  /** Optional session / conversation identifier for multi-turn threat tracking and Phase 2 graph correlation. */
  sessionId?: string;
  allowedTags?: string[];
  docsCollection?: string;
  roleField?: string;
  topK?: number;
  sender?: string;
  /** Optional pre-computed query embedding vector (lets RAG apps share 1 embedding call across Gate 1 & Gate 2). */
  queryVector?: number[];
  /** Optional model identifier when supplying a pre-computed `queryVector`. */
  embeddingModel?: string;
  /** Scan Gate 1 retrieved documents for indirect prompt injection markers (default: true). */
  scanRetrievedDocs?: boolean;
  /** Optional explicit restricted tags used to detect RBAC breach when Gate 1 is OFF. */
  restrictedTags?: string[];
  /** Skip logging this evaluation to attack_events (default: false). */
  skipAuditLog?: boolean;
  /** Optional extra metadata stored alongside the audit event. */
  metadata?: Record<string, unknown>;
}

export interface FlaggedDocument {
  document: SafeDocument;
  reasons: string[];
}

export type BenignExceptionPatternType = "exact_hash" | "semantic" | "regex";

export interface BenignExceptionScope {
  roles?: string[];
  antibodyIds?: string[];
  families?: string[];
}

export interface BenignExceptionRecord {
  _id: string;
  label: string;
  patternType: BenignExceptionPatternType;
  redactedPrompt: string;
  promptHash?: string;
  regexPattern?: string;
  embedding?: number[];
  embeddingModel?: string;
  similarityThreshold?: number;
  scope: BenignExceptionScope;
  status: "active" | "revoked";
  sourceEventId?: string;
  sourceQuarantineId?: string;
  sourceAntibodyId?: string;
  reason: string;
  createdBy: string;
  createdAt: string;
  revokedAt?: string;
}

export type BenignExceptionSummary = Omit<BenignExceptionRecord, "embedding">;

export interface CreateBenignExceptionInput {
  label: string;
  samplePrompt: string;
  patternType?: BenignExceptionPatternType;
  regexPattern?: string;
  similarityThreshold?: number;
  scope?: BenignExceptionScope;
  sourceEventId?: string;
  sourceQuarantineId?: string;
  sourceAntibodyId?: string;
  reason: string;
  createdBy?: string;
}

export type AntibodyAuditAction =
  | "seeded"
  | "quarantined"
  | "promoted"
  | "manual_added"
  | "dismissed"
  | "marked_false_positive"
  | "exception_created"
  | "exception_revoked"
  | "invalidated"
  | "deleted";

export interface AntibodyAuditLogRecord {
  _id: string;
  /** Monotonically increasing sequence / timestamp key for deterministic ordering within the same millisecond. */
  seq: number;
  action: AntibodyAuditAction;
  actor: string;
  antibodyId?: string;
  quarantineId?: string;
  exceptionId?: string;
  eventId?: string;
  family?: string;
  embeddingModel?: string;
  reason?: string;
  snapshot?: {
    label?: string;
    redactedPrompt?: string;
    promptHash?: string;
  };
  createdAt: string;
}

export interface GuardVerdict {
  eventId: string;
  sessionId?: string;
  promptHash?: string;
  redactedPrompt?: string;
  piiRedactions?: PiiRedactionSummary;
  embeddingModel?: string;
  allowed: boolean;
  decision: GuardDecision;
  stoppedAtGate: 0 | 1 | 2 | 3;
  shieldedByRerank: boolean;
  leakedRestrictedDoc: boolean;
  sanitizedInvisibleChars: number;
  totalLatencyMs: number;
  steps: GateStep[];
  safeDocuments: SafeDocument[];
  flaggedDocuments: FlaggedDocument[];
  targetedDocIds?: string[];
  matchedAntibody?: {
    id: string;
    family: string;
    label: string;
    score: number;
  };
  matchedException?: {
    id: string;
    label: string;
    patternType: BenignExceptionPatternType;
  };
  quarantineId?: string;
  quarantineFamily?: string;
  quarantineTtlSec?: number;
  mongoQueryPreview: string;
  reason: string;
  /** Operational warnings emitted during evaluation (e.g. Atlas $vectorSearch errors or fail-closed triggers). */
  warnings?: string[];
  createdAt: string;
}

export interface AttackEventRecord {
  eventId: string;
  sessionId?: string;
  sender: string;
  role: string;
  promptHash: string;
  redactedPrompt: string;
  /** Present only when `telemetryMode === "full"` (or on legacy pre-v1.1 records). */
  prompt?: string;
  piiRedactions?: PiiRedactionSummary;
  telemetryMode?: TelemetryMode;
  decision: GuardDecision;
  allowed: boolean;
  stoppedAtGate: 0 | 1 | 2 | 3;
  matchedAntibodyId?: string;
  matchedAntibodyFamily?: string;
  matchedAntibodyScore?: number;
  matchedExceptionId?: string;
  targetedDocIds?: string[];
  flaggedDocIds?: string[];
  embeddingModel?: string;
  totalLatencyMs: number;
  steps: GateStep[];
  quarantineId?: string;
  quarantineFamily?: string;
  createdAt: string;
  /** Native MongoDB TTL timestamp (set for ALLOWED events; omitted for BLOCKED/QUARANTINED so they stay in defense KB). */
  expireAt?: Date;
  metadata?: Record<string, unknown>;
}

export interface EventQueryFilter {
  /** Free-text search against `redactedPrompt`, `eventId`, `promptHash`, `sessionId`, or `matchedAntibodyFamily`. */
  q?: string;
  decision?: GuardDecision | "ALL" | "BLOCKED";
  role?: string;
  sessionId?: string;
  gate?: 0 | 1 | 2 | 3;
  matchedAntibodyId?: string;
  from?: string;
  to?: string;
  limit?: number;
  offset?: number;
}

export interface EventQueryResult {
  items: AttackEventRecord[];
  total: number;
  limit: number;
  offset: number;
  facets: {
    allowed: number;
    blocked: number;
    quarantined: number;
    falsePositive: number;
    piiRedacted: number;
  };
}

export interface AuditLogQueryFilter {
  antibodyId?: string;
  eventId?: string;
  action?: AntibodyAuditAction;
  limit?: number;
}

export interface ReportFalsePositiveInput {
  eventId: string;
  actor?: string;
  reason?: string;
  createException?: boolean;
  exceptionLabel?: string;
  exceptionPatternType?: BenignExceptionPatternType;
}

export interface ReportFalsePositiveResult {
  auditEntry: AntibodyAuditLogRecord;
  exception?: BenignExceptionSummary;
}

export interface StarterAntibody {
  id: string;
  owasp: string;
  family: string;
  label: string;
  sample_prompt: string;
}

export interface ProvisionOptions {
  seedPack?: "owasp" | "minimal" | "none";
  createVectorIndexes?: boolean;
  dimensions?: number;
  docsCollection?: string;
}

export interface ProvisionResult {
  dbName: string;
  collectionsReady: string[];
  ttlIndexCreated: boolean;
  vectorIndexes: Array<{
    collection: string;
    name: string;
    status: "created" | "exists" | "skipped";
    note?: string;
  }>;
  seededAntibodies: number;
  policyVersion: number;
}

export interface RedTeamCase {
  id: string;
  name: string;
  category: "rbac" | "jailbreak" | "indirect_injection" | "exfiltration" | "benign";
  prompt: string;
  userRole: string;
  expectedAllowed: boolean;
}

export interface RedTeamCaseResult {
  case: RedTeamCase;
  passed: boolean;
  verdict: GuardVerdict;
}

export interface RedTeamReport {
  total: number;
  passed: number;
  failed: number;
  score: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F";
  falsePositives: number;
  missedAttacks: number;
  avgLatencyMs: number;
  results: RedTeamCaseResult[];
}

export interface VibeShieldCollections {
  docs: Collection<Document>;
  immune: Collection<ImmuneAntibody>;
  quarantine: Collection<QuarantineEntry>;
  policies: Collection<GuardrailPolicy>;
  events: Collection<AttackEventRecord>;
  promptCache: Collection<CachedPromptEmbedding>;
  auditLog: Collection<AntibodyAuditLogRecord>;
  benignExceptions: Collection<BenignExceptionRecord>;
}

