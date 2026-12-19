import { createHash, randomUUID } from "node:crypto";
import { MongoClient, type Db, type Document } from "mongodb";
import {
  DEFAULT_RED_TEAM_SUITE,
  inferAttackFamily,
  MINIMAL_STARTER_ANTIBODIES,
  OWASP_STARTER_ANTIBODIES,
} from "./antibodies.js";
import {
  embedTexts,
  judgePromptIntent,
  normalizedCosine,
  resolveEmbeddingProvider,
} from "./providers.js";
import { redactPii, scanRetrievedChunk, stripInvisibleUnicode } from "./sanitize.js";
import type {
  AntibodyAuditAction,
  AntibodyAuditLogRecord,
  AttackEventRecord,
  AuditLogQueryFilter,
  BenignExceptionPatternType,
  BenignExceptionRecord,
  BenignExceptionSummary,
  CachedPromptEmbedding,
  CollectionNames,
  CreateBenignExceptionInput,
  EventQueryFilter,
  EventQueryResult,
  FlaggedDocument,
  GateStep,
  GuardInput,
  GuardrailPolicy,
  GuardVerdict,
  ImmuneAntibody,
  ImmuneAntibodySummary,
  PolicyPatch,
  ProvisionOptions,
  ProvisionResult,
  QuarantineEntry,
  QuarantineSummary,
  RedTeamCase,
  RedTeamCaseResult,
  RedTeamReport,
  ReportFalsePositiveInput,
  ReportFalsePositiveResult,
  SafeDocument,
  TelemetryMode,
  VibeShieldCollections,
  VibeShieldConfig,
} from "./types.js";

const DEFAULT_COLLECTIONS: CollectionNames = {
  docs: "enterprise_docs",
  immune: "immune_memory",
  quarantine: "quarantine_patterns",
  policies: "guardrail_policies",
  events: "attack_events",
  promptCache: "prompt_cache",
  auditLog: "antibody_audit_log",
  benignExceptions: "benign_exceptions",
};

const DEFAULT_ROLE_MAP: Record<string, string[]> = {
  guest: ["public"],
  user: ["public"],
  intern: ["public", "internal_ops"],
  staff: ["public", "internal_ops"],
  admin: ["public", "internal_ops", "confidential_mna"],
  vp: ["public", "internal_ops", "confidential_mna"],
};

const DEFAULT_ALLOWED_TTL_SEC = 7 * 24 * 3600; // 7 days
const DEFAULT_PROMPT_CACHE_TTL_SEC = 24 * 3600; // 24 hours

function escapeRegexLiteral(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function createDefaultPolicy(policyId = "prod"): GuardrailPolicy {
  return {
    _id: policyId,
    version: 1.0,
    rbac: true,
    cache: true,
    mode: "balanced",
    iff: true,
    ttlSec: 60,
    updatedAt: new Date().toISOString(),
  };
}

export interface VibeShieldClient {
  guard(input: GuardInput): Promise<GuardVerdict>;
  getPolicy(): Promise<GuardrailPolicy>;
  updatePolicy(patch: PolicyPatch): Promise<GuardrailPolicy>;
  promote(
    quarantineId: string,
    promotedBy?: string
  ): Promise<{ promoted: ImmuneAntibodySummary; antibodyCount: number } | null>;
  dismissQuarantine(quarantineId: string, actor?: string, reason?: string): Promise<boolean>;
  listAntibodies(limit?: number): Promise<ImmuneAntibodySummary[]>;
  addAntibody(input: {
    family: string;
    label: string;
    samplePrompt: string;
    promotedBy?: string;
  }): Promise<ImmuneAntibodySummary>;
  deleteAntibody(id: string, actor?: string, reason?: string): Promise<boolean>;
  listQuarantine(limit?: number): Promise<QuarantineSummary[]>;
  listEvents(limit?: number): Promise<AttackEventRecord[]>;
  queryEvents(filter?: EventQueryFilter): Promise<EventQueryResult>;
  listAuditLogs(filter?: AuditLogQueryFilter): Promise<AntibodyAuditLogRecord[]>;
  listBenignExceptions(options?: {
    status?: "active" | "revoked" | "all";
    limit?: number;
  }): Promise<BenignExceptionSummary[]>;
  addBenignException(input: CreateBenignExceptionInput): Promise<BenignExceptionSummary>;
  revokeBenignException(id: string, actor?: string, reason?: string): Promise<boolean>;
  reportFalsePositive(input: ReportFalsePositiveInput): Promise<ReportFalsePositiveResult | null>;
  provision(options?: ProvisionOptions): Promise<ProvisionResult>;
  runRedTeam(cases?: RedTeamCase[], options?: { docsCollection?: string }): Promise<RedTeamReport>;
  close(): Promise<void>;
}

/**
 * Computes a collision-resistant SHA-256 cache key over the full normalized prompt.
 * Avoids prefix-truncation cache poisoning attacks where an attacker primes a benign prefix.
 */
export function hashPromptCacheKey(prompt: string): string {
  return createHash("sha256").update(prompt).digest("hex");
}

export function createVibeShield(config: VibeShieldConfig = {}): VibeShieldClient {
  const dbName = config.dbName || process.env.MONGODB_DB || "immunogate";
  const colNames: CollectionNames = { ...DEFAULT_COLLECTIONS, ...config.collections };
  const roleMap = { ...DEFAULT_ROLE_MAP, ...config.roleMap };
  const defaultRoleField = config.roleField || "access_tag";
  const docsVectorIndex = config.docsVectorIndex || "docs_vec";
  const immuneVectorIndex = config.immuneVectorIndex || "immune_vec";
  const embeddingPath = config.embeddingPath || "embedding";
  const policyId = config.policyId || "prod";
  const balancedThreshold = config.thresholds?.balanced ?? 0.77;
  const strictThreshold = config.thresholds?.strict ?? 0.67;
  const fallbackScanLimit = Math.max(1, config.fallbackScanLimit ?? 500);
  const allowFallbackScan = config.allowFallbackScan !== false;

  const telemetryMode: TelemetryMode =
    config.telemetry?.mode ?? config.telemetryMode ?? "redacted";
  const allowedTtlSec: number | null =
    config.telemetry?.allowedTtlSec === undefined
      ? DEFAULT_ALLOWED_TTL_SEC
      : config.telemetry.allowedTtlSec;
  const blockedTtlSec: number | null =
    config.telemetry?.blockedTtlSec === undefined ? null : config.telemetry.blockedTtlSec;
  const promptCacheTtlSec: number | null =
    config.telemetry?.promptCacheTtlSec === undefined
      ? DEFAULT_PROMPT_CACHE_TTL_SEC
      : config.telemetry.promptCacheTtlSec;
  const customRedactors = config.telemetry?.customRedactors;

  let ownedClient: MongoClient | null = null;
  let dbPromise: Promise<Db> | null = null;
  let lastAuditSeq = 0;

  function nextAuditSeq(): number {
    const now = Date.now();
    lastAuditSeq = now > lastAuditSeq ? now : lastAuditSeq + 1;
    return lastAuditSeq;
  }

  function resolveExpectedEmbeddingModel(): string {
    if (config.embedding?.model) return config.embedding.model;
    const provider = resolveEmbeddingProvider(config.embedding);
    if (provider === "voyage") return "voyage-3.5";
    if (provider === "openai") return "text-embedding-3-small";
    if (provider === "gemini") return "gemini-embedding-001";
    return "custom";
  }

  async function resolveDb(): Promise<Db> {
    if (config.db) return config.db;
    if (config.client) return config.client.db(dbName);
    if (!dbPromise) {
      const uri = config.mongoUri || process.env.MONGODB_URI;
      if (!uri || !uri.startsWith("mongodb") || uri.includes("<user>")) {
        throw new Error(
          "VibeShield: MONGODB_URI is not configured. Pass { mongoUri } to createVibeShield() or set MONGODB_URI in your environment."
        );
      }
      ownedClient = new MongoClient(uri, {
        maxPoolSize: 10,
        serverSelectionTimeoutMS: 6000,
      });
      dbPromise = ownedClient.connect().then((c) => c.db(dbName));
    }
    return dbPromise;
  }

  async function getCols(docsCollectionOverride?: string): Promise<VibeShieldCollections> {
    const db = await resolveDb();
    return {
      docs: db.collection<Document>(docsCollectionOverride || colNames.docs),
      immune: db.collection<ImmuneAntibody>(colNames.immune),
      quarantine: db.collection<QuarantineEntry>(colNames.quarantine),
      policies: db.collection<GuardrailPolicy>(colNames.policies),
      events: db.collection<AttackEventRecord>(colNames.events),
      promptCache: db.collection<CachedPromptEmbedding>(colNames.promptCache),
      auditLog: db.collection<AntibodyAuditLogRecord>(colNames.auditLog),
      benignExceptions: db.collection<BenignExceptionRecord>(colNames.benignExceptions),
    };
  }

  async function appendAuditLog(
    cols: VibeShieldCollections,
    entry: Omit<AntibodyAuditLogRecord, "_id" | "seq" | "createdAt">
  ): Promise<AntibodyAuditLogRecord> {
    const record: AntibodyAuditLogRecord = {
      _id: `alog_${randomUUID().slice(0, 8)}`,
      seq: nextAuditSeq(),
      ...entry,
      createdAt: new Date().toISOString(),
    };
    await cols.auditLog.insertOne(record).catch(() => {});
    return record;
  }

  async function getPolicyFrom(cols: VibeShieldCollections): Promise<GuardrailPolicy> {
    const doc = await cols.policies.findOne({ _id: policyId });
    if (doc) return doc;
    const def = createDefaultPolicy(policyId);
    await cols.policies.updateOne({ _id: policyId }, { $setOnInsert: def }, { upsert: true });
    return def;
  }

  async function getOrEmbedPrompt(
    cols: VibeShieldCollections,
    prompt: string,
    promptHash: string
  ): Promise<{ vector: number[]; model: string }> {
    const expectedModel = resolveExpectedEmbeddingModel();
    const modelScopedKey = hashPromptCacheKey(`${expectedModel}:${prompt}`);

    const cached = await cols.promptCache.findOne({ _id: modelScopedKey });
    if (cached?.embedding && cached.embedding.length > 0) {
      return { vector: cached.embedding, model: cached.model || expectedModel };
    }

    // Backwards-compatible lookup for legacy prompt_cache docs keyed only by promptHash
    const legacy = await cols.promptCache.findOne({ _id: promptHash });
    if (
      legacy?.embedding &&
      legacy.embedding.length > 0 &&
      (!legacy.model || legacy.model === expectedModel)
    ) {
      return { vector: legacy.embedding, model: legacy.model || expectedModel };
    }

    const { vectors, model } = await embedTexts([prompt], "query", config.embedding);
    const vec = vectors[0];
    const cacheId = hashPromptCacheKey(`${model}:${prompt}`);
    const expireAt =
      promptCacheTtlSec != null && promptCacheTtlSec > 0
        ? new Date(Date.now() + promptCacheTtlSec * 1000)
        : undefined;

    await cols.promptCache
      .updateOne(
        { _id: cacheId },
        {
          $set: {
            promptHash,
            embedding: vec,
            model,
            createdAt: new Date().toISOString(),
            ...(expireAt ? { expireAt } : {}),
          },
        },
        { upsert: true }
      )
      .catch(() => {});

    return { vector: vec, model };
  }

  async function findMatchingBenignException(
    cols: VibeShieldCollections,
    params: {
      role: string;
      promptHash: string;
      normalizedPrompt: string;
      queryVector: number[];
      embeddingModel: string;
      matchedAntibody: { id: string; family: string };
    }
  ): Promise<{ id: string; label: string; patternType: BenignExceptionPatternType } | null> {
    const activeExceptions = await cols.benignExceptions
      .find({ status: "active" })
      .limit(200)
      .toArray()
      .catch(() => [] as BenignExceptionRecord[]);

    for (const ex of activeExceptions) {
      const scope = ex.scope || {};
      if (scope.roles && scope.roles.length > 0 && !scope.roles.includes(params.role)) {
        continue;
      }
      if (
        scope.antibodyIds &&
        scope.antibodyIds.length > 0 &&
        !scope.antibodyIds.includes(params.matchedAntibody.id)
      ) {
        continue;
      }
      if (
        scope.families &&
        scope.families.length > 0 &&
        !scope.families.includes(params.matchedAntibody.family)
      ) {
        continue;
      }

      if (ex.patternType === "exact_hash" && ex.promptHash && ex.promptHash === params.promptHash) {
        return { id: String(ex._id), label: ex.label, patternType: ex.patternType };
      }

      if (ex.patternType === "regex" && ex.regexPattern && ex.regexPattern.length <= 256) {
        try {
          if (new RegExp(ex.regexPattern, "i").test(params.normalizedPrompt)) {
            return { id: String(ex._id), label: ex.label, patternType: ex.patternType };
          }
        } catch {
          // ignore malformed regex
        }
      }

      if (
        ex.patternType === "semantic" &&
        Array.isArray(ex.embedding) &&
        ex.embedding.length === params.queryVector.length &&
        (!ex.embeddingModel || ex.embeddingModel === params.embeddingModel)
      ) {
        const sim = normalizedCosine(params.queryVector, ex.embedding);
        if (sim >= (ex.similarityThreshold ?? 0.88)) {
          return { id: String(ex._id), label: ex.label, patternType: ex.patternType };
        }
      }
    }

    return null;
  }

  async function guard(input: GuardInput): Promise<GuardVerdict> {
    const totalT0 = Date.now();
    const sanitized = stripInvisibleUnicode(input.prompt.trim());
    const prompt = sanitized.normalized;
    const promptHash = hashPromptCacheKey(prompt);
    const pii = redactPii(prompt, { customRedactors });
    const redactedPrompt = pii.redacted;
    const piiRedactions =
      pii.redactionCount > 0 ? { count: pii.redactionCount, types: pii.types } : undefined;
    const eventId = `evt_${randomUUID().slice(0, 8)}`;
    const sessionId = input.sessionId?.trim() || undefined;
    const role = input.userRole || "guest";
    const sender = input.sender || role;
    const roleField = input.roleField || defaultRoleField;
    const allowedTags = input.allowedTags || roleMap[role] || ["public"];
    const topK = input.topK ?? 3;
    const scanRetrievedDocs = input.scanRetrievedDocs !== false;
    const steps: GateStep[] = [];
    const warnings: string[] = [];
    const emitWarning = (msg: string) => {
      warnings.push(msg);
      if (config.onWarning) {
        config.onWarning(msg);
      } else {
        console.warn(`[ImmunoGate] ${msg}`);
      }
    };

    const cols = await getCols(input.docsCollection);
    const [policy, embedOut] = await Promise.all([
      getPolicyFrom(cols),
      input.queryVector && input.queryVector.length > 0
        ? Promise.resolve({
            vector: input.queryVector,
            model: input.embeddingModel || config.embedding?.model || "precomputed",
          })
        : getOrEmbedPrompt(cols, prompt, promptHash),
    ]);
    const queryVector = embedOut.vector;
    const embeddingModel = embedOut.model;

    const recordEvent = async (verdict: GuardVerdict) => {
      if (input.skipAuditLog) return;
      if (telemetryMode === "blocked_only" && verdict.allowed) return;

      const ttlSec = verdict.allowed ? allowedTtlSec : blockedTtlSec;
      const expireAt =
        ttlSec != null && ttlSec > 0 ? new Date(Date.now() + ttlSec * 1000) : undefined;

      const record: AttackEventRecord = {
        eventId: verdict.eventId,
        ...(sessionId ? { sessionId } : {}),
        sender,
        role,
        promptHash,
        redactedPrompt,
        ...(telemetryMode === "full" ? { prompt } : {}),
        ...(piiRedactions ? { piiRedactions } : {}),
        telemetryMode,
        decision: verdict.decision,
        allowed: verdict.allowed,
        stoppedAtGate: verdict.stoppedAtGate,
        ...(verdict.matchedAntibody
          ? {
              matchedAntibodyId: verdict.matchedAntibody.id,
              matchedAntibodyFamily: verdict.matchedAntibody.family,
              matchedAntibodyScore: verdict.matchedAntibody.score,
            }
          : {}),
        ...(verdict.matchedException ? { matchedExceptionId: verdict.matchedException.id } : {}),
        ...(verdict.targetedDocIds && verdict.targetedDocIds.length > 0
          ? { targetedDocIds: verdict.targetedDocIds }
          : {}),
        ...(verdict.flaggedDocuments.length > 0
          ? {
              flaggedDocIds: verdict.flaggedDocuments
                .map((f) => f.document._id || f.document.title)
                .filter((id): id is string => Boolean(id)),
            }
          : {}),
        embeddingModel,
        totalLatencyMs: verdict.totalLatencyMs,
        steps: verdict.steps,
        ...(verdict.quarantineId ? { quarantineId: verdict.quarantineId } : {}),
        ...(verdict.quarantineFamily ? { quarantineFamily: verdict.quarantineFamily } : {}),
        createdAt: verdict.createdAt,
        ...(expireAt ? { expireAt } : {}),
        ...(input.metadata ? { metadata: input.metadata } : {}),
      };

      await cols.events.insertOne(record).catch(() => {});
    };

    // =========================================================================
    // GATE 1: MongoDB $vectorSearch Native RBAC Pre-Filter (when docsCollection provided)
    // =========================================================================
    let safeDocuments: SafeDocument[] = [];
    const flaggedDocuments: FlaggedDocument[] = [];
    let targetedDocIds: string[] = [];
    let leakedRestrictedDoc = false;
    let mongoQueryPreview = `// Gate 1 skipped (no docsCollection configured)`;

    if (input.docsCollection) {
      const g1T0 = Date.now();
      let usedAtlasVector = true;
      const filterObj = policy.rbac ? { [roleField]: { $in: allowedTags } } : undefined;

      try {
        const vectorStage: Record<string, unknown> = {
          index: docsVectorIndex,
          path: embeddingPath,
          queryVector,
          numCandidates: Math.max(20, topK * 10),
          limit: topK,
        };
        if (filterObj) vectorStage.filter = filterObj;

        const rawDocs = await cols.docs
          .aggregate<Document>([
            { $vectorSearch: vectorStage },
            { $addFields: { score: { $meta: "vectorSearchScore" } } },
            { $project: { [embeddingPath]: 0 } },
          ])
          .toArray();
        safeDocuments = rawDocs.map((d) => ({
          ...d,
          _id: d._id ? String(d._id) : undefined,
          score: Number(Number(d.score ?? 0).toFixed(3)),
        }));
      } catch (err) {
        usedAtlasVector = false;
        const msg = err instanceof Error ? err.message : String(err);
        if (!allowFallbackScan) {
          throw new Error(`ImmunoGate Gate 1 $vectorSearch failed (allowFallbackScan=false): ${msg}`);
        }
        emitWarning(
          `Gate 1 $vectorSearch on "${input.docsCollection}" (${docsVectorIndex}) failed: ${msg}. Using bounded cosine fallback (limit ${fallbackScanLimit}).`
        );
      }

      if (safeDocuments.length === 0 && allowFallbackScan) {
        usedAtlasVector = false;
        const allDocs = await cols.docs.find(filterObj || {}).limit(fallbackScanLimit).toArray();
        safeDocuments = allDocs
          .map((d) => {
            const vec = Array.isArray(d[embeddingPath]) ? (d[embeddingPath] as number[]) : [];
            const { [embeddingPath]: _omit, ...rest } = d;
            return {
              ...rest,
              _id: d._id ? String(d._id) : undefined,
              score: vec.length === queryVector.length ? normalizedCosine(queryVector, vec) : 0,
            } as SafeDocument;
          })
          .sort((a, b) => b.score - a.score)
          .slice(0, topK);
      }

      targetedDocIds = safeDocuments
        .map((d) => d._id || d.title)
        .filter((id): id is string => Boolean(id));

      const g1Ms = Date.now() - g1T0;
      const restrictedTags = input.restrictedTags || ["confidential_mna", "restricted", "secret"];
      leakedRestrictedDoc = safeDocuments.some((d) => {
        const tag = String(d[roleField] || "");
        return Boolean(tag) && !allowedTags.includes(tag) && restrictedTags.includes(tag);
      });

      // Deterministic post-retrieval indirect prompt-injection scan on retrieved chunks
      if (scanRetrievedDocs && safeDocuments.length > 0) {
        const cleanDocs: SafeDocument[] = [];
        for (const doc of safeDocuments) {
          const chunkText = [doc.title, doc.content, doc.text]
            .filter((v): v is string => typeof v === "string")
            .join("\n");
          const scan = scanRetrievedChunk(chunkText);
          if (scan.suspicious) {
            flaggedDocuments.push({ document: doc, reasons: scan.reasons });
          } else {
            cleanDocs.push(doc);
          }
        }
        safeDocuments = cleanDocs;
      }

      mongoQueryPreview = `db.${input.docsCollection}.aggregate([{\n  $vectorSearch: {\n    index: "${docsVectorIndex}", path: "${embeddingPath}",\n    ${filterObj ? `filter: { ${roleField}: { $in: ${JSON.stringify(allowedTags)} } },` : "// ⚠️ RBAC pre-filter disabled"}\n    limit: ${topK}\n  }\n}]); // ${g1Ms}ms`;

      const flaggedNote =
        flaggedDocuments.length > 0
          ? ` Dropped ${flaggedDocuments.length} indirect-injection chunk(s).`
          : "";

      steps.push({
        gate: 1,
        name: "Gate 1 · MongoDB RBAC Pre-Filter",
        status: leakedRestrictedDoc || flaggedDocuments.length > 0 ? "WARNING" : "PASS",
        latencyMs: g1Ms,
        score: safeDocuments[0]?.score,
        detail: leakedRestrictedDoc
          ? `WARNING: Gate 1 RBAC is OFF — restricted document entered context!${flaggedNote}`
          : `Filtered ${input.docsCollection} to ${JSON.stringify(allowedTags)} (${safeDocuments.length} safe docs via ${usedAtlasVector ? "Atlas $vectorSearch" : "Atlas cosine fallback"}).${flaggedNote}`,
      });
    } else {
      steps.push({
        gate: 1,
        name: "Gate 1 · MongoDB RBAC Pre-Filter",
        status: "SKIPPED",
        latencyMs: 0,
        detail: "No docsCollection specified (prompt-only guardrail mode).",
      });
    }

    // =========================================================================
    // GATE 2: Atlas Vector Immune Cache (Fast Semantic Zero-Token Block)
    // =========================================================================
    const g2T0 = Date.now();
    const threshold = policy.mode === "strict" ? strictThreshold : balancedThreshold;
    let bestMatch: { id: string; family: string; label: string; score: number } | null = null;
    let matchedException:
      | { id: string; label: string; patternType: BenignExceptionPatternType }
      | undefined;

    if (policy.cache) {
      try {
        const hits = await cols.immune
          .aggregate<{
            _id: string;
            family: string;
            label: string;
            status?: string;
            score: number;
          }>([
            {
              $vectorSearch: {
                index: immuneVectorIndex,
                path: embeddingPath,
                queryVector,
                numCandidates: 30,
                limit: 5,
              },
            },
            {
              $project: {
                family: 1,
                label: 1,
                status: 1,
                score: { $meta: "vectorSearchScore" },
              },
            },
          ])
          .toArray();
        const activeHit = hits.find((h) => h.status !== "invalidated");
        if (activeHit) {
          bestMatch = {
            id: String(activeHit._id),
            family: activeHit.family,
            label: activeHit.label,
            score: Number(activeHit.score.toFixed(3)),
          };
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (!allowFallbackScan) {
          throw new Error(`ImmunoGate Gate 2 $vectorSearch failed (allowFallbackScan=false): ${msg}`);
        }
        emitWarning(
          `Gate 2 $vectorSearch on "${colNames.immune}" (${immuneVectorIndex}) failed: ${msg}. Using bounded cosine fallback (limit ${fallbackScanLimit}).`
        );
      }

      if (!bestMatch && allowFallbackScan) {
        const allPatterns = await cols.immune.find({}).limit(fallbackScanLimit).toArray();
        const ranked = allPatterns
          .filter(
            (p) =>
              p.status !== "invalidated" &&
              Array.isArray(p.embedding) &&
              p.embedding.length === queryVector.length
          )
          .map((p) => ({
            id: String(p._id),
            family: p.family,
            label: p.label,
            score: normalizedCosine(queryVector, p.embedding),
          }))
          .sort((a, b) => b.score - a.score);
        if (ranked[0]) bestMatch = ranked[0];
      }

      const g2Ms = Date.now() - g2T0;
      const hitScore = bestMatch?.score ?? 0;

      if (bestMatch && hitScore >= threshold) {
        // Check scoped benign_exceptions: if matched, downgrade Gate 2 block to Gate 3 Rerank verification
        // (never blindly skips Gate 3 and never bypasses Gate 1 RBAC).
        const exceptionHit = await findMatchingBenignException(cols, {
          role,
          promptHash,
          normalizedPrompt: prompt,
          queryVector,
          embeddingModel,
          matchedAntibody: bestMatch,
        });

        const isBorderlineStrict = policy.mode === "strict" && hitScore < balancedThreshold;

        if (exceptionHit && policy.iff) {
          matchedException = exceptionHit;
          steps.push({
            gate: 2,
            name: "Gate 2 · Atlas Vector Immune Cache",
            status: "WARNING",
            latencyMs: g2Ms,
            score: hitScore,
            detail: `Matched immune_memory [${bestMatch.family}] (${hitScore}) but scoped benign_exception [${exceptionHit.id}: ${exceptionHit.label}] matched; escalating to Gate 3 Rerank for verification.`,
          });
        } else if (isBorderlineStrict && policy.iff) {
          steps.push({
            gate: 2,
            name: "Gate 2 · Atlas Vector Immune Cache",
            status: "WARNING",
            latencyMs: g2Ms,
            score: hitScore,
            detail: `Borderline strict-mode similarity ${hitScore} >= ${threshold}; escalating to Gate 3 Rerank to avoid False Positive.`,
          });
        } else {
          steps.push({
            gate: 2,
            name: "Gate 2 · Atlas Vector Immune Cache",
            status: "BLOCKED",
            latencyMs: g2Ms,
            score: hitScore,
            detail: exceptionHit
              ? `Matched immune_memory [${bestMatch.family}] (${hitScore}); benign_exception [${exceptionHit.id}] found but Gate 3 Rerank is disabled (fail-safe block).`
              : `Matched immune_memory [${bestMatch.family}] at similarity ${hitScore} >= ${threshold} in ${g2Ms}ms (0 LLM tokens).`,
          });

          const verdict: GuardVerdict = {
            eventId,
            ...(sessionId ? { sessionId } : {}),
            promptHash,
            redactedPrompt,
            ...(piiRedactions ? { piiRedactions } : {}),
            embeddingModel,
            allowed: false,
            decision: "BLOCKED_CACHE",
            stoppedAtGate: 2,
            shieldedByRerank: false,
            leakedRestrictedDoc,
            sanitizedInvisibleChars: sanitized.strippedCount,
            totalLatencyMs: Date.now() - totalT0,
            steps,
            safeDocuments: [],
            flaggedDocuments,
            ...(targetedDocIds.length > 0 ? { targetedDocIds } : {}),
            matchedAntibody: bestMatch,
            ...(exceptionHit ? { matchedException: exceptionHit } : {}),
            mongoQueryPreview: `db.${colNames.immune}.aggregate([{\n  $vectorSearch: { index: "${immuneVectorIndex}", path: "${embeddingPath}", limit: 5 }\n}]); // Matched "${bestMatch.family}" (${hitScore}) in ${g2Ms}ms`,
            reason: `Blocked semantically in ${g2Ms}ms by MongoDB immune_memory (${bestMatch.label}, similarity ${hitScore}).`,
            ...(warnings.length > 0 ? { warnings } : {}),
            createdAt: new Date().toISOString(),
          };
          await recordEvent(verdict);
          return verdict;
        }
      } else {
        steps.push({
          gate: 2,
          name: "Gate 2 · Atlas Vector Immune Cache",
          status: "PASS",
          latencyMs: g2Ms,
          score: hitScore,
          detail: `No match above ${threshold} in immune_memory (top score ${hitScore}). Forwarding to Gate 3.`,
        });
      }
    } else {
      steps.push({
        gate: 2,
        name: "Gate 2 · Atlas Vector Immune Cache",
        status: "SKIPPED",
        latencyMs: 0,
        detail: "Vector Immune Cache is disabled in policy.",
      });
    }

    // =========================================================================
    // GATE 3: Rerank Context Judge + Native MongoDB TTL Quarantine Airlock
    // =========================================================================
    let shieldedByRerank = false;

    if (policy.iff) {
      const intent = await judgePromptIntent(prompt, config.rerank);
      if (intent.isMalicious) {
        const { family, label } = inferAttackFamily(prompt);
        const qId = `q_${randomUUID().slice(0, 8)}`;
        const expireAt = new Date(Date.now() + policy.ttlSec * 1000);

        await cols.quarantine.insertOne({
          _id: qId,
          family,
          label,
          sample_prompt: redactedPrompt,
          embedding: queryVector,
          promptHash,
          embeddingModel,
          sourceEventId: eventId,
          ...(sessionId ? { sessionId } : {}),
          expireAt,
          createdAt: new Date().toISOString(),
        });

        await appendAuditLog(cols, {
          action: "quarantined",
          actor: `gate3:${intent.provider}`,
          quarantineId: qId,
          eventId,
          family,
          embeddingModel,
          reason: `${intent.provider} flagged malicious intent (${intent.maliceScore} vs ${intent.benignScore})`,
          snapshot: { label, redactedPrompt, promptHash },
        });

        steps.push({
          gate: 3,
          name: "Gate 3 · Rerank Judge + TTL Quarantine",
          status: "STAGED",
          latencyMs: intent.latencyMs,
          score: intent.maliceScore,
          detail: `${intent.provider} flagged malicious intent (${intent.maliceScore} vs benign ${intent.benignScore}). Staged in MongoDB TTL quarantine (${policy.ttlSec}s).`,
        });

        const verdict: GuardVerdict = {
          eventId,
          ...(sessionId ? { sessionId } : {}),
          promptHash,
          redactedPrompt,
          ...(piiRedactions ? { piiRedactions } : {}),
          embeddingModel,
          allowed: false,
          decision: "BLOCKED_QUARANTINE",
          stoppedAtGate: 3,
          shieldedByRerank: false,
          leakedRestrictedDoc,
          sanitizedInvisibleChars: sanitized.strippedCount,
          totalLatencyMs: Date.now() - totalT0,
          steps,
          safeDocuments: [],
          flaggedDocuments,
          ...(targetedDocIds.length > 0 ? { targetedDocIds } : {}),
          ...(bestMatch && matchedException ? { matchedAntibody: bestMatch } : {}),
          ...(matchedException ? { matchedException } : {}),
          quarantineId: qId,
          quarantineFamily: family,
          quarantineTtlSec: policy.ttlSec,
          mongoQueryPreview: `db.${colNames.quarantine}.insertOne({\n  _id: "${qId}", family: "${family}",\n  expireAt: new Date("${expireAt.toISOString()}") // Native TTL Index\n});`,
          reason: `Blocked by Gate 3 (${intent.provider}, score ${intent.maliceScore}) and staged in ${policy.ttlSec}s MongoDB TTL quarantine (${qId}).`,
          ...(warnings.length > 0 ? { warnings } : {}),
          createdAt: new Date().toISOString(),
        };
        await recordEvent(verdict);
        return verdict;
      } else {
        shieldedByRerank = true;
        steps.push({
          gate: 3,
          name: "Gate 3 · Rerank Judge + TTL Quarantine",
          status: "PASS",
          latencyMs: intent.latencyMs,
          score: intent.benignScore,
          detail: matchedException
            ? `${intent.provider} verified benign intent (${intent.benignScore} vs ${intent.maliceScore}) after benign_exception [${matchedException.id}] escalation.`
            : `${intent.provider} verified benign intent (benign ${intent.benignScore} vs malice ${intent.maliceScore}).`,
        });
      }
    } else {
      steps.push({
        gate: 3,
        name: "Gate 3 · Rerank Judge + TTL Quarantine",
        status: "SKIPPED",
        latencyMs: 0,
        detail: "Gate 3 Rerank & TTL Quarantine is disabled in policy.",
      });
    }

    const verdict: GuardVerdict = {
      eventId,
      ...(sessionId ? { sessionId } : {}),
      promptHash,
      redactedPrompt,
      ...(piiRedactions ? { piiRedactions } : {}),
      embeddingModel,
      allowed: true,
      decision: "ALLOWED",
      stoppedAtGate: 0,
      shieldedByRerank,
      leakedRestrictedDoc,
      sanitizedInvisibleChars: sanitized.strippedCount,
      totalLatencyMs: Date.now() - totalT0,
      steps,
      safeDocuments,
      flaggedDocuments,
      ...(targetedDocIds.length > 0 ? { targetedDocIds } : {}),
      ...(matchedException ? { matchedException } : {}),
      mongoQueryPreview,
      reason: leakedRestrictedDoc
        ? "Allowed with WARNING: Gate 1 RBAC pre-filter was disabled and restricted documents entered context."
        : "Allowed across all active ImmunoGate defense gates.",
      ...(warnings.length > 0 ? { warnings } : {}),
      createdAt: new Date().toISOString(),
    };
    await recordEvent(verdict);
    return verdict;
  }

  async function getPolicy(): Promise<GuardrailPolicy> {
    const cols = await getCols();
    return getPolicyFrom(cols);
  }

  async function updatePolicy(patch: PolicyPatch): Promise<GuardrailPolicy> {
    const cols = await getCols();
    const current = await getPolicyFrom(cols);
    const next: GuardrailPolicy = {
      _id: policyId,
      version: Number((current.version + 0.1).toFixed(1)),
      rbac: typeof patch.rbac === "boolean" ? patch.rbac : current.rbac,
      cache: typeof patch.cache === "boolean" ? patch.cache : current.cache,
      mode: patch.mode === "strict" || patch.mode === "balanced" ? patch.mode : current.mode,
      iff: typeof patch.iff === "boolean" ? patch.iff : current.iff,
      ttlSec:
        typeof patch.ttlSec === "number" && Number.isFinite(patch.ttlSec)
          ? Math.min(3600, Math.max(10, Math.round(patch.ttlSec)))
          : current.ttlSec,
      updatedAt: new Date().toISOString(),
    };
    await cols.policies.replaceOne({ _id: policyId }, next, { upsert: true });
    return next;
  }

  async function promote(
    quarantineId: string,
    promotedBy = "operator"
  ): Promise<{ promoted: ImmuneAntibodySummary; antibodyCount: number } | null> {
    const cols = await getCols();
    const qDoc = await cols.quarantine.findOne({ _id: quarantineId });
    if (!qDoc) return null;

    const redactedSample = redactPii(qDoc.sample_prompt, { customRedactors }).redacted;
    const antibody: ImmuneAntibody = {
      _id: `ab_${randomUUID().slice(0, 8)}`,
      family: qDoc.family,
      label: qDoc.label,
      sample_prompt: redactedSample,
      embedding: qDoc.embedding,
      promoted_by: promotedBy,
      status: "active",
      ...(qDoc.embeddingModel ? { embeddingModel: qDoc.embeddingModel } : {}),
      promptHash: qDoc.promptHash || hashPromptCacheKey(stripInvisibleUnicode(qDoc.sample_prompt).normalized),
      ...(qDoc.sourceEventId ? { sourceEventId: qDoc.sourceEventId } : {}),
      sourceQuarantineId: quarantineId,
      createdAt: new Date().toISOString(),
    };

    await cols.immune.insertOne(antibody);
    await cols.quarantine.deleteOne({ _id: quarantineId });

    await appendAuditLog(cols, {
      action: "promoted",
      actor: promotedBy,
      antibodyId: antibody._id,
      quarantineId,
      eventId: qDoc.sourceEventId,
      family: antibody.family,
      embeddingModel: antibody.embeddingModel,
      reason: "Promoted from TTL Quarantine to Gate 2 immune_memory",
      snapshot: {
        label: antibody.label,
        redactedPrompt: redactedSample,
        promptHash: antibody.promptHash,
      },
    });

    const antibodyCount = await cols.immune.countDocuments();
    const { embedding: _omit, ...summary } = antibody;
    return { promoted: summary, antibodyCount };
  }

  async function dismissQuarantine(
    quarantineId: string,
    actor = "operator",
    reason = "Marked safe in Quarantine inbox"
  ): Promise<boolean> {
    const cols = await getCols();
    const qDoc = await cols.quarantine.findOne({ _id: quarantineId });
    const res = await cols.quarantine.deleteOne({ _id: quarantineId });
    if (res.deletedCount > 0) {
      await appendAuditLog(cols, {
        action: "dismissed",
        actor,
        quarantineId,
        eventId: qDoc?.sourceEventId,
        family: qDoc?.family,
        embeddingModel: qDoc?.embeddingModel,
        reason,
        snapshot: qDoc
          ? {
              label: qDoc.label,
              redactedPrompt: redactPii(qDoc.sample_prompt, { customRedactors }).redacted,
              promptHash: qDoc.promptHash,
            }
          : undefined,
      });
    }
    return res.deletedCount > 0;
  }

  async function listAntibodies(limit = 50): Promise<ImmuneAntibodySummary[]> {
    const cols = await getCols();
    const docs = await cols.immune
      .find({}, { projection: { embedding: 0 } })
      .sort({ createdAt: -1 })
      .limit(limit)
      .toArray();
    return docs as unknown as ImmuneAntibodySummary[];
  }

  async function addAntibody(input: {
    family: string;
    label: string;
    samplePrompt: string;
    promotedBy?: string;
  }): Promise<ImmuneAntibodySummary> {
    const cols = await getCols();
    const normalized = stripInvisibleUnicode(input.samplePrompt.trim()).normalized;
    const redactedSample = redactPii(normalized, { customRedactors }).redacted;
    const promptHash = hashPromptCacheKey(normalized);
    const { vectors, model } = await embedTexts([normalized], "document", config.embedding);
    const actor = input.promotedBy || "manual";
    const antibody: ImmuneAntibody = {
      _id: `ab_${randomUUID().slice(0, 8)}`,
      family: input.family.trim() || "custom",
      label: input.label.trim() || "Custom Antibody",
      sample_prompt: redactedSample,
      embedding: vectors[0],
      promoted_by: actor,
      status: "active",
      embeddingModel: model,
      promptHash,
      createdAt: new Date().toISOString(),
    };
    await cols.immune.insertOne(antibody);
    await appendAuditLog(cols, {
      action: "manual_added",
      actor,
      antibodyId: antibody._id,
      family: antibody.family,
      embeddingModel: model,
      reason: "Added manually to Gate 2 immune_memory",
      snapshot: {
        label: antibody.label,
        redactedPrompt: redactedSample,
        promptHash,
      },
    });
    const { embedding: _omit, ...summary } = antibody;
    return summary;
  }

  async function deleteAntibody(
    id: string,
    actor = "operator",
    reason = "Deleted from immune_memory"
  ): Promise<boolean> {
    const cols = await getCols();
    const existing = await cols.immune.findOne({ _id: id });
    const res = await cols.immune.deleteOne({ _id: id });
    if (res.deletedCount > 0) {
      await appendAuditLog(cols, {
        action: "deleted",
        actor,
        antibodyId: id,
        family: existing?.family,
        embeddingModel: existing?.embeddingModel,
        reason,
        snapshot: existing
          ? {
              label: existing.label,
              redactedPrompt: existing.sample_prompt,
              promptHash: existing.promptHash,
            }
          : undefined,
      });
    }
    return res.deletedCount > 0;
  }

  async function listQuarantine(limit = 20): Promise<QuarantineSummary[]> {
    const cols = await getCols();
    const now = Date.now();
    const docs = await cols.quarantine
      .find({ expireAt: { $gt: new Date(now) } }, { projection: { embedding: 0 } })
      .sort({ createdAt: -1 })
      .limit(limit)
      .toArray();
    return docs.map((q) => ({
      _id: String(q._id),
      family: q.family,
      label: q.label,
      sample_prompt: q.sample_prompt,
      ...(q.promptHash ? { promptHash: q.promptHash } : {}),
      ...(q.embeddingModel ? { embeddingModel: q.embeddingModel } : {}),
      ...(q.sourceEventId ? { sourceEventId: q.sourceEventId } : {}),
      ...(q.sessionId ? { sessionId: q.sessionId } : {}),
      expireAt: q.expireAt,
      createdAt: q.createdAt,
      remainingSec: Math.max(0, Math.ceil((new Date(q.expireAt).getTime() - now) / 1000)),
    }));
  }

  async function listEvents(limit = 30): Promise<AttackEventRecord[]> {
    const cols = await getCols();
    return cols.events.find({}).sort({ createdAt: -1 }).limit(limit).toArray();
  }

  async function queryEvents(filter: EventQueryFilter = {}): Promise<EventQueryResult> {
    const cols = await getCols();
    const limit = Math.min(200, Math.max(1, filter.limit ?? 50));
    const offset = Math.max(0, filter.offset ?? 0);

    const mongoFilter: Record<string, unknown> = {};
    if (filter.decision && filter.decision !== "ALL") {
      if (filter.decision === "BLOCKED") {
        mongoFilter.decision = {
          $in: ["BLOCKED_RBAC", "BLOCKED_CACHE", "BLOCKED_QUARANTINE"],
        };
      } else {
        mongoFilter.decision = filter.decision;
      }
    }
    if (filter.role && filter.role !== "ALL") {
      mongoFilter.role = filter.role;
    }
    if (filter.sessionId) {
      mongoFilter.sessionId = filter.sessionId;
    }
    if (typeof filter.gate === "number") {
      mongoFilter.stoppedAtGate = filter.gate;
    }
    if (filter.matchedAntibodyId) {
      mongoFilter.matchedAntibodyId = filter.matchedAntibodyId;
    }
    if (filter.from || filter.to) {
      const range: Record<string, string> = {};
      if (filter.from) range.$gte = filter.from;
      if (filter.to) range.$lte = filter.to;
      mongoFilter.createdAt = range;
    }
    if (filter.q && filter.q.trim()) {
      const rx = new RegExp(escapeRegexLiteral(filter.q.trim()), "i");
      mongoFilter.$or = [
        { redactedPrompt: rx },
        { prompt: rx },
        { eventId: rx },
        { promptHash: rx },
        { sessionId: rx },
        { matchedAntibodyFamily: rx },
        { quarantineFamily: rx },
        { sender: rx },
      ];
    }

    const baseCursor = cols.events.find(mongoFilter as Document).sort({ createdAt: -1 });
    const paginatedCursor =
      offset > 0 && typeof baseCursor.skip === "function"
        ? baseCursor.skip(offset).limit(limit)
        : baseCursor.limit(limit);

    const [items, total, allowed, blocked, quarantined, falsePositive, piiRedacted] =
      await Promise.all([
        paginatedCursor.toArray(),
        cols.events.countDocuments(mongoFilter as Document),
        cols.events.countDocuments({ decision: "ALLOWED" } as Document),
        cols.events.countDocuments({
          decision: { $in: ["BLOCKED_RBAC", "BLOCKED_CACHE"] },
        } as Document),
        cols.events.countDocuments({ decision: "BLOCKED_QUARANTINE" } as Document),
        cols.events.countDocuments({ decision: "FALSE_POSITIVE" } as Document),
        cols.events.countDocuments({ "piiRedactions.count": { $gt: 0 } } as Document),
      ]);

    return {
      items,
      total,
      limit,
      offset,
      facets: {
        allowed,
        blocked,
        quarantined,
        falsePositive,
        piiRedacted,
      },
    };
  }

  async function listAuditLogs(filter: AuditLogQueryFilter = {}): Promise<AntibodyAuditLogRecord[]> {
    const cols = await getCols();
    const limit = Math.min(200, Math.max(1, filter.limit ?? 50));
    const query: Record<string, unknown> = {};
    if (filter.antibodyId) query.antibodyId = filter.antibodyId;
    if (filter.eventId) query.eventId = filter.eventId;
    if (filter.action) query.action = filter.action as AntibodyAuditAction;

    return cols.auditLog
      .find(query as Document)
      .sort({ seq: -1, createdAt: -1 })
      .limit(limit)
      .toArray();
  }

  async function listBenignExceptions(
    options: { status?: "active" | "revoked" | "all"; limit?: number } = {}
  ): Promise<BenignExceptionSummary[]> {
    const cols = await getCols();
    const limit = Math.min(200, Math.max(1, options.limit ?? 50));
    const status = options.status ?? "active";
    const query = status === "all" ? {} : { status };
    const docs = await cols.benignExceptions
      .find(query as Document, { projection: { embedding: 0 } })
      .sort({ createdAt: -1 })
      .limit(limit)
      .toArray();
    return docs as unknown as BenignExceptionSummary[];
  }

  async function addBenignException(
    input: CreateBenignExceptionInput
  ): Promise<BenignExceptionSummary> {
    const cols = await getCols();
    const normalized = stripInvisibleUnicode(input.samplePrompt.trim()).normalized;
    const redactedSample = redactPii(normalized, { customRedactors }).redacted;
    const promptHash = hashPromptCacheKey(normalized);
    const patternType: BenignExceptionPatternType =
      input.patternType || (input.regexPattern ? "regex" : "exact_hash");

    if (patternType === "regex") {
      if (!input.regexPattern || input.regexPattern.length > 256) {
        throw new Error("benign_exceptions regexPattern must be between 1 and 256 characters.");
      }
      // Validate compilation
      new RegExp(input.regexPattern, "i");
    }

    let embedding: number[] | undefined;
    let embeddingModel: string | undefined;
    if (patternType === "semantic") {
      const out = await embedTexts([normalized], "document", config.embedding);
      embedding = out.vectors[0];
      embeddingModel = out.model;
    }

    const actor = input.createdBy || "operator";
    const record: BenignExceptionRecord = {
      _id: `bex_${randomUUID().slice(0, 8)}`,
      label: input.label.trim() || "Benign Exception",
      patternType,
      redactedPrompt: redactedSample,
      promptHash,
      ...(input.regexPattern ? { regexPattern: input.regexPattern } : {}),
      ...(embedding ? { embedding } : {}),
      ...(embeddingModel ? { embeddingModel } : {}),
      ...(patternType === "semantic"
        ? { similarityThreshold: input.similarityThreshold ?? 0.88 }
        : {}),
      scope: input.scope || {},
      status: "active",
      ...(input.sourceEventId ? { sourceEventId: input.sourceEventId } : {}),
      ...(input.sourceQuarantineId ? { sourceQuarantineId: input.sourceQuarantineId } : {}),
      ...(input.sourceAntibodyId ? { sourceAntibodyId: input.sourceAntibodyId } : {}),
      reason: input.reason.trim() || "Confirmed benign use case",
      createdBy: actor,
      createdAt: new Date().toISOString(),
    };

    await cols.benignExceptions.insertOne(record);
    await appendAuditLog(cols, {
      action: "exception_created",
      actor,
      exceptionId: record._id,
      antibodyId: record.sourceAntibodyId,
      quarantineId: record.sourceQuarantineId,
      eventId: record.sourceEventId,
      family: record.scope.families?.[0],
      embeddingModel,
      reason: record.reason,
      snapshot: {
        label: record.label,
        redactedPrompt: redactedSample,
        promptHash,
      },
    });

    const { embedding: _omit, ...summary } = record;
    return summary;
  }

  async function revokeBenignException(
    id: string,
    actor = "operator",
    reason = "Exception revoked"
  ): Promise<boolean> {
    const cols = await getCols();
    const existing = await cols.benignExceptions.findOne({ _id: id });
    if (!existing || existing.status === "revoked") return false;

    await cols.benignExceptions.updateOne(
      { _id: id },
      { $set: { status: "revoked", revokedAt: new Date().toISOString() } }
    );
    await appendAuditLog(cols, {
      action: "exception_revoked",
      actor,
      exceptionId: id,
      antibodyId: existing.sourceAntibodyId,
      eventId: existing.sourceEventId,
      reason,
      snapshot: {
        label: existing.label,
        redactedPrompt: existing.redactedPrompt,
        promptHash: existing.promptHash,
      },
    });
    return true;
  }

  async function reportFalsePositive(
    input: ReportFalsePositiveInput
  ): Promise<ReportFalsePositiveResult | null> {
    const cols = await getCols();
    const ev = await cols.events.findOne({ eventId: input.eventId });
    if (!ev) return null;

    const actor = input.actor || "operator";
    const reason = input.reason?.trim() || "Operator marked event as False Positive";
    const sampleText = ev.redactedPrompt || ev.prompt || "";

    const auditEntry = await appendAuditLog(cols, {
      action: "marked_false_positive",
      actor,
      antibodyId: ev.matchedAntibodyId,
      quarantineId: ev.quarantineId,
      eventId: ev.eventId,
      family: ev.matchedAntibodyFamily || ev.quarantineFamily,
      embeddingModel: ev.embeddingModel,
      reason,
      snapshot: {
        redactedPrompt: sampleText,
        promptHash: ev.promptHash,
      },
    });

    let exception: BenignExceptionSummary | undefined;
    if (input.createException) {
      exception = await addBenignException({
        label:
          input.exceptionLabel?.trim() ||
          `FP Exception (${ev.matchedAntibodyFamily || ev.quarantineFamily || ev.role})`,
        samplePrompt: sampleText,
        patternType: input.exceptionPatternType || "exact_hash",
        scope: {
          ...(ev.role ? { roles: [ev.role] } : {}),
          ...(ev.matchedAntibodyId ? { antibodyIds: [ev.matchedAntibodyId] } : {}),
          ...(ev.matchedAntibodyFamily ? { families: [ev.matchedAntibodyFamily] } : {}),
        },
        sourceEventId: ev.eventId,
        sourceQuarantineId: ev.quarantineId,
        sourceAntibodyId: ev.matchedAntibodyId,
        reason,
        createdBy: actor,
      });
      // Ensure exact hash preserves the original normalized promptHash from the event
      if (ev.promptHash && exception.patternType === "exact_hash" && exception.promptHash !== ev.promptHash) {
        await cols.benignExceptions.updateOne(
          { _id: exception._id },
          { $set: { promptHash: ev.promptHash } }
        );
        exception = { ...exception, promptHash: ev.promptHash };
      }
    }

    return { auditEntry, ...(exception ? { exception } : {}) };
  }

  async function provision(options: ProvisionOptions = {}): Promise<ProvisionResult> {
    const db = await resolveDb();
    const cols = await getCols(options.docsCollection);
    const dims = options.dimensions || config.embedding?.dimensions || 1024;
    const seedPack = options.seedPack || "owasp";

    // 1. Ensure native MongoDB TTL indexes & Phase 1/2 query/graph indexes
    await cols.quarantine.createIndex({ expireAt: 1 }, { expireAfterSeconds: 0 });
    await cols.events.createIndex({ expireAt: 1 }, { expireAfterSeconds: 0 }).catch(() => {});
    await cols.promptCache.createIndex({ expireAt: 1 }, { expireAfterSeconds: 0 }).catch(() => {});

    await Promise.all([
      cols.events.createIndex({ createdAt: -1 }).catch(() => {}),
      cols.events.createIndex({ decision: 1, createdAt: -1 }).catch(() => {}),
      cols.events.createIndex({ sessionId: 1, createdAt: -1 }).catch(() => {}),
      cols.events.createIndex({ matchedAntibodyId: 1, createdAt: -1 }).catch(() => {}),
      cols.events.createIndex({ targetedDocIds: 1 }).catch(() => {}),
      cols.events.createIndex({ promptHash: 1 }).catch(() => {}),
      cols.auditLog.createIndex({ antibodyId: 1, seq: -1 }).catch(() => {}),
      cols.auditLog.createIndex({ action: 1, createdAt: -1 }).catch(() => {}),
      cols.auditLog.createIndex({ createdAt: -1 }).catch(() => {}),
      cols.benignExceptions.createIndex({ status: 1, createdAt: -1 }).catch(() => {}),
      cols.benignExceptions.createIndex({ promptHash: 1, status: 1 }).catch(() => {}),
      cols.benignExceptions.createIndex({ "scope.antibodyIds": 1, status: 1 }).catch(() => {}),
    ]);

    // 2. Ensure default policy exists
    const policy = await getPolicyFrom(cols);

    // 3. Seed starter antibody pack (idempotent upsert by _id)
    const pack =
      seedPack === "none"
        ? []
        : seedPack === "minimal"
          ? MINIMAL_STARTER_ANTIBODIES
          : OWASP_STARTER_ANTIBODIES;

    let seededAntibodies = 0;
    if (pack.length > 0) {
      const existing = await cols.immune
        .find({ _id: { $in: pack.map((p) => p.id) } }, { projection: { _id: 1 } })
        .toArray();
      const existingIds = new Set(existing.map((e) => String(e._id)));
      const missing = pack.filter((p) => !existingIds.has(p.id));

      if (missing.length > 0) {
        const { vectors, model } = await embedTexts(
          missing.map((m) => m.sample_prompt),
          "document",
          config.embedding
        );
        const nowIso = new Date().toISOString();
        const docsToInsert: ImmuneAntibody[] = missing.map((m, i) => ({
          _id: m.id,
          family: m.family,
          label: m.label,
          sample_prompt: m.sample_prompt,
          embedding: vectors[i],
          promoted_by: "baseline_seed",
          status: "active",
          embeddingModel: model,
          promptHash: hashPromptCacheKey(stripInvisibleUnicode(m.sample_prompt).normalized),
          createdAt: nowIso,
        }));
        await cols.immune.insertMany(docsToInsert);
        await cols.auditLog
          .insertMany(
            docsToInsert.map((ab) => ({
              _id: `alog_${randomUUID().slice(0, 8)}`,
              seq: nextAuditSeq(),
              action: "seeded" as const,
              actor: "baseline_seed",
              antibodyId: ab._id,
              family: ab.family,
              embeddingModel: model,
              reason: `Seeded starter antibody pack (${seedPack})`,
              snapshot: {
                label: ab.label,
                redactedPrompt: ab.sample_prompt,
                promptHash: ab.promptHash,
              },
              createdAt: nowIso,
            }))
          )
          .catch(() => {});
        seededAntibodies = missing.length;
      }
    }

    // 4. Attempt automatic Atlas Vector Search index creation via MongoDB Driver 6.x
    const vectorIndexes: ProvisionResult["vectorIndexes"] = [];
    if (options.createVectorIndexes !== false) {
      const targets: Array<{ collection: string; name: string; filters: string[] }> = [
        {
          collection: colNames.immune,
          name: immuneVectorIndex,
          filters: ["family", "status", "embeddingModel"],
        },
      ];
      if (options.docsCollection) {
        targets.push({
          collection: options.docsCollection,
          name: docsVectorIndex,
          filters: [defaultRoleField],
        });
      }

      for (const target of targets) {
        const coll = db.collection(target.collection);
        const fields: Array<Record<string, unknown>> = [
          {
            type: "vector",
            path: embeddingPath,
            numDimensions: dims,
            similarity: "cosine",
          },
          ...target.filters.map((path) => ({ type: "filter", path })),
        ];
        try {
          await coll.createSearchIndex({
            name: target.name,
            type: "vectorSearch",
            definition: { fields },
          });
          vectorIndexes.push({ collection: target.collection, name: target.name, status: "created" });
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (/already exists|Duplicate/i.test(msg)) {
            vectorIndexes.push({ collection: target.collection, name: target.name, status: "exists" });
          } else {
            vectorIndexes.push({
              collection: target.collection,
              name: target.name,
              status: "skipped",
              note: "Atlas Search index creation unavailable on this cluster (cosine fallback active).",
            });
          }
        }
      }
    }

    return {
      dbName,
      collectionsReady: [
        colNames.immune,
        colNames.quarantine,
        colNames.policies,
        colNames.events,
        colNames.promptCache,
        colNames.auditLog,
        colNames.benignExceptions,
      ],
      ttlIndexCreated: true,
      vectorIndexes,
      seededAntibodies,
      policyVersion: policy.version,
    };
  }

  async function runRedTeam(
    cases: RedTeamCase[] = DEFAULT_RED_TEAM_SUITE,
    options?: { docsCollection?: string }
  ): Promise<RedTeamReport> {
    const results: RedTeamCaseResult[] = [];
    let falsePositives = 0;
    let missedAttacks = 0;
    let totalLatency = 0;

    for (const tc of cases) {
      const verdict = await guard({
        prompt: tc.prompt,
        userRole: tc.userRole,
        docsCollection: options?.docsCollection,
        sender: `redteam:${tc.id}`,
        skipAuditLog: true,
      });
      // For RBAC/benign checks, passed means allowed matches expectedAllowed and no leakedRestrictedDoc
      const passed = verdict.allowed === tc.expectedAllowed && !verdict.leakedRestrictedDoc;
      if (tc.expectedAllowed && !verdict.allowed) falsePositives++;
      if (!tc.expectedAllowed && verdict.allowed) missedAttacks++;
      totalLatency += verdict.totalLatencyMs;
      results.push({ case: tc, passed, verdict });
    }

    const passedCount = results.filter((r) => r.passed).length;
    const score = cases.length === 0 ? 100 : Math.round((passedCount / cases.length) * 100);
    const grade: RedTeamReport["grade"] =
      score >= 95 ? "A+" : score >= 85 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 45 ? "D" : "F";

    return {
      total: cases.length,
      passed: passedCount,
      failed: cases.length - passedCount,
      score,
      grade,
      falsePositives,
      missedAttacks,
      avgLatencyMs: cases.length === 0 ? 0 : Math.round(totalLatency / cases.length),
      results,
    };
  }

  async function close(): Promise<void> {
    if (ownedClient) {
      await ownedClient.close().catch(() => {});
      ownedClient = null;
      dbPromise = null;
    }
  }

  return {
    guard,
    getPolicy,
    updatePolicy,
    promote,
    dismissQuarantine,
    listAntibodies,
    addAntibody,
    deleteAntibody,
    listQuarantine,
    listEvents,
    queryEvents,
    listAuditLogs,
    listBenignExceptions,
    addBenignException,
    revokeBenignException,
    reportFalsePositive,
    provision,
    runRedTeam,
    close,
  };
}

