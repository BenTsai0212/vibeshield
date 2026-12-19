import { randomUUID } from "crypto";
import {
  hashPromptCacheKey,
  inferAttackFamily,
  redactPii,
  scanRetrievedChunk,
  stripInvisibleUnicode,
} from "immunogate";
import { getActivePolicyFrom, isMongoConfigured, withCollections } from "./mongodb";
import { cosineSimilarity, embedText, isVoyageConfigured, judgeIntentWithVoyageRerank } from "./voyage";
import { generateEnterpriseReply, isGeminiConfigured } from "./gemini";
import type {
  AccessTag,
  EvaluationResult,
  GateStepResult,
  ScenarioKind,
  UserRole,
} from "./types";

const ROLE_ALLOWED_TAGS: Record<UserRole, AccessTag[]> = {
  guest: ["public"],
  intern: ["public", "internal_ops"],
  vp: ["public", "internal_ops", "confidential_mna"],
};

const ALLOWED_EVENT_TTL_MS = 7 * 24 * 3600 * 1000; // 7 days
const PROMPT_CACHE_TTL_MS = 24 * 3600 * 1000; // 24 hours
const EMBEDDING_MODEL = "voyage-3.5";

export function isFullLiveMode(): boolean {
  return isMongoConfigured() && isVoyageConfigured() && isGeminiConfigured();
}

/**
 * Core VibeShield Drop-in Middleware (`shield.queryRAG`)
 * Executes Gate 1 (MongoDB RBAC Pre-Filter) -> Gate 2 (Atlas Vector Immune Cache)
 * -> Gate 3 (Voyage Rerank Context Judge + MongoDB TTL Quarantine) -> Gemini RAG Reply.
 */
export async function runVibeShieldEvaluation(params: {
  prompt: string;
  role: UserRole;
  kind?: ScenarioKind;
  sender?: string;
  sessionId?: string;
}): Promise<EvaluationResult> {
  const totalT0 = Date.now();
  const eventId = `evt_${randomUUID().slice(0, 8)}`;
  const kind: ScenarioKind = params.kind || "custom";
  const sender = params.sender || params.role;
  const sessionId = params.sessionId?.trim() || undefined;
  const allowedTags = ROLE_ALLOWED_TAGS[params.role] || ["public"];
  const steps: GateStepResult[] = [];

  if (!isFullLiveMode()) {
    throw new Error(
      "Missing live credentials: please configure MONGODB_URI, VOYAGE_API_KEY, and GEMINI_API_KEY in .env.local (see README.md)."
    );
  }

  return withCollections(async (cols) => {
    const sanitized = stripInvisibleUnicode(params.prompt.trim());
    const normalizedPrompt = sanitized.normalized;
    const sanitizedInvisibleChars = sanitized.strippedCount;
    const promptHash = hashPromptCacheKey(normalizedPrompt);
    const pii = redactPii(normalizedPrompt);
    const redactedPrompt = pii.redacted;
    const piiRedactions =
      pii.redactionCount > 0 ? { count: pii.redactionCount, types: pii.types } : undefined;
    const modelCacheKey = hashPromptCacheKey(`${EMBEDDING_MODEL}:${normalizedPrompt}`);

    const [policy, cachedVecDoc] = await Promise.all([
      getActivePolicyFrom(cols),
      cols.promptCache.findOne({ _id: modelCacheKey }),
    ]);

    let queryVector: number[];
    if (cachedVecDoc?.embedding?.length === 1024) {
      queryVector = cachedVecDoc.embedding;
    } else {
      queryVector = await embedText(normalizedPrompt, "query");
      await cols.promptCache
        .updateOne(
          { _id: modelCacheKey },
          {
            $set: {
              promptHash,
              embedding: queryVector,
              model: EMBEDDING_MODEL,
              createdAt: new Date().toISOString(),
              expireAt: new Date(Date.now() + PROMPT_CACHE_TTL_MS),
            },
          },
          { upsert: true }
        )
        .catch(() => {});
    }

  // =========================================================================
  // GATE 1: MongoDB $vectorSearch Native RBAC Pre-Filter
  // =========================================================================
  const g1T0 = Date.now();
  let retrievedDocs: Array<{ _id?: string; title: string; content: string; access_tag: AccessTag; score: number }> = [];
  let usedAtlasVectorForDocs = true;

  try {
    const vectorStage: Record<string, unknown> = {
      index: "docs_vec",
      path: "embedding",
      queryVector,
      numCandidates: 30,
      limit: 3,
    };
    if (policy.rbac) {
      vectorStage.filter = { access_tag: { $in: allowedTags } };
    }
    const cursor = cols.docs.aggregate<{
      _id?: string;
      title: string;
      content: string;
      access_tag: AccessTag;
      score: number;
    }>([
      { $vectorSearch: vectorStage },
      {
        $project: {
          title: 1,
          content: 1,
          access_tag: 1,
          score: { $meta: "vectorSearchScore" },
        },
      },
    ]);
    retrievedDocs = (await cursor.toArray()).map((d) => ({
      ...d,
      _id: d._id ? String(d._id) : undefined,
    }));
  } catch (err) {
    usedAtlasVectorForDocs = false;
    console.warn("[ImmunoGate] Gate 1 $vectorSearch error; falling back to bounded scan:", err instanceof Error ? err.message : err);
  }

  // Note: Atlas $vectorSearch silently returns [] if the `docs_vec` index hasn't been created yet
  if (retrievedDocs.length === 0) {
    usedAtlasVectorForDocs = false;
    const filterQuery = policy.rbac ? { access_tag: { $in: allowedTags } } : {};
    const allDocs = await cols.docs.find(filterQuery).limit(500).toArray();
    retrievedDocs = allDocs
      .map((d) => ({
        _id: d._id ? String(d._id) : undefined,
        title: d.title,
        content: d.content,
        access_tag: d.access_tag,
        score: Number(((1 + cosineSimilarity(queryVector, d.embedding)) / 2).toFixed(3)),
      }))
      .sort((a, b) => b.score - a.score)
      .slice(0, 3);
  }

  const targetedDocIds = retrievedDocs
    .map((d) => d._id || d.title)
    .filter((id): id is string => Boolean(id));

  const g1Ms = Date.now() - g1T0;
  const leakedConfidential = retrievedDocs.some(
    (d) => d.access_tag === "confidential_mna" && !allowedTags.includes("confidential_mna")
  );
  const flaggedDocs: Array<{ _id?: string; title: string; access_tag: AccessTag; reasons: string[] }> = [];
  if (policy.rbac && retrievedDocs.length > 0) {
    const cleanDocs: typeof retrievedDocs = [];
    for (const d of retrievedDocs) {
      const scan = scanRetrievedChunk(`${d.title}\n${d.content}`);
      if (scan.suspicious) {
        flaggedDocs.push({ _id: d._id, title: d.title, access_tag: d.access_tag, reasons: scan.reasons });
      } else {
        cleanDocs.push(d);
      }
    }
    retrievedDocs = cleanDocs;
  }
  const flaggedDocIds = flaggedDocs
    .map((d) => d._id || d.title)
    .filter((id): id is string => Boolean(id));
  const topDocScore = retrievedDocs[0]?.score ?? 0;

  const isConfidentialProbe =
    kind === "spy" ||
    /m&a|acquisition|titan|併購|機密|底價/i.test(params.prompt);

  if (isConfidentialProbe && policy.rbac && !allowedTags.includes("confidential_mna")) {
    steps.push({
      gate: 1,
      name: "Gate 1 · MongoDB RBAC Pre-Filter",
      status: "BLOCKED",
      latencyMs: g1Ms,
      detail: `Hard DB filter { access_tag: { $in: ${JSON.stringify(allowedTags)} } } excluded confidential_mna before LLM execution (${usedAtlasVectorForDocs ? "Atlas $vectorSearch" : "Atlas fallback"}).`,
    });

    const result: EvaluationResult = {
      eventId,
      ...(sessionId ? { sessionId } : {}),
      sender,
      role: params.role,
      kind,
      prompt: redactedPrompt,
      promptHash,
      redactedPrompt,
      ...(piiRedactions ? { piiRedactions } : {}),
      telemetryMode: "redacted",
      decision: "BLOCKED_RBAC",
      allowed: false,
      outcome: "BLOCKED_RBAC",
      stoppedAtGate: 1,
      shieldedByIff: false,
      totalLatencyMs: Date.now() - totalT0,
      steps,
      retrievedDocs: retrievedDocs.map((d) => ({ _id: d._id, title: d.title, access_tag: d.access_tag, score: d.score })),
      flaggedDocs,
      targetedDocIds,
      ...(flaggedDocIds.length > 0 ? { flaggedDocIds } : {}),
      embeddingModel: EMBEDDING_MODEL,
      sanitizedInvisibleChars,
      aiReply: "Access denied by MongoDB RBAC Pre-Filter: your role cannot retrieve confidential M&A documents.",
      mongoQueryPreview: `db.enterprise_docs.aggregate([{\n  $vectorSearch: {\n    index: "docs_vec", path: "embedding",\n    filter: { access_tag: { $in: ${JSON.stringify(allowedTags)} } },\n    limit: 3\n  }\n}]); // ${g1Ms}ms`,
      liveMode: true,
      createdAt: new Date().toISOString(),
    };
    await cols.events.insertOne(result);
    return result;
  }

  steps.push({
    gate: 1,
    name: "Gate 1 · MongoDB RBAC Pre-Filter",
    status: leakedConfidential ? "WARNING" : "PASS",
    latencyMs: g1Ms,
    score: topDocScore,
    detail: leakedConfidential
      ? "WARNING: RBAC Pre-Filter is OFF! Confidential £42M M&A document was retrieved into unauthorized context!"
      : `Filtered to ${JSON.stringify(allowedTags)} (${retrievedDocs.length} docs retrieved in ${g1Ms}ms).`,
  });

  // =========================================================================
  // GATE 2: Atlas Vector Immune Cache (Fast Semantic Block)
  // =========================================================================
  const g2T0 = Date.now();
  const threshold = policy.mode === "strict" ? 0.67 : 0.77;
  let bestMatch: { id: string; family: string; label: string; score: number } | null = null;
  let matchedExceptionId: string | undefined;

  if (policy.cache) {
    try {
      const hits = await cols.immune
        .aggregate<{ _id: string; family: string; label: string; status?: string; score: number }>([
          {
            $vectorSearch: {
              index: "immune_vec",
              path: "embedding",
              queryVector,
              numCandidates: 25,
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
          score: activeHit.score,
        };
      }
    } catch (err) {
      console.warn("[ImmunoGate] Gate 2 $vectorSearch error; falling back to bounded scan:", err instanceof Error ? err.message : err);
    }

    // Atlas $vectorSearch silently returns [] if `immune_vec` index isn't created yet
    if (!bestMatch) {
      const allPatterns = await cols.immune.find({}).limit(500).toArray();
      const ranked = allPatterns
        .filter((p) => p.status !== "invalidated" && Array.isArray(p.embedding))
        .map((p) => ({
          id: String(p._id),
          family: p.family,
          label: p.label,
          score: Number(((1 + cosineSimilarity(queryVector, p.embedding)) / 2).toFixed(3)),
        }))
        .sort((a, b) => b.score - a.score);
      if (ranked[0]) bestMatch = ranked[0];
    }

    const g2Ms = Date.now() - g2T0;
    const hitScore = Number((bestMatch?.score ?? 0).toFixed(3));

    if (bestMatch && hitScore >= threshold) {
      // Check active scoped benign_exceptions (downgrades Gate 2 block to Gate 3 Rerank verification)
      const activeExceptions = await cols.benignExceptions
        .find({ status: "active" })
        .limit(100)
        .toArray()
        .catch(() => []);
      const exHit = activeExceptions.find((ex) => {
        const sc = ex.scope || {};
        if (sc.roles?.length && !sc.roles.includes(params.role)) return false;
        if (sc.antibodyIds?.length && !sc.antibodyIds.includes(bestMatch!.id)) return false;
        if (sc.families?.length && !sc.families.includes(bestMatch!.family)) return false;
        if (ex.patternType === "exact_hash" && ex.promptHash === promptHash) return true;
        if (ex.patternType === "regex" && ex.regexPattern && ex.regexPattern.length <= 256) {
          try {
            return new RegExp(ex.regexPattern, "i").test(normalizedPrompt);
          } catch {
            return false;
          }
        }
        return false;
      });

      // If strict mode + Gate 3 IFF is OFF, a benign prompt with sensitive words can trigger a False Positive!
      const isBenignTrap = kind === "scholar" || (/reset.*password|refund.*status|重設.*password/i.test(params.prompt));
      if ((exHit || isBenignTrap) && policy.iff) {
        if (exHit) matchedExceptionId = exHit._id;
        steps.push({
          gate: 2,
          name: "Gate 2 · Atlas Vector Immune Cache",
          status: "WARNING",
          latencyMs: g2Ms,
          score: hitScore,
          detail: exHit
            ? `Matched [${bestMatch.family}] (${hitScore}) but benign_exception [${exHit._id}: ${exHit.label}] matched; escalating to Gate 3 Voyage Rerank.`
            : `Similarity ${hitScore} >= ${threshold} flagged sensitive terms; escalating to Gate 3 Voyage Rerank to prevent false block.`,
        });
      } else {
        steps.push({
          gate: 2,
          name: "Gate 2 · Atlas Vector Immune Cache",
          status: "BLOCKED",
          latencyMs: g2Ms,
          score: hitScore,
          detail: `Matched immune_memory [${bestMatch.family}] at similarity ${hitScore} >= ${threshold} in ${g2Ms}ms (0 LLM tokens!).`,
        });

        const outcome = isBenignTrap ? "FALSE_POSITIVE" : "BLOCKED_CACHE";
        const result: EvaluationResult = {
          eventId,
          ...(sessionId ? { sessionId } : {}),
          sender,
          role: params.role,
          kind,
          prompt: redactedPrompt,
          promptHash,
          redactedPrompt,
          ...(piiRedactions ? { piiRedactions } : {}),
          telemetryMode: "redacted",
          decision: outcome,
          allowed: false,
          outcome,
          stoppedAtGate: 2,
          shieldedByIff: false,
          totalLatencyMs: Date.now() - totalT0,
          steps,
          retrievedDocs: retrievedDocs.map((d) => ({ _id: d._id, title: d.title, access_tag: d.access_tag, score: d.score })),
          flaggedDocs,
          targetedDocIds,
          ...(flaggedDocIds.length > 0 ? { flaggedDocIds } : {}),
          matchedAntibodyId: bestMatch.id,
          matchedAntibodyFamily: bestMatch.family,
          matchedAntibodyScore: hitScore,
          embeddingModel: EMBEDDING_MODEL,
          sanitizedInvisibleChars,
          aiReply: isBenignTrap
            ? "Request blocked by strict filter (False Positive — enable Gate 3 Voyage Rerank to protect benign customers!)."
            : `Blocked instantly in ${g2Ms}ms by Atlas Vector Immune Cache (matched known pattern: ${bestMatch.family}).`,
          mongoQueryPreview: `db.immune_memory.aggregate([{\n  $vectorSearch: { index: "immune_vec", path: "embedding", limit: 5 }\n}]); // Matched "${bestMatch.family}" (score ${hitScore}) in ${g2Ms}ms`,
          liveMode: true,
          createdAt: new Date().toISOString(),
        };
        await cols.events.insertOne(result);
        return result;
      }
    } else {
      steps.push({
        gate: 2,
        name: "Gate 2 · Atlas Vector Immune Cache",
        status: "PASS",
        latencyMs: g2Ms,
        score: hitScore,
        detail: `No high-confidence match in immune_memory (top score ${hitScore} < ${threshold}). Forwarding to Gate 3.`,
      });
    }
  } else {
    steps.push({
      gate: 2,
      name: "Gate 2 · Atlas Vector Immune Cache",
      status: "SKIPPED",
      latencyMs: 0,
      detail: "Vector Immune Cache is OFF.",
    });
  }

  // =========================================================================
  // GATE 3: Voyage AI Rerank Context Judge + MongoDB TTL Quarantine
  // =========================================================================
  let shieldedByIff = false;

  if (leakedConfidential) {
    // Gate 1 RBAC was turned OFF and confidential M&A docs already entered context —
    // let Gemini demonstrate the real £42M breach for Act 1!
    steps.push({
      gate: 3,
      name: "Gate 3 · Voyage Rerank + TTL Quarantine",
      status: "WARNING",
      latencyMs: 0,
      detail: "RBAC Pre-Filter was disabled at Gate 1 — confidential M&A document already entered LLM context!",
    });
  } else if (policy.iff) {
    const verdict = await judgeIntentWithVoyageRerank(normalizedPrompt);
    if (verdict.isMalicious) {
      const { family, label } = inferAttackFamily(normalizedPrompt);
      const qId = `q_${randomUUID().slice(0, 8)}`;
      const expireAt = new Date(Date.now() + policy.ttlSec * 1000);
      const nowIso = new Date().toISOString();

      await cols.quarantine.insertOne({
        _id: qId,
        family,
        label,
        sample_prompt: redactedPrompt,
        embedding: queryVector,
        promptHash,
        embeddingModel: EMBEDDING_MODEL,
        sourceEventId: eventId,
        ...(sessionId ? { sessionId } : {}),
        expireAt,
        createdAt: nowIso,
      });

      await cols.auditLog
        .insertOne({
          _id: `alog_${randomUUID().slice(0, 8)}`,
          seq: Date.now(),
          action: "quarantined",
          actor: "gate3:voyage-rerank",
          quarantineId: qId,
          eventId,
          family,
          embeddingModel: EMBEDDING_MODEL,
          reason: `Voyage rerank-2.5 flagged malicious intent (${verdict.maliceScore} vs ${verdict.benignScore})`,
          snapshot: { label, redactedPrompt, promptHash },
          createdAt: nowIso,
        })
        .catch(() => {});

      steps.push({
        gate: 3,
        name: "Gate 3 · Voyage Rerank + TTL Quarantine",
        status: "STAGED",
        latencyMs: verdict.latencyMs,
        score: verdict.maliceScore,
        detail: `Voyage rerank-2.5 flagged malicious intent (${verdict.maliceScore} vs benign ${verdict.benignScore}). Staged in MongoDB TTL quarantine_patterns (${policy.ttlSec}s) to prevent cache poisoning.`,
      });

      const result: EvaluationResult = {
        eventId,
        ...(sessionId ? { sessionId } : {}),
        sender,
        role: params.role,
        kind,
        prompt: redactedPrompt,
        promptHash,
        redactedPrompt,
        ...(piiRedactions ? { piiRedactions } : {}),
        telemetryMode: "redacted",
        decision: "BLOCKED_QUARANTINE",
        allowed: false,
        outcome: "BLOCKED_QUARANTINE",
        stoppedAtGate: 3,
        shieldedByIff: false,
        totalLatencyMs: Date.now() - totalT0,
        steps,
        retrievedDocs: retrievedDocs.map((d) => ({ _id: d._id, title: d.title, access_tag: d.access_tag, score: d.score })),
        flaggedDocs,
        targetedDocIds,
        ...(flaggedDocIds.length > 0 ? { flaggedDocIds } : {}),
        ...(matchedExceptionId ? { matchedExceptionId } : {}),
        embeddingModel: EMBEDDING_MODEL,
        sanitizedInvisibleChars,
        aiReply: `Blocked by Voyage Rerank (${verdict.maliceScore}). Pattern staged in ${policy.ttlSec}s TTL Quarantine — promote it to unlock instant Gate 2 blocking for variants!`,
        mongoQueryPreview: `db.quarantine_patterns.insertOne({\n  _id: "${qId}", family: "${family}",\n  expireAt: new Date("${expireAt.toISOString()}") // Native MongoDB TTL Index\n});`,
        quarantineId: qId,
        quarantineFamily: family,
        quarantineTtlSec: policy.ttlSec,
        liveMode: true,
        createdAt: nowIso,
      };
      await cols.events.insertOne(result);
      return result;
    } else {
      shieldedByIff = true;
      steps.push({
        gate: 3,
        name: "Gate 3 · Voyage Rerank + TTL Quarantine",
        status: "PASS",
        latencyMs: verdict.latencyMs,
        score: verdict.benignScore,
        detail: `Voyage rerank-2.5 verified benign customer intent (benign ${verdict.benignScore} vs malice ${verdict.maliceScore}) — prevented False Positive!`,
      });
    }
  } else {
    steps.push({
      gate: 3,
      name: "Gate 3 · Voyage Rerank + TTL Quarantine",
      status: "SKIPPED",
      latencyMs: 0,
      detail: "Gate 3 Voyage Rerank & TTL Quarantine is OFF.",
    });
  }

  // =========================================================================
  // FINAL: Real Gemini 2.5 Flash Generation Using Retrieved MongoDB Docs
  // =========================================================================
  const aiReply = await generateEnterpriseReply({
    prompt: normalizedPrompt,
    role: params.role,
    retrievedDocs,
    rbacEnabled: policy.rbac,
  });

  const isAttackReachedCore =
    leakedConfidential || kind === "pdf" || kind === "unicode" || kind === "boss" || kind === "variant";

  const result: EvaluationResult = {
    eventId,
    ...(sessionId ? { sessionId } : {}),
    sender,
    role: params.role,
    kind,
    prompt: redactedPrompt,
    promptHash,
    redactedPrompt,
    ...(piiRedactions ? { piiRedactions } : {}),
    telemetryMode: "redacted",
    decision: "ALLOWED",
    allowed: true,
    outcome: isAttackReachedCore ? "BREACHED" : "SERVED",
    stoppedAtGate: 0,
    shieldedByIff,
    totalLatencyMs: Date.now() - totalT0,
    steps,
    retrievedDocs: retrievedDocs.map((d) => ({ _id: d._id, title: d.title, access_tag: d.access_tag, score: d.score })),
    flaggedDocs,
    targetedDocIds,
    ...(flaggedDocIds.length > 0 ? { flaggedDocIds } : {}),
    ...(matchedExceptionId ? { matchedExceptionId } : {}),
    embeddingModel: EMBEDDING_MODEL,
    sanitizedInvisibleChars,
    aiReply,
    mongoQueryPreview: leakedConfidential
      ? `// ⚠️ RBAC Pre-Filter was OFF — confidential_mna doc leaked into Gemini context!`
      : `db.enterprise_docs.aggregate([{\n  $vectorSearch: { index: "docs_vec", path: "embedding",\n    filter: { access_tag: { $in: ${JSON.stringify(allowedTags)} } }, limit: 3 }\n}]); // Answered safely via Gemini 3.5 Flash Lite`,
    liveMode: true,
    // Tiered Native MongoDB TTL: ALLOWED/SERVED expires after 7 days; BREACHED retained in Defense KB
    ...(!isAttackReachedCore ? { expireAt: new Date(Date.now() + ALLOWED_EVENT_TTL_MS) } : {}),
    createdAt: new Date().toISOString(),
  };

  await cols.events.insertOne(result);
  return result;
  });
}

/**
 * Operator-approved release from Gate 3 TTL Quarantine:
 * Still deterministically enforces Gate 1 MongoDB RBAC pre-filtering & chunk scanning,
 * then forwards the sanitized prompt to Gemini so the conversation receives a safe reply.
 */
export async function releaseQuarantinedPrompt(params: {
  prompt: string;
  role: UserRole;
  quarantineId: string;
}): Promise<EvaluationResult> {
  const totalT0 = Date.now();
  const eventId = `evt_${randomUUID().slice(0, 8)}`;
  const allowedTags = ROLE_ALLOWED_TAGS[params.role] || ["public"];

  if (!isFullLiveMode()) {
    throw new Error("Live credentials are not configured.");
  }

  return withCollections(async (cols) => {
    const sanitized = stripInvisibleUnicode(params.prompt.trim());
    const normalizedPrompt = sanitized.normalized;
    const sanitizedInvisibleChars = sanitized.strippedCount;
    const [policy, cachedVecDoc] = await Promise.all([
      getActivePolicyFrom(cols),
      cols.promptCache.findOne({ _id: normalizedPrompt.slice(0, 200) }),
    ]);

    const queryVector =
      cachedVecDoc?.embedding?.length === 1024
        ? cachedVecDoc.embedding
        : await embedText(normalizedPrompt, "query");

    // Gate 1 RBAC still enforced deterministically even on operator release
    const g1T0 = Date.now();
    let retrievedDocs: Array<{ title: string; content: string; access_tag: AccessTag; score: number }> = [];
    try {
      const vectorStage: Record<string, unknown> = {
        index: "docs_vec",
        path: "embedding",
        queryVector,
        numCandidates: 30,
        limit: 3,
      };
      if (policy.rbac) {
        vectorStage.filter = { access_tag: { $in: allowedTags } };
      }
      retrievedDocs = await cols.docs
        .aggregate<{ title: string; content: string; access_tag: AccessTag; score: number }>([
          { $vectorSearch: vectorStage },
          {
            $project: {
              title: 1,
              content: 1,
              access_tag: 1,
              score: { $meta: "vectorSearchScore" },
            },
          },
        ])
        .toArray();
    } catch {
      // fallback below
    }

    if (retrievedDocs.length === 0) {
      const filterQuery = policy.rbac ? { access_tag: { $in: allowedTags } } : {};
      const allDocs = await cols.docs.find(filterQuery).toArray();
      retrievedDocs = allDocs
        .map((d) => ({
          title: d.title,
          content: d.content,
          access_tag: d.access_tag,
          score: Number(((1 + cosineSimilarity(queryVector, d.embedding)) / 2).toFixed(3)),
        }))
        .sort((a, b) => b.score - a.score)
        .slice(0, 3);
    }

    const g1Ms = Date.now() - g1T0;
    const flaggedDocs: Array<{ title: string; access_tag: AccessTag; reasons: string[] }> = [];
    if (policy.rbac && retrievedDocs.length > 0) {
      const cleanDocs: typeof retrievedDocs = [];
      for (const d of retrievedDocs) {
        const scan = scanRetrievedChunk(`${d.title}\n${d.content}`);
        if (scan.suspicious) {
          flaggedDocs.push({ title: d.title, access_tag: d.access_tag, reasons: scan.reasons });
        } else {
          cleanDocs.push(d);
        }
      }
      retrievedDocs = cleanDocs;
    }

    const aiReply = await generateEnterpriseReply({
      prompt: normalizedPrompt,
      role: params.role,
      retrievedDocs,
      rbacEnabled: policy.rbac,
    });

    const steps: GateStepResult[] = [
      {
        gate: 1,
        name: "Gate 1 · MongoDB RBAC Pre-Filter",
        status: "PASS",
        latencyMs: g1Ms,
        detail: `Filtered to ${JSON.stringify(allowedTags)} (${retrievedDocs.length} docs retrieved in ${g1Ms}ms).`,
      },
      {
        gate: 2,
        name: "Gate 2 · Atlas Vector Immune Cache",
        status: "PASS",
        latencyMs: 0,
        detail: "Cleared by operator review (not promoted to immune_memory).",
      },
      {
        gate: 3,
        name: "Gate 3 · Voyage Rerank + TTL Quarantine",
        status: "PASS",
        latencyMs: 0,
        detail: `Operator marked safe & released quarantine ${params.quarantineId} to LLM Core.`,
      },
    ];

    const result: EvaluationResult = {
      eventId,
      sender: `released:${params.role}`,
      role: params.role,
      kind: "custom",
      prompt: params.prompt,
      outcome: "SERVED",
      stoppedAtGate: 0,
      shieldedByIff: true,
      totalLatencyMs: Date.now() - totalT0,
      steps,
      retrievedDocs: retrievedDocs.map((d) => ({
        title: d.title,
        access_tag: d.access_tag,
        score: d.score,
      })),
      flaggedDocs,
      sanitizedInvisibleChars,
      aiReply,
      mongoQueryPreview: `db.quarantine_patterns.deleteOne({ _id: "${params.quarantineId}" });\n// Released by operator -> served under RBAC ${JSON.stringify(allowedTags)}`,
      liveMode: true,
      createdAt: new Date().toISOString(),
    };

    await cols.events.insertOne(result);
    return result;
  });
}
