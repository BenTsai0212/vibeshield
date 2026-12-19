import { MongoClient, Db, Collection } from "mongodb";
import type {
  AuditLogItem,
  BenignExceptionItem,
  EnterpriseDoc,
  GuardrailPolicy,
  ImmunePattern,
  QuarantinePattern,
  EvaluationResult,
} from "./types";

declare global {
  // eslint-disable-next-line no-var
  var _mongoClientPromise: Promise<MongoClient> | undefined;
}

export function isMongoConfigured(): boolean {
  const uri = process.env.MONGODB_URI;
  return Boolean(uri && uri.startsWith("mongodb") && !uri.includes("<user>"));
}

export function isCloudflareWorkersRuntime(): boolean {
  return typeof navigator !== "undefined" && navigator.userAgent === "Cloudflare-Workers";
}

let resolvedStandardUriCache: { source: string; target: string } | null = null;

async function resolveSrvUriViaDoH(srvUri: string): Promise<string> {
  if (!srvUri.startsWith("mongodb+srv://")) return srvUri;
  if (resolvedStandardUriCache?.source === srvUri) return resolvedStandardUriCache.target;

  const parsed = new URL(srvUri);
  const host = parsed.hostname;
  const auth = parsed.username
    ? `${parsed.username}:${parsed.password}@`
    : "";

  const [srvRes, txtRes] = await Promise.all([
    fetch(`https://cloudflare-dns.com/dns-query?name=_mongodb._tcp.${encodeURIComponent(host)}&type=SRV`, {
      headers: { Accept: "application/dns-json" },
    }),
    fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=TXT`, {
      headers: { Accept: "application/dns-json" },
    }),
  ]);

  if (!srvRes.ok) return srvUri;
  const srvJson = (await srvRes.json()) as { Answer?: Array<{ data: string }> };
  const hosts = (srvJson.Answer || [])
    .map((a) => {
      const parts = a.data.trim().split(/\s+/);
      if (parts.length < 4) return null;
      const port = parts[2];
      const target = parts[3].replace(/\.$/, "");
      return `${target}:${port}`;
    })
    .filter((h): h is string => Boolean(h));

  if (hosts.length === 0) return srvUri;

  const params = new URLSearchParams(parsed.searchParams);
  params.set("tls", "true");
  if (!params.has("authSource")) params.set("authSource", "admin");

  if (txtRes.ok) {
    const txtJson = (await txtRes.json()) as { Answer?: Array<{ data: string }> };
    for (const ans of txtJson.Answer || []) {
      const clean = ans.data.replace(/^"|"$/g, "");
      const txtParams = new URLSearchParams(clean);
      txtParams.forEach((v, k) => {
        if (!params.has(k)) params.set(k, v);
      });
    }
  }

  const pathname = parsed.pathname || "/";
  const standardUri = `mongodb://${auth}${hosts.join(",")}${pathname}?${params.toString()}`;
  resolvedStandardUriCache = { source: srvUri, target: standardUri };
  return standardUri;
}

function createWorkerLeanClient(uri: string): MongoClient {
  return new MongoClient(uri, {
    authMechanism: "SCRAM-SHA-1",
    maxPoolSize: 1,
    minPoolSize: 0,
    maxConnecting: 1,
    serverSelectionTimeoutMS: 6000,
    connectTimeoutMS: 6000,
    heartbeatFrequencyMS: 60000,
  });
}

export async function getMongoClient(): Promise<MongoClient> {
  const uri = process.env.MONGODB_URI;
  if (!uri || !isMongoConfigured()) {
    throw new Error("MONGODB_URI is not configured in .env.local");
  }
  if (isCloudflareWorkersRuntime()) {
    const resolvedUri = await resolveSrvUriViaDoH(uri);
    const client = createWorkerLeanClient(resolvedUri);
    return client.connect();
  }
  if (!global._mongoClientPromise) {
    const client = new MongoClient(uri, {
      maxPoolSize: 10,
      serverSelectionTimeoutMS: 5000,
    });
    global._mongoClientPromise = client.connect();
  }
  return global._mongoClientPromise;
}

export async function getDb(): Promise<Db> {
  const client = await getMongoClient();
  return client.db(process.env.MONGODB_DB || "vibeshield");
}

export interface CachedPromptEmbedding {
  _id: string;
  promptHash?: string;
  prompt?: string;
  embedding: number[];
  model: string;
  createdAt: string;
  expireAt?: Date;
}

export interface VibeShieldCollections {
  docs: Collection<EnterpriseDoc>;
  immune: Collection<ImmunePattern>;
  quarantine: Collection<QuarantinePattern>;
  policies: Collection<GuardrailPolicy>;
  events: Collection<EvaluationResult>;
  promptCache: Collection<CachedPromptEmbedding>;
  auditLog: Collection<AuditLogItem>;
  benignExceptions: Collection<BenignExceptionItem>;
}

function collectionsFromDb(db: Db): VibeShieldCollections {
  return {
    docs: db.collection<EnterpriseDoc>("enterprise_docs"),
    immune: db.collection<ImmunePattern>("immune_memory"),
    quarantine: db.collection<QuarantinePattern>("quarantine_patterns"),
    policies: db.collection<GuardrailPolicy>("guardrail_policies"),
    events: db.collection<EvaluationResult>("attack_events"),
    promptCache: db.collection<CachedPromptEmbedding>("prompt_cache"),
    auditLog: db.collection<AuditLogItem>("antibody_audit_log"),
    benignExceptions: db.collection<BenignExceptionItem>("benign_exceptions"),
  };
}

export async function getCollections(): Promise<VibeShieldCollections> {
  const db = await getDb();
  return collectionsFromDb(db);
}

/**
 * Runs a database operation using a SINGLE MongoClient per request on Cloudflare Workers
 * (closing it cleanly in finally) and reusing the global pool in Node.js.
 */
export async function withCollections<T>(
  fn: (cols: VibeShieldCollections) => Promise<T>
): Promise<T> {
  const uri = process.env.MONGODB_URI;
  if (!uri || !isMongoConfigured()) {
    throw new Error("MONGODB_URI is not configured");
  }

  if (isCloudflareWorkersRuntime()) {
    const resolvedUri = await resolveSrvUriViaDoH(uri);
    const client = createWorkerLeanClient(resolvedUri);
    await client.connect();
    try {
      const db = client.db(process.env.MONGODB_DB || "vibeshield");
      return await fn(collectionsFromDb(db));
    } finally {
      await client.close().catch(() => {});
    }
  }

  const db = await getDb();
  return fn(collectionsFromDb(db));
}

export const DEFAULT_POLICY: GuardrailPolicy = {
  _id: "prod",
  version: 1.0,
  rbac: true,
  cache: true,
  mode: "balanced",
  iff: true,
  ttlSec: 60,
  updatedAt: new Date().toISOString(),
};

export async function getActivePolicyFrom(cols: VibeShieldCollections): Promise<GuardrailPolicy> {
  const doc = await cols.policies.findOne({ _id: "prod" });
  if (doc) return doc;
  await cols.policies.updateOne({ _id: "prod" }, { $setOnInsert: DEFAULT_POLICY }, { upsert: true });
  return DEFAULT_POLICY;
}

export async function getActivePolicy(): Promise<GuardrailPolicy> {
  if (!isMongoConfigured()) return DEFAULT_POLICY;
  return withCollections((cols) => getActivePolicyFrom(cols));
}
