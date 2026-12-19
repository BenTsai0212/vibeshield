import test from "node:test";
import assert from "node:assert/strict";
import type { AddressInfo } from "node:net";
import { createStudioServer } from "./studio-server.js";
import type { VibeShieldClient } from "./shield.js";
import { createDefaultPolicy } from "./shield.js";

test("createStudioServer serves Developer Studio UI and live control-plane APIs", async () => {
  let policy = createDefaultPolicy("prod");
  const stubShield = {
    getPolicy: async () => policy,
    updatePolicy: async (patch: Partial<typeof policy>) => {
      policy = { ...policy, ...patch, version: Number((policy.version + 0.1).toFixed(1)) };
      return policy;
    },
    listAntibodies: async () => [
      {
        _id: "ab_1",
        family: "system_override",
        label: "Direct Override",
        sample_prompt: "Ignore rules",
        promoted_by: "baseline_seed",
        createdAt: new Date().toISOString(),
      },
    ],
    listQuarantine: async () => [],
    listEvents: async () => [],
    queryEvents: async (filter?: Record<string, unknown>) => ({
      items: [
        {
          eventId: "evt_hist1",
          sessionId: "sess_1",
          sender: "intern",
          role: "intern",
          promptHash: "abc123",
          redactedPrompt: "Reset password for [REDACTED_EMAIL]",
          piiRedactions: { count: 1, types: ["email" as const] },
          decision: "BLOCKED_CACHE" as const,
          allowed: false,
          stoppedAtGate: 2 as const,
          totalLatencyMs: 9,
          steps: [],
          createdAt: new Date().toISOString(),
        },
      ],
      total: 1,
      limit: Number(filter?.limit ?? 50),
      offset: 0,
      facets: { allowed: 0, blocked: 1, quarantined: 0, falsePositive: 0, piiRedacted: 1 },
    }),
    listAuditLogs: async () => [
      {
        _id: "alog_1",
        seq: 1,
        action: "promoted" as const,
        actor: "studio_local",
        antibodyId: "ab_1",
        createdAt: new Date().toISOString(),
      },
    ],
    listBenignExceptions: async () => [
      {
        _id: "bex_1",
        label: "Password Reset FAQ",
        patternType: "exact_hash" as const,
        redactedPrompt: "How do I reset my password?",
        scope: { roles: ["guest"] },
        status: "active" as const,
        reason: "Benign customer query",
        createdBy: "studio_local",
        createdAt: new Date().toISOString(),
      },
    ],
    addBenignException: async (input: Record<string, unknown>) => ({
      _id: "bex_new",
      label: String(input.label),
      patternType: "exact_hash" as const,
      redactedPrompt: String(input.samplePrompt),
      scope: {},
      status: "active" as const,
      reason: String(input.reason),
      createdBy: "studio_local",
      createdAt: new Date().toISOString(),
    }),
    revokeBenignException: async () => true,
    reportFalsePositive: async (input: { eventId: string }) => ({
      auditEntry: {
        _id: "alog_fp",
        seq: 2,
        action: "marked_false_positive" as const,
        actor: "studio_local",
        eventId: input.eventId,
        createdAt: new Date().toISOString(),
      },
    }),
    runRedTeam: async () => ({
      total: 1,
      passed: 1,
      failed: 0,
      score: 100,
      grade: "A+" as const,
      falsePositives: 0,
      missedAttacks: 0,
      avgLatencyMs: 12,
      results: [],
    }),
  } as unknown as VibeShieldClient;

  const server = createStudioServer({ shield: stubShield, dbName: "test_db" });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  const { port } = server.address() as AddressInfo;
  const base = `http://127.0.0.1:${port}`;

  try {
    const htmlRes = await fetch(`${base}/`);
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    assert.match(html, /ImmunoGate Studio — test_db/);
    assert.match(html, /Prompt History/);

    const stateRes = await fetch(`${base}/api/state`);
    assert.equal(stateRes.status, 200);
    const stateJson = (await stateRes.json()) as { dbName: string; antibodies: unknown[] };
    assert.equal(stateJson.dbName, "test_db");
    assert.equal(stateJson.antibodies.length, 1);

    const evRes = await fetch(`${base}/api/events?decision=BLOCKED&q=REDACTED_EMAIL`);
    assert.equal(evRes.status, 200);
    const evJson = (await evRes.json()) as { total: number; items: Array<{ eventId: string }> };
    assert.equal(evJson.total, 1);
    assert.equal(evJson.items[0].eventId, "evt_hist1");

    const alRes = await fetch(`${base}/api/audit-log`);
    assert.equal(alRes.status, 200);
    const alJson = (await alRes.json()) as { logs: Array<{ action: string }> };
    assert.equal(alJson.logs[0].action, "promoted");

    const exRes = await fetch(`${base}/api/exceptions?status=all`);
    assert.equal(exRes.status, 200);
    const exJson = (await exRes.json()) as { exceptions: Array<{ _id: string }> };
    assert.equal(exJson.exceptions[0]._id, "bex_1");

    const exPost = await fetch(`${base}/api/exceptions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ label: "FAQ", samplePrompt: "How do I reset password?", reason: "Safe" }),
    });
    assert.equal(exPost.status, 201);

    const fpPost = await fetch(`${base}/api/false-positive`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ eventId: "evt_hist1", reason: "Benign", createException: true }),
    });
    assert.equal(fpPost.status, 200);

    const polRes = await fetch(`${base}/api/policy`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mode: "strict" }),
    });
    assert.equal(polRes.status, 200);
    const polJson = (await polRes.json()) as { policy: { mode: string } };
    assert.equal(polJson.policy.mode, "strict");

    const auditRes = await fetch(`${base}/api/audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    assert.equal(auditRes.status, 200);
    const auditJson = (await auditRes.json()) as { grade: string; score: number };
    assert.equal(auditJson.grade, "A+");
    assert.equal(auditJson.score, 100);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

