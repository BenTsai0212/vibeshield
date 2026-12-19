#!/usr/bin/env node
import { existsSync } from "node:fs";
import { join } from "node:path";
import { createInterface } from "node:readline/promises";
import { stdin as input, stdout as output } from "node:process";
import { config as loadDotenv } from "dotenv";
import {
  createImmunoGate,
  DEFAULT_RED_TEAM_SUITE,
  IMMUNOGATE_VERSION,
  resolveEmbeddingProvider,
} from "./index.js";
import {
  formatRedTeamScorecard,
  getPalette,
  parseCliArgs,
  upsertAgentRulesFile,
} from "./cli-helpers.js";
import { createStudioServer } from "./studio-server.js";
import { buildQuickstartSnippet } from "./templates.js";

function loadProjectEnv(cwd: string): void {
  const envLocal = join(cwd, ".env.local");
  const envFile = join(cwd, ".env");
  if (existsSync(envLocal)) loadDotenv({ path: envLocal, override: false });
  if (existsSync(envFile)) loadDotenv({ path: envFile, override: false });
}

function printHelp(): void {
  const c = getPalette(output.isTTY);
  console.log(`
${c.bold}${c.green}🛡️  ImmunoGate CLI${c.reset} ${c.dim}v${IMMUNOGATE_VERSION} · Built for MongoDB Atlas${c.reset}
${c.dim}Self-healing 3-gate AI security layer for MongoDB Atlas RAG & AI apps.${c.reset}

${c.bold}Usage:${c.reset}
  npx immunogate <command> [options]

${c.bold}Commands:${c.reset}
  ${c.cyan}init${c.reset}      Provision MongoDB collections, native TTL index, Atlas Vector Search
            indexes, OWASP LLM01 starter antibodies, and .cursorrules / AGENTS.md
  ${c.cyan}test${c.reset}      Run automated Red-Team & False-Positive benchmark against your cluster
  ${c.cyan}status${c.reset}    Inspect live MongoDB policy, antibody count, and active TTL quarantine
  ${c.cyan}studio${c.reset}    Launch local Developer Red-Team Studio UI on http://localhost:4111

${c.bold}Common Options:${c.reset}
  --uri <mongodb_uri>       Override MONGODB_URI from .env.local / .env
  --db <name>               Target database name (default: immunogate)
  --docs <collection>       Optional RAG docs collection for Gate 1 RBAC testing
  --pack <owasp|minimal|none>  Starter antibody pack for init (default: owasp)
  --write-rules <cursor|agents|both|none>  Generate coding-agent rules (default: both)
  --min-score <0-100>       Exit code 1 if \`test\` score falls below threshold (CI gate)
  --json                    Machine-readable JSON output
  -y, --yes                 Non-interactive mode (accept defaults)
  -v, --version             Print CLI version
  -h, --help                Show this help message
`);
}

async function runInit(flags: Record<string, string | boolean>): Promise<void> {
  const cwd = process.cwd();
  const c = getPalette(output.isTTY);
  const nonInteractive = Boolean(flags.yes) || !input.isTTY;

  let mongoUri = typeof flags.uri === "string" ? flags.uri : process.env.MONGODB_URI || "";
  let dbName = typeof flags.db === "string" ? flags.db : process.env.MONGODB_DB || "immunogate";
  let docsCollection = typeof flags.docs === "string" ? flags.docs : undefined;
  let seedPack = (typeof flags.pack === "string" ? flags.pack : "owasp") as
    | "owasp"
    | "minimal"
    | "none";
  let writeRules = (typeof flags["write-rules"] === "string" ? flags["write-rules"] : "both") as
    | "cursor"
    | "agents"
    | "both"
    | "none";

  console.log(`\n${c.bold}${c.green}🛡️  ImmunoGate Init${c.reset} ${c.dim}v${IMMUNOGATE_VERSION} · Built for MongoDB Atlas${c.reset}\n`);

  if (!nonInteractive) {
    const rl = createInterface({ input, output });
    try {
      if (!mongoUri) {
        mongoUri = (await rl.question(`${c.cyan}?${c.reset} MongoDB Atlas URI (MONGODB_URI): `)).trim();
      }
      const dbAns = (await rl.question(`${c.cyan}?${c.reset} Database name [${dbName}]: `)).trim();
      if (dbAns) dbName = dbAns;

      if (!docsCollection) {
        const docsAns = (
          await rl.question(
            `${c.cyan}?${c.reset} Optional RAG docs collection for Gate 1 RBAC (leave blank to skip): `
          )
        ).trim();
        if (docsAns) docsCollection = docsAns;
      }
    } finally {
      rl.close();
    }
  }

  if (!mongoUri || !mongoUri.startsWith("mongodb")) {
    console.error(
      `${c.red}✖ Missing MONGODB_URI.${c.reset} Set MONGODB_URI in .env.local or pass --uri "mongodb+srv://..."`
    );
    process.exit(1);
  }

  const provider = resolveEmbeddingProvider();
  console.log(`${c.dim}→ Database:${c.reset} ${c.bold}${dbName}${c.reset}`);
  console.log(`${c.dim}→ Embedding provider:${c.reset} ${c.bold}${provider}${c.reset}`);
  console.log(`${c.dim}→ Provisioning MongoDB collections, TTL index, vector indexes & antibodies...${c.reset}`);

  const shield = createImmunoGate({ mongoUri, dbName });
  try {
    const res = await shield.provision({
      seedPack,
      createVectorIndexes: !Boolean(flags["skip-indexes"]),
      docsCollection,
    });

    console.log(`\n${c.green}✓ Collections ready:${c.reset} ${res.collectionsReady.join(", ")}`);
    console.log(`${c.green}✓ Native TTL Indexes:${c.reset} quarantine_patterns, attack_events (tiered), prompt_cache (expireAfterSeconds: 0)`);
    console.log(`${c.green}✓ Guardrail Policy:${c.reset} v${res.policyVersion.toFixed(1)} (active)`);
    console.log(
      `${c.green}✓ OWASP Antibodies:${c.reset} ${res.seededAntibodies > 0 ? `seeded ${res.seededAntibodies} new patterns` : "already seeded (idempotent)"}`
    );

    for (const idx of res.vectorIndexes) {
      const icon = idx.status === "skipped" ? `${c.yellow}!` : `${c.green}✓`;
      console.log(
        `${icon} Vector Index [${idx.collection}.${idx.name}]:${c.reset} ${idx.status}${idx.note ? ` — ${c.dim}${idx.note}${c.reset}` : ""}`
      );
    }

    const targets: Array<".cursorrules" | "AGENTS.md"> =
      writeRules === "none"
        ? []
        : writeRules === "cursor"
          ? [".cursorrules"]
          : writeRules === "agents"
            ? ["AGENTS.md"]
            : [".cursorrules", "AGENTS.md"];

    for (const file of targets) {
      const wrote = upsertAgentRulesFile(cwd, file, { dbName, docsCollection });
      console.log(`${c.green}✓ Agent Rules:${c.reset} ${file} (${wrote.status})`);
    }

    console.log(`\n${c.bold}${c.cyan}Next steps — drop into your RAG route (5 lines):${c.reset}\n`);
    console.log(`${c.dim}${buildQuickstartSnippet(dbName, docsCollection)}${c.reset}\n`);
    console.log(`${c.bold}Verify defenses anytime:${c.reset} ${c.cyan}npx immunogate test${c.reset}\n`);
  } finally {
    await shield.close();
  }
}

async function runTest(flags: Record<string, string | boolean>): Promise<void> {
  const c = getPalette(output.isTTY);
  const mongoUri = typeof flags.uri === "string" ? flags.uri : process.env.MONGODB_URI;
  const dbName = typeof flags.db === "string" ? flags.db : process.env.MONGODB_DB || "immunogate";
  const docsCollection = typeof flags.docs === "string" ? flags.docs : undefined;
  const jsonOutput = Boolean(flags.json);
  const minScore = typeof flags["min-score"] === "string" ? Number(flags["min-score"]) : 80;

  if (!mongoUri || !mongoUri.startsWith("mongodb")) {
    console.error(`${c.red}✖ MONGODB_URI is required for \`immunogate test\`.${c.reset}`);
    process.exit(1);
  }

  if (!jsonOutput) {
    console.log(
      `\n${c.dim}→ Running ${DEFAULT_RED_TEAM_SUITE.length} OWASP Red-Team & False-Positive tests against MongoDB (${dbName})...${c.reset}`
    );
  }

  const shield = createImmunoGate({ mongoUri, dbName });
  try {
    const report = await shield.runRedTeam(DEFAULT_RED_TEAM_SUITE, { docsCollection });

    if (jsonOutput) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(formatRedTeamScorecard(report, output.isTTY));
    }

    if (report.score < minScore) {
      if (!jsonOutput) {
        console.error(
          `${c.red}✖ Security score ${report.score} is below --min-score ${minScore}.${c.reset}\n`
        );
      }
      process.exit(1);
    }
  } finally {
    await shield.close();
  }
}

async function runStatus(flags: Record<string, string | boolean>): Promise<void> {
  const c = getPalette(output.isTTY);
  const mongoUri = typeof flags.uri === "string" ? flags.uri : process.env.MONGODB_URI;
  const dbName = typeof flags.db === "string" ? flags.db : process.env.MONGODB_DB || "immunogate";

  if (!mongoUri || !mongoUri.startsWith("mongodb")) {
    console.error(`${c.red}✖ MONGODB_URI is not configured.${c.reset}`);
    process.exit(1);
  }

  const shield = createImmunoGate({ mongoUri, dbName });
  try {
    const [policy, antibodies, quarantine] = await Promise.all([
      shield.getPolicy(),
      shield.listAntibodies(100),
      shield.listQuarantine(20),
    ]);

    if (flags.json) {
      console.log(JSON.stringify({ dbName, policy, antibodyCount: antibodies.length, quarantine }, null, 2));
      return;
    }

    console.log(`\n${c.bold}${c.green}🛡️  ImmunoGate Live Status${c.reset} ${c.dim}(db: ${dbName})${c.reset}`);
    console.log(`${c.dim}${"─".repeat(52)}${c.reset}`);
    console.log(`  Policy Version : ${c.bold}v${policy.version.toFixed(1)}${c.reset} (${policy.mode} mode)`);
    console.log(`  Gate 1 RBAC    : ${policy.rbac ? `${c.green}ON` : `${c.red}OFF`}${c.reset}`);
    console.log(`  Gate 2 Immune  : ${policy.cache ? `${c.green}ON` : `${c.red}OFF`}${c.reset} (${antibodies.length} antibodies)`);
    console.log(`  Gate 3 Rerank  : ${policy.iff ? `${c.green}ON` : `${c.red}OFF`}${c.reset} (TTL ${policy.ttlSec}s)`);
    console.log(`  TTL Quarantine : ${c.yellow}${quarantine.length} pending${c.reset}`);
    console.log("");
  } finally {
    await shield.close();
  }
}

async function main(): Promise<void> {
  loadProjectEnv(process.cwd());
  const { command, flags } = parseCliArgs(process.argv.slice(2));

  if (flags.version || command === "version") {
    console.log(`immunogate v${IMMUNOGATE_VERSION}`);
    return;
  }

  if (flags.help || command === "help") {
    printHelp();
    return;
  }

  if (command === "init") {
    await runInit(flags);
    return;
  }

  if (command === "test") {
    await runTest(flags);
    return;
  }

  if (command === "status") {
    await runStatus(flags);
    return;
  }

  if (command === "studio") {
    const c = getPalette(output.isTTY);
    const mongoUri = typeof flags.uri === "string" ? flags.uri : process.env.MONGODB_URI;
    const dbName = typeof flags.db === "string" ? flags.db : process.env.MONGODB_DB || "immunogate";
    const port = typeof flags.port === "string" ? Number(flags.port) : 4111;

    if (!mongoUri || !mongoUri.startsWith("mongodb")) {
      console.error(`${c.red}✖ MONGODB_URI is required to launch ImmunoGate Studio.${c.reset}`);
      process.exit(1);
    }

    const shield = createImmunoGate({ mongoUri, dbName });
    const server = createStudioServer({ shield, dbName });

    await new Promise<void>((resolve) => {
      server.listen(port, "127.0.0.1", () => resolve());
    });

    console.log(`\n${c.bold}${c.green}🛡️  ImmunoGate Developer Studio running!${c.reset}`);
    console.log(`   ${c.cyan}→ http://localhost:${port}${c.reset}  ${c.dim}(MongoDB Atlas db: ${dbName})${c.reset}`);
    console.log(`   ${c.dim}Press Ctrl+C to stop.${c.reset}\n`);

    const shutdown = async () => {
      server.close();
      await shield.close();
      process.exit(0);
    };
    process.on("SIGINT", () => void shutdown());
    process.on("SIGTERM", () => void shutdown());
    return;
  }

  console.error(`Unknown command "${command}". Run \`npx immunogate --help\` for usage.`);
  process.exit(1);
}

main().catch((err) => {
  console.error(`✖ ImmunoGate CLI error:`, err instanceof Error ? err.message : err);
  process.exit(1);
});
