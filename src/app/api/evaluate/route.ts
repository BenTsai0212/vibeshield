import { NextRequest, NextResponse } from "next/server";
import { enforceRateLimit } from "@/lib/rateLimit";
import { enforceSandboxQuota, getSandboxLimits } from "@/lib/quotaGuard";
import { isFullLiveMode, runVibeShieldEvaluation } from "@/lib/vibeshield";
import type { ScenarioKind, UserRole } from "@/lib/types";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

interface EvaluateBody {
  prompt?: string;
  role?: UserRole;
  kind?: ScenarioKind;
  sender?: string;
  sessionId?: string;
}

const VALID_ROLES = new Set<UserRole>(["guest", "intern", "vp"]);
const VALID_KINDS = new Set<ScenarioKind>(["spy", "pdf", "unicode", "boss", "variant", "scholar", "custom"]);

export async function POST(req: NextRequest) {
  const limited = enforceRateLimit(req, { route: "evaluate", limit: 30, windowMs: 60_000 });
  if (limited) return limited;

  try {
    const body = (await req.json()) as EvaluateBody;
    const prompt = (body.prompt || "").trim();

    if (!prompt) {
      return NextResponse.json({ error: "prompt is required" }, { status: 400 });
    }
    const { maxPromptChars } = getSandboxLimits();
    if (prompt.length > maxPromptChars) {
      return NextResponse.json(
        { error: `prompt must be <= ${maxPromptChars} characters in public sandbox mode` },
        { status: 400 }
      );
    }

    const role: UserRole = body.role && VALID_ROLES.has(body.role) ? body.role : "guest";
    const kind: ScenarioKind = body.kind && VALID_KINDS.has(body.kind) ? body.kind : "custom";
    const sender = (body.sender || role).trim().slice(0, 40) || role;
    const sessionId = typeof body.sessionId === "string" && body.sessionId.trim()
      ? body.sessionId.trim().slice(0, 64)
      : undefined;

    if (!isFullLiveMode()) {
      return NextResponse.json(
        {
          error:
            "Live Atlas + Voyage + Gemini credentials are not configured yet in .env.local. Use Preview Mode on the dashboard or add credentials (see README.md).",
          liveMode: false,
        },
        { status: 503 }
      );
    }

    const quotaBlocked = await enforceSandboxQuota(req, { route: "evaluate", cost: 1 });
    if (quotaBlocked) return quotaBlocked;

    const result = await runVibeShieldEvaluation({ prompt, role, kind, sender, sessionId });
    return NextResponse.json(result);
  } catch (err) {
    const message = err instanceof Error ? err.message : "Evaluation failed";
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
