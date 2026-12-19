import type { VibeShieldClient } from "./shield.js";
import type { GuardVerdict, SafeDocument } from "./types.js";

export interface VibeShieldNextContext<TBody = Record<string, unknown>> {
  body: TBody;
  prompt: string;
  userRole: string;
  sessionId?: string;
  verdict: GuardVerdict;
  safeDocuments: SafeDocument[];
}

export interface WithVibeShieldOptions<TBody = Record<string, unknown>> {
  shield: VibeShieldClient;
  /** Target MongoDB docs collection for Gate 1 RBAC $vectorSearch pre-filtering (optional). */
  docsCollection?: string;
  /** Custom metadata field for RBAC filtering (defaults to shield config's roleField). */
  roleField?: string;
  /** Extract the user's prompt from the parsed JSON request body. Defaults to body.prompt || body.message || last user message. */
  extractPrompt?: (body: TBody, req: Request) => string;
  /**
   * Resolve the caller's role from a verified server-side session / JWT (e.g. Clerk, Auth.js).
   * SECURITY: When omitted, VibeShield fails closed to `"guest"` (least privilege) and NEVER
   * trusts client-supplied `body.role` to prevent privilege-escalation parameter tampering.
   */
  getRole?: (req: Request, body: TBody) => Promise<string> | string;
  /** Optional session / conversation ID resolver for multi-turn threat history & graph correlation. */
  getSessionId?: (req: Request, body: TBody) => Promise<string | undefined> | string | undefined;
  /** Optional custom response when VibeShield blocks a request (defaults to HTTP 403 JSON). */
  onBlocked?: (verdict: GuardVerdict, req: Request) => Promise<Response> | Response;
}

function defaultExtractPrompt(body: unknown): string {
  if (!body || typeof body !== "object") return "";
  const rec = body as Record<string, unknown>;
  if (typeof rec.prompt === "string") return rec.prompt;
  if (typeof rec.message === "string") return rec.message;
  if (typeof rec.query === "string") return rec.query;
  // Support Vercel AI SDK / OpenAI `{ messages: [{ role: "user", content: "..." }] }`
  if (Array.isArray(rec.messages)) {
    for (let i = rec.messages.length - 1; i >= 0; i--) {
      const m = rec.messages[i] as Record<string, unknown> | undefined;
      if (m && m.role === "user" && typeof m.content === "string") {
        return m.content;
      }
    }
  }
  return "";
}

/**
 * 3-line Next.js App Router / Web Fetch API drop-in middleware.
 *
 * @example
 * ```ts
 * export const POST = withVibeShield(
 *   async (_req, { prompt, safeDocuments }) => {
 *     return Response.json({ reply: await callLLM(prompt, safeDocuments) });
 *   },
 *   { shield, docsCollection: "knowledge_base", getRole: () => "intern" }
 * );
 * ```
 */
export function withVibeShield<TBody = Record<string, unknown>>(
  handler: (req: Request, ctx: VibeShieldNextContext<TBody>) => Promise<Response> | Response,
  options: WithVibeShieldOptions<TBody>
): (req: Request) => Promise<Response> {
  return async (req: Request): Promise<Response> => {
    let body: TBody;
    try {
      body = (await req.json()) as TBody;
    } catch {
      return Response.json({ error: "Invalid JSON request body" }, { status: 400 });
    }

    const prompt = (
      options.extractPrompt ? options.extractPrompt(body, req) : defaultExtractPrompt(body)
    ).trim();

    if (!prompt) {
      return Response.json({ error: "Request must include a non-empty prompt or message" }, { status: 400 });
    }

    // Fail closed to least-privilege "guest" when getRole is not provided — never trust client body.role!
    const userRole = options.getRole ? await options.getRole(req, body) : "guest";
    const sessionId = options.getSessionId ? await options.getSessionId(req, body) : undefined;

    const verdict = await options.shield.guard({
      prompt,
      userRole,
      sessionId,
      docsCollection: options.docsCollection,
      roleField: options.roleField,
    });

    if (!verdict.allowed) {
      if (options.onBlocked) {
        return options.onBlocked(verdict, req);
      }
      return Response.json(
        {
          blocked: true,
          error: verdict.reason,
          decision: verdict.decision,
          stoppedAtGate: verdict.stoppedAtGate,
          quarantineId: verdict.quarantineId,
          latencyMs: verdict.totalLatencyMs,
        },
        { status: 403 }
      );
    }

    return handler(req, {
      body,
      prompt,
      userRole,
      sessionId,
      verdict,
      safeDocuments: verdict.safeDocuments,
    });
  };
}

export const withImmunoGate = withVibeShield;
export type ImmunoGateNextContext<TBody = Record<string, unknown>> = VibeShieldNextContext<TBody>;
export type WithImmunoGateOptions<TBody = Record<string, unknown>> = WithVibeShieldOptions<TBody>;
