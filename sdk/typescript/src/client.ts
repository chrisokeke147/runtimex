/**
 * The RuntimeX client.
 *
 * Deliberately dependency-free: it speaks HTTP over the platform `fetch` (Node
 * 18+, Deno, Bun, browsers). A security SDK is a thing customers audit and
 * enterprise legal teams scan, and every transitive dependency is attack
 * surface and a supply-chain question to answer. `npm install @runtimex/sdk`
 * pulls in nothing else.
 */

import {
  APIError,
  ConfigError,
  Denied,
  TransportError,
  Unauthenticated,
  Unavailable,
} from "./errors.ts";
import type { Content, Decision, Execution, InspectResult, Source } from "./models.ts";
import { parseDecision, parseExecution, parseInspect, source } from "./models.ts";

const DEFAULT_TIMEOUT_MS = 5000;
const USER_AGENT = "runtimex-ts/0.1.0";

/** Arguments common to `decide` and `execute`. */
export interface DecideArgs {
  tool: string;
  operation?: string;
  subjectId?: string;
  session?: string;
  parameters?: Record<string, unknown>;
  resourceType?: string;
  resourceId?: string;
  destination?: string;
  environment?: string;
  correlationId?: string;
  /** Provenance for the agent's input. Each source's `untrusted` defaults to
   * true — mark externally sourced input so the untrusted-content rules arm. */
  sources?: Source[];
}

export interface ClientOptions {
  apiKey: string;
  /** Request timeout in milliseconds (default 5000). */
  timeoutMs?: number;
  /** Injectable fetch, for tests. Defaults to the global `fetch`. */
  fetch?: typeof fetch;
}

/**
 * A client for the RuntimeX data-plane API.
 *
 * ```ts
 * const rx = new RuntimeX("http://localhost:8080", { apiKey: "rtx_..." });
 * const d = await rx.decide({
 *   tool: "wallet", operation: "withdraw", subjectId: "usr_083",
 *   parameters: { amount_minor: 240000 },
 * });
 * if (!d.permitsExecution) { /* refused, with d.reasons *\/ }
 * ```
 *
 * The client holds no security logic. Tenant, agent, role, nonce, and risk are
 * all established by RuntimeX from the API key and its own directory — nothing
 * the caller passes can assert them.
 */
export class RuntimeX {
  private readonly base: string;
  private readonly key: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(baseUrl: string, opts: ClientOptions) {
    if (!baseUrl) throw new ConfigError("baseUrl is required");
    if (!opts || !opts.apiKey) throw new ConfigError("apiKey is required");
    this.base = baseUrl.replace(/\/+$/, "");
    this.key = opts.apiKey;
    this.timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const f = opts.fetch ?? globalThis.fetch;
    if (!f) throw new ConfigError("no fetch available; pass opts.fetch");
    this.fetchImpl = f;
  }

  /**
   * Ask RuntimeX whether an action is permitted, and get evidence.
   *
   * Resolves to a {@link Decision} for every verdict — a DENY and a
   * REQUIRE_APPROVAL are successful evaluations, not errors. It rejects only
   * when RuntimeX did not decide: {@link Unauthenticated} (bad key),
   * {@link Unavailable} (RuntimeX could not decide), or {@link TransportError}
   * (RuntimeX unreachable). For a consequential action, treat any of those as
   * fail-closed.
   */
  async decide(args: DecideArgs): Promise<Decision> {
    return parseDecision(await this.post("/v1/decide", this.body(args)));
  }

  /**
   * Like {@link decide}, but reject with {@link Denied} when the verdict does
   * not permit execution. For "authorize or stop" control flow. A transport or
   * availability failure rejects with its own error, never `Denied` — you
   * cannot mistake an outage for a refusal.
   */
  async authorize(args: DecideArgs): Promise<Decision> {
    const d = await this.decide(args);
    if (!d.permitsExecution) throw new Denied(d);
    return d;
  }

  /**
   * Decide and, only on a permitting verdict, perform the downstream call with a
   * RuntimeX-brokered credential.
   *
   * The enforcement path: the agent never receives the credential, so a DENY
   * leaves it with nothing to fall back on. Works only for tools enrolled for
   * brokered execution; for an unenrolled tool RuntimeX refuses rather than
   * falling back, surfaced as an {@link APIError} with code
   * `"tool_not_enrolled"`.
   */
  async execute(args: DecideArgs): Promise<Execution> {
    return parseExecution(await this.post("/v1/execute", this.body(args)));
  }

  /**
   * Screen untrusted content the agent read, before it acts on it. If
   * injection indicators are found, later decisions in the session are treated
   * as triggered by untrusted content (consequential actions then typically
   * need approval). Pass the same `session` you pass to `decide`.
   *
   * Detection is a signal, not a guarantee: a clean result does not mean the
   * content is safe.
   */
  async inspect(contents: Content[], opts: { session?: string; subjectId?: string }): Promise<InspectResult> {
    if (!opts.session && !opts.subjectId) {
      throw new ConfigError("inspect needs a session or subjectId so findings apply to later decisions");
    }
    return parseInspect(
      await this.post("/v1/inspect", {
        session: opts.session ?? "",
        subject_id: opts.subjectId ?? "",
        sources: contents.map((c) => ({ uri: c.uri, kind: c.kind ?? "web", text: c.text })),
      }),
    );
  }

  /** Resolves true if the instance answers its health check; never rejects. */
  async healthy(): Promise<boolean> {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), this.timeoutMs);
    try {
      const res = await this.fetchImpl(this.base + "/healthz", {
        headers: { "User-Agent": USER_AGENT },
        signal: ctl.signal,
      });
      return res.ok;
    } catch {
      return false;
    } finally {
      clearTimeout(timer);
    }
  }

  // ---- internals ------------------------------------------------------

  private body(args: DecideArgs): Record<string, unknown> {
    if (!args.tool) throw new ConfigError("tool is required");
    const b: Record<string, unknown> = {
      tool: args.tool,
      operation: args.operation ?? "",
      resource: { type: args.resourceType ?? "", id: args.resourceId ?? "" },
      parameters: args.parameters ?? {},
      subject_id: args.subjectId ?? "",
      session: args.session ?? "",
      destination: args.destination ?? "",
      environment: args.environment ?? "",
      correlation_id: args.correlationId ?? "",
    };
    if (args.sources && args.sources.length > 0) {
      b.sources = args.sources.map((s) => {
        const r = source(s);
        return { uri: r.uri, kind: r.kind, untrusted: r.untrusted };
      });
    }
    return b;
  }

  private async post(path: string, body: unknown): Promise<Record<string, unknown>> {
    // An AbortController with a cleared timer, rather than AbortSignal.timeout:
    // the timer is always cleared once the request settles, so a completed call
    // leaves nothing pending on the event loop.
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), this.timeoutMs);
    let res: Response;
    try {
      res = await this.fetchImpl(this.base + path, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer " + this.key,
          "User-Agent": USER_AGENT,
        },
        body: JSON.stringify(body),
        signal: ctl.signal,
      });
    } catch (e) {
      // No response was produced. This is an outage, not a refusal.
      const reason = e instanceof Error ? e.message : String(e);
      throw new TransportError(`runtimex unreachable: ${reason}`);
    } finally {
      clearTimeout(timer);
    }

    const raw = await res.text();
    if (!res.ok) throw this.apiError(res.status, raw);

    let payload: unknown;
    try {
      payload = JSON.parse(raw);
    } catch {
      throw new APIError(res.status, "invalid_response", "response was not valid JSON");
    }
    if (typeof payload !== "object" || payload === null) {
      throw new APIError(res.status, "invalid_response", "response was not a JSON object");
    }
    return payload as Record<string, unknown>;
  }

  private apiError(status: number, raw: string): APIError {
    let code = "error";
    let message = "request failed";
    try {
      const err = (JSON.parse(raw) as { error?: { code?: string; message?: string } }).error;
      if (err?.code) code = err.code;
      if (err?.message) message = err.message;
    } catch {
      /* keep defaults */
    }
    if (status === 401) return new Unauthenticated(status, code, message);
    if (status >= 500) return new Unavailable(status, code, message);
    return new APIError(status, code, message);
  }
}
