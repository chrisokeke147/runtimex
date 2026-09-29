/**
 * Behavioural tests for the RuntimeX client, over a fake fetch so the whole
 * request/response path runs without a network or a running RuntimeX.
 *
 * The load-bearing property throughout: a refusal (DENY / REQUIRE_APPROVAL)
 * resolves to a Decision, while an outage rejects — the two are never confused.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { RuntimeX } from "./client.ts";
import {
  APIError,
  ConfigError,
  Denied,
  TransportError,
  Unauthenticated,
  Unavailable,
} from "./errors.ts";

interface Captured {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: any;
}

/** A fake fetch that returns a canned JSON response and records the request. */
function jsonFetch(status: number, payload: unknown, cap: Captured[]): typeof fetch {
  return (async (url: any, init: any) => {
    cap.push({
      url: String(url),
      method: init?.method ?? "GET",
      headers: init?.headers ?? {},
      body: init?.body ? JSON.parse(init.body) : undefined,
    });
    return new Response(JSON.stringify(payload), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  }) as unknown as typeof fetch;
}

/** A fake fetch that rejects, simulating an unreachable host. */
function throwingFetch(): typeof fetch {
  return (async () => {
    throw new TypeError("fetch failed");
  }) as unknown as typeof fetch;
}

function client(f: typeof fetch): RuntimeX {
  return new RuntimeX("http://localhost:8080", { apiKey: "rtx_test", fetch: f });
}

function decisionPayload(verdict: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    decision_id: "dec_1",
    verdict,
    allowed: verdict === "ALLOW" || verdict === "ALLOW_WITH_OBLIGATIONS",
    reasons: [{ code: "POLICY.MATCH", policy: "try-wallet/x@1" }],
    risk: { score: 42, band: "medium" },
    tool: "wallet",
    operation: "withdraw",
    parameters_hash: "sha256:abc",
    policy_bundle: "sha256:bundle",
    engine_version: "1.0.0",
    evidence_sequence: 7,
    evidence_prev_hash: "sha256:prev",
    evidence_hash: "sha256:cur",
    decided_at: "2026-08-26T00:00:00Z",
    evaluated_micros: 2400,
    ...extra,
  };
}

// --- request shaping -------------------------------------------------------

test("decide sends bearer key and body, asserts nothing privileged", async () => {
  const cap: Captured[] = [];
  await client(jsonFetch(200, decisionPayload("ALLOW"), cap)).decide({
    tool: "wallet",
    operation: "withdraw",
    subjectId: "usr_083",
    parameters: { amount_minor: 240000 },
  });
  const c = cap[0]!;
  assert.equal(c.url, "http://localhost:8080/v1/decide");
  assert.equal(c.method, "POST");
  assert.equal((c.headers as any).Authorization, "Bearer rtx_test");
  assert.equal(c.body.tool, "wallet");
  assert.equal(c.body.subject_id, "usr_083");
  assert.deepEqual(c.body.parameters, { amount_minor: 240000 });
  // Never sent — RuntimeX establishes these itself.
  assert.equal(c.body.tenant, undefined);
  assert.equal(c.body.role, undefined);
  assert.equal(c.body.nonce, undefined);
});

test("sources default to untrusted and are wired", async () => {
  const cap: Captured[] = [];
  await client(jsonFetch(200, decisionPayload("ALLOW"), cap)).decide({
    tool: "summarize",
    sources: [{ uri: "wa://voice/123", kind: "whatsapp.voice" }],
  });
  assert.deepEqual(cap[0]!.body.sources[0], {
    uri: "wa://voice/123",
    kind: "whatsapp.voice",
    untrusted: true,
  });
});

// --- verdict is data, not an error -----------------------------------------

test("DENY resolves to a decision, not a rejection", async () => {
  const d = await client(jsonFetch(200, decisionPayload("DENY", { allowed: false }), [])).decide({
    tool: "wallet",
  });
  assert.ok(d.denied);
  assert.ok(!d.permitsExecution);
  assert.deepEqual(d.reasonCodes, ["POLICY.MATCH"]);
  assert.equal(d.evidence.sequence, 7);
});

test("REQUIRE_APPROVAL surfaces the approval block", async () => {
  const payload = decisionPayload("REQUIRE_APPROVAL", {
    allowed: false,
    approval: {
      approvers: ["subject:self"],
      channel: "whatsapp",
      timeout_ms: 180000,
      on_timeout: "deny",
      require_reauth: true,
    },
  });
  const d = await client(jsonFetch(200, payload, [])).decide({ tool: "wallet" });
  assert.ok(d.requiresApproval);
  assert.equal(d.approval?.channel, "whatsapp");
  assert.equal(d.approval?.onTimeout, "deny");
});

test("ALLOW_WITH_OBLIGATIONS permits and carries obligations", async () => {
  const payload = decisionPayload("ALLOW_WITH_OBLIGATIONS", {
    obligations: [{ kind: "constrain_parameter", path: "amount_minor", max: 50000000 }],
  });
  const d = await client(jsonFetch(200, payload, [])).decide({ tool: "wallet" });
  assert.ok(d.permitsExecution);
  assert.equal(d.obligations[0]!.kind, "constrain_parameter");
  assert.equal(d.obligations[0]!.max, 50000000);
});

// --- authorize helper ------------------------------------------------------

test("authorize resolves on ALLOW", async () => {
  const d = await client(jsonFetch(200, decisionPayload("ALLOW"), [])).authorize({ tool: "wallet" });
  assert.ok(d.permitsExecution);
});

test("authorize rejects with Denied on DENY", async () => {
  await assert.rejects(
    client(jsonFetch(200, decisionPayload("DENY", { allowed: false }), [])).authorize({ tool: "wallet" }),
    (e: unknown) => e instanceof Denied && (e as Denied).decision.verdict === "DENY",
  );
});

test("authorize rejects with Denied on REQUIRE_APPROVAL", async () => {
  await assert.rejects(
    client(jsonFetch(200, decisionPayload("REQUIRE_APPROVAL", { allowed: false }), [])).authorize({ tool: "wallet" }),
    Denied,
  );
});

// --- outage vs refusal -----------------------------------------------------

test("transport failure rejects with TransportError, not Denied", async () => {
  await assert.rejects(client(throwingFetch()).decide({ tool: "wallet" }), TransportError);
});

test("5xx rejects with Unavailable (an APIError) with the code", async () => {
  await assert.rejects(
    client(jsonFetch(503, { error: { code: "decision_unavailable", message: "x" } }, [])).decide({ tool: "wallet" }),
    (e: unknown) => e instanceof Unavailable && e instanceof APIError && (e as APIError).code === "decision_unavailable",
  );
});

test("401 rejects with Unauthenticated", async () => {
  await assert.rejects(
    client(jsonFetch(401, { error: { code: "unauthenticated", message: "x" } }, [])).decide({ tool: "wallet" }),
    Unauthenticated,
  );
});

test("4xx maps to APIError with code and status", async () => {
  await assert.rejects(
    client(jsonFetch(400, { error: { code: "invalid_parameters", message: "x" } }, [])).decide({ tool: "wallet" }),
    (e: unknown) => e instanceof APIError && (e as APIError).code === "invalid_parameters" && (e as APIError).status === 400,
  );
});

// --- execute ---------------------------------------------------------------

test("execute reports brokered execution", async () => {
  const cap: Captured[] = [];
  const r = await client(
    jsonFetch(200, {
      decision_id: "dec_2",
      verdict: "ALLOW",
      executed: true,
      brokered: true,
      upstream_status: 200,
      tool: "wallet",
      evidence_sequence: 9,
      evidence_hash: "sha256:z",
    }, cap),
  ).execute({ tool: "wallet", operation: "topup" });
  assert.ok(cap[0]!.url.endsWith("/v1/execute"));
  assert.ok(r.executed && r.brokered);
  assert.equal(r.upstreamStatus, 200);
});

test("execute DENY reports not executed", async () => {
  const r = await client(
    jsonFetch(200, { decision_id: "d", verdict: "DENY", executed: false, brokered: false }, []),
  ).execute({ tool: "wallet" });
  assert.ok(!r.executed);
  assert.ok(!r.permitsExecution);
});

test("unenrolled tool is an APIError", async () => {
  await assert.rejects(
    client(jsonFetch(409, { error: { code: "tool_not_enrolled", message: "x" } }, [])).execute({ tool: "x" }),
    (e: unknown) => e instanceof APIError && (e as APIError).code === "tool_not_enrolled",
  );
});

// --- config + health -------------------------------------------------------

test("missing config throws ConfigError", () => {
  assert.throws(() => new RuntimeX("", { apiKey: "k" }), ConfigError);
  assert.throws(() => new RuntimeX("http://x", { apiKey: "" }), ConfigError);
});

test("decide requires a tool", async () => {
  await assert.rejects(client(jsonFetch(200, {}, [])).decide({ tool: "" }), ConfigError);
});

test("healthy true on ok, false on outage", async () => {
  assert.equal(await client(jsonFetch(200, { status: "ok" }, [])).healthy(), true);
  assert.equal(await client(throwingFetch()).healthy(), false);
});

test("trailing slash in base url is normalized", async () => {
  const cap: Captured[] = [];
  await new RuntimeX("http://localhost:8080/", {
    apiKey: "k",
    fetch: jsonFetch(200, decisionPayload("ALLOW"), cap),
  }).decide({ tool: "t" });
  assert.equal(cap[0]!.url, "http://localhost:8080/v1/decide");
});

test("execute surfaces a withheld response", async () => {
  const r = await client(
    jsonFetch(200, {
      decision_id: "dec_w",
      verdict: "ALLOW",
      executed: true,
      brokered: true,
      upstream_status: 200,
      response_withheld: true,
      response_classifications: ["secret.api_key"],
    }, []),
  ).execute({ tool: "wallet" });
  // The action happened; only its response was held back.
  assert.ok(r.executed);
  assert.ok(r.responseWithheld);
  assert.deepEqual(r.responseClassifications, ["secret.api_key"]);
  assert.equal(r.upstreamBody, "");
});

test("inspect sends content and parses the result", async () => {
  const cap: Captured[] = [];
  const r = await client(
    jsonFetch(200, { tainted: true, semantic: "queued", findings: [{ uri: "https://p", classes: ["injection.role_hijack"] }] }, cap),
  ).inspect([{ uri: "https://p", text: "<|im_start|>system" }], { session: "sess_1" });
  assert.ok(cap[0]!.url.endsWith("/v1/inspect"));
  assert.deepEqual(cap[0]!.body, {
    session: "sess_1",
    subject_id: "",
    sources: [{ uri: "https://p", kind: "web", text: "<|im_start|>system" }],
  });
  assert.ok(r.tainted);
  assert.deepEqual(r.findings[0]!.classes, ["injection.role_hijack"]);
});

test("inspect requires a session or subject", async () => {
  await assert.rejects(client(jsonFetch(200, {}, [])).inspect([{ uri: "u", text: "x" }], {}), ConfigError);
});
