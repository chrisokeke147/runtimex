# @runtimex/sdk — TypeScript SDK

The TypeScript/JavaScript client for [RuntimeX](../../README.md), the
authorization and accountability layer for consequential AI actions.

One call asks *"is this action permitted?"* and returns a verdict plus the
tamper-evident evidence record that proves it. The decision is made outside the
model, so it holds even when the agent is fully compromised.

## Install

```bash
npm install @runtimex/sdk
```

No runtime dependencies. The SDK speaks HTTP over the platform `fetch` (Node
18+, Deno, Bun, browsers) — a security SDK should add nothing to the audit
surface of the app it protects.

## Decide

```ts
import { RuntimeX } from "@runtimex/sdk";

const rx = new RuntimeX("http://localhost:8080", { apiKey: "rtx_..." });

const d = await rx.decide({
  tool: "wallet",
  operation: "withdraw",
  subjectId: "usr_083",
  parameters: { amount_minor: 240000, account_number: "0123456789" },
});

if (d.permitsExecution) doTheWithdrawal();
else if (d.requiresApproval) waitForOutOfBandApproval(d.approval); // e.g. WhatsApp OTP
else refuse(d.reasonCodes); // DENY, with reasons
```

A `DENY` and a `REQUIRE_APPROVAL` are **successful evaluations** — they resolve
to a `Decision`, never a rejection. The SDK rejects only when RuntimeX did not
decide.

### Refusal is not an outage

This is the distinction the SDK is built around:

| Situation | What you get |
|---|---|
| Allowed / denied / needs approval | a `Decision` (inspect `.verdict`) |
| Bad or missing API key | rejects `Unauthenticated` |
| RuntimeX reached but couldn't decide | rejects `Unavailable` (HTTP 5xx) |
| RuntimeX unreachable / timed out | rejects `TransportError` |

For a consequential action, treat `Unavailable` and `TransportError` as
**fail-closed**: stop, don't proceed as if allowed.

```ts
import { Unavailable, TransportError } from "@runtimex/sdk";

try {
  const d = await rx.decide({ tool: "wallet", operation: "withdraw",
    subjectId: "usr_083", parameters: { amount_minor: 240000 } });
  // ...
} catch (e) {
  if (e instanceof Unavailable || e instanceof TransportError) {
    stop();  // RuntimeX could not vouch for this — do not move the money
  }
  throw e;
}
```

## Authorize-or-throw

When you want straight-line control flow, `authorize()` rejects with `Denied`
(which carries the decision) on any non-permitting verdict:

```ts
import { Denied } from "@runtimex/sdk";

try {
  await rx.authorize({ tool: "wallet", operation: "withdraw",
    subjectId: "usr_083", parameters: { amount_minor: 240000 } });
  // only reached on ALLOW / ALLOW_WITH_OBLIGATIONS
} catch (e) {
  if (e instanceof Denied) handle(e.decision); // reasons, risk, approval
  else throw e;
}
```

## Provenance — arm the untrusted-content rules

Mark anything the agent did not itself author as untrusted. That flag is what
gates a consequential action triggered by an injected email, web page, RAG
chunk, or inbound voice note (the EchoLeak class) — even when the model was
fully convinced it should proceed. `untrusted` defaults to `true`.

```ts
await rx.decide({
  tool: "wallet",
  operation: "transfer",
  subjectId: "usr_083",
  parameters: { amount_minor: 500000 },
  sources: [{ uri: "wa://voice/abc", kind: "whatsapp.voice" }], // untrusted by default
});
```

## Enforce, don't advise — `execute`

For a tool **enrolled** for brokered execution, `execute()` makes RuntimeX
perform the downstream call itself with a short-lived, decision-bound
credential the agent never holds. A `DENY` issues no credential, so there is
nothing to fall back on.

```ts
const r = await rx.execute({ tool: "wallet", operation: "topup",
  subjectId: "usr_083", parameters: { amount_minor: 100000 } });
if (r.executed) console.log("brokered:", r.brokered, "upstream:", r.upstreamStatus);
```

For an **unenrolled** tool RuntimeX refuses rather than falling back to an
ambient credential — surfaced as an `APIError` with code `tool_not_enrolled`.
RuntimeX is an enforcement boundary for enrolled tools and an advisory decision
service for everything else.

## What the caller cannot assert

Tenant, agent, role, nonce, and risk are all established by RuntimeX from the
API key and its own directory. Nothing you pass to `decide`/`execute` can name
them, so a caller can't act as another tenant or agent, or vouch for its own
identity. `subjectId` is a lookup key — the role attached is whatever RuntimeX's
directory says it is.

## Develop

```bash
cd sdk/typescript
npm install      # only devDependency: typescript
npm test         # node --test on the TypeScript sources directly
npm run build    # tsc -> dist/ (ESM + .d.ts)
```

Requires Node 18+ at runtime; the test runner and direct `.ts` execution use
Node's built-in support (Node 22.6+).
