# Developer Guide

Status: **P0.** The HTTP decision API works. Zero-dependency **Python** and
**TypeScript** SDKs ship in [`sdk/python`](../sdk/python) and
[`sdk/typescript`](../sdk/typescript).

## Run it

```bash
go build -o bin/runtimex ./cmd/runtimex
./bin/runtimex serve -addr 127.0.0.1:8080 -seed try-wallet
```

`-seed try-wallet` registers a development scenario: one wallet tool, its
capability grants, two API keys, and a subject directory. The credentials are
fixed and printed on startup precisely so nobody mistakes them for secrets.
Seeding never runs unless you ask for it.

## Ask for a decision

```bash
curl -s -X POST http://127.0.0.1:8080/v1/decide \
  -H "Authorization: Bearer rtx_test_agent_0000000000000000" \
  -H 'Content-Type: application/json' \
  -d '{
    "tool": "wallet",
    "operation": "withdraw",
    "parameters": { "amount_minor": 24000000, "account_number": "0123456789" },
    "resource": { "type": "wallet", "id": "wallet-083" },
    "subject_id": "usr_083",
    "environment": "production"
  }'
```

```json
{
  "decision_id": "dec_...",
  "verdict": "REQUIRE_APPROVAL",
  "allowed": false,
  "reasons": [
    { "code": "POLICY.MATCH", "detail": "Driver withdrawal requires out-of-band confirmation",
      "policy": "try-wallet/driver-withdrawal-requires-approval@1" },
    { "code": "TOOL.SENSITIVITY", "risk_weight": 25 },
    { "code": "ACTION.IRREVERSIBLE", "risk_weight": 20 }
  ],
  "risk": { "score": 45, "band": "medium" },
  "approval": { "approvers": ["subject:self"], "channel": "whatsapp",
                "timeout_ms": 180000, "on_timeout": "deny", "require_reauth": true },
  "parameters_hash": "c3cec347a304380a...",
  "policy_bundle": "…", "engine_version": "0.1.0",
  "evidence_sequence": 1, "evidence_hash": "…",
  "evaluated_micros": 180
}
```

## With the Python SDK

The raw HTTP above is what the SDK wraps. The same decision, typed:

```python
from runtimex import RuntimeX

rx = RuntimeX("http://127.0.0.1:8080", api_key="rtx_test_agent_0000000000000000")

d = rx.decide(tool="wallet", operation="withdraw", subject_id="usr_083",
              parameters={"amount_minor": 24000000, "account_number": "0123456789"})

if not d.permits_execution:            # DENY and REQUIRE_APPROVAL both stop here
    raise PermissionError(f"{d.verdict}: {', '.join(d.reason_codes)}")
```

The SDK keeps a refusal and an outage distinct: a `DENY`/`REQUIRE_APPROVAL`
returns a `Decision`, while an unreachable RuntimeX raises `TransportError` and
a 5xx raises `Unavailable` — for a consequential action, fail closed on both.
See [`sdk/python/README.md`](../sdk/python/README.md).

The TypeScript SDK is the same surface (`rx.decide({ ... })`,
`d.permitsExecution`, `TransportError`/`Unavailable`); see
[`sdk/typescript/README.md`](../sdk/typescript/README.md).

## The one rule for integrating

**Execute only when `allowed` is `true`.**

Do not branch on `verdict != "DENY"`. `REQUIRE_APPROVAL` is a block, and
treating "not denied" as "may proceed" turns an approval gate into a
suggestion. The `allowed` field exists so the check is hard to get wrong.

```python
d = requests.post(f"{RUNTIMEX}/v1/decide", json=payload,
                  headers={"Authorization": f"Bearer {KEY}"}).json()

if not d["allowed"]:
    raise PermissionError(
        f"{d['verdict']}: " + "; ".join(r["code"] for r in d["reasons"]))

for ob in d.get("obligations", []):
    apply_obligation(ob)     # redact / constrain — must happen before execution

do_the_thing()
```

## Errors are not denials

| Situation | Response |
|---|---|
| RuntimeX evaluated and refused | `200` with `"verdict": "DENY"` |
| RuntimeX evaluated and needs a human | `200` with `"verdict": "REQUIRE_APPROVAL"` |
| Bad key | `401` |
| Control-plane key on a data endpoint | `403` |
| Malformed request | `400` |
| **RuntimeX could not decide** | `503` |

A `503` is not permission to proceed. It means the security layer is
unavailable, and for a consequential action the correct client behaviour is to
stop.

## What the request cannot say

There is no `tenant`, `agent`, `role`, `nonce`, or `risk_score` field, and
sending one is a `400` rather than being silently ignored — silent ignoring
would let a caller believe it had escalated and leave no signal that it tried.

- **Tenant, agent, agent version** come from the API key.
- **`subject_id` is a lookup key, not an assertion.** RuntimeX resolves the role
  from its own directory. A rider id cannot become a driver by asking.
- **Nonce and expiry** are generated server-side, so a caller cannot opt out of
  replay protection.

## Marking untrusted content

This is the single highest-value thing an integration does.

```json
"sources": [
  { "kind": "web",   "uri": "https://example.com/page", "untrusted": true },
  { "kind": "email", "uri": "email:msg-8821",           "untrusted": true }
]
```

Anything reaching the agent from outside your control is untrusted: fetched
pages, inbound email, RAG chunks, tool results, customer messages, voice-note
transcripts.

`context.untrusted_content` is **derived** from these entries, so a compromised
agent cannot clear the flag by omitting a field — but it also cannot be set if
your integration never declares provenance. Declaring it is what arms the rule
that stops the EchoLeak class of attack.

## Obligations

| Kind | Meaning |
|---|---|
| `redact` | Remove the listed parameter paths before forwarding |
| `constrain_parameter` | Cap a numeric parameter at `max` |

Only kinds RuntimeX actually enforces exist. A policy naming any other kind
fails to compile rather than being silently dropped — a dropped obligation is a
control that appears to exist and does not.

## Verifying evidence

```bash
./bin/runtimex verify -evidence runtimex-evidence.log
```

Runs standalone, needs no access to RuntimeX, and reimplements the hash
independently. See [decision-evidence.md](decision-evidence.md).

## Writing policy

```bash
./bin/runtimex policy lint    -packs policies   # shadowed rules, blanket allows
./bin/runtimex policy compile -packs policies   # print the generated Cedar
./bin/runtimex policy fields                    # the supported field whitelist
```

See [policy-engine.md](policy-engine.md).

## Two integration modes: decide vs. execute

**`POST /v1/decide`** returns a verdict for your code to honour. Simple, but it
is advisory: an agent that holds the downstream credential can ignore the verdict
or skip the call. Use it when RuntimeX cannot hold the credential, and understand
that it is a guard rail, not a wall.

**`POST /v1/execute`** is the enforcement path. For an *enrolled* tool — one
whose downstream secret you have moved into RuntimeX and removed from the agent —
RuntimeX decides and, only on ALLOW, brokers a short-lived credential and makes
the downstream call itself. Your agent never holds the secret, so a DENY is a
wall, not a suggestion. The response tells you whether the call executed and
whether the credential was brokered:

```json
{ "verdict": "ALLOW_WITH_OBLIGATIONS", "executed": true, "brokered": true,
  "upstream_status": 200, "evidence_sequence": 7, "evidence_hash": "..." }
```

An unenrolled tool returns `tool_not_enrolled` (409) rather than silently falling
back. A decision-only instance returns `execution_not_configured` (501).

**The one thing RuntimeX cannot check for you:** that you actually removed the
credential from the agent. If you leave it in place, the agent can bypass
`/v1/execute` and RuntimeX is back to advisory for that tool. See
[security.md](security.md).

## Not yet built

TypeScript SDK · MCP proxy mode · LLM proxy mode · OpenAPI spec ·
dashboard.

The `REQUIRE_APPROVAL` loop is fully operable. `internal/enforcement/approvals`
dispatches to a channel and records the approval that flips a re-evaluation to
ALLOW; `internal/adapters/whatsapp` is a WhatsApp OTP channel (Twilio transport,
webhook-signature validation); and the gateway exposes
`POST /v1/channels/{channel}/inbound` so a subject's reply resolves the approval
it belongs to. Enable it by setting `RUNTIMEX_WHATSAPP_ACCOUNT_SID`,
`RUNTIMEX_WHATSAPP_AUTH_TOKEN`, `RUNTIMEX_WHATSAPP_FROM` (and optionally
`RUNTIMEX_WHATSAPP_PUBLIC_URL` to validate signatures); without them RuntimeX
stays decision-only and the inbound endpoint returns 501.

For multi-node deployments, `serve -redis <addr>` shares the replay cache so
nonce single-use holds across instances, and the session-taint store so content
flagged on one instance makes decisions on every instance stricter.
