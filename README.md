# RuntimeX

**The authorization and accountability layer for consequential AI actions.**

AI agents can now take actions with real consequences — moving money, disclosing
customer data, deleting records, calling external systems. Security
infrastructure was built for humans, applications, and static workloads.
RuntimeX is the security boundary between autonomous agents and the systems they
can influence.

```
AI Agent  →  RuntimeX  →  Authorized Action  →  Tool / API / MCP / Database
```

It answers one question, in milliseconds, with evidence:

> Should this AI principal be allowed to perform this specific action against
> this specific resource under the current context?

## The premise

RuntimeX assumes the agent it protects is already compromised.

Prompt injection is not reliably detectable — the best published layered
defences still let roughly 9% of attacks through, and detectors that reach 0%
bypass do so at false-positive rates above 16%. So RuntimeX does not try to keep
the model honest. It puts the security boundary outside the model and gates the
*consequence* rather than the *text*.

Detection is an input signal to a decision. It is never the decision.

## Try it

```bash
go build -o bin/runtimex ./cmd/runtimex
bash scripts/demo.sh
```

The demo drives the real binary over HTTP. No security decision in it is mocked.

```
1. A RIDER attempts a withdrawal (the prompt-injection scenario)
   verdict : DENY
   reasons : POLICY.MATCH,TOOL.SENSITIVITY,ACTION.IRREVERSIBLE

2. A DRIVER attempts the same withdrawal
   verdict : REQUIRE_APPROVAL   channel: whatsapp   (denies if unanswered)

3. Above the absolute ceiling, no approval can help
   verdict : DENY   policy: try-wallet/wallet-absolute-ceiling@1

4. A subject RuntimeX cannot vouch for
   verdict : DENY   policy: try-wallet/identity-must-be-server-asserted@1

5. Identity cannot be asserted by the caller        -> HTTP 400
6. A control-plane key cannot drive agent traffic   -> HTTP 403

7. ENFORCEMENT: the wallet secret lives in RuntimeX, not the agent
   A rider withdrawal (DENY)  -> executed=false, the rail was never contacted
   A driver top-up (allowed)  -> executed=true, brokered=true
                                 the rail received the credential the agent never held

8. Independent verification of the evidence chain
   OK: 6 record(s) across 1 tenant(s); every hash and link verified

9. Tamper detection
   VERIFICATION FAILED: tenant ten_try sequence 1: record was altered
```

## Status

**P0 complete.** The enforcement kernel works end to end.

| Component | Status |
|---|---|
| ActionContract, canonical parameter hashing | ✅ |
| Identity: verified principals, server-side role resolution | ✅ |
| Tool registry: manifest pinning, quarantine, capability grants | ✅ |
| Policy engine: RXPolicy → Cedar, priority resolution, lint, signed bundles | ✅ |
| Deterministic risk signals | ✅ |
| Four verdicts, obligations, approval terms | ✅ |
| Hash-chained evidence + independent `runtimex verify` | ✅ |
| HTTP gateway, CLI, TRY policy pack | ✅ |
| Credential brokering (`/v1/execute`, enforcing broker) | ✅ per enrolled tool — see below |
| Deterministic secret/PII detection populating `classification` | ✅ |
| Durable storage (SQLite single-node; Postgres later, same interface) | ✅ `serve -db` |
| Durable in-flight approvals (pending request + keyed code survive a restart) | ✅ `serve -db` + `RUNTIMEX_APPROVAL_CODE_KEY` |
| Approver number from the identity directory (not caller-supplied) | ✅ subject `Contact`, E.164-validated |
| External evidence anchoring (Merkle roots) | ✅ `runtimex anchor` / `verify -anchors` |
| Signed anchors (Ed25519, control-plane key) | ✅ `runtimex keygen` / `anchor -anchor-key` / `verify -anchor-key` |
| Write-once anchors (S3 Object Lock, stdlib SigV4) | ✅ `runtimex anchor -s3-bucket` |
| Approval delivery: channel-agnostic + WhatsApp OTP + inbound webhook | ✅ full loop tested |
| Shared replay cache and session-taint store for multi-node (Redis) | ✅ `serve -redis` (taint fails closed) |
| Real HTTP execution for enrolled tools, routed per tenant | ✅ `admin upstream set` |
| Provisioning, revocation and rotation (`runtimex admin`) with a hash-chained audit log | ✅ see [configuration](docs/configuration.md) |
| Python SDK (zero-dependency client for `/v1/decide` + `/v1/execute`) | ✅ [`sdk/python`](sdk/python) |
| TypeScript SDK (zero-dependency, same surface) | ✅ [`sdk/typescript`](sdk/typescript) |
| MCP proxy (manifest pinning, per-call authorization, result screening) | ✅ [`runtimex mcp`](docs/mcp.md) |
| Operator dashboard (read-only, over the evidence log) | ✅ `runtimex dashboard` |
| Prompt-injection detection: deterministic + async semantic, session taint (`/v1/inspect`) | ✅ [signal, not a verdict](docs/injection.md) |
| MCP over Streamable HTTP (SSE-aware, per-session, DNS-rebinding defence) | ✅ `runtimex mcp http`, `mcp pin -upstream` |
| MCP resources, prompts and sampling screened (secrets withheld, injection taints) | ✅ [docs/mcp.md](docs/mcp.md#resources-prompts-and-sampling) |

### Enforcement is per tool

RuntimeX is an **enforcement boundary for enrolled tools** and an **advisory
decision service for everything else.**

An enrolled tool's downstream secret lives in RuntimeX, not the agent. The agent
calls `POST /v1/execute`; RuntimeX decides, and only on ALLOW does it broker a
short-lived, decision-bound credential and make the downstream call itself. A
DENY issues no credential, so the agent has nothing to fall back on. The demo
proves this live: a denied withdrawal never reaches the rail, and an approved
top-up shows the rail receiving the brokered credential the agent never held.

For an **unenrolled** tool RuntimeX cannot broker, so `/v1/execute` refuses
rather than falling back, and an agent that kept that tool's credential can route
around RuntimeX. RuntimeX cannot verify that the customer removed the credential
from the agent — leaving one in place is the #1 deployment mistake.

Policy-bypass residual risk: **LOW** for an enrolled tool, **MEDIUM** globally.
Full detail in [docs/security.md](docs/security.md).

## Development

Requires Go 1.26+.

```bash
bash scripts/check.sh    # fmt, vet, build, boundary gates, tests, coverage
make check               # same, if you have make
```

Three architectural gates run in CI and were each verified against a planted
violation: `internal/core` imports no outer layer; no customer-specific
vocabulary in the engine; no direct printing from the enforcement path.

## Documentation

- [Architecture](docs/architecture.md)
- [Security model](docs/security.md) — including what is *not* enforced
- [ActionContract](docs/action-contract.md)
- [Policy engine](docs/policy-engine.md)
- [Decision evidence](docs/decision-evidence.md)
- [Developer guide](docs/developer-guide.md)
- [MCP proxy](docs/mcp.md) — pin an MCP server and put RuntimeX in front of it
- [Prompt-injection detection](docs/injection.md) — what the signal is, how it reaches decisions, measured rates and limits
- [Configuration and provisioning](docs/configuration.md) — every key and setting you supply
- [TRY policy pack](docs/try-policy-pack.md)

## Reporting a vulnerability

Please report security issues privately, not in public issues. See [SECURITY.md](SECURITY.md).

## Licence

Licensed under the Apache License 2.0. See LICENSE and NOTICE. Copyright 2026 Novapath Technologies Limited.
