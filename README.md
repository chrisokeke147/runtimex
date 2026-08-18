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

7. Independent verification of the evidence chain
   OK: 4 record(s) across 1 tenant(s); every hash and link verified

8. Tamper detection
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
| Credential brokering | ⬜ interface only — see below |
| MCP adapter, SDKs, dashboard, semantic detection | ⬜ |

### The limitation to understand first

While credential passthrough is in effect, **RuntimeX is an advisory decision
service for any tool whose credentials the agent already holds.** It is an
enforcement boundary only for tools reached through a RuntimeX-brokered
capability, and brokering is not implemented in P0.

This is stated in [docs/security.md](docs/security.md) and enforced in how the
product describes itself: no claim that RuntimeX "prevents" an action class a
directly-credentialed agent could still reach.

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
- [TRY policy pack](docs/try-policy-pack.md)

## Licence

Not yet determined. This repository is private pending that decision.
