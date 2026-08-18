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

RuntimeX answers one question, in milliseconds, with evidence:

> Should this AI principal be allowed to perform this specific action against
> this specific resource under the current context?

The answer is deterministic where possible, explainable, auditable,
policy-driven, and tamper-evident.

## The premise

RuntimeX assumes the agent it protects is already compromised.

Prompt injection is not reliably detectable — the best published layered
defences still let roughly 9% of attacks through, and detectors that reach 0%
bypass do so at false-positive rates above 16%. So RuntimeX does not try to keep
the model honest. It puts the security boundary outside the model and gates the
consequence rather than the text.

Detection is an input signal to a decision. It is never the decision.

## Status

**P0, day 1.** The core domain kernel is implemented and tested. There is no
running service yet.

| Component | Status |
|---|---|
| `internal/core/actioncontract` — ActionContract, canonical parameter hashing | ✅ implemented |
| `internal/core/principal` — identity, assertion source | ✅ implemented |
| `internal/core/tool` — tools, sensitivity, reversibility, manifest pinning | ✅ implemented |
| `internal/core/decision` — verdicts, reasons, obligations, risk, proof | ✅ implemented |
| CI boundary gates | ✅ implemented, verified against planted violations |
| Policy engine (Cedar), tool registry, evidence chain, gateway, approvals | ⬜ not started |
| SDK, CLI, API, dashboard | ⬜ not started |

See [docs/security.md](docs/security.md) for what is and is not enforced today —
including the limitation that **RuntimeX is not yet an enforcement boundary**
while credential passthrough is in effect.

## Day 14 target

An end-to-end proof, on real enforcement logic with no mocked security
decisions:

```
client → ActionContract → authenticated principal → Cedar evaluation
      → ALLOW / DENY / REQUIRE_APPROVAL → tamper-evident Decision Record
      → independent evidence verification
```

## Development

Requires Go 1.26+.

```bash
make check
```

Runs formatting, vet, the architectural boundary gates, and the full test suite
with the race detector.

```bash
make test        # tests only
make bench       # benchmarks
make cover       # coverage summary
make boundaries  # architectural gates only
```

## Documentation

- [Architecture](docs/architecture.md)
- [Security model](docs/security.md)
- [ActionContract](docs/action-contract.md)

## Licence

Not yet determined. This repository is private pending that decision.
