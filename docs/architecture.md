# RuntimeX Architecture

Status: **P0 complete.** The enforcement kernel, policy engine, evidence chain,
HTTP gateway and CLI are implemented. Items still marked "planned" are not
built.

## What RuntimeX is

RuntimeX is the authorization and accountability layer for consequential AI
actions. It answers one question, in milliseconds, with evidence:

> Should this AI principal be allowed to perform this specific action against
> this specific resource under the current context?

It is not an AI firewall, a prompt-injection detector, an LLM proxy, an MCP
gateway, or an observability dashboard. Those are capabilities or integration
surfaces. The product is the decision and the proof of it.

## The pipeline

```
AI Agent
    │
    ▼
RuntimeX Gateway            ── enforcement entry point
    │
    ├─ Identity             ── verify and bind the principal
    ├─ Action Normalization ── build the ActionContract
    ├─ Context / Signals    ── provenance, classification, counters
    ├─ Policy Decision      ── Cedar evaluation + obligation resolution
    ├─ Risk Signals         ── deterministic scoring (input, not authority)
    ├─ Authorization        ── capability grant resolution
    ├─ Obligations          ── redact, constrain, require approval
    ├─ Credential Broker    ── short-lived scoped capability
    │
    ▼
Target Tool / API / MCP / Database
    │
    ├─ Response Inspection
    ├─ Decision Evidence    ── hash-chained record
    └─ Telemetry
```

Not every box is a service. Most are in-process packages sharing a request
lifetime and a single-digit-millisecond budget; a microservice per box would add
eight network hops to a 3 ms target.

## The one seam that matters

RuntimeX splits in exactly one place: **control plane / data plane**.

```
┌──────────── CONTROL PLANE (SaaS or self-hosted) ────────────┐
│  Policy authoring, compilation, signing · Tool registry     │
│  admin · Tenant and agent admin · Approval routing ·        │
│  Dashboard · Audit query and export · Postgres              │
└──────────┬────────────────────────────────▲─────────────────┘
  signed   │                                │  batched decision
  policy   │                                │  records (content-free
  bundles  ▼                                │  by default)
┌──────────── DATA PLANE (customer trust boundary) ───────────┐
│  Stateless, horizontally scalable, latency-critical.        │
│  Local WAL + cached signed bundle: keeps deciding when the  │
│  control plane is unreachable.                              │
└─────────────────────────────────────────────────────────────┘
```

This seam exists because the data plane must run inside regulated and sovereign
customers' networks, must survive control-plane outages, and must never accept
commands from the control plane — only signed policy bundles. It is a package
boundary today and becomes a deployment boundary without a rewrite.

## Repository layout

```
cmd/runtimex/            single binary: serve | migrate | policy | verify | mcp
internal/
  core/                  ★ pure domain, zero I/O, zero third-party deps
    actioncontract/       ActionContract, Parameters, Context, Resource
    decision/             Verdict, Reason, Obligation, Risk, Decision, Proof
    principal/            Tenant, Agent, Subject, AssertionSource
    tool/                 Tool, Operation, Sensitivity, Reversibility, Manifest
  enforcement/           data plane, implemented: gateway, identity, policy
                         (RXPolicy -> Cedar), risk, tools (registry +
                         capabilities), evidence, pdp, credentials
                         (interface only); planned: inspect, egress, action
  management/            control plane: registry, policyadmin, approvals,
                         audit, tenant, api
  adapters/mcp/          MCP is one adapter; core depends on none of these
  platform/              config, db, crypto, logging, errors
  testkit/               golden decisions, fixtures, corpus loader
pkg/runtimex/            public Go SDK
sdk/python, sdk/typescript, cli/
apps/dashboard/          Next.js — real decisions only, never mock data
api/openapi.yaml         source of truth for the API surface
policies/core/           engine-generic packs
policies/packs/try-wallet/  ★ customer zero lives only here
corpus/                  adversarial and benign corpora
tests/, deploy/, scripts/, docs/
```

Two layout notes:

- `evidence/` and `audit/` are separate on purpose. *Evidence* is the hot-path,
  hash-chained Decision Record written in the data plane. *Audit* is the
  control-plane change log — policy edits, capability grants, key rotation — and
  its query surface. Different write paths, retention, and threat models.
- `core/` imports nothing from `enforcement/`, `management/`, `adapters/`, or
  `platform/`. CI Gate A enforces the direction.

## Measured performance

`go1.26.5 windows/amd64`, 4 vCPU. These are engineering measurements, not a
marketed SLO.

| Operation | Time | Allocs |
|---|---|---|
| `Decision.Validate` | 115 ns | 0 |
| `ActionContract.Validate` | 3.1 us | 17 |
| `Manifest.ComputeDigest` | 3.5 us | 12 |
| `Parameters.Hash` | 6.8 us | 36 |
| Cedar evaluation, 7 rules | 16.3 us | 96 |
| **`PDP.Decide`, full path** | **2.31 ms** | 156 |
| `PDP.Decide`, early rejection | 2.13 ms | 24 |

The full path is dominated by the durable fsync: the early-rejection benchmark
does almost no work and still costs 2.13 ms. Decision *compute* is therefore
about 180 us, and the remaining ~2.1 ms buys the guarantee that evidence is on
disk before a permitting verdict is returned.

Batched group-commit is the scaling lever, and it trades exactly that guarantee.
That trade should be made deliberately, not inherited.

## Core domain model (implemented)

### ActionContract

The central primitive. RuntimeX authorizes a normalized ActionContract, never
provider-specific JSON. An MCP `tools/call`, an SDK `authorize()`, and an HTTP
request through the gateway all normalize into this one shape before a policy
sees it — which is what lets a single security model cover payments, databases,
email, cloud operations, files, and MCP tools.

Construct with `New`, which binds `ParametersHash`. See
[action-contract.md](action-contract.md).

Risk signals are deliberately **not** ActionContract fields; see that document
for the reasoning.

### Principal

Who is acting: tenant, agent, agent version, session, and the subject the agent
acts for. Carries an `AssertionSource` so that "the agent says it is a driver"
and "we verified it is a driver" are different values in the type system.

### Tool

What may be acted upon. Operations declare `Sensitivity` and `Reversibility`;
together they define `Consequential()`, the predicate that selects fail-closed
behaviour. `Manifest` pins the advertised interface by SHA-256 so drift is
detectable.

### Decision

What RuntimeX concluded and why: WHO, WHAT, WHY, WHEN, WHERE, RESULT, PROOF.
Parameters appear by hash only, so shipping a Decision to the control plane
cannot leak content.

## Design rules

1. Deny by default.
2. The security boundary is outside the model. No decision derives from model
   self-report.
3. The agent should not hold the downstream credential. RuntimeX brokers it.
   **Interface only in P0** — RuntimeX is advisory for directly-credentialed
   tools. See [security.md](security.md).
4. Data-plane credentials cannot alter policy.
5. Policy bundles are signed and version-pinned; downgrades are rejected.
6. Audit is append-only and hash-chained, written before execution is permitted.
7. Untrusted content is provenance-tagged, and provenance is a policy input.
8. Tool manifests are pinned by hash; drift quarantines rather than warns.
9. Every decision is explainable by machine-readable reason codes.
10. Fail closed on consequential actions.

## Availability posture

| Path | Behaviour |
|---|---|
| Consequential actions | **Fail closed** — an outage must not become an authorization bypass |
| Read-only / low sensitivity | **Fail open**, with alerting and a recorded decision |
| Control plane unreachable | Keep enforcing from the cached signed bundle (24 h TTL), then degrade to fail closed |

Bundles are signed, so serving from cache is safe.

The consequence-class split **is implemented** for policy-evaluation failure:
`Operation.Consequential()` selects deny-on-error for sensitive or irreversible
operations and allow-on-error with a recorded reason for the rest. Cached-bundle
serving during a control-plane outage is not, because there is no control plane
yet.

## Technology

| Component | Choice | Reason |
|---|---|---|
| Gateway and PDP | Go | One language across gateway, control plane, and CLI; single static binary for self-hosted and air-gapped deployment; large hiring pool. At a 3 ms budget with no allocation-heavy inner loop, GC overhead is noise. |
| Policy engine | **Cedar** (`cedar-go` v1.8.0) | Authorization-specific rather than general-purpose; substantially faster than Rego; formally analysable, so properties like "no policy permits transfer without approval" can be proven statically; embeddable as a library with no sidecar. |
| Database | **SQLite** single-node (`modernc.org/sqlite`, pure Go) now; PostgreSQL for multi-tenant SaaS later, behind the same store interfaces | RLS, partitioning, JSONB, full-text. One database until it hurts. |
| Events | Postgres outbox (planned) | Kafka at seed stage is an SRE job with no customer value. NATS JetStream if and when multi-region demands it. |
| Deployment | Docker Compose (planned) | No Kubernetes until a measured constraint requires it. |
| Dashboard | Next.js + TypeScript | Real decisions only. |
