# ActionContract

Status: **implemented** (`internal/core/actioncontract`).

## Why it exists

RuntimeX authorizes a normalized action, not arbitrary provider-specific JSON.

Without this, every integration surface would carry its own authorization logic:
one for MCP `tools/call`, another for the SDK, another for HTTP. Three code
paths means three sets of bugs and three places for a policy to not apply. The
ActionContract collapses them into one shape, so the same security model covers
payments, database operations, email, cloud operations, file operations, APIs,
MCP tools, and browser actions.

Normalization does not make the contents true. It makes them comparable.

## Shape

| Field | Purpose |
|---|---|
| `ID` | Identifies this attempted action |
| `Tenant` | Isolation boundary; must equal `Principal.Tenant` |
| `Principal` | Who is acting — agent, version, session, subject, assertion source |
| `Tool`, `ToolName` | Registered tool identity |
| `Operation` | The verb, e.g. `withdraw` |
| `Resource` | What is being acted upon, as `type:id` |
| `Parameters` | The arguments, preserved verbatim |
| `ParametersHash` | SHA-256 over the canonical encoding; bound by `New` |
| `Destination` | Egress target when the action leaves the trust boundary |
| `DataClassification` | Detected data classes; populated by the inspection stage |
| `Context` | Provenance of the surrounding context, plus environment |
| `RequestedAt`, `ExpiresAt` | Validity window, normalized to UTC |
| `Nonce` | Makes the contract single-use |
| `CorrelationID` | Ties the action to its agent run |

## Construction

`New` is the only supported constructor. It computes `ParametersHash`, normalizes
timestamps to UTC, and validates before returning. A struct literal is possible
but leaves the hash unset, and `Validate` rejects it.

```go
ac, err := actioncontract.New(
    "act_01K7X9",
    verifiedPrincipal,
    tool.ID("tl_wallet"), "wallet", "withdraw",
    actioncontract.Resource{Type: "wallet", ID: "wallet-083"},
    params,
    time.Now(),
    5*time.Minute,
    nonce,
)
```

## Parameter hashing

The hash binds a decision to a specific payload. Without it, a decision would
attest to an operation in the abstract, and approval for a small transfer could
be reused for a large one.

Canonical encoding rules, and why each one is what it is:

| Rule | Reason |
|---|---|
| Object keys sorted by byte order | The hash must not depend on the caller's map iteration order |
| No insignificant whitespace | Formatting is not semantics |
| Numeric literals preserved exactly, via `json.Number` | Round-tripping through `float64` collides `10000000000000001` with `10000000000000000`. For an amount in minor units that is a vulnerability, not a rounding artefact |
| Array order preserved | Array order is meaningful |
| Fixed escaping policy, not `encoding/json`'s | The standard library's HTML-escaping behaviour is configurable and has changed across Go versions. A hash that depends on it is not stable |
| Unicode **not** normalized | The hash must bind the exact bytes forwarded downstream. Normalizing would let two different payloads share one piece of evidence |
| Input must be a JSON object | Operation arguments are named; a bare array or scalar makes `params.amount_minor` conditions meaningless |

`Canonical()` output is always valid JSON and is idempotent — canonicalizing an
already-canonical document is a no-op. Both are covered by test.

## Freshness and replay

`Validate` checks structure. `CheckFresh(now)` checks expiry. They are separate
because a contract that was structurally valid a moment ago still is; only its
usability changed. Conflating them would make `Validate` time-dependent and
therefore untestable.

- `MinNonceLength` is 16 characters (~80 bits at hex or base32), enough that
  collision between concurrent contracts is negligible and guessing impractical.
- `MaxTTL` is 15 minutes. The window is a replay window: anyone who captures a
  contract can resubmit it until it expires. Long enough for a slow approval
  round trip, short enough that a leaked contract is not a durable capability.

**Nonce uniqueness is not yet enforced.** The domain model guarantees a nonce is
present and the window is bounded. Single-use enforcement requires the replay
cache at the enforcement layer, which is not implemented. See
[security.md](security.md).

## Provenance

`Context.Provenance` records where each piece of the agent's context came from.
`HasUntrustedContent()` is **derived** from those entries, not asserted by the
caller, so a caller cannot clear the flag by omitting it.

Anything reaching the agent from outside the operator's control is untrusted:
fetched pages, inbound email, RAG chunks, tool results, inbound customer
messages, and voice-note transcripts.

This predicate is what the highest-value policy rule tests:

```yaml
- match: { tool: ["*"], sensitivity_at_least: high }
  when:  { field: context.untrusted_content, op: eq, value: true }
  effect: require_approval
  reason: "Consequential action triggered by untrusted external content"
```

That rule is the structural answer to the EchoLeak class of attack: the
injection may succeed at steering the model, and the action still does not
execute unattended.

## Deliberate omission: risk signals

The founder directive lists `risk_signals` among the ActionContract's conceptual
fields. They are deliberately absent.

Risk signals are produced by RuntimeX during evaluation and travel on the
`Decision`. If a caller could supply them, a compromised agent could assert its
own risk assessment — precisely the trust inversion RuntimeX exists to prevent.

The contract carries the *raw material* for scoring — provenance, destination,
data classification, tool identity. RuntimeX derives the signals itself.

## Evolution

The model is additive-only. Fields may be added; existing fields do not change
meaning. Anything that would alter `ParametersHash` for an unchanged payload is
a breaking change to evidence and requires a new engine version, because stored
decisions must remain verifiable against the rules in force when they were made.
