# Policy Engine

Status: **implemented** (`internal/enforcement/policy`).

## Two layers

Operators write **RXPolicy YAML**. RuntimeX compiles it to **Cedar** and
evaluates Cedar.

```
RXPolicy YAML  →  compile  →  Cedar policy set  →  evaluate  →  matched rules
                                                                     ↓
                                                     RuntimeX priority resolution
                                                                     ↓
                                                        verdict + obligations
```

The split exists because the two layers are good at different things.

Cedar evaluates conditions. It is authorization-specific, fast, and formally
analysable — which is what makes "no policy permits a transfer without approval"
a provable statement rather than an assertion.

Cedar cannot express obligations or conditional approval, and it has no notion
of rule priority: `forbid` simply beats `permit`. RuntimeX layers explicit
numeric priority and an obligation resolver on top, so conflict resolution is
deterministic and explainable instead of implicit.

## How rules map to Cedar

Every rule compiles to a Cedar **permit** policy carrying its RuntimeX effect as
an annotation. A single `IsAuthorized` call returns every rule that matched, via
the diagnostic; RuntimeX then resolves them.

Using Cedar's `forbid` was rejected: it would collapse four RuntimeX effects into
Cedar's two and discard the priority ordering that makes a conflict explainable.

Inspect the generated Cedar at any time:

```bash
./bin/runtimex policy compile -packs policies
```

An auditor comparing the YAML a team wrote against the Cedar RuntimeX actually
evaluates is a meaningful review step, and it keeps the compiler honest.

## Rule shape

```yaml
apiVersion: runtimex/v1
kind: PolicyPack
metadata:
  name: try-wallet
  version: 1
rules:
  - name: driver-withdrawal-requires-approval
    priority: 20                 # lower wins
    effect: require_approval     # allow | deny | require_approval | allow_with_obligations
    match:
      tools: ["wallet"]
      operations: ["withdraw"]
    when:
      all:
        - { field: subject.role,      op: eq, value: driver }
        - { field: approval.granted,  op: eq, value: false }
    approval:
      approvers: ["subject:self"]
      channel: whatsapp
      timeout: 180s
      on_timeout: deny
      require_reauth: true
    reason: Driver withdrawal requires out-of-band confirmation
```

## Resolution order

1. Rules are sorted by **priority ascending**.
2. Ties break by **effect severity descending**: `deny` > `require_approval` >
   `allow_with_obligations` > `allow`. A tie can never resolve in the more
   permissive direction.
3. Ties break finally by **rule name**, so the ordering is total and two engines
   built from the same bundle always resolve a conflict identically.
4. The first matching rule wins. Its effect becomes the verdict and its
   obligations are attached.
5. **No match means ALLOW** — reaching policy at all means the capability layer
   already granted the action. Deny-by-default lives in the registry, not here.

## Supported fields

Field paths are a **whitelist**. A rule naming a field RuntimeX does not
populate fails to compile rather than silently never matching; a policy that
quietly never fires is worse than no policy, because it looks like coverage.

```bash
./bin/runtimex policy fields
```

| Field | Type | Notes |
|---|---|---|
| `agent.name`, `agent.version` | string | From the authenticated key |
| `subject.role` | string | **Empty unless RuntimeX verified it.** An agent-claimed role never reaches a policy |
| `subject.id`, `subject.assertion_source` | string | |
| `tool.name`, `tool.operation`, `action.qualified` | string | |
| `tool.sensitivity` | int 1–4 | low, medium, high, critical |
| `tool.reversibility` | int 1–3 | reversible, compensable, irreversible |
| `context.untrusted_content` | bool | Derived from provenance, never caller-asserted |
| `context.environment`, `context.source_kinds` | string, set | |
| `destination` | string | |
| `risk.score` | int 0–100 | A signal policies may test — never the authority |
| `classification` | set | e.g. `secret.credential`, `pii.national_id` |
| `approval.granted` | bool | RuntimeX-derived; keyed on the parameter hash |
| `params.<path>` | any | Caller data; guarded automatically |

Operators: `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `in`, `contains`, `intersects`.

## Two constraints worth knowing

**Missing attributes are guarded, not errors.** Cedar raises an evaluation error
for a missing attribute. Without guards, a request that merely omits an optional
parameter would error instead of not matching. The compiler emits a `has` chain
for every referenced path, so a missing field means "this rule does not match".

**Non-integer numbers are rejected in conditions.** Cedar compares decimals
through methods rather than operators, and a silently lossy float conversion
inside an authorization decision is not a trade worth making. Money belongs in
minor units — `amount_minor: 24000000`, not `amount: 240000.00`. A policy using
a float fails to compile with an explicit message.

## Evaluation failures fail closed

An evaluation error means the policy did not get to decide. Treating it as a
non-match would silently drop a control, so the PDP surfaces it and:

- **consequential** operations are **denied** with `AVAILABILITY.DEGRADED_FAIL_CLOSED`
- everything else is **allowed** with `AVAILABILITY.DEGRADED_FAIL_OPEN`, recorded and alertable

## Bundles

A compiled bundle has a canonical form — packs sorted by name, rules in
evaluation order — so two bundles built from the same inputs produce the same
digest and a redeploy does not look like a policy change.

- **Digest**: SHA-256 over the canonical form. Recorded in every Decision, so
  "which rules were actually in force" is answerable after the fact.
- **Signature**: optional Ed25519. This is what lets a data plane serve from a
  cached bundle during a control-plane outage without trusting the cache.
- `Verify` always recomputes the digest rather than trusting it, so a tampered
  in-memory bundle is caught even in an unsigned deployment.

## Lint

`runtimex policy lint` reports rules that pass validation and still leave a gap:

- **shadowed rules** — identical priority, effect, and conditions, so the second
  can never win. Comparison is on the rule *body*, so differing names do not
  hide a duplicate.
- **blanket allows** — an unconditional `allow` that masks everything below it.

Warnings are also emitted at startup, because an operator who never runs the
linter is exactly the one who needs to see them.

## Injection safety

Policy authors are trusted operators, but generated policy text is still treated
as an injection surface:

- Rule and pack names are restricted to `[a-z0-9-]`.
- Match values are restricted to a safe identifier set.
- `params.*` path segments must be plain identifiers.
- Every interpolated string literal is escaped.

## Performance

Cedar evaluation of the seven shipped rules: **~16 µs**, 96 allocations
(`BenchmarkEvaluate`, `go1.26.5 windows/amd64`, 4 vCPU). Rule count scales the
cost linearly and the constant is small enough that it is not the bottleneck —
the durable evidence write is.
