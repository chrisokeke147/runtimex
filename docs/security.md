# RuntimeX Security Model

Status: **P0 complete.** This document describes only what is implemented.
Claims are added when the mechanism behind them is added, never before.

## The premise

RuntimeX assumes the AI agent it protects is compromised.

Not "may be compromised under unusual conditions" — compromised, now, by
default. Prompt injection is not reliably detectable: the best published layered
defences still let roughly 9% of attacks through, and the detectors that reach
0% bypass do so at false-positive rates above 16%, which is unusable inline.

So RuntimeX does not try to keep the model honest. It puts the security boundary
outside the model, and gates the *consequence* rather than the *text*. A
control that fails when the agent misbehaves is not a control, because the agent
misbehaving is the scenario.

Concretely, every enforcement decision must remain correct when:

- the prompt is attacker-authored,
- the retrieved context is attacker-authored,
- the tool descriptions are attacker-authored,
- and the agent is actively trying to get the action through.

## What is implemented today

The enforcement kernel is complete and covered by tests that drive the real
registry, the real Cedar engine, the real evidence writer, and the real HTTP
gateway. No test stubs a security decision.

### Identity is verified, never claimed

`principal.Principal` carries an `AssertionSource`. Only
`AssertionSourceRuntimeXVerified` returns true from `Trusted()`.

Authorization code reads a subject's role through `TrustedSubjectRole()`, which
returns `("", false)` unless RuntimeX established the attributes itself. The raw
`SubjectRole()` accessor exists for logging and deliberately ignores trust; the
two are pinned apart by test so that neither is "simplified" into the other.

**Threat addressed:** agent impersonation, privilege escalation via
self-asserted identity (OWASP ASI03).

### Parameters are bound to the decision by hash

`actioncontract.Parameters` canonicalizes to a deterministic encoding and hashes
with SHA-256. `ActionContract.VerifyParametersHash()` recomputes and compares.

The canonical encoding sorts object keys, preserves numeric literals exactly
(via `json.Number` rather than `float64`), and deliberately does **not**
normalize Unicode — the hash must bind the exact bytes that will be forwarded
downstream, not a canonicalized approximation of them.

**Threat addressed:** parameter substitution after authorization. Approval for a
small transfer cannot be reused for a large one.

### Requests are single-use and short-lived

Every `ActionContract` requires a nonce of at least 16 characters and an expiry
no more than `MaxTTL` (15 minutes) after its request time. `CheckFresh` is
separate from `Validate` because expiry is time-dependent and structural
validity is not.

The nonce is enforced against a replay cache in the PDP, and the gateway
generates both nonce and expiry server-side so a caller cannot opt out of
replay protection by supplying a fresh nonce each time.

**Threat addressed:** replay attacks. The default cache is single-process; a
Redis-backed shared cache (`internal/adapters/redisreplay`, `serve -redis`)
makes single-use hold across every instance behind a load balancer, using an
atomic `SET NX EX` so no read-then-write race admits two. On a Redis error it
degrades to fail-open with an alert by default (a replay is lower-severity than
a full outage; the short TTL still bounds exposure); `FailClosed` flips that.

### Tool manifests are pinned

`tool.Manifest.ComputeDigest()` hashes every model-visible field: tool name,
tool description, and each operation's name, description, sensitivity,
reversibility, and parameter schema. Fields are length-prefixed so adjacent
values cannot be rearranged into a collision. Operations are sorted, so a benign
reordering does not look like an attack.

`VerifyDigest()` returns a distinct `*DriftError` so callers can quarantine
rather than treating drift as a generic validation failure. `Status.Invocable()`
is false for quarantined tools, and that check sits *below* policy: no policy or
capability grant can resurrect a poisoned tool.

**Threat addressed:** tool poisoning (OWASP ASI04, the CVE-2025-54136 pattern).
This is a fully deterministic control with low residual risk.

### Consequence class is declared, not guessed

`Operation.Consequential()` is true when sensitivity is High or above, **or**
when reversibility is anything other than Reversible. Either condition suffices.

This single predicate selects fail-closed behaviour when RuntimeX cannot reach a
decision. `SensitivityUnspecified` and `ReversibilityUnspecified` are invalid, so
a tool that never declared its blast radius is not authorizable — the safe
default cannot be inferred from a tool's name.

### Policy is the authority; risk is a signal

`decision.Risk` carries a score and a band. Nothing in the package converts a
Risk into a Verdict, and that absence is deliberate and permanent. An opaque
score that can independently block is unfalsifiable and un-auditable.

Decision invariants enforced by `Decision.Validate()`:

| Invariant | Why |
|---|---|
| `DENY` carries no obligations | A refusal that also carries instructions invites a caller to apply them and proceed |
| `ALLOW_WITH_OBLIGATIONS` carries at least one obligation | Otherwise it is an unqualified allow wearing a stricter label |
| `ALLOW_WITH_OBLIGATIONS` carries no approval obligation | It would execute while claiming approval was required |
| `REQUIRE_APPROVAL` carries an approval requirement | The verdict blocks; the obligation says how to unblock |
| Every non-`ALLOW` verdict carries at least one reason | A denial an operator cannot explain is a denial they will disable |
| Risk band always matches risk score | A decision cannot display "low" while scoring 91 |

`Verdict.PermitsExecution()` is false for `REQUIRE_APPROVAL`. There is
deliberately no `IsDenied()` helper, so callers must ask the positive question
and cannot treat "not denied" as "may proceed".

### Approval timeouts deny

`OnTimeoutDeny` is the only value `OnTimeout` accepts. There is no
`OnTimeoutAllow`. A timeout that grants permission converts an approval gate
into a delay, and an attacker only has to wait.

### Obligations that do not exist cannot be written

`ObligationKind.Valid()` accepts only `redact`, `constrain_parameter`, and
`require_approval` — the three RuntimeX actually enforces. A policy referencing
any other kind fails validation rather than being silently ignored. A silently
dropped obligation is a security control that appears to exist and does not.

### Architectural gates run in CI

`scripts/check-boundaries.sh` enforces three invariants that code review
reliably fails to catch as a codebase grows:

- **Gate A** — `internal/core` imports no outer layer, so the kernel stays
  independently testable and free of transport and storage concerns.
- **Gate B** — no customer-specific vocabulary in `internal/core` or
  `internal/enforcement`, so TRY stays customer zero rather than becoming the
  product.
- **Gate C** — no direct printing from the enforcement path, so parameter
  content cannot reach logs.

All three were verified to fail on a planted violation before being relied on.

## Known gaps

Stated plainly, because a security product that overstates its coverage is worse
than one with a smaller footprint.

### Enforcement is per tool, and depends on enrollment

RuntimeX is an **enforcement boundary for enrolled tools** and an **advisory
decision service for everything else.** The distinction is the single most
important thing to understand about what the system guarantees.

A tool is *enrolled* when its downstream credential has been moved into
RuntimeX's secret store (`credentials.Store`) and removed from the agent. For an
enrolled tool, the agent calls `POST /v1/execute`; RuntimeX decides, and only on
a permitting verdict does the `EnforcingBroker` issue a short-lived,
decision-bound credential and perform the downstream call itself. A DENY or a
REQUIRE_APPROVAL issues no credential, so the agent — which no longer holds the
tool's secret — has nothing to fall back on. This is verified by
`TestEnforcedDenyWithholdsCredentialAndCall` and
`TestEnforcedApprovedActionUsesBrokeredCredential`: the downstream receives the
brokered secret and never an agent-supplied one.

For an **unenrolled** tool, RuntimeX cannot broker a credential. `/v1/execute`
returns `tool_not_enrolled` rather than silently falling back to an ambient
credential, and if the agent still holds that tool's secret it can route around
RuntimeX entirely. No amount of policy correctness changes that.

**The property RuntimeX cannot verify** is the second half of enrollment: that
the customer actually removed the credential from the agent. Leaving a bypass
credential in place is the #1 deployment mistake, and onboarding must call it out
as such.

Residual risk for **policy bypass**:

- **LOW** for an enrolled tool whose secret the agent no longer holds.
- **MEDIUM** globally, because some tools will not be enrolled and some agents
  will retain credentials they were meant to surrender.

No demo, deck, README, or dashboard may claim RuntimeX "prevents" an action
class for a tool that is not enrolled.

The store is in-memory and static in P1 (loaded at startup like the registry and
directory). `credentials.Store` has a single method, so Vault and cloud secret
managers are later implementations that change nothing above that interface.

### Not yet implemented

| Area | Status |
|---|---|
| External anchoring of evidence roots | **Implemented** (`runtimex anchor`, `verify -anchors`): per-tenant chain head + Merkle root published to a separate sink, catching a full consistent rewrite or truncation. Guarantee depends on the sink being WORM/external |
| Real HTTP execution (`internal/adapters/httpupstream`) | **Implemented**: `/v1/execute` calls the provider configured per tenant with `admin upstream set`. HTTPS only (loopback HTTP opt-in for dev), no credentials in URLs, redirects never followed so the brokered credential only reaches the configured host, CR/LF-checked credential and header, canonical post-obligation body, contract-bound `Idempotency-Key`, 1 MiB response cap. Upstreams resolve per (tenant, tool), so two tenants' same-named tools never share an endpoint or credential. Provider responses are screened before reaching the agent: a secret or card number withholds the body (the agent is told the action executed, so it does not retry); other PII is passed through and flagged. Deterministic patterns only — novel secret formats can pass |
| Credential revocation and admin audit | **Implemented** (`admin key revoke` and `rotate`, `grant revoke`, `tool status`, `secret remove`, `subject remove`): takes effect on a running server with no restart (tested live: 200 then 401). Every control-plane change is appended to a hash-chained admin audit log (`admin audit -verify` detects edited, reordered or deleted entries); it records the local OS account, which is accountability, not authentication. Whoever can write the database can rewrite the log wholesale, so file access must be restricted |
| MCP proxy (`internal/adapters/mcp`, `runtimex mcp`) | **Implemented** for stdio servers: tool definitions are pinned by digest, so an unpinned or changed (poisoned) tool is hidden and refused; every `tools/call` is authorized by `/v1/decide` before the server sees it (fail closed, deny by default until tools are verified, approval revoked on `tools/list_changed`); obligations applied to arguments via the shared obligations package; secret/card results withheld. Stdio and Streamable HTTP transports (`mcp http`: SSE mediated event by event, state per `Mcp-Session-Id`, non-loopback Origin refused, loopback-only listen); tool results, resources, prompts, listings and server sampling requests carrying injection indicators taint the session before delivery; secret/card resources and prompts withheld; mediated methods refused inside batches. `mcp pin -upstream` pins remote servers (credential from `RUNTIMEX_MCP_AUTH`, https only, no redirects). Resources and prompts are screened, not pinned or authorized |
| Operator dashboard (`internal/management/dashboard`, `runtimex dashboard`) | **Implemented**, read-only: control-plane key required (data-plane keys refused), tenant-scoped, computed from the evidence log per request with chain verification shown; embedded assets under a strict CSP, all values rendered as text (tested live with an HTML-injection subject id: rendered inert); loopback-only unless TLS is configured |
| Prompt-injection detection (`inspect` injection patterns, `internal/enforcement/taint`, `semantic`) | **Implemented as a signal, never a verdict.** Deterministic patterns run inline on parameters, responses and `/v1/inspect` content; an optional semantic classifier runs asynchronously and never in the decision path. A finding taints the session and subject (tenant-scoped, TTL), so later decisions are treated as triggered by untrusted content (approval for high/critical actions). Measured on `corpus/injection`: 24/24 in-sample attacks, 0/25 benign flagged, **0/6 paraphrased attacks** — pattern matching does not stop a creative attacker; the authorization boundary does. Taint is per process by default; with `serve -redis` it is shared across instances (tested with two gateways) and **fails closed** if Redis is unreachable (`-taint-fail-open` to opt out) |
| Signed anchors | **Implemented** (`runtimex keygen`, `anchor -anchor-key`, `verify -anchor-key`): Ed25519 signature over each anchor with a control-plane key the data plane never holds, so an attacker who owns both the evidence log and the anchor file still cannot forge a passing anchor. Anchors can additionally be written to S3 under Object Lock (`anchor -s3-bucket`; COMPLIANCE, retain-until on every object, never overwrites, stdlib SigV4 checked against AWS test vectors), so a published anchor can be neither forged nor deleted |
| Durable storage | **Implemented** for single-node via SQLite (`internal/persistence`, `serve -db`): registry, identity directory, secret enrollments, and approvals survive a restart, with storage-layer tenant isolation tested against the real database. Postgres (multi-tenant SaaS, row-level security) is a future backend behind the same interfaces. Still in-memory by default. |
| Secret and PII detection | Not implemented. `classification` is a policy input with no populator, so the secrets rules cannot fire yet |
| Destination allowlisting / SSRF guard | Not implemented. The risk signal exists but no egress layer evaluates it |
| Approval delivery channels | **Implemented** channel-agnostically (`internal/enforcement/approvals`) with a WhatsApp OTP adapter (`internal/adapters/whatsapp`, Twilio transport). The full loop — REQUIRE_APPROVAL -> OTP -> reply -> recorded approval -> re-evaluation ALLOW — is tested end to end. With `serve -db` **and** `RUNTIMEX_APPROVAL_CODE_KEY`, both pending requests and delivered codes are durable, so an in-flight approval survives a restart; otherwise a restart denies it by omission (fail closed). Codes are stored only as an HMAC under a process-held key bound to the request id, never as the code or an unkeyed hash; single use is atomic (exactly one of concurrent correct replies authorizes); 5 wrong attempts destroy a code. Approvers are resolved server-side from the directory: `subject:self` (the verified subject's own contact) or `role:<name>` (each member gets a distinct code bound to their own number; the requester is excluded by id and by shared number — separation of duties). Numbers are E.164-validated and never copied into decisions or evidence; malformed selectors are rejected at policy load |
| Distributed replay cache | **Implemented** (`serve -redis`, tested against miniredis incl. the concurrency race and cross-instance sharing) |
| Semantic prompt-injection detection | Deliberately out of scope for P0 |
| Memory, RAG, and context poisoning defences | Out of scope for P0; residual risk HIGH |
| Agent-to-agent authorization | Out of scope for P0; residual risk HIGH |

## Security assumptions

These define the boundary of RuntimeX's responsibility.

1. The customer routes consequential tool calls through RuntimeX and does not
   leave bypass credentials in the agent.
2. Context sources are provenance-tagged. The SDK must make tagging the default
   path, or `HasUntrustedContent()` reports false for genuinely untrusted input.
3. The RuntimeX host and its key material are not compromised.
4. Downstream tools enforce their own authentication. RuntimeX is defence in
   depth, not a replacement for it.
5. RuntimeX is not a sandbox. For exec-class tools, the customer should sandbox
   as well.

## Verified by test

Every claim above maps to a named test in `tests/security` or a package test:

| Property | Test |
|---|---|
| Full approval round trip on real enforcement | `TestDayOneProof` |
| Capability denial survives role paraphrase | `TestRiderWithdrawalDenied` |
| Approval cannot lift the absolute ceiling | `TestApprovalCannotLiftAbsoluteCeiling` |
| Approval is bound to a parameter hash | `TestApprovalDoesNotTransferToDifferentParameters` |
| Unverifiable subject is denied | `TestUnknownSubjectDenied` |
| Agent-claimed role never reaches policy | `TestAgentClaimedRoleCannotSatisfyRoleRule` |
| Nonce replay rejected | `TestNonceReplayRejected` |
| Expired contract rejected | `TestExpiredContractRejected` |
| Parameter substitution detected | `TestParameterSubstitutionRejected` |
| Quarantine sits below policy | `TestQuarantinedToolDenied` |
| Manifest drift surfaces as a typed error | `TestToolManifestDriftDenied` |
| Missing capability denied | `TestMissingCapabilityDenied` |
| Subject and tool resolution are tenant-scoped | `TestSubjectResolutionIsTenantScoped`, `TestToolResolutionIsTenantScoped` |
| Evidence chains isolated per tenant | `TestEvidenceChainsAreIsolatedPerTenant` |
| Six classes of tampering detected | `TestEvidenceTamperDetection`, `TestVerifyCommandDetectsTampering` |
| Writer refuses a broken chain | `TestWriterRefusesBrokenChain` |
| No parameter values in evidence or responses | `TestNoParameterValuesInEvidence`, `TestGatewayResponseCarriesNoParameterValues` |
| Unverified role not recorded as verified | `TestUnverifiedRoleNotRecordedAsVerified` |
| Passthrough broker refuses non-permitting decisions | `TestBrokerRefusesNonPermittingDecisions` |
| Passthrough broker reports it is not enforcing | `TestBrokerReportsItIsNotEnforcing` |
| Enrolled DENY withholds credential and downstream call | `TestEnforcedDenyWithholdsCredentialAndCall` |
| Enrolled REQUIRE_APPROVAL withholds the credential | `TestEnforcedApprovalRequiredWithholdsCredential` |
| Approved action executes with the brokered secret | `TestEnforcedApprovedActionUsesBrokeredCredential` |
| Obligations transform the forwarded payload before the call | `TestEnforcedConstraintCapsForwardedValue` |
| Unenrolled tool is refused, not silently fallen back | `TestUnenrolledToolIsNotEnforced` |
| Decision-only instance refuses execute | `TestDecisionOnlyInstanceRefusesExecute` |
| Brokered secret never returned to the caller | `TestBrokeredSecretNeverReturnedToCaller` |
| Identity cannot be asserted in the request body | `TestGatewayRejectsIdentityAssertionsInBody` |
| Key classes are separated | `TestGatewayRejectsWrongKeyClass` |
| Denials are 200, unavailability is 503 | `TestGatewayReturns200ForDenials` |
| Verifier agrees with writer independently | `TestVerifierAgreesWithWriterOnRealRecords` |

## Reporting

Security issues should not be filed as public issues. A disclosure policy will
be published with the first public release.
