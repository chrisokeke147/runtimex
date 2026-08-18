// Package actioncontract defines the ActionContract: the normalized description
// of a single consequential action an AI agent is attempting.
//
// RuntimeX authorizes an ActionContract. It does not authorize provider-specific
// JSON. Everything upstream — an MCP tools/call, an SDK authorize() call, an
// HTTP request through the gateway — is normalized into this one shape before a
// policy sees it. That is what lets a single security model cover payments,
// databases, email, cloud operations, files, and MCP tools without a policy
// author learning each provider's wire format.
//
// # Security boundary
//
// An ActionContract is untrusted input that has been given a trusted shape. The
// normalization step does not make the contents true; it makes them comparable.
// Two properties carry real security weight:
//
//   - ParametersHash binds the decision to the exact parameters that were
//     authorized. A decision is evidence about a specific payload, not about an
//     operation in the abstract, so a caller cannot obtain approval for a small
//     transfer and execute a large one.
//   - Nonce and ExpiresAt bound replay. A contract is single-use and short-lived;
//     a captured authorize() request cannot be resubmitted later.
//
// # Deliberate omission: risk signals
//
// The founder directive lists risk_signals among the ActionContract's
// conceptual fields. They are deliberately not here. Risk signals are produced
// by RuntimeX during evaluation and travel on the Decision. If a caller could
// supply them, a compromised agent could assert its own risk assessment — the
// exact trust inversion RuntimeX exists to prevent. The contract carries the
// raw material for scoring (provenance, destination, classification); RuntimeX
// derives the signals itself.
//
// # Threats addressed
//
//   - Replay attacks: single-use nonce plus a bounded expiry window.
//   - Parameter substitution / TOCTOU: ParametersHash is recomputed and
//     verified, never accepted from the caller.
//   - Indirect prompt injection (OWASP ASI01): Context.Provenance records which
//     inputs came from untrusted sources so policy can gate on it.
//   - Cross-tenant access: Tenant is mandatory and is taken from the
//     authenticated principal, never from request-controlled fields.
//
// This package is pure domain: no I/O, no third-party dependencies.
package actioncontract
