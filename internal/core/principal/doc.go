// Package principal defines who is acting: the tenant, the AI agent, the agent
// version, the session, and the human subject (if any) on whose behalf the agent
// acts.
//
// # Security boundary
//
// A principal is only meaningful if RuntimeX established it. Every Principal
// carries an AssertionSource recording how its attributes were determined, and
// only AssertionSourceRuntimeXVerified is trusted. Attributes an agent asserts
// about itself are recorded but never trusted, because an agent under prompt
// injection or full adversary control will assert whatever it is told to.
//
// # Threats addressed
//
//   - Agent impersonation (OWASP ASI03): identity is verified by RuntimeX and
//     bound to the request; agent-supplied identity claims cannot be trusted.
//   - Privilege escalation (ASI03): a Principal names exactly one tenant and at
//     most one subject; there is no mechanism here to widen either.
//   - Cross-tenant access: TenantID is mandatory and is never derived from
//     request-controlled input at any layer above this package.
//
// This package is pure domain: no I/O, no third-party dependencies.
package principal
