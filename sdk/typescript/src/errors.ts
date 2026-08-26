/**
 * Errors raised by the RuntimeX SDK.
 *
 * The central distinction this hierarchy encodes is the one the gateway is built
 * around: a *refusal* and an *outage* are opposite events and must never be
 * confused. A `DENY` or `REQUIRE_APPROVAL` is a successful evaluation — it comes
 * back as a {@link Decision}, not a thrown error. Only things that mean
 * "RuntimeX did not produce a decision" throw here.
 *
 * So a caller that wraps `decide` in try/catch and treats every error as
 * "blocked" would be wrong on the most important axis: an {@link Unavailable}
 * means RuntimeX could not decide, and for a consequential action the safe
 * response to that is to *stop*, not to proceed as if allowed.
 */

/** Base class for every error the SDK throws. */
export class RuntimeXError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

/** The client was constructed with an unusable configuration. */
export class ConfigError extends RuntimeXError {}

/**
 * RuntimeX could not be reached at all — DNS, connection, or timeout.
 *
 * This is an outage, not a decision. For a consequential action, fail closed:
 * treat it as "not authorized" and stop.
 */
export class TransportError extends RuntimeXError {}

/**
 * RuntimeX answered with an error status rather than a decision.
 *
 * `code` is the stable machine-readable error code from the gateway (e.g.
 * `"unauthenticated"`, `"invalid_parameters"`); `status` is the HTTP status.
 * The gateway deliberately returns no internal detail, so there is nothing
 * sensitive to log here.
 */
export class APIError extends RuntimeXError {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(`runtimex: ${code} (${status}): ${message}`);
    this.status = status;
    this.code = code;
  }
}

/** The API key was missing or not accepted (HTTP 401). */
export class Unauthenticated extends APIError {}

/**
 * RuntimeX accepted the request but could not produce a decision (HTTP 5xx).
 *
 * The one error a consequential-action caller must handle explicitly: it is the
 * outage case, and the safe reaction is to fail closed.
 */
export class Unavailable extends APIError {}

/**
 * Thrown by the `authorize` helper when a decision does not permit execution.
 *
 * A convenience for call sites that want "authorize or throw" control flow
 * rather than inspecting the verdict themselves. The decision is attached so the
 * handler can read the reasons, the risk band, or an approval requirement.
 *
 * It is *not* thrown by `decide`, which always returns the decision — a DENY is
 * a normal, expected result there.
 */
export class Denied extends RuntimeXError {
  readonly decision: { verdict: string; reasonCodes: readonly string[] };
  constructor(decision: { verdict: string; reasonCodes: readonly string[] }) {
    super(`runtimex: action not permitted (${decision.verdict}): ${decision.reasonCodes.join(",")}`);
    this.decision = decision;
  }
}
