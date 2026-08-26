"""Exceptions raised by the RuntimeX SDK.

The central distinction this hierarchy encodes is the one the gateway is built
around: a *refusal* and an *outage* are opposite events and must never be
confused. A ``DENY`` or ``REQUIRE_APPROVAL`` is a successful evaluation — it
comes back as a :class:`~runtimex.Decision`, not an exception. Only things that
mean "RuntimeX did not produce a decision" raise here.

So a caller that wraps :meth:`~runtimex.RuntimeX.decide` in ``try`` and treats
every exception as "blocked" would be wrong on the most important axis: an
:class:`Unavailable` means RuntimeX could not decide, and for a consequential
action the safe response to that is to *stop*, not to proceed as if allowed.
"""

from __future__ import annotations


class RuntimeXError(Exception):
    """Base class for every error the SDK raises."""


class ConfigError(RuntimeXError):
    """The client was constructed with an unusable configuration."""


class TransportError(RuntimeXError):
    """RuntimeX could not be reached at all — DNS, connection, or timeout.

    This is an outage, not a decision. For a consequential action, fail closed:
    treat it as "not authorized" and stop.
    """


class APIError(RuntimeXError):
    """RuntimeX answered with an error status rather than a decision.

    ``code`` is the stable machine-readable error code from the gateway (e.g.
    ``"unauthenticated"``, ``"invalid_parameters"``); ``status`` is the HTTP
    status. The gateway deliberately returns no internal detail, so there is
    nothing sensitive to log here.
    """

    def __init__(self, status: int, code: str, message: str) -> None:
        self.status = status
        self.code = code
        self.message = message
        super().__init__(f"runtimex: {code} ({status}): {message}")


class Unauthenticated(APIError):
    """The API key was missing or not accepted (HTTP 401)."""


class Unavailable(APIError):
    """RuntimeX accepted the request but could not produce a decision (HTTP 5xx).

    The one error a consequential-action caller must handle explicitly: it is
    the outage case, and the safe reaction is to fail closed.
    """


class Denied(RuntimeXError):
    """Raised by the ``authorize``/``guard`` helpers when a decision does not
    permit execution.

    This is a convenience for call sites that want "authorize or raise" control
    flow rather than inspecting the verdict themselves. The :class:`Decision`
    is attached so the handler can read the reasons, the risk band, or an
    approval requirement.

    It is *not* raised by :meth:`~runtimex.RuntimeX.decide`, which always
    returns the decision — a DENY is a normal, expected result there.
    """

    def __init__(self, decision: "object") -> None:
        self.decision = decision
        # Kept import-free to avoid a cycle with _models; Decision has these.
        verdict = getattr(decision, "verdict", "?")
        codes = ",".join(getattr(decision, "reason_codes", ()) or ())
        super().__init__(f"runtimex: action not permitted ({verdict}): {codes}")
