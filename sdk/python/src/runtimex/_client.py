"""The synchronous RuntimeX client.

Deliberately dependency-free: it speaks HTTP over the standard library only. A
security SDK is a thing customers audit and enterprise legal teams scan, and
every transitive dependency is attack surface and a supply-chain question to
answer. ``pip install runtimex`` pulls in nothing else.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Mapping, Sequence

from ._errors import (
    APIError,
    ConfigError,
    TransportError,
    Unauthenticated,
    Unavailable,
    Denied,
)
from ._models import Content, Decision, Execution, InspectResult, Source

__all__ = ["RuntimeX"]

_DEFAULT_TIMEOUT = 5.0
_USER_AGENT = "runtimex-python/0.1.0"


class RuntimeX:
    """A client for the RuntimeX data-plane API.

    Construct it with the base URL of a ``runtimex serve`` instance and a
    data-plane API key::

        rx = RuntimeX("http://localhost:8080", api_key="rtx_...")
        d = rx.decide(tool="wallet.withdraw", operation="create",
                      subject_id="usr_083", parameters={"amount_minor": 240000})
        if not d.permits_execution:
            ...  # refused, with d.reasons explaining why

    The client holds no security logic. Tenant, agent, role, nonce, and risk are
    all established by RuntimeX from the API key and its own directory — nothing
    the caller passes can assert them.
    """

    def __init__(
        self,
        base_url: str,
        *,
        api_key: str,
        timeout: float = _DEFAULT_TIMEOUT,
        opener: "urllib.request.OpenerDirector | None" = None,
    ) -> None:
        if not base_url:
            raise ConfigError("base_url is required")
        if not api_key:
            raise ConfigError("api_key is required")
        self._base = base_url.rstrip("/")
        self._key = api_key
        self._timeout = timeout
        # An injectable opener keeps the transport testable without a network.
        self._opener = opener or urllib.request.build_opener()

    # ---- decisions ------------------------------------------------------

    def decide(
        self,
        *,
        tool: str,
        operation: str = "",
        subject_id: str = "",
        session: str = "",
        parameters: Mapping[str, Any] | None = None,
        resource_type: str = "",
        resource_id: str = "",
        destination: str = "",
        environment: str = "",
        correlation_id: str = "",
        sources: Sequence[Source] | None = None,
    ) -> Decision:
        """Ask RuntimeX whether an action is permitted, and get evidence.

        Returns a :class:`~runtimex.Decision` for every verdict — a DENY and a
        REQUIRE_APPROVAL are successful evaluations, not errors. It raises only
        when RuntimeX did not decide: :class:`~runtimex.Unauthenticated` (bad
        key), :class:`~runtimex.Unavailable` (RuntimeX could not decide), or
        :class:`~runtimex.TransportError` (RuntimeX unreachable). For a
        consequential action, treat any of those as fail-closed.
        """
        body = self._decide_body(
            tool=tool,
            operation=operation,
            subject_id=subject_id,
            session=session,
            parameters=parameters,
            resource_type=resource_type,
            resource_id=resource_id,
            destination=destination,
            environment=environment,
            correlation_id=correlation_id,
            sources=sources,
        )
        return Decision._from(self._post("/v1/decide", body))

    def authorize(self, **kwargs: Any) -> Decision:
        """Like :meth:`decide`, but raise :class:`~runtimex.Denied` when the
        verdict does not permit execution.

        For call sites that want "authorize or stop" control flow::

            rx.authorize(tool="wallet.withdraw", subject_id="usr_083",
                         parameters={"amount_minor": 240000})
            # only reached on ALLOW / ALLOW_WITH_OBLIGATIONS

        The raised ``Denied`` carries the decision, so a handler can inspect the
        reasons or an approval requirement. A transport or availability failure
        raises its own error, never ``Denied`` — you cannot mistake an outage
        for a refusal.
        """
        d = self.decide(**kwargs)
        if not d.permits_execution:
            raise Denied(d)
        return d

    def execute(
        self,
        *,
        tool: str,
        operation: str = "",
        subject_id: str = "",
        session: str = "",
        parameters: Mapping[str, Any] | None = None,
        resource_type: str = "",
        resource_id: str = "",
        destination: str = "",
        environment: str = "",
        correlation_id: str = "",
        sources: Sequence[Source] | None = None,
    ) -> Execution:
        """Decide and, only on a permitting verdict, perform the downstream call
        with a RuntimeX-brokered credential.

        This is the enforcement path: the agent never receives the credential,
        so a DENY leaves it with nothing to fall back on. It works only for
        tools enrolled for brokered execution; for an unenrolled tool RuntimeX
        refuses rather than falling back to an ambient credential, which the SDK
        surfaces as an :class:`~runtimex.APIError` with code
        ``"tool_not_enrolled"``.
        """
        body = self._decide_body(
            tool=tool,
            operation=operation,
            subject_id=subject_id,
            session=session,
            parameters=parameters,
            resource_type=resource_type,
            resource_id=resource_id,
            destination=destination,
            environment=environment,
            correlation_id=correlation_id,
            sources=sources,
        )
        return Execution._from(self._post("/v1/execute", body))

    def inspect(
        self,
        contents: Sequence[Content],
        *,
        session: str = "",
        subject_id: str = "",
    ) -> InspectResult:
        """Screen untrusted content the agent read, before it acts on it.

        If injection indicators are found, RuntimeX marks the session (and
        subject) tainted, and later decisions in it are treated as triggered by
        untrusted content — consequential actions then typically need
        approval. Pass the same ``session`` you pass to :meth:`decide`.

        Detection is a signal, not a guarantee: a clean result does not mean
        the content is safe. The authorization boundary is the defence.
        """
        if not session and not subject_id:
            raise ConfigError("inspect needs a session or subject_id so findings apply to later decisions")
        body = {"session": session, "subject_id": subject_id, "sources": [c._wire() for c in contents]}
        return InspectResult._from(self._post("/v1/inspect", body))

    def healthy(self) -> bool:
        """True if the RuntimeX instance answers its health check.

        Never raises: a health probe that throws is useless in a readiness
        loop. An unreachable or unhealthy instance simply returns False.
        """
        try:
            req = urllib.request.Request(
                self._base + "/healthz", headers={"User-Agent": _USER_AGENT}
            )
            with self._opener.open(req, timeout=self._timeout) as resp:
                return 200 <= resp.status < 300
        except Exception:
            return False

    # ---- internals ------------------------------------------------------

    def _decide_body(
        self,
        *,
        tool: str,
        operation: str,
        subject_id: str,
        session: str,
        parameters: Mapping[str, Any] | None,
        resource_type: str,
        resource_id: str,
        destination: str,
        environment: str,
        correlation_id: str,
        sources: Sequence[Source] | None,
    ) -> dict[str, Any]:
        if not tool:
            raise ConfigError("tool is required")
        body: dict[str, Any] = {
            "tool": tool,
            "operation": operation,
            "resource": {"type": resource_type, "id": resource_id},
            "parameters": parameters if parameters is not None else {},
            "subject_id": subject_id,
            "session": session,
            "destination": destination,
            "environment": environment,
            "correlation_id": correlation_id,
        }
        if sources:
            body["sources"] = [s._wire() for s in sources]
        return body

    def _post(self, path: str, body: Mapping[str, Any]) -> dict[str, Any]:
        data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            self._base + path,
            data=data,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": "Bearer " + self._key,
                "User-Agent": _USER_AGENT,
            },
        )
        try:
            with self._opener.open(req, timeout=self._timeout) as resp:
                return self._parse(resp.status, resp.read())
        except urllib.error.HTTPError as e:
            # An error status still carries a JSON error body; parse it so the
            # caller gets the stable code rather than a bare status.
            raise self._api_error(e.code, e.read()) from None
        except urllib.error.URLError as e:
            # No decision was produced. This is an outage, not a refusal.
            raise TransportError(f"runtimex unreachable: {e.reason}") from None
        except TimeoutError as e:
            raise TransportError("runtimex timed out") from None

    @staticmethod
    def _parse(status: int, raw: bytes) -> dict[str, Any]:
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise APIError(status, "invalid_response", "response was not valid JSON") from None
        if not isinstance(payload, dict):
            raise APIError(status, "invalid_response", "response was not a JSON object")
        return payload

    @staticmethod
    def _api_error(status: int, raw: bytes) -> APIError:
        code, message = "error", "request failed"
        try:
            payload = json.loads(raw.decode("utf-8"))
            err = payload.get("error", {})
            code = err.get("code", code)
            message = err.get("message", message)
        except Exception:
            pass
        if status == 401:
            return Unauthenticated(status, code, message)
        if status >= 500:
            return Unavailable(status, code, message)
        return APIError(status, code, message)
