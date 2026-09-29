"""Typed views of a RuntimeX decision.

These mirror the gateway's wire contract one-to-one. They are read models: the
SDK never constructs a decision, it only parses one RuntimeX produced, so every
field here is whatever RuntimeX said and nothing the caller can assert.

The verdict vocabulary and the ``permits_execution`` predicate match the engine
exactly, so a Python caller reasons about a decision the same way the gateway
and the Go SDK do.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence


# The four verdicts. ALLOW and ALLOW_WITH_OBLIGATIONS permit execution; DENY and
# REQUIRE_APPROVAL do not (an approval must be satisfied out of band first).
ALLOW = "ALLOW"
DENY = "DENY"
REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
ALLOW_WITH_OBLIGATIONS = "ALLOW_WITH_OBLIGATIONS"

_PERMITTING = frozenset({ALLOW, ALLOW_WITH_OBLIGATIONS})


@dataclass(frozen=True)
class Reason:
    """One machine-readable reason contributing to a decision."""

    code: str
    detail: str = ""
    policy: str = ""
    risk_weight: int = 0

    @classmethod
    def _from(cls, d: Mapping[str, Any]) -> "Reason":
        return cls(
            code=d.get("code", ""),
            detail=d.get("detail", ""),
            policy=d.get("policy", ""),
            risk_weight=int(d.get("risk_weight", 0) or 0),
        )


@dataclass(frozen=True)
class Risk:
    """The deterministic risk signal. Advisory input to policy, never the
    decision itself."""

    score: int = 0
    band: str = ""

    @classmethod
    def _from(cls, d: Mapping[str, Any]) -> "Risk":
        return cls(score=int(d.get("score", 0) or 0), band=d.get("band", ""))


@dataclass(frozen=True)
class Obligation:
    """A condition RuntimeX attached to a permitting decision.

    ``kind`` is ``"redact"`` or ``"constrain_parameter"``. For a plain
    ``decide`` these are advisory to the caller; on the enforced ``execute``
    path RuntimeX applies them itself before the downstream call.
    """

    kind: str
    paths: Sequence[str] = ()
    path: str = ""
    max: int = 0
    reason: str = ""

    @classmethod
    def _from(cls, d: Mapping[str, Any]) -> "Obligation":
        return cls(
            kind=d.get("kind", ""),
            paths=tuple(d.get("paths", ()) or ()),
            path=d.get("path", ""),
            max=int(d.get("max", 0) or 0),
            reason=d.get("reason", ""),
        )


@dataclass(frozen=True)
class Approval:
    """The out-of-band approval a REQUIRE_APPROVAL verdict demands."""

    approvers: Sequence[str] = ()
    channel: str = ""
    timeout_ms: int = 0
    on_timeout: str = ""
    require_reauth: bool = False

    @classmethod
    def _from(cls, d: Mapping[str, Any]) -> "Approval":
        return cls(
            approvers=tuple(d.get("approvers", ()) or ()),
            channel=d.get("channel", ""),
            timeout_ms=int(d.get("timeout_ms", 0) or 0),
            on_timeout=d.get("on_timeout", ""),
            require_reauth=bool(d.get("require_reauth", False)),
        )


@dataclass(frozen=True)
class Evidence:
    """The record's position in the tamper-evident chain.

    ``sequence``/``prev_hash``/``hash`` are what ``runtimex verify`` recomputes.
    Keeping them on the decision lets a caller pin a specific evidence record to
    the action it authorized.
    """

    sequence: int = 0
    prev_hash: str = ""
    hash: str = ""


@dataclass(frozen=True)
class Decision:
    """A RuntimeX decision, as returned by :meth:`~runtimex.RuntimeX.decide`."""

    decision_id: str
    verdict: str
    allowed: bool
    reasons: Sequence[Reason] = field(default_factory=tuple)
    risk: Risk = field(default_factory=Risk)
    obligations: Sequence[Obligation] = field(default_factory=tuple)
    approval: Approval | None = None

    tool: str = ""
    operation: str = ""
    parameters_hash: str = ""

    policy_bundle: str = ""
    engine_version: str = ""
    evidence: Evidence = field(default_factory=Evidence)

    decided_at: str = ""
    evaluated_micros: int = 0

    # ---- predicates that match the engine -------------------------------

    @property
    def permits_execution(self) -> bool:
        """True only for ALLOW and ALLOW_WITH_OBLIGATIONS.

        Trust this over ``allowed`` from the wire when in doubt: it is computed
        from the verdict locally, so it cannot disagree with the vocabulary the
        SDK knows.
        """
        return self.verdict in _PERMITTING

    @property
    def requires_approval(self) -> bool:
        return self.verdict == REQUIRE_APPROVAL

    @property
    def denied(self) -> bool:
        return self.verdict == DENY

    @property
    def reason_codes(self) -> tuple[str, ...]:
        return tuple(r.code for r in self.reasons)

    # ---- parsing --------------------------------------------------------

    @classmethod
    def _from(cls, d: Mapping[str, Any]) -> "Decision":
        approval = None
        if d.get("approval") is not None:
            approval = Approval._from(d["approval"])
        return cls(
            decision_id=d.get("decision_id", ""),
            verdict=d.get("verdict", ""),
            allowed=bool(d.get("allowed", False)),
            reasons=tuple(Reason._from(r) for r in d.get("reasons", ()) or ()),
            risk=Risk._from(d.get("risk", {}) or {}),
            obligations=tuple(Obligation._from(o) for o in d.get("obligations", ()) or ()),
            approval=approval,
            tool=d.get("tool", ""),
            operation=d.get("operation", ""),
            parameters_hash=d.get("parameters_hash", ""),
            policy_bundle=d.get("policy_bundle", ""),
            engine_version=d.get("engine_version", ""),
            evidence=Evidence(
                sequence=int(d.get("evidence_sequence", 0) or 0),
                prev_hash=d.get("evidence_prev_hash", ""),
                hash=d.get("evidence_hash", ""),
            ),
            decided_at=d.get("decided_at", ""),
            evaluated_micros=int(d.get("evaluated_micros", 0) or 0),
        )


@dataclass(frozen=True)
class Execution:
    """The result of an enforced :meth:`~runtimex.RuntimeX.execute` call.

    ``executed`` says whether the downstream call happened; ``brokered`` says
    whether RuntimeX supplied the credential (rather than the tool being
    advisory). When ``executed`` is False the verdict did not permit it and no
    credential was ever issued — the agent has nothing to fall back on.
    """

    decision_id: str
    verdict: str
    executed: bool
    brokered: bool
    upstream_status: int = 0
    upstream_body: str = ""

    # True when the provider's response contained a secret or card number and
    # RuntimeX held the body back from the agent. The action still executed —
    # do not retry it. ``response_classifications`` names what was found
    # (e.g. "secret.api_key", "pii.email"), never the content.
    response_withheld: bool = False
    response_classifications: Sequence[str] = ()

    tool: str = ""
    operation: str = ""
    parameters_hash: str = ""

    evidence: Evidence = field(default_factory=Evidence)

    @property
    def permits_execution(self) -> bool:
        return self.verdict in _PERMITTING

    @classmethod
    def _from(cls, d: Mapping[str, Any]) -> "Execution":
        return cls(
            decision_id=d.get("decision_id", ""),
            verdict=d.get("verdict", ""),
            executed=bool(d.get("executed", False)),
            brokered=bool(d.get("brokered", False)),
            upstream_status=int(d.get("upstream_status", 0) or 0),
            upstream_body=d.get("upstream_body", ""),
            response_withheld=bool(d.get("response_withheld", False)),
            response_classifications=tuple(d.get("response_classifications", ()) or ()),
            tool=d.get("tool", ""),
            operation=d.get("operation", ""),
            parameters_hash=d.get("parameters_hash", ""),
            evidence=Evidence(
                sequence=int(d.get("evidence_sequence", 0) or 0),
                hash=d.get("evidence_hash", ""),
            ),
        )


@dataclass(frozen=True)
class Source:
    """Provenance for a piece of the agent's input.

    Mark anything the agent did not itself author as ``untrusted=True`` — an
    email body, a fetched web page, a RAG chunk, a tool result, an inbound
    message. That flag is what arms RuntimeX's untrusted-content rules (the
    EchoLeak class): a consequential action triggered by untrusted content is
    gated even when the model was fully convinced it should proceed.
    """

    uri: str = ""
    kind: str = ""
    untrusted: bool = True

    def _wire(self) -> dict[str, Any]:
        return {"uri": self.uri, "kind": self.kind, "untrusted": self.untrusted}


@dataclass(frozen=True)
class Content:
    """A piece of untrusted content the agent read, submitted to
    :meth:`~runtimex.RuntimeX.inspect` before the agent acts on it.

    ``text`` is screened and never stored or echoed back by RuntimeX.
    """

    uri: str
    text: str
    kind: str = "web"

    def _wire(self) -> dict[str, Any]:
        return {"uri": self.uri, "kind": self.kind, "text": self.text}


@dataclass(frozen=True)
class InspectFinding:
    uri: str
    classes: Sequence[str] = ()


@dataclass(frozen=True)
class InspectResult:
    """Outcome of :meth:`~runtimex.RuntimeX.inspect`.

    ``tainted`` means injection indicators were found: RuntimeX will treat the
    session's later actions as triggered by untrusted content (typically
    requiring approval for consequential ones). ``semantic`` is "queued",
    "disabled" or "dropped" — a queued semantic check may taint the session
    later, after this call returns.
    """

    tainted: bool
    findings: Sequence[InspectFinding] = ()
    semantic: str = "disabled"

    @classmethod
    def _from(cls, d: Mapping[str, Any]) -> "InspectResult":
        return cls(
            tainted=bool(d.get("tainted", False)),
            findings=tuple(
                InspectFinding(uri=f.get("uri", ""), classes=tuple(f.get("classes", ()) or ()))
                for f in d.get("findings", ()) or ()
            ),
            semantic=d.get("semantic", "disabled"),
        )
