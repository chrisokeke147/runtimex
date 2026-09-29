"""RuntimeX — the authorization and accountability layer for consequential AI
actions.

This is the Python SDK. It wraps the RuntimeX data-plane API so an agent asks
"is this action permitted?" with one call and gets back a verdict plus the
evidence record that proves it::

    from runtimex import RuntimeX

    rx = RuntimeX("http://localhost:8080", api_key="rtx_...")

    d = rx.decide(
        tool="wallet.withdraw",
        operation="create",
        subject_id="usr_083",
        parameters={"amount_minor": 240000, "account": "0123456789"},
    )
    if d.permits_execution:
        do_the_withdrawal()
    elif d.requires_approval:
        wait_for_out_of_band_approval(d.approval)
    else:
        refuse(d.reasons)

The decision is made outside the model, so it holds even when the agent is
fully compromised. See :class:`Decision` for the shape of what comes back and
:class:`RuntimeX` for the two enforcement styles (``decide`` for advisory,
``execute`` for brokered enforcement).
"""

from ._client import RuntimeX
from ._errors import (
    APIError,
    ConfigError,
    Denied,
    RuntimeXError,
    TransportError,
    Unauthenticated,
    Unavailable,
)
from ._models import (
    ALLOW,
    ALLOW_WITH_OBLIGATIONS,
    DENY,
    REQUIRE_APPROVAL,
    Approval,
    Content,
    Decision,
    Evidence,
    Execution,
    InspectFinding,
    InspectResult,
    Obligation,
    Reason,
    Risk,
    Source,
)

__version__ = "0.1.0"

__all__ = [
    "RuntimeX",
    # decisions
    "Decision",
    "Execution",
    "Reason",
    "Risk",
    "Obligation",
    "Approval",
    "Evidence",
    "Source",
    "Content",
    "InspectResult",
    "InspectFinding",
    # verdict constants
    "ALLOW",
    "DENY",
    "REQUIRE_APPROVAL",
    "ALLOW_WITH_OBLIGATIONS",
    # errors
    "RuntimeXError",
    "ConfigError",
    "TransportError",
    "APIError",
    "Unauthenticated",
    "Unavailable",
    "Denied",
]
