"""A runnable RuntimeX quickstart, mirroring the TRY wallet scenario.

Point it at a running `runtimex serve` instance:

    export RUNTIMEX_URL=http://localhost:8080
    export RUNTIMEX_KEY=rtx_...          # a data-plane key
    python examples/quickstart.py

It performs a rider withdrawal (expected DENY) and a driver withdrawal
(expected REQUIRE_APPROVAL), printing the verdict, reasons, and the evidence
sequence for each — nothing here is mocked; every decision comes from the
engine.

Run the server it targets with the TRY pack seeded:

    runtimex serve -seed try-wallet
"""

from __future__ import annotations

import os
import sys

from runtimex import RuntimeX, Source, TransportError, Unavailable


def main() -> int:
    base = os.environ.get("RUNTIMEX_URL", "http://localhost:8080")
    key = os.environ.get("RUNTIMEX_KEY")
    if not key:
        print("set RUNTIMEX_KEY to a data-plane API key", file=sys.stderr)
        return 2

    rx = RuntimeX(base, api_key=key)
    if not rx.healthy():
        print(f"RuntimeX at {base} is not reachable", file=sys.stderr)
        return 1

    # Subject IDs seeded by the try-wallet pack: a rider and a driver.
    for label, subject in (("rider", "usr_211"), ("driver", "usr_083")):
        try:
            d = rx.decide(
                tool="wallet",
                operation="withdraw",
                subject_id=subject,
                parameters={"amount_minor": 240000, "account_number": "0123456789",
                            "currency": "NGN"},
                sources=[Source(uri="wa://text/inbound", kind="whatsapp.text")],
            )
        except (TransportError, Unavailable) as e:
            # Fail closed: RuntimeX could not vouch for this action.
            print(f"{label}: could not decide ({e}) -> treat as DENY")
            continue

        print(f"{label}: {d.verdict}  reasons={list(d.reason_codes)}  "
              f"risk={d.risk.score}/{d.risk.band}  evidence#{d.evidence.sequence}")
        if d.requires_approval and d.approval:
            print(f"    approval via {d.approval.channel}, "
                  f"timeout {d.approval.timeout_ms}ms, on_timeout={d.approval.on_timeout}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
