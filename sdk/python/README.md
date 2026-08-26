# runtimex — Python SDK

The Python client for [RuntimeX](../../README.md), the authorization and
accountability layer for consequential AI actions.

One call asks *"is this action permitted?"* and returns a verdict plus the
tamper-evident evidence record that proves it. The decision is made outside the
model, so it holds even when the agent is fully compromised.

## Install

```bash
pip install runtimex
```

No runtime dependencies. The SDK speaks HTTP over the Python standard library —
a security SDK should add nothing to the audit surface of the app it protects.

Requires Python 3.9+.

## Decide

```python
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
    wait_for_out_of_band_approval(d.approval)   # e.g. WhatsApp OTP
else:
    refuse(d.reason_codes)                       # DENY, with reasons
```

A `DENY` and a `REQUIRE_APPROVAL` are **successful evaluations** — they come
back as a `Decision`, never as an exception. The SDK raises only when RuntimeX
did not decide.

### Refusal is not an outage

This is the distinction the SDK is built around:

| Situation | What you get |
|---|---|
| Allowed / denied / needs approval | a `Decision` (inspect `.verdict`) |
| Bad or missing API key | `Unauthenticated` |
| RuntimeX reached but couldn't decide | `Unavailable` (HTTP 5xx) |
| RuntimeX unreachable / timed out | `TransportError` |

For a consequential action, treat `Unavailable` and `TransportError` as
**fail-closed**: stop, don't proceed as if allowed.

```python
from runtimex import Unavailable, TransportError

try:
    d = rx.decide(tool="wallet.withdraw", subject_id="usr_083",
                  parameters={"amount_minor": 240000})
except (Unavailable, TransportError):
    stop()          # RuntimeX could not vouch for this — do not move the money
    raise
```

## Authorize-or-raise

When you want straight-line control flow, `authorize()` raises `Denied` (which
carries the decision) on any non-permitting verdict:

```python
from runtimex import Denied

try:
    rx.authorize(tool="wallet.withdraw", subject_id="usr_083",
                 parameters={"amount_minor": 240000})
    # only reached on ALLOW / ALLOW_WITH_OBLIGATIONS
except Denied as e:
    handle(e.decision)   # reasons, risk band, approval requirement
```

## Provenance — arm the untrusted-content rules

Mark anything the agent did not itself author as untrusted. That flag is what
gates a consequential action triggered by an injected email, web page, RAG
chunk, or inbound voice note (the EchoLeak class) — even when the model was
fully convinced it should proceed.

```python
from runtimex import Source

d = rx.decide(
    tool="wallet.transfer",
    subject_id="usr_083",
    parameters={"amount_minor": 500000},
    sources=[Source(uri="wa://voice/abc", kind="whatsapp.voice")],  # untrusted by default
)
```

## Enforce, don't advise — `execute`

For a tool **enrolled** for brokered execution, `execute()` makes RuntimeX
perform the downstream call itself with a short-lived, decision-bound
credential the agent never holds. A `DENY` issues no credential, so there is
nothing to fall back on.

```python
r = rx.execute(tool="wallet.topup", subject_id="usr_083",
               parameters={"amount_minor": 100000})
if r.executed:
    print("brokered:", r.brokered, "upstream:", r.upstream_status)
```

For an **unenrolled** tool RuntimeX refuses rather than falling back to an
ambient credential — surfaced as `APIError` with code `tool_not_enrolled`.
RuntimeX is an enforcement boundary for enrolled tools and an advisory decision
service for everything else.

## What the caller cannot assert

Tenant, agent, role, nonce, and risk are all established by RuntimeX from the
API key and its own directory. Nothing you pass to `decide`/`execute` can name
them, so a caller can't act as another tenant or agent, or vouch for its own
identity. `subject_id` is a lookup key — the role attached is whatever
RuntimeX's directory says it is.

## Develop

```bash
cd sdk/python
pip install -e '.[dev]'
pytest
```
