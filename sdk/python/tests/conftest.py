"""A fake HTTP transport, so the SDK's whole request/response path is exercised
without a network or a running RuntimeX.

The client accepts an injectable ``opener`` with urllib's ``OpenerDirector``
shape. FakeOpener records the request it was given and returns a queued
response (or raises a queued error), which lets a test assert both what the SDK
sent and how it parses what comes back.
"""

from __future__ import annotations

import io
import json
import urllib.error
from dataclasses import dataclass, field
from typing import Any


@dataclass
class _Resp:
    status: int
    body: bytes

    def read(self) -> bytes:
        return self.body

    def __enter__(self) -> "_Resp":
        return self

    def __exit__(self, *exc: object) -> None:
        return None


@dataclass
class Captured:
    url: str
    method: str
    headers: dict[str, str]
    body: dict[str, Any] | None


@dataclass
class FakeOpener:
    """Queue responses/errors; capture requests."""

    responses: list[Any] = field(default_factory=list)
    captured: list[Captured] = field(default_factory=list)

    def queue_json(self, status: int, payload: dict[str, Any]) -> None:
        self.responses.append(_Resp(status, json.dumps(payload).encode()))

    def queue_http_error(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload).encode()
        self.responses.append(
            urllib.error.HTTPError(
                url="http://x", code=status, msg="err", hdrs=None, fp=io.BytesIO(raw)
            )
        )

    def queue_url_error(self, reason: str = "connection refused") -> None:
        self.responses.append(urllib.error.URLError(reason))

    def open(self, req: Any, timeout: float | None = None) -> Any:  # noqa: A003
        body = None
        if getattr(req, "data", None):
            body = json.loads(req.data.decode())
        self.captured.append(
            Captured(
                url=req.full_url,
                method=req.get_method(),
                headers={k.lower(): v for k, v in req.headers.items()},
                body=body,
            )
        )
        nxt = self.responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    @property
    def last(self) -> Captured:
        return self.captured[-1]
