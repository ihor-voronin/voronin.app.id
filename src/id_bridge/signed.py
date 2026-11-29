"""Signed, expiring cookie values: base64url(JSON) + "." + base64url(HMAC-SHA256).

Not encrypted: what goes in (user ids, an intent id, a CSRF token, PKCE state) is fine for the
person's own browser to read; it must only be impossible to forge or to keep past its expiry.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def dumps(data: dict[str, Any], key: bytes, *, max_age: int, now: float) -> str:
    body = _b64(json.dumps({"d": data, "exp": int(now) + max_age}, separators=(",", ":")).encode())
    return f"{body}.{_b64(hmac.new(key, body.encode(), hashlib.sha256).digest())}"


def loads(token: str | None, key: bytes, *, now: float) -> dict[str, Any] | None:
    """The data, or None when the value is missing, forged, malformed or expired."""
    if not token or not key or token.count(".") != 1:
        return None
    body, mac = token.split(".")
    try:
        if not hmac.compare_digest(_unb64(mac), hmac.new(key, body.encode(), hashlib.sha256).digest()):
            return None
        envelope = json.loads(_unb64(body))
    except (ValueError, TypeError):
        return None
    if not isinstance(envelope, dict) or not isinstance(envelope.get("d"), dict):
        return None
    if not isinstance(envelope.get("exp"), int) or envelope["exp"] < now:
        return None
    return envelope["d"]
