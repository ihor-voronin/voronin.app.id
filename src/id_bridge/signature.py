"""The `ZITADEL-Signature` header on Actions v2 webhook calls.

ZITADEL signs every call to a target with that target's signing key (returned once, when the
target is created): `t=<unix seconds>,v1=<hex HMAC-SHA256 of "<t>." + body>`. While a key is
being rotated the header carries one `v1` per key, and any of them may match.

A request whose timestamp is more than `tolerance` seconds away from now is refused, so a
captured call can't be replayed later.
"""

from __future__ import annotations

import hashlib
import hmac


class SignatureError(ValueError):
    """The call is not from ZITADEL (or is too old): nothing it carries may be used."""


def verify(header: str, body: bytes, key: str, *, now: float, tolerance: int = 300) -> None:
    if not key:
        raise SignatureError("no signing key configured")
    timestamp: int | None = None
    signatures: list[str] = []
    for part in header.split(","):
        name, sep, value = part.strip().partition("=")
        if not sep:
            continue
        if name == "t":
            try:
                timestamp = int(value)
            except ValueError as exc:
                raise SignatureError("malformed timestamp") from exc
        elif name == "v1":
            signatures.append(value)
    if timestamp is None or not signatures:
        raise SignatureError("missing signature")
    if abs(now - timestamp) > tolerance:
        raise SignatureError("signature too old or from the future")
    expected = hmac.new(key.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    if not any(hmac.compare_digest(expected, candidate) for candidate in signatures):
        raise SignatureError("signature does not match")
