"""Claims from user metadata: Actions v2 function target `preuserinfo`.

ZITADEL calls it before it builds userinfo and the id_token, with the user's metadata (values
base64, as stored). The answer `append_claims` puts into the tokens, as plain claims, so services
don't decode `urn:zitadel:iam:user:metadata` themselves:

- `<kind>_id` of every provider with an own id (`telegram_id`, `discord_id`; providers.ID_KEYS)
  as a decimal string. A user without Telegram gets no `telegram_id` at all: that absence is how
  services know Telegram features are off (concept doc, "Вхід без Telegram і Telegram-функції");
- `merged_subs`: the `sub`s of accounts merged into this one (docs/accounts.md). A service that
  holds data under one of them moves it to this `sub`.
"""

from __future__ import annotations

import base64
import binascii
import json
from typing import Any

from id_bridge.providers import ID_KEYS


def _decode(value: Any) -> str | None:
    try:
        return base64.b64decode(str(value or ""), validate=True).decode()
    except (binascii.Error, UnicodeDecodeError):
        return None


def append_claims(payload: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    metadata = payload.get("user_metadata") or payload.get("userMetadata") or []
    values = {item.get("key"): _decode(item.get("value")) for item in metadata if isinstance(item, dict)}
    claims: list[dict[str, Any]] = []
    for key in ID_KEYS:
        value = values.get(key)
        if value and value.isdigit():
            claims.append({"key": key, "value": value})
    try:
        merged = json.loads(values.get("merged_subs") or "[]")
    except ValueError:
        merged = []
    if isinstance(merged, list) and (subs := [str(sub) for sub in merged if isinstance(sub, str | int)]):
        claims.append({"key": "merged_subs", "value": subs})
    return {"append_claims": claims}
