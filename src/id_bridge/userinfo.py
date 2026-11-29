"""The `telegram_id` claim: Actions v2 function target `preuserinfo`.

ZITADEL calls it before it builds userinfo and the id_token, with the user's metadata (values
base64, as stored). The answer `append_claims` puts the Telegram id into the tokens as a plain
string claim, so services don't decode `urn:zitadel:iam:user:metadata` themselves. A user
without Telegram gets no claim at all: that absence is how services know Telegram features
are off (concept doc, "Вхід без Telegram і Telegram-функції").
"""

from __future__ import annotations

import base64
import binascii
from typing import Any


def append_claims(payload: dict[str, Any]) -> dict[str, list[dict[str, str]]]:
    metadata = payload.get("user_metadata") or payload.get("userMetadata") or []
    for item in metadata:
        if item.get("key") != "telegram_id":
            continue
        try:
            value = base64.b64decode(str(item.get("value", "")), validate=True).decode()
        except (binascii.Error, UnicodeDecodeError):
            break
        if value.isdigit():
            return {"append_claims": [{"key": "telegram_id", "value": value}]}
        break
    return {"append_claims": []}
