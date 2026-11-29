"""Rewrite ZITADEL's RetrieveIdentityProviderIntent response for Telegram sign-ups.

Telegram OIDC gives no email, and ZITADEL won't create a human user without one: Login v2
would stop on a "complete your data" form. This runs as an Actions v2 response target, before
the login app sees the response, and fills in for both user shapes it carries
(`createUser.human` is what Login v2 uses, `addHumanUser` the older one):

- a service email `tg<telegram id>@<email_domain>`, marked verified, only when there is none;
- the names from the id_token, only where ZITADEL left them empty;
- user metadata `telegram_id` (base64, as ZITADEL stores metadata), replacing an older one.

Telegram's own user id is the claim `id`; `sub` is something else. A response without that
claim (Google, any other IdP) comes back unchanged.
"""

from __future__ import annotations

import base64
import copy
from typing import Any


def _telegram_claims(response: dict[str, Any]) -> tuple[str, dict[str, Any]] | None:
    raw = (response.get("idpInformation") or {}).get("rawInformation") or {}
    telegram_id = raw.get("id")
    if isinstance(telegram_id, bool) or not isinstance(telegram_id, int | str) or not str(telegram_id).isdigit():
        return None
    return str(telegram_id), raw


def _fill(human: dict[str, Any], telegram_id: str, claims: dict[str, Any], email_domain: str) -> None:
    if not (human.get("email") or {}).get("email"):
        human["email"] = {"email": f"tg{telegram_id}@{email_domain}", "isVerified": True}
    profile = human.setdefault("profile", {})
    profile["givenName"] = profile.get("givenName") or claims.get("given_name") or claims.get("name") or "Telegram"
    profile["familyName"] = profile.get("familyName") or claims.get("family_name") or "-"
    profile["displayName"] = profile.get("displayName") or claims.get("name") or profile["givenName"]
    metadata = [item for item in human.get("metadata") or [] if item.get("key") != "telegram_id"]
    metadata.append({"key": "telegram_id", "value": base64.b64encode(telegram_id.encode()).decode()})
    human["metadata"] = metadata


def patch_intent(response: dict[str, Any], *, email_domain: str) -> dict[str, Any]:
    found = _telegram_claims(response)
    if found is None:
        return response
    telegram_id, claims = found
    patched = copy.deepcopy(response)
    create = patched.get("createUser")
    for human in (patched.get("addHumanUser"), create.get("human") if isinstance(create, dict) else None):
        if isinstance(human, dict):
            _fill(human, telegram_id, claims, email_domain)
    return patched
