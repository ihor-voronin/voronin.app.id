"""Rewrite ZITADEL's RetrieveIdentityProviderIntent response for sign-ups through our providers.

ZITADEL won't create a human user without an email, and Telegram gives none (Discord gives one
only when the person verified it): Login v2 would stop on a "complete your data" form. This runs
as an Actions v2 response target, before the login app sees the response, and fills in for both
user shapes it carries (`createUser.human` is what Login v2 uses, `addHumanUser` the older one):

- an email when there is none: the provider's verified one, else the service email
  `<prefix><own id>@<email_domain>`, marked verified (it is never mailed);
- the names from the raw claims, only where ZITADEL left them empty;
- user metadata `<kind>_id` (base64, as ZITADEL stores metadata), replacing an older one.

Which provider it is comes from `idpInformation.idpId` (ID_IDPS), never from the claims' shape:
Telegram and Discord both send a numeric `id`. A response from a provider without an own id
(Google), from an unknown IdP or without the id comes back unchanged.
"""

from __future__ import annotations

import base64
import copy
from typing import Any

from id_bridge.providers import TELEGRAM, Provider


def telegram_id_of(raw: dict[str, Any]) -> str | None:
    """Telegram's user id from the IdP's raw claims (`id`; `sub` is something else), or None."""
    return TELEGRAM.own_id(raw)


def _fill(human: dict[str, Any], provider: Provider, own_id: str, raw: dict[str, Any], email_domain: str) -> None:
    if not (human.get("email") or {}).get("email"):
        email = provider.verified_email(raw) or f"{provider.email_prefix or provider.kind}{own_id}@{email_domain}"
        human["email"] = {"email": email, "isVerified": True}
    name = raw.get("name") or raw.get("global_name") or raw.get("username") or raw.get("preferred_username")
    profile = human.setdefault("profile", {})
    profile["givenName"] = profile.get("givenName") or raw.get("given_name") or name or provider.label
    profile["familyName"] = profile.get("familyName") or raw.get("family_name") or "-"
    profile["displayName"] = profile.get("displayName") or name or profile["givenName"]
    metadata = [item for item in human.get("metadata") or [] if item.get("key") != provider.id_key]
    metadata.append({"key": provider.id_key, "value": base64.b64encode(own_id.encode()).decode()})
    human["metadata"] = metadata


def patch_intent(response: dict[str, Any], *, email_domain: str, provider: Provider | None) -> dict[str, Any]:
    if provider is None or provider.id_key is None:
        return response
    raw = (response.get("idpInformation") or {}).get("rawInformation") or {}
    own_id = provider.own_id(raw)
    if own_id is None:
        return response
    patched = copy.deepcopy(response)
    create = patched.get("createUser")
    for human in (patched.get("addHumanUser"), create.get("human") if isinstance(create, dict) else None):
        if isinstance(human, dict):
            _fill(human, provider, own_id, raw, email_domain)
    return patched
