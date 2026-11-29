"""The sign-in providers id.voronin.app knows, and which of them this instance has.

Adding a provider (Discord is the worked example) is one `Provider` here plus its IdP in
`id-configure`. Everything else follows from this table: the account page's "Прив'язати …"
buttons, "one method of each type" in merges, the service email for providers without one,
and the `<kind>_id` metadata and claim for providers whose own user id services need
(Telegram: chat_id and groups; Discord: guild roles, DMs).

`ID_IDPS` (prod.env, written by id-configure) maps them to this instance's IdP ids:
`telegram=401…,google=401…,discord=401…`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class Provider:
    kind: str
    label: str
    # Metadata key and token claim with the provider's own user id (None: services don't need it).
    id_key: str | None = None
    # Prefix of the service email `<prefix><own id>@users.id.voronin.app` for a sign-up without
    # a usable email (ZITADEL creates no user without one). None: the provider always gives one.
    email_prefix: str | None = None

    def own_id(self, raw: dict[str, Any]) -> str | None:
        """The provider's user id from its raw claims: `id` for Telegram and Discord (`sub` is not it)."""
        if self.id_key is None:
            return None
        value = raw.get("id")
        if isinstance(value, bool) or not isinstance(value, int | str) or not str(value).isdigit():
            return None
        return str(value)

    def verified_email(self, raw: dict[str, Any]) -> str | None:
        """An email the provider vouches for (Discord: `email` with `verified: true`)."""
        email = raw.get("email")
        if isinstance(email, str) and "@" in email and raw.get("verified") is True:
            return email
        return None


TELEGRAM = Provider("telegram", "Telegram", id_key="telegram_id", email_prefix="tg")
GOOGLE = Provider("google", "Google")
DISCORD = Provider("discord", "Discord", id_key="discord_id", email_prefix="discord")
KNOWN = {provider.kind: provider for provider in (TELEGRAM, GOOGLE, DISCORD)}
ID_KEYS = tuple(provider.id_key for provider in KNOWN.values() if provider.id_key)


@dataclass(frozen=True, slots=True)
class Idps:
    """This instance's IdPs: IdP id -> provider, in the order the account page shows them."""

    by_id: dict[str, Provider]

    @classmethod
    def parse(cls, value: str) -> Idps:
        by_id = {}
        for item in value.split(","):
            kind, _, idp_id = item.strip().partition("=")
            if kind in KNOWN and idp_id.strip():
                by_id[idp_id.strip()] = KNOWN[kind]
        return cls(by_id)

    def format(self) -> str:
        return ",".join(f"{provider.kind}={idp_id}" for idp_id, provider in self.by_id.items())

    def provider(self, idp_id: str) -> Provider | None:
        return self.by_id.get(idp_id)

    def idp_id(self, kind: str) -> str | None:
        return next((idp_id for idp_id, provider in self.by_id.items() if provider.kind == kind), None)

    def label(self, idp_id: str) -> str:
        provider = self.provider(idp_id)
        return provider.label if provider else "Інший вхід"
