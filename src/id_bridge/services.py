"""The voronin.app services a person has signed in to through id.voronin.app.

ZITADEL writes the event `oidc_session.added` (user, client, time) whenever a site gets tokens for
someone. The async event target `bridge-service` brings it here, and the bridge keeps one user
metadata entry per service: `service_<slug>` = "<first sign-in>|<last sign-in>" (RFC 3339, UTC).
The account page lists them in «Сервіси» (with the person's roles there), a merge unites them, and
`id-configure --backfill-services` fills them in from ZITADEL's event history.

Which client is which service: `ID_SERVICES` (written by id-configure: `dnd=<client id>,…`). The
account page's own client is not a service. Names, hosts and icons come from the brand's
tokens/projects.json (static/projects.json).
"""

from __future__ import annotations

import base64
import json
import logging
from dataclasses import dataclass
from datetime import UTC, date, datetime
from functools import cache
from importlib.resources import files
from typing import Any, Protocol
from zoneinfo import ZoneInfo

log = logging.getLogger("id_bridge.services")

PREFIX = "service_"
KYIV = ZoneInfo("Europe/Kyiv")
MONTHS = ("січня", "лютого", "березня", "квітня", "травня", "червня", "липня", "серпня", "вересня", "жовтня",
          "листопада", "грудня")  # fmt: skip


class MetadataApi(Protocol):
    def metadata(self, user_id: str) -> dict[str, str]: ...
    def set_metadata(self, user_id: str, key: str, value: str) -> None: ...


@dataclass(frozen=True, slots=True)
class Project:
    slug: str
    name: str
    host: str
    accent: str | None = None  # the project's own colour (the ServiceBadge dot on the sign-in page)

    @property
    def icon(self) -> str:
        return f"project-{self.slug}.svg"

    @property
    def url(self) -> str:
        return f"https://{self.host}/"


@cache
def projects() -> dict[str, Project]:
    """slug -> Project, from voronin.app.brand tokens/projects.json (copied to static/)."""
    data = json.loads(files("id_bridge").joinpath("static", "projects.json").read_text(encoding="utf-8"))
    return {p["slug"]: Project(p["slug"], p["name"], p["host"], (p.get("colors") or {}).get("accent"))
            for p in data["projects"]}  # fmt: skip


def project_by_host(host: str) -> Project | None:
    return next((p for p in projects().values() if p.host == host), None)


def parse_map(value: str) -> dict[str, str]:
    """`dnd=401…,homebrew=401…` (ID_SERVICES) -> client id -> slug."""
    pairs = (item.split("=", 1) for item in value.split(",") if "=" in item)
    return {client.strip(): slug.strip() for slug, client in pairs if slug.strip() and client.strip()}


def format_map(clients: dict[str, str]) -> str:
    """slug -> client id, as ID_SERVICES."""
    return ",".join(f"{slug}={client}" for slug, client in sorted(clients.items()))


def _stamp(at: datetime) -> str:
    return at.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def span(value: str | None) -> tuple[datetime, datetime] | None:
    """A metadata value "<first>|<last>" -> (first, last)."""
    first, _, last = (value or "").partition("|")
    a, b = _parse(first), _parse(last or first)
    return (a, b) if a and b else None


def widen(value: str | None, *moments: datetime) -> str:
    """The span `value` widened to cover `moments`: the earliest first, the latest last."""
    known = span(value)
    times = [*(known or ()), *moments]
    return f"{_stamp(min(times))}|{_stamp(max(times))}"


def seen(metadata: dict[str, str]) -> dict[str, tuple[datetime, datetime]]:
    """slug -> (first, last) for every service in a user's metadata."""
    result = {}
    for key, value in metadata.items():
        if key.startswith(PREFIX) and (s := span(value)):
            result[key.removeprefix(PREFIX)] = s
    return result


def record(api: MetadataApi, user_id: str, slug: str, at: datetime) -> None:
    key = f"{PREFIX}{slug}"
    current = api.metadata(user_id).get(key)
    value = widen(current, at)
    if value != current:
        api.set_metadata(user_id, key, value)


def unite(api: MetadataApi, survivor: str, survivor_meta: dict[str, str], alias_meta: dict[str, str]) -> None:
    """A merge: the survivor's services cover the alias's too (earliest first, latest last)."""
    for slug, (first, last) in seen(alias_meta).items():
        key = f"{PREFIX}{slug}"
        value = widen(survivor_meta.get(key), first, last)
        if value != survivor_meta.get(key):
            api.set_metadata(survivor, key, value)


def event_sign_in(body: dict[str, Any]) -> tuple[str, str, datetime] | None:
    """(user id, client id, time) from an Actions v2 event call for `oidc_session.added`.

    ZITADEL sends the event's own payload as `event_payload`: JSON bytes, which Go's encoding
    turns into base64; an object is taken as it is too."""
    raw = body.get("event_payload")
    if isinstance(raw, str):
        try:
            raw = json.loads(base64.b64decode(raw))
        except (ValueError, TypeError):
            return None
    if not isinstance(raw, dict):
        return None
    user, client = str(raw.get("userID") or ""), str(raw.get("clientID") or "")
    at = _parse(str(body.get("created_at") or raw.get("authTime") or "")) or datetime.now(UTC)
    return (user, client, at) if user and client else None


def human_day(moment: datetime, today: date) -> str:
    """«сьогодні», «вчора», «30 листопада», «12 березня 2025» (Kyiv time)."""
    day = moment.astimezone(KYIV).date()
    if day == today:
        return "сьогодні"
    if (today - day).days == 1:
        return "вчора"
    text = f"{day.day} {MONTHS[day.month - 1]}"
    return text if day.year == today.year else f"{text} {day.year}"


def today_in_kyiv(now: datetime | None = None) -> date:
    return (now or datetime.now(UTC)).astimezone(KYIV).date()
