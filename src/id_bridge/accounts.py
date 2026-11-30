"""Linking, unlinking and merging accounts: the decisions and the ZITADEL steps (docs/accounts.md).

Decisions are plain functions of `User`/`Intent` snapshots, so every edge case is a unit test.
The steps re-read ZITADEL where it matters and are safe to run twice.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum

from id_bridge import services
from id_bridge.providers import ID_KEYS, Idps
from id_bridge.zitadel_api import OWN_WAYS_IN, Intent, Link, User, Zitadel, ZitadelError

log = logging.getLogger("id_bridge.accounts")

MERGED_SUBS = "merged_subs"
MERGED_INTO = "merged_into"
MERGED_AT = "merged_at"


class LinkDecision(Enum):
    LINK = "link"  # the identity is nobody's: link it here
    ALREADY = "already"  # it is this account's already
    TYPE_TAKEN = "type_taken"  # this account has another identity of that IdP
    MERGE = "merge"  # it is another account's


def decide_link(current: User, intent: Intent) -> LinkDecision:
    if intent.user_id == current.id:
        return LinkDecision.ALREADY
    if intent.user_id:
        return LinkDecision.MERGE
    if any(link.idp_id == intent.idp_id for link in current.links):
        return LinkDecision.TYPE_TAKEN
    return LinkDecision.LINK


def link(api: Zitadel, idps: Idps, user_id: str, intent: Intent) -> None:
    api.add_link(user_id, Link(intent.idp_id, intent.external_id, intent.username))
    provider = idps.provider(intent.idp_id)
    if provider and provider.id_key and (own_id := provider.own_id(intent.raw)):
        api.set_metadata(user_id, provider.id_key, own_id)  # Telegram features on, from now


def can_unlink(user: User, target: Link) -> bool:
    """Only while another way in stays: another IdP, a password or a passkey."""
    others = [item for item in user.links if item != target]
    return bool(others) or bool(user.methods & OWN_WAYS_IN)


def unlink(api: Zitadel, idps: Idps, user: User, target: Link) -> None:
    api.remove_link(user.id, target)
    provider = idps.provider(target.idp_id)
    if provider and provider.id_key and provider.id_key in user.metadata:
        api.remove_metadata(user.id, provider.id_key)  # Telegram features off


class MergeRefused(Exception):
    """Why these two accounts can't be merged; the message is shown as is."""


@dataclass(frozen=True, slots=True)
class MergePlan:
    survivor: User
    alias: User


def plan_merge(current: User, other: User, idps: Idps) -> MergePlan:
    if other.id == current.id:
        raise MergeRefused("Це той самий акаунт.")
    if current.machine or other.machine:
        raise MergeRefused("Службові акаунти не об'єднуються.")
    if not current.active or not other.active:
        raise MergeRefused("Один з акаунтів заблокований або вимкнений, тому об'єднати їх не можна.")
    if current.is_member or other.is_member:
        raise MergeRefused("Один з акаунтів має адміністративні права. Такі акаунти об'єднує лише власник.")
    for idp_id in {item.idp_id for item in current.links} & {item.idp_id for item in other.links}:
        mine = {item.external_id for item in current.links if item.idp_id == idp_id}
        theirs = {item.external_id for item in other.links if item.idp_id == idp_id}
        if mine != theirs:
            label = idps.label(idp_id)
            raise MergeRefused(
                f"В обох акаунтах різні {label}. В акаунті може бути лише один вхід кожного типу: "
                f"спершу відв'яжіть зайвий {label}."
            )
    # The older account stays: most data points at it. On a tie, the one signed in here.
    survivor, alias = (other, current) if other.created < current.created else (current, other)
    return MergePlan(survivor, alias)


def _subs(value: str | None) -> list[str]:
    try:
        items = json.loads(value or "[]")
    except ValueError:
        return []
    return [str(item) for item in items if isinstance(item, str | int)] if isinstance(items, list) else []


def _record_aliases(api: Zitadel, survivor: str, alias: str, survivor_meta: dict, alias_meta: dict) -> list[str]:
    subs = []
    for sub in [*_subs(survivor_meta.get(MERGED_SUBS)), *_subs(alias_meta.get(MERGED_SUBS)), alias]:
        if sub != survivor and sub not in subs:
            subs.append(sub)
    api.set_metadata(survivor, MERGED_SUBS, json.dumps(subs))
    for sub in subs:  # no chains A -> B -> C: every alias points at the survivor
        api.set_metadata(sub, MERGED_INTO, survivor)
    return subs


def _move_links(api: Zitadel, survivor: str, alias: str, alias_links: list[Link]) -> None:
    survivor_links = set(api.links(survivor))
    for item in dict.fromkeys([*alias_links, *api.links(alias)]):
        if item in survivor_links:
            continue
        try:
            api.remove_link(alias, item)  # ZITADEL keeps one user per identity: remove, then add
        except ZitadelError as exc:
            if exc.status != 404:  # already gone: an earlier run removed it
                raise
        api.add_link(survivor, item)


def _move_own_ids(api: Zitadel, survivor: str, alias: str, survivor_meta: dict, alias_meta: dict) -> None:
    for key in ID_KEYS:  # telegram_id, discord_id: they follow their links
        if key in alias_meta:
            if key not in survivor_meta:
                api.set_metadata(survivor, key, alias_meta[key])
            api.remove_metadata(alias, key)


def _unite_grants(api: Zitadel, survivor: str, alias: str) -> None:
    survivor_grants = api.grants(survivor)
    for project, (_, roles) in api.grants(alias).items():
        if project not in survivor_grants:
            api.add_grant(survivor, project, roles)
            continue
        grant_id, current = survivor_grants[project]
        united = sorted(set(current) | set(roles))
        if united != sorted(current):
            api.update_grant(survivor, grant_id, united)


def execute_merge(api: Zitadel, plan: MergePlan, *, alias_links: list[Link] | None = None) -> None:
    """Merge `plan.alias` into `plan.survivor`. Every step can run again after a failure.

    `alias_links`: the alias's links as shown on the confirmation screen. A link removed from the
    alias by an earlier, failed run is no longer in ZITADEL's list; this keeps it in the move.
    """
    survivor, alias = plan.survivor.id, plan.alias.id
    survivor_meta, alias_meta = api.metadata(survivor), api.metadata(alias)
    # Aliases first: once they are recorded, the rest can always be finished.
    subs = _record_aliases(api, survivor, alias, survivor_meta, alias_meta)
    _move_links(api, survivor, alias, alias_links or [])
    _move_own_ids(api, survivor, alias, survivor_meta, alias_meta)
    _unite_grants(api, survivor, alias)  # roles in services: united
    services.unite(api, survivor, survivor_meta, alias_meta)  # «Сервіси»: united too
    # The alias stops signing in, but stays resolvable. Deactivation is what locks it out; ending
    # its sessions on top is best effort (a refusal must not leave the merge stuck halfway).
    try:
        api.end_sessions(alias)
    except ZitadelError as exc:
        if exc.status not in {403, 404}:
            raise
        log.warning("merge %s into %s: sessions not ended: %s", alias, survivor, exc)
    if api.user(alias).active:
        api.deactivate(alias)
    api.set_metadata(alias, MERGED_AT, datetime.now(UTC).isoformat(timespec="seconds"))
    log.info("merged account %s into %s (aliases now %s)", alias, survivor, subs)
