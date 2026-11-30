import json

import pytest

from id_bridge import accounts
from id_bridge.accounts import LinkDecision, MergeRefused, decide_link, execute_merge, plan_merge
from id_bridge.providers import Idps
from id_bridge.zitadel_api import Intent, Link, User, ZitadelError

IDPS = Idps.parse("telegram=tg,google=gg,discord=dc")
PASSWORD = "AUTHENTICATION_METHOD_TYPE_PASSWORD"


class FakeApi:
    """The accounts module's view of ZITADEL: users, links, metadata, grants, sessions."""

    def __init__(self) -> None:
        self.users: dict[str, User] = {}
        self.grant_store: dict[str, dict[str, tuple[str, list[str]]]] = {}
        self.sessions: dict[str, int] = {}
        self.fail_add_link_once = False

    def add(self, user_id: str, created: str, *links: Link, **metadata: str) -> User:
        user = User(id=user_id, state="USER_STATE_ACTIVE", created=created, display_name=user_id.upper(),
                    username=user_id, machine=False, links=list(links), metadata=dict(metadata))  # fmt: skip
        self.users[user_id] = user
        self.sessions[user_id] = 1
        return user

    def user(self, user_id: str) -> User:
        return self.users[user_id]

    def links(self, user_id: str) -> list[Link]:
        return list(self.users[user_id].links)

    def add_link(self, user_id: str, link: Link) -> None:
        if self.fail_add_link_once:
            self.fail_add_link_once = False
            raise ZitadelError("POST", "/links", 503, "unavailable")
        for other in self.users.values():
            if link in other.links:
                raise ZitadelError("POST", "/links", 409, "identity linked to another user")
        self.users[user_id].links.append(link)

    def remove_link(self, user_id: str, link: Link) -> None:
        if link not in self.users[user_id].links:
            raise ZitadelError("DELETE", "/links", 404, "not found")
        self.users[user_id].links.remove(link)

    def metadata(self, user_id: str) -> dict[str, str]:
        return dict(self.users[user_id].metadata)

    def set_metadata(self, user_id: str, key: str, value: str) -> None:
        self.users[user_id].metadata[key] = value

    def remove_metadata(self, user_id: str, key: str) -> None:
        self.users[user_id].metadata.pop(key, None)

    def grants(self, user_id: str) -> dict[str, tuple[str, list[str]]]:
        return dict(self.grant_store.get(user_id, {}))

    def add_grant(self, user_id: str, project_id: str, roles: list[str]) -> None:
        self.grant_store.setdefault(user_id, {})[project_id] = (f"g-{user_id}-{project_id}", roles)

    def update_grant(self, user_id: str, grant_id: str, roles: list[str]) -> None:
        store = self.grant_store[user_id]
        project = next(p for p, (g, _) in store.items() if g == grant_id)
        store[project] = (grant_id, roles)

    def end_sessions(self, user_id: str) -> None:
        self.sessions[user_id] = 0

    def deactivate(self, user_id: str) -> None:
        self.users[user_id].state = "USER_STATE_INACTIVE"


TG_A = Link("tg", "111", "alice_tg")
TG_B = Link("tg", "222", "bob_tg")
GOOGLE_A = Link("gg", "g-1", "a@gmail.com")
DISCORD_A = Link("dc", "803", "nelly")


def intent(link: Link, user_id: str = "", raw: dict | None = None) -> Intent:
    return Intent(link.idp_id, link.external_id, link.username, raw or {"id": link.external_id}, user_id)


# Linking --------------------------------------------------------------------------------------


def test_decide_link():
    api = FakeApi()
    me = api.add("me", "2026-01-01", GOOGLE_A)
    assert decide_link(me, intent(TG_A)) is LinkDecision.LINK
    assert decide_link(me, intent(GOOGLE_A, "me")) is LinkDecision.ALREADY
    assert decide_link(me, intent(Link("gg", "g-2", "b@gmail.com"))) is LinkDecision.TYPE_TAKEN
    assert decide_link(me, intent(TG_A, "other")) is LinkDecision.MERGE


@pytest.mark.parametrize(("link", "key"), [(TG_A, "telegram_id"), (DISCORD_A, "discord_id")])
def test_link_sets_own_id(link, key):
    api = FakeApi()
    api.add("me", "2026-01-01", GOOGLE_A)
    accounts.link(api, IDPS, "me", intent(link, raw={"id": int(link.external_id)}))
    assert link in api.users["me"].links
    assert api.users["me"].metadata[key] == link.external_id


def test_link_google_sets_no_metadata():
    api = FakeApi()
    api.add("me", "2026-01-01", TG_A)
    accounts.link(api, IDPS, "me", intent(GOOGLE_A, raw={"sub": "g-1", "email": "a@gmail.com"}))
    assert api.users["me"].metadata == {}


def test_can_unlink_keeps_a_way_in():
    api = FakeApi()
    only = api.add("only", "2026-01-01", TG_A)
    assert not accounts.can_unlink(only, TG_A)
    two = api.add("two", "2026-01-01", TG_B, GOOGLE_A)
    assert accounts.can_unlink(two, TG_B)
    with_password = api.add("pw", "2026-01-01", DISCORD_A)
    with_password.methods = {PASSWORD}
    assert accounts.can_unlink(with_password, DISCORD_A)


def test_unlink_telegram_turns_features_off():
    api = FakeApi()
    me = api.add("me", "2026-01-01", TG_A, GOOGLE_A, telegram_id="111")
    accounts.unlink(api, IDPS, me, TG_A)
    assert api.users["me"].links == [GOOGLE_A]
    assert "telegram_id" not in api.users["me"].metadata


# Planning a merge ---------------------------------------------------------------------------


def test_older_account_survives_whoever_is_signed_in():
    api = FakeApi()
    older = api.add("older", "2026-01-01T00:00:00Z", GOOGLE_A)
    newer = api.add("newer", "2026-02-01T00:00:00Z", TG_A)
    for current, other in ((newer, older), (older, newer)):
        plan = plan_merge(current, other, IDPS)
        assert (plan.survivor.id, plan.alias.id) == ("older", "newer")


def test_tie_keeps_the_signed_in_account():
    api = FakeApi()
    a = api.add("a", "2026-01-01T00:00:00Z", GOOGLE_A)
    b = api.add("b", "2026-01-01T00:00:00Z", TG_A)
    assert plan_merge(a, b, IDPS).survivor.id == "a"


def test_refusals():
    api = FakeApi()
    me = api.add("me", "2026-01-01", GOOGLE_A, TG_A)
    other_tg = api.add("other", "2026-02-01", TG_B)
    with pytest.raises(MergeRefused, match="різні Telegram"):
        plan_merge(me, other_tg, IDPS)
    with pytest.raises(MergeRefused, match="той самий"):
        plan_merge(me, me, IDPS)
    blocked = api.add("blocked", "2026-02-01", DISCORD_A)
    blocked.state = "USER_STATE_LOCKED"
    with pytest.raises(MergeRefused, match="заблокований"):
        plan_merge(me, blocked, IDPS)
    admin = api.add("admin", "2026-02-01", DISCORD_A)
    admin.is_member = True
    with pytest.raises(MergeRefused, match="адміністративні"):
        plan_merge(me, admin, IDPS)
    robot = api.add("robot", "2026-02-01")
    robot.machine = True
    with pytest.raises(MergeRefused, match="Службові"):
        plan_merge(me, robot, IDPS)


def test_same_identity_on_both_sides_is_not_a_conflict():
    # Can't happen in ZITADEL (one user per identity), but it must not read as "two Telegrams".
    api = FakeApi()
    a = api.add("a", "2026-01-01", TG_A)
    b = api.add("b", "2026-02-01", TG_A, GOOGLE_A)
    assert plan_merge(a, b, IDPS).survivor.id == "a"


# Executing a merge --------------------------------------------------------------------------


def test_merge_moves_everything_and_retires_the_alias():
    api = FakeApi()
    google = api.add("google", "2026-01-01", GOOGLE_A)
    telegram = api.add("telegram", "2026-02-01", TG_A, telegram_id="111")
    api.grant_store = {"google": {"dnd": ("g1", ["player"])},
                       "telegram": {"dnd": ("g2", ["gm"]), "lol": ("g3", ["member"])}}  # fmt: skip
    plan = plan_merge(telegram, google, IDPS)
    execute_merge(api, plan, alias_links=list(telegram.links))
    survivor, alias = api.users["google"], api.users["telegram"]
    assert survivor.links == [GOOGLE_A, TG_A]
    assert alias.links == []
    assert survivor.metadata["telegram_id"] == "111"
    assert "telegram_id" not in alias.metadata
    assert json.loads(survivor.metadata["merged_subs"]) == ["telegram"]
    assert alias.metadata["merged_into"] == "google"
    assert "merged_at" in alias.metadata
    assert not alias.active and api.sessions["telegram"] == 0
    assert survivor.active and api.sessions["google"] == 1
    assert api.grants("google") == {"dnd": ("g1", ["gm", "player"]), "lol": ("g-google-lol", ["member"])}


def test_merge_twice_changes_nothing_more():
    api = FakeApi()
    api.add("google", "2026-01-01", GOOGLE_A)
    telegram = api.add("telegram", "2026-02-01", TG_A, telegram_id="111")
    plan = plan_merge(telegram, api.users["google"], IDPS)
    execute_merge(api, plan)
    before = (list(api.users["google"].links), dict(api.users["google"].metadata))
    execute_merge(api, plan)
    after = (list(api.users["google"].links), dict(api.users["google"].metadata))
    assert before[0] == after[0]
    assert before[1] == after[1]


def test_merge_resumes_a_link_removed_by_a_failed_run():
    api = FakeApi()
    api.add("google", "2026-01-01", GOOGLE_A)
    telegram = api.add("telegram", "2026-02-01", TG_A)
    snapshot = list(telegram.links)
    plan = plan_merge(telegram, api.users["google"], IDPS)
    api.fail_add_link_once = True
    with pytest.raises(ZitadelError):
        execute_merge(api, plan, alias_links=snapshot)
    assert TG_A not in api.users["google"].links and TG_A not in api.users["telegram"].links  # in between
    execute_merge(api, plan, alias_links=snapshot)
    assert TG_A in api.users["google"].links


def test_third_account_points_all_aliases_at_the_survivor():
    api = FakeApi()
    api.add("oldest", "2026-01-01", GOOGLE_A)
    api.add("first_alias", "2025-12-01")  # merged into "middle" earlier
    middle = api.add("middle", "2026-02-01", TG_A, merged_subs='["first_alias"]')
    api.users["first_alias"].metadata["merged_into"] = "middle"
    plan = plan_merge(middle, api.users["oldest"], IDPS)
    execute_merge(api, plan)
    assert json.loads(api.users["oldest"].metadata["merged_subs"]) == ["first_alias", "middle"]
    assert api.users["first_alias"].metadata["merged_into"] == "oldest"
    assert api.users["middle"].metadata["merged_into"] == "oldest"


def test_merge_finishes_when_sessions_cannot_be_ended(monkeypatch):
    api = FakeApi()
    api.add("google", "2026-01-01", GOOGLE_A)
    telegram = api.add("telegram", "2026-02-01", TG_A)

    def refused(user_id: str) -> None:
        raise ZitadelError("POST", "/v2/sessions/search", 403, "No matching permissions found")

    monkeypatch.setattr(api, "end_sessions", refused)
    execute_merge(api, plan_merge(telegram, api.users["google"], IDPS))
    assert not api.users["telegram"].active
    assert TG_A in api.users["google"].links


def test_merge_unites_the_services():
    api = FakeApi()
    google = api.add("google", "2026-01-01", GOOGLE_A, service_dnd="2026-05-01T00:00:00Z|2026-06-01T00:00:00Z")
    telegram = api.add("telegram", "2026-02-01", TG_A, telegram_id="111",
                       service_dnd="2026-03-01T00:00:00Z|2026-04-01T00:00:00Z",
                       service_homebrew="2026-07-01T00:00:00Z|2026-07-01T00:00:00Z")  # fmt: skip
    execute_merge(api, plan_merge(telegram, google, IDPS), alias_links=list(telegram.links))
    survivor = api.users["google"].metadata
    assert survivor["service_dnd"] == "2026-03-01T00:00:00Z|2026-06-01T00:00:00Z"
    assert survivor["service_homebrew"] == "2026-07-01T00:00:00Z|2026-07-01T00:00:00Z"
