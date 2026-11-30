import html
import re
from datetime import UTC, datetime
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi.testclient import TestClient
from test_accounts import GOOGLE_A, IDPS, TG_A, TG_B, FakeApi

from id_bridge import account_web, signed
from id_bridge.account_web import LOGIN_COOKIE, SESSION_COOKIE, Context, Oidc, account_context
from id_bridge.app import app
from id_bridge.zitadel_api import Intent, Link, ZitadelError

KEY = b"cookie-key-for-tests"
NOW = 1_800_000_000.0


class WebApi(FakeApi):
    """FakeApi plus the intent calls; an intent resolves to whatever the test put in `next_intent`."""

    def __init__(self) -> None:
        super().__init__()
        self.next_intent: Intent | None = None
        self.started: list[str] = []
        self.role_store: dict[str, list[tuple[str, list[str]]]] = {}
        self.passwords: dict[str, str] = {}
        self.rules = {"minLength": "8", "requiresUppercase": True, "requiresLowercase": True, "requiresNumber": True,
                      "requiresSymbol": True}  # fmt: skip

    def roles(self, user_id: str) -> list[tuple[str, list[str]]]:
        return list(self.role_store.get(user_id, []))

    def password_rules(self) -> dict:
        return dict(self.rules)

    def set_name(self, user_id: str, given: str, family: str, display: str) -> None:
        user = self.users[user_id]
        user.given_name, user.family_name, user.display_name = given, family or "-", display

    def set_password(self, user_id: str, current: str, new: str) -> None:
        if self.passwords.get(user_id) != current:
            raise ZitadelError("POST", "/password", 400, "Password is invalid (COMMAND-3M0fs)")
        self.passwords[user_id] = new

    def start_intent(self, idp_id: str, success_url: str, failure_url: str) -> tuple[str, str]:
        intent_id = f"9{len(self.started)}"
        self.started.append(idp_id)
        self.intent_urls = (success_url, failure_url)
        return f"https://idp.example/auth?state={intent_id}", intent_id

    def retrieve_intent(self, intent_id: str, token: str) -> Intent:
        assert token == "intent-token"
        assert self.next_intent is not None
        return self.next_intent


class FakeOidc:
    def __init__(self) -> None:
        self.sub = "me"

    def authorize_url(self, *, state: str, nonce: str, verifier: str, fresh: bool, login_hint: str = "") -> str:
        return f"https://id.example/authorize?state={state}&fresh={int(fresh)}&hint={login_hint}"

    def exchange(self, code: str, verifier: str, nonce: str) -> dict:
        assert code == "the-code"
        return {"sub": self.sub, "auth_time": int(NOW), "nonce": nonce}, f"id-token-of-{self.sub}"

    def end_session_url(self, id_token_hint: str = "") -> str:
        return f"https://id.example/end_session?hint={id_token_hint}"


@pytest.fixture
def api() -> WebApi:
    return WebApi()


@pytest.fixture
def client(api, monkeypatch):
    monkeypatch.setattr(account_web, "now", lambda: NOW)
    context = Context(api=api, oidc=FakeOidc(), idps=IDPS, cookie_key=KEY, base_url="https://id.example")
    app.dependency_overrides[account_context] = lambda: context
    yield TestClient(app, base_url="https://testserver", follow_redirects=False)
    app.dependency_overrides.clear()


def sign_in(client: TestClient, sub: str = "me", auth_time: float = NOW, **extra) -> str:
    csrf = "csrf-token"
    value = signed.dumps({"sub": sub, "auth_time": int(auth_time), "csrf": csrf, **extra}, KEY, max_age=3600, now=NOW)
    client.cookies.set(SESSION_COOKIE, value, domain="testserver.local")
    return csrf


def session_of(client: TestClient) -> dict | None:
    return signed.loads(client.cookies.get(SESSION_COOKIE, domain="testserver.local"), KEY, now=NOW)


def text(response) -> str:
    return html.unescape(response.text)


# Sign-in ------------------------------------------------------------------------------------


def test_account_needs_sign_in(client):
    response = client.get("/account")
    assert response.status_code == 303
    assert response.headers["location"].startswith("/account/login")


def test_login_round_trip(client, api):
    api.add("me", "2026-01-01T00:00:00Z", GOOGLE_A)
    start = client.get("/account/login?next=/account")
    state = parse_qs(urlparse(start.headers["location"]).query)["state"][0]
    done = client.get(f"/account/callback?code=the-code&state={state}")
    assert done.status_code == 303 and done.headers["location"] == "/account"
    assert session_of(client)["sub"] == "me"
    assert session_of(client)["id_token"] == "id-token-of-me"  # the logout hint
    page = client.get("/account")
    assert page.status_code == 200
    assert "a@gmail.com" in text(page)
    rows = text(page).split("Прив'язані акаунти</h2>")[1].split("Є ще один акаунт?")[0]
    # Google is linked: shown as linked (with whose it is), not offered; Telegram and Discord are offered.
    assert rows.count("Прив'язати</button>") == 2
    assert rows.count("vo-status-ok\">Прив'язано") == 1 and "a@gmail.com" in rows
    assert rows.index("Google") < rows.index("Telegram") < rows.index("Discord")  # the brand's order
    assert "Є ще один акаунт?" in text(page)


def test_callback_with_wrong_state_refused(client):
    client.get("/account/login")
    response = client.get("/account/callback?code=the-code&state=forged")
    assert response.status_code == 400
    assert session_of(client) is None


def test_login_next_only_inside_account(client):
    client.get("/account/login?next=https://evil.example/")
    pending = signed.loads(client.cookies.get(LOGIN_COOKIE, domain="testserver.local"), KEY, now=NOW)
    assert pending["next"] == "/account"


def test_not_configured(monkeypatch):
    app.dependency_overrides[account_context] = lambda: None
    try:
        assert TestClient(app, base_url="https://testserver").get("/account").status_code == 503
    finally:
        app.dependency_overrides.clear()


def test_merged_away_account_signs_out(client, api):
    me = api.add("me", "2026-01-01", GOOGLE_A)
    me.state = "USER_STATE_INACTIVE"
    sign_in(client)
    response = client.get("/account")
    assert "об'єднано" in text(response)
    assert session_of(client) is None


# Linking ------------------------------------------------------------------------------------


def start_link(client: TestClient, csrf: str, kind: str = "telegram") -> str:
    response = client.post("/account/link", data={"kind": kind, "csrf": csrf})
    assert response.status_code == 303
    return parse_qs(urlparse(response.headers["location"]).query)["state"][0]


def test_link_telegram(client, api):
    api.add("me", "2026-01-01", GOOGLE_A)
    csrf = sign_in(client)
    intent_id = start_link(client, csrf)
    api.next_intent = Intent("tg", "111", "alice_tg", {"id": 111}, "")
    response = client.get(f"/account/link/done?id={intent_id}&token=intent-token")
    assert response.headers["location"] == "/account?done=linked"
    assert TG_A in api.users["me"].links
    assert api.users["me"].metadata["telegram_id"] == "111"
    assert "intent" not in session_of(client)


def test_link_needs_csrf_and_same_site(client, api):
    api.add("me", "2026-01-01", GOOGLE_A)
    sign_in(client)
    assert client.post("/account/link", data={"kind": "telegram", "csrf": "wrong"}).status_code == 403
    cross = client.post("/account/link", data={"kind": "telegram", "csrf": "csrf-token"},
                        headers={"Sec-Fetch-Site": "cross-site"})  # fmt: skip
    assert cross.status_code == 403
    assert api.started == []


def test_link_callback_of_another_intent_refused(client, api):
    # Someone started linking *their* Telegram and sent us the callback link.
    api.add("me", "2026-01-01", GOOGLE_A)
    csrf = sign_in(client)
    start_link(client, csrf)
    api.next_intent = Intent("tg", "666", "attacker", {"id": 666}, "")
    response = client.get("/account/link/done?id=attacker-intent&token=intent-token")
    assert response.status_code == 400
    assert api.users["me"].links == [GOOGLE_A]


def test_link_callback_too_late_refused(client, api, monkeypatch):
    api.add("me", "2026-01-01", GOOGLE_A)
    csrf = sign_in(client)
    intent_id = start_link(client, csrf)
    monkeypatch.setattr(account_web, "now", lambda: NOW + 601)
    client.cookies.set(
        SESSION_COOKIE, signed.dumps(session_of(client), KEY, max_age=3600, now=NOW + 601), domain="testserver.local"
    )
    api.next_intent = Intent("tg", "111", "alice_tg", {"id": 111}, "")
    assert client.get(f"/account/link/done?id={intent_id}&token=intent-token").status_code == 400
    assert api.users["me"].links == [GOOGLE_A]


def test_link_second_telegram_refused(client, api):
    api.add("me", "2026-01-01", TG_A)
    csrf = sign_in(client)
    intent_id = start_link(client, csrf)
    api.next_intent = Intent("tg", "222", "bob_tg", {"id": 222}, "")
    response = client.get(f"/account/link/done?id={intent_id}&token=intent-token")
    assert "Спершу відв'яжіть" in text(response)
    assert api.users["me"].links == [TG_A]


# Merging ------------------------------------------------------------------------------------


def go_to_merge(client: TestClient, api: WebApi) -> None:
    """Signed in as the newer Telegram account, linking the Google of the older one."""
    api.add("older", "2026-01-01T00:00:00Z", GOOGLE_A)
    api.add("me", "2026-02-01T00:00:00Z", TG_A, telegram_id="111")
    csrf = sign_in(client)
    intent_id = start_link(client, csrf, "google")
    api.next_intent = Intent("gg", "g-1", "a@gmail.com", {"sub": "g-1"}, "older")
    response = client.get(f"/account/link/done?id={intent_id}&token=intent-token")
    assert response.headers["location"] == "/account/merge"


def test_merge_screen_then_merge_into_the_older_account(client, api):
    go_to_merge(client, api)
    screen = client.get("/account/merge")
    assert screen.status_code == 200
    assert "Об'єднати акаунти?" in text(screen) and "OLDER" in text(screen) and "ME" in text(screen)
    response = client.post("/account/merge", data={"csrf": "csrf-token"})
    assert response.status_code == 200
    assert "Акаунти об'єднано" in text(response)
    assert session_of(client) is None  # "me" is gone: sign in again, into "older"
    assert api.users["older"].links == [GOOGLE_A, TG_A]
    assert api.users["older"].metadata["telegram_id"] == "111"
    assert not api.users["me"].active


def test_merge_needs_a_fresh_sign_in(client, api):
    go_to_merge(client, api)
    client.cookies.set(SESSION_COOKIE, signed.dumps({**session_of(client), "auth_time": int(NOW - 3000)}, KEY,
                                                     max_age=3600, now=NOW), domain="testserver.local")  # fmt: skip
    assert "Підтвердити вхід" in text(client.get("/account/merge"))
    response = client.post("/account/merge", data={"csrf": "csrf-token"})
    assert response.status_code == 303 and "fresh=1" in response.headers["location"]
    assert api.users["me"].active


def test_merge_refused_for_two_telegrams(client, api):
    api.add("older", "2026-01-01", GOOGLE_A, TG_B)
    api.add("me", "2026-02-01", TG_A)
    csrf = sign_in(client)
    intent_id = start_link(client, csrf, "google")
    api.next_intent = Intent("gg", "g-1", "a@gmail.com", {}, "older")
    response = client.get(f"/account/link/done?id={intent_id}&token=intent-token")
    assert "різні Telegram" in text(response)
    assert "merge" not in session_of(client)


def test_merge_cancel(client, api):
    go_to_merge(client, api)
    response = client.post("/account/merge/cancel", data={"csrf": "csrf-token"})
    assert response.headers["location"] == "/account"
    assert "merge" not in session_of(client)
    assert api.users["me"].active


def test_merge_retry_after_failure(client, api):
    go_to_merge(client, api)
    api.fail_add_link_once = True
    failed = client.post("/account/merge", data={"csrf": "csrf-token"})
    assert failed.status_code == 502 and "Спробувати ще раз" in text(failed)
    done = client.post("/account/merge", data={"csrf": "csrf-token"})
    assert "Акаунти об'єднано" in text(done)
    assert TG_A in api.users["older"].links


# Unlinking ----------------------------------------------------------------------------------


def test_unlink_only_way_in_refused(client, api):
    api.add("me", "2026-01-01", TG_A)
    csrf = sign_in(client)
    response = client.post("/account/unlink", data={"idp_id": "tg", "external_id": "111", "csrf": csrf})
    assert "єдиний спосіб входу" in text(response)
    assert api.users["me"].links == [TG_A]


def test_unlink(client, api):
    api.add("me", "2026-01-01", TG_A, GOOGLE_A, telegram_id="111")
    csrf = sign_in(client)
    response = client.post("/account/unlink", data={"idp_id": "tg", "external_id": "111", "csrf": csrf})
    assert response.headers["location"] == "/account?done=unlinked"
    assert api.users["me"].links == [GOOGLE_A]
    assert "telegram_id" not in api.users["me"].metadata


def test_logout(client, api):
    csrf = sign_in(client, id_token="id-token-of-me")
    response = client.post("/account/logout", data={"csrf": csrf})
    # The id_token from sign-in goes as the hint: ZITADEL ends that session without a picker page.
    assert response.headers["location"] == "https://id.example/end_session?hint=id-token-of-me"
    assert session_of(client) is None


def test_end_session_url_carries_the_hint():
    oidc = Oidc(httpx.Client(), "https://id.example", "client-1")
    with_hint = parse_qs(urlparse(oidc.end_session_url("tok")).query)
    assert with_hint == {"client_id": ["client-1"], "id_token_hint": ["tok"],
                         "post_logout_redirect_uri": ["https://id.example/account/signed-out"]}  # fmt: skip
    assert "id_token_hint" not in oidc.end_session_url()


def test_unknown_link_ignored(client, api):
    api.add("me", "2026-01-01", TG_A, GOOGLE_A)
    csrf = sign_in(client)
    other = Link("tg", "999", "x")
    response = client.post("/account/unlink", data={"idp_id": other.idp_id, "external_id": other.external_id,
                                                    "csrf": csrf})  # fmt: skip
    assert response.headers["location"] == "/account"


def test_everything_linked_still_explains_merging(client, api):
    api.add("me", "2026-01-01", TG_A, GOOGLE_A, Link("dc", "803", "nelly"))
    sign_in(client)
    page = text(client.get("/account"))
    assert "Входьте будь-яким з них: це той самий акаунт." in page
    rows = page.split("Прив'язані акаунти</h2>")[1].split("Є ще один акаунт?")[0]
    assert "Прив'язати</button>" not in rows and rows.count("vo-status-ok\">Прив'язано") == 3


def test_account_page_dates_and_the_only_way_in(client, api):
    api.add("me", "2026-03-12T10:00:00Z", TG_A)
    sign_in(client)
    page = text(client.get("/account"))
    assert "створений 12 березня 2026" in page and "2026-03-12" not in page
    # The last way in can't be unlinked: no unlink form, a disabled button with the reason next to it.
    assert 'action="/account/unlink"' not in page
    assert "disabled" in page and "Це єдиний спосіб входу" in page


def test_notice_after_an_action(client, api):
    api.add("me", "2026-01-01", TG_A, GOOGLE_A)
    sign_in(client)
    page = text(client.get("/account?done=linked"))
    assert 'class="vo-notice vo-notice-ok" role="status"' in page and "Спосіб входу прив'язано" in page
    assert 'role="status"' not in text(client.get("/account?done=nonsense"))


def test_state_pages_are_notices(client):
    client.get("/account/login")
    failed = text(client.get("/account/callback?code=the-code&state=forged"))
    assert 'vo-notice-error" role="alert"' in failed and "Вхід не вдався або застарів" in failed
    signed_out = text(client.get("/account/signed-out"))
    assert 'vo-notice-info" role="status"' in signed_out and "Ви вийшли" in signed_out
    assert 'href="/account/login"' in signed_out


def test_telegram_logo_asset(client):
    response = client.get("/account/assets/telegram-logo.svg")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("image/svg+xml")
    assert response.content.startswith(b"<svg") and b"<script" not in response.content
    assert client.get("/account/assets/../app.py").status_code == 404
    assert client.get("/account/assets/other.svg").status_code == 404


def test_brand_assets(client):
    icon = client.get("/account/assets/iv.svg")
    assert icon.status_code == 200 and icon.headers["content-type"].startswith("image/svg+xml")
    for weight in (400, 500, 600):
        font = client.get(f"/account/assets/onest-cyrillic-{weight}-normal.woff2")
        assert font.status_code == 200 and font.headers["content-type"] == "font/woff2"
        assert font.content.startswith(b"wOF2")
    for name in ("tokens.css", "components.css"):
        css = client.get(f"/account/assets/{name}")
        assert css.status_code == 200 and css.headers["content-type"].startswith("text/css")
    assert "--accent: #6ad7e5" in client.get("/account/assets/tokens.css").text
    assert client.get("/account/assets/voronin-app-logo.svg").content.startswith(b"<svg")


# Sections: password and security, roles, administration ---------------------------------------

PASSWORD = "AUTHENTICATION_METHOD_TYPE_PASSWORD"


def owner(api: WebApi, *extra_methods: str):
    user = api.add("me", "2026-01-01", GOOGLE_A)
    user.methods = {PASSWORD, *extra_methods}
    user.is_member, user.admin_roles = True, ["IAM_OWNER", "ORG_OWNER"]
    api.passwords["me"] = "Old-pass-1!"
    return user


def test_idp_account_sees_no_password_section_no_admin(client, api):
    api.add("me", "2026-01-01", TG_A)
    sign_in(client)
    page = text(client.get("/account"))
    assert 'id="linked"' in page and 'id="services"' in page
    assert 'id="security"' not in page and 'action="/account/password"' not in page
    assert 'id="admin"' not in page and "/ui/console" not in page
    # No service yet: the empty state with one way in, not a hidden section.
    assert "Ще жодного сервісу" in page and 'href="https://dnd.voronin.app/"' in page
    assert page.index('href="#services"') < page.index('href="#linked"')  # the first section


def test_password_section_for_a_console_user_without_admin_parts(client, api):
    user = api.add("me", "2026-01-01")
    user.methods = {PASSWORD}
    sign_in(client)
    page = text(client.get("/account"))
    assert 'id="security"' in page and 'action="/account/password"' in page
    assert "Щонайменше 8 символів: великі й малі літери, цифра, символ." in page
    # Passkeys and two-factor: admins only for now.
    assert "Ключі доступу" not in page and "Двофакторна" not in page and "/ui/console" not in page
    # The password is not a row among the linked accounts any more.
    rows = page.split("Прив'язані акаунти</h2>")[1].split("Є ще один акаунт?")[0]
    assert ">Пароль<" not in rows


def test_owner_sees_security_roles_and_the_console(client, api):
    owner(api, "AUTHENTICATION_METHOD_TYPE_TOTP")
    api.role_store["me"] = [("dnd.voronin.app", ["gm"]), ("ZITADEL", ["console"])]
    sign_in(client)
    page = text(client.get("/account"))
    assert "Ключі доступу" in page and 'vo-status-off">Не налаштовано' in page
    assert 'vo-status-ok">Застосунок-автентифікатор' in page
    roles = page.split('id="services-h"')[1].split('id="linked"')[0]
    # A service: its name, address and favicon; a known role key in people's words.
    assert "Лист персонажа" in roles and "dnd.voronin.app" in roles and "project-dnd.svg" in roles
    assert 'vo-tag vo-tag-accent">Майстер' in roles
    assert 'vo-tag vo-tag-accent">Адміністратор' in roles and "project-id.svg" in roles
    assert ">console<" not in roles  # the console's own project is plumbing, not a role to show
    assert "vo-card-owner" in page and "vo-tag-owner" in page
    assert 'id="admin"' in page and 'href="/ui/console/"' in page


def test_change_password(client, api):
    owner(api)
    csrf = sign_in(client)
    form = {"csrf": csrf, "current": "Old-pass-1!", "new": "New-pass-2?", "repeat": "New-pass-2?"}
    response = client.post("/account/password", data=form)
    assert response.headers["location"] == "/account?done=password#security"
    assert api.passwords["me"] == "New-pass-2?"


def test_change_password_errors_per_field(client, api):
    owner(api)
    csrf = sign_in(client)
    weak = client.post("/account/password", data={"csrf": csrf, "current": "Old-pass-1!", "new": "short",
                                                    "repeat": "other"})  # fmt: skip
    assert weak.status_code == 400
    page = text(weak)
    assert 'id="pw-new-err"' in page and "Потрібно щонайменше 8 символів, велику літеру, цифру, символ" in page
    # The mismatch is under the repeat field, not in the new password's error.
    assert 'id="pw-repeat-err">Паролі не збігаються.' in page
    # The notice is in the password card, next to the fields, and the first wrong field has the focus.
    form = page.split('action="/account/password"')[1]
    assert "Пароль не змінено" in form and "Пароль не змінено" not in page.split('action="/account/password"')[0]
    assert 'id="pw-current"' not in page.split("autofocus")[0].rsplit("<input", 1)[1]
    assert page.split("autofocus")[0].rsplit("<input", 1)[1].count('id="pw-new"') == 1
    assert api.passwords["me"] == "Old-pass-1!"
    wrong = text(client.post("/account/password", data={"csrf": csrf, "current": "nope", "new": "New-pass-2?",
                                                          "repeat": "New-pass-2?"}))  # fmt: skip
    assert 'id="pw-current-err"' in wrong and "Поточний пароль не підходить." in wrong


def test_change_password_refused_without_a_password_or_csrf(client, api):
    api.add("me", "2026-01-01", TG_A)
    csrf = sign_in(client)
    form = {"csrf": csrf, "current": "x", "new": "New-pass-2?", "repeat": "New-pass-2?"}
    assert client.post("/account/password", data=form).status_code == 400
    owner_api = api.users["me"]
    owner_api.methods = {PASSWORD}
    assert client.post("/account/password", data=form | {"csrf": "forged"}).status_code == 403


# The console gate ------------------------------------------------------------------------------


def test_gate_sends_a_stranger_to_sign_in_and_back(client, api):
    response = client.get("/account/gate/console", headers={"X-Forwarded-Uri": "/ui/console/users/me?id=general"})
    assert response.status_code == 303
    assert parse_qs(urlparse(response.headers["location"]).query)["next"] == ["/ui/console/users/me?id=general"]
    sign_in(client)  # a cookie from before the gate: no `admin` in it, so sign in again
    assert client.get("/account/gate/console").status_code == 303


def test_gate_lets_the_admin_in_and_refuses_others(client, api):
    sign_in(client, admin=True)
    assert client.get("/account/gate/console", headers={"Sec-Fetch-Dest": "document"}).status_code == 204
    sign_in(client, admin=False)
    refused = client.get("/account/gate/console", headers={"Sec-Fetch-Dest": "document"})
    assert refused.status_code == 403 and "лише для адміністратора voronin.app" in text(refused)
    assert 'class="vo-status-page"' in text(refused)
    assert 'href="https://id.voronin.app/account"' in text(refused)  # «Мій акаунт»
    # Scripts and data of the console are not pages: ZITADEL's own role check guards the data.
    assert client.get("/account/gate/console", headers={"Sec-Fetch-Dest": "script"}).status_code == 204


def test_sign_in_records_whether_an_admin(client, api):
    owner(api)
    start = client.get("/account/login?next=/ui/console/&idp=1")
    state = parse_qs(urlparse(start.headers["location"]).query)["state"][0]
    done = client.get(f"/account/callback?code=the-code&state={state}")
    assert done.headers["location"] == "/ui/console/"
    assert session_of(client)["admin"] is True


def test_login_next_only_account_or_console(client):
    for bad in ("https://evil.example/", "//evil.example/ui/console/", "/ui/consolex", r"/ui/console/\evil"):
        response = client.get("/account/login", params={"next": bad})
        cookie = signed.loads(client.cookies.get(LOGIN_COOKIE, domain="testserver.local"), KEY, now=NOW)
        assert cookie["next"] == "/account", bad
        assert response.status_code == 303


def test_unknown_role_key_shows_quiet_and_mono(client, api):
    api.add("me", "2026-01-01", TG_A)
    api.role_store["me"] = [("lol.voronin.app", ["captain"]), ("other-project", ["x"])]
    sign_in(client)
    roles = text(client.get("/account")).split('id="services-h"')[1].split('id="linked"')[0]
    assert "Арена" in roles and 'vo-tag vo-tag-quiet vo-mono">captain' in roles
    assert "other-project" in roles and "service.svg" in roles  # the neutral icon


def test_page_script_and_project_icons(client):
    script = client.get("/account/assets/account.js")
    assert script.status_code == 200 and script.headers["content-type"].startswith("text/javascript")
    for slug in ("id", "dnd", "homebrew", "lol", "media"):
        icon = client.get(f"/account/assets/project-{slug}.svg")
        assert icon.status_code == 200 and icon.content.lstrip().startswith(b"<svg")
    font = client.get("/account/assets/jetbrains-mono-cyrillic-400-normal.woff2")
    assert font.status_code == 200 and font.content.startswith(b"wOF2")


def test_assets_are_versioned_by_content(client, api):
    api.add("me", "2026-01-01", TG_A)
    sign_in(client)
    page = text(client.get("/account"))
    assert re.search(r'href="/account/assets/components\.css\?v=[0-9a-f]{10}"', page)
    assert '"/account/assets/components.css"' not in page


def test_pages_are_noindex_with_a_preview_and_discord_has_its_mark(client, api):
    api.add("me", "2026-01-01", TG_A)
    sign_in(client)
    page = text(client.get("/account"))
    assert '<meta name="robots" content="noindex, nofollow">' in page
    assert '<meta property="og:image" content="https://id.voronin.app/og.png">' in page
    assert 'fill="#5865F2"' in page  # Discord's own mark, not a key
    og = client.get("/account/assets/og.png")
    assert og.status_code == 200 and og.content.startswith(b"\x89PNG")


def test_services_newest_first_with_dates_roles_and_a_link(client, api, monkeypatch):
    user = api.add("me", "2026-01-01", TG_A)
    user.metadata["service_homebrew"] = "2026-11-20T10:00:00Z|2026-11-20T10:00:00Z"
    user.metadata["service_dnd"] = "2026-03-12T10:00:00Z|2026-11-30T07:00:00Z"
    api.role_store["me"] = [("dnd.voronin.app", ["gm"])]
    monkeypatch.setattr("id_bridge.services.datetime", FixedNow)
    sign_in(client)
    section = text(client.get("/account")).split('id="services-h"')[1].split('id="linked"')[0]
    assert section.index("Лист персонажа") < section.index("Homebrew")  # the latest sign-in first
    assert "Востаннє сьогодні, вперше 12 березня" in section
    assert "Востаннє 20 листопада" in section and "вперше 20 листопада" not in section
    assert 'vo-tag vo-tag-accent">Майстер' in section
    assert 'vo-tag vo-tag-quiet">Звичайний користувач' in section  # homebrew: no role there
    assert 'href="https://dnd.voronin.app/" aria-label="Відкрити Лист персонажа, dnd.voronin.app"' in section
    assert "Ще жодного сервісу" not in section


class FixedNow(datetime):
    @classmethod
    def now(cls, tz=None):
        return datetime(2026, 11, 30, 12, 0, tzinfo=UTC)


def test_change_the_name_services_see(client, api):
    user = api.add("me", "2026-01-01", TG_A)
    user.given_name, user.family_name = "alice_tg", "-"
    csrf = sign_in(client)
    page = text(client.get("/account"))
    assert 'id="profile"' in page and 'value="alice_tg"' in page and 'name="family" value=""' in page
    assert page.index('href="#profile"') < page.index('href="#services"')
    response = client.post("/account/name", data={"csrf": csrf, "given": "  Аліса  ", "family": "Коваль"})
    assert response.headers["location"] == "/account?done=name#profile"
    assert (user.given_name, user.family_name, user.display_name) == ("Аліса", "Коваль", "Аліса Коваль")
    client.post("/account/name", data={"csrf": csrf, "given": "Аліса", "family": ""})
    assert (user.family_name, user.display_name) == ("-", "Аліса")


def test_change_name_needs_a_given_name_and_csrf(client, api):
    user = api.add("me", "2026-01-01", TG_A)
    user.given_name = "alice_tg"
    csrf = sign_in(client)
    empty = client.post("/account/name", data={"csrf": csrf, "given": "   ", "family": "X"})
    assert empty.status_code == 400 and 'id="name-given-err"' in text(empty) and user.given_name == "alice_tg"
    assert client.post("/account/name", data={"csrf": "forged", "given": "Bob"}).status_code == 403
    long = client.post("/account/name", data={"csrf": csrf, "given": "A" * 81})
    assert long.status_code == 400 and "Не довше за 80 символів." in text(long)


def test_home_role_family_in_words(client, api):
    api.add("me", "2026-01-01", TG_A)
    api.role_store["me"] = [("home.voronin.app", ["family"])]
    sign_in(client)
    section = text(client.get("/account")).split('id="services-h"')[1].split('id="linked"')[0]
    assert "Дім" in section and "vo-tag\">Сім'я" in section and ">family<" not in section


def test_console_sign_in_offers_a_password_and_nothing_else_does(client):
    choice = client.get("/account/login", params={"next": "/ui/console/"})
    assert choice.status_code == 200
    page = text(choice)
    assert 'name="hint"' in page and "Ім'я для входу" in page
    assert 'href="/account/login?next=%2Fui%2Fconsole%2F&amp;idp=1"' in choice.text
    via_idp = client.get("/account/login", params={"next": "/ui/console/", "idp": "1"})
    assert via_idp.status_code == 303 and via_idp.headers["location"].endswith("&hint=")
    with_name = client.get("/account/login", params={"next": "/ui/console/", "hint": " owner@x "})
    assert with_name.headers["location"].endswith("&hint=owner@x")
    # Anywhere else: straight to ZITADEL, no login name, a hint is ignored.
    plain = client.get("/account/login", params={"next": "/account", "hint": "owner@x"})
    assert plain.status_code == 303 and plain.headers["location"].endswith("&hint=")


def test_oidc_sends_the_login_hint():
    oidc = Oidc(httpx.Client(), "https://id.example", "client-1")
    url = oidc.authorize_url(state="s", nonce="n", verifier="v" * 43, fresh=False, login_hint="owner@x")
    assert parse_qs(urlparse(url).query)["login_hint"] == ["owner@x"]
    assert "login_hint" not in oidc.authorize_url(state="s", nonce="n", verifier="v" * 43, fresh=False)


# The sign-in page (Login v2's loginname, deploy/site.caddy) ---------------------------------

SIGNIN = "/account/signin?requestId=oidc_V2_123&organization=456"


def test_signin_card_names_the_service_it_returns_to(client, monkeypatch):
    monkeypatch.setenv("ID_SERVICES", "dnd=111,homebrew=222")
    client.cookies.set("id_client", "111", domain="testserver.local")
    response = client.get(SIGNIN)
    assert response.status_code == 200
    body = text(response)
    assert "Після входу повернетесь на" in body and "dnd.voronin.app" in body and "#c2323d" in body
    assert body.index("Увійти через Google") < body.index("Увійти через Telegram")
    assert "Discord" not in body  # the card offers Google and Telegram only
    assert 'name="request_id" value="oidc_V2_123"' in body and 'name="organization" value="456"' in body
    assert 'class="vo-header' not in body  # the card carries the logo
    assert 'href="/privacy"' in body


def test_signin_card_without_a_known_service_has_no_badge(client, monkeypatch):
    monkeypatch.setenv("ID_SERVICES", "dnd=111")
    for cookie in ("", "999", "dnd", "111x"):
        client.cookies.set("id_client", cookie, domain="testserver.local")
        body = text(client.get(SIGNIN))
        assert "Після входу повернетесь на" not in body and "Вхід" in body


def test_signin_card_refuses_a_broken_request(client):
    for query in ("", "requestId=V2_1", "requestId=oidc_V2_1&organization=x", "requestId=device_ABC"):
        assert client.get(f"/account/signin?{query}").status_code == 400


def test_signin_card_shows_a_failed_provider(client):
    from id_bridge.monitoring import SIGN_IN_ERRORS

    before = SIGN_IN_ERRORS.values.get(("google", "idp"), 0)
    body = text(client.get(SIGNIN + "&failed=google"))
    assert "Не вдалося увійти через Google" in body and 'role="alert"' in body
    assert SIGN_IN_ERRORS.values[("google", "idp")] == before + 1
    assert "Не вдалося" not in text(client.get(SIGNIN + "&failed=<b>"))


def test_signin_starts_the_idp_as_login_v2_would(client, api):
    for provider, idp, slug in (("google", "gg", "google"), ("telegram", "tg", "oidc")):
        response = client.post("/account/signin", data={"request_id": "oidc_V2_123", "organization": "456",
                                                         "provider": provider})  # fmt: skip
        assert response.status_code == 303 and response.headers["location"].startswith("https://idp.example/auth")
        assert api.started[-1] == idp
        success, failure = api.intent_urls
        assert success == (f"https://id.example/ui/v2/login/idp/{slug}/process"
                           "?requestId=oidc_V2_123&organization=456&postErrorRedirectUrl=%2Floginname")  # fmt: skip
        assert (
            failure
            == f"https://id.example/ui/v2/login/loginname?requestId=oidc_V2_123&organization=456&failed={provider}"
        )


def test_signin_without_organization_leaves_it_out(client, api):
    client.post("/account/signin", data={"request_id": "oidc_V2_7", "provider": "google"})
    assert "organization" not in api.intent_urls[0] and "organization" not in api.intent_urls[1]


def test_signin_refuses_other_providers_and_broken_requests(client, api):
    assert client.post("/account/signin", data={"request_id": "oidc_V2_1", "provider": "discord"}).status_code == 400
    assert client.post("/account/signin", data={"request_id": "x", "provider": "google"}).status_code == 400
    assert api.started == []


def test_signin_reports_a_zitadel_failure_on_the_card(client, api, monkeypatch):
    def fail(*_):
        raise ZitadelError("POST", "/v2/idp_intents", 500, "boom")

    monkeypatch.setattr(api, "start_intent", fail)
    response = client.post("/account/signin", data={"request_id": "oidc_V2_1", "provider": "telegram"})
    assert response.status_code == 502
    assert "Не вдалося увійти через Telegram" in text(response) and "boom" not in response.text
