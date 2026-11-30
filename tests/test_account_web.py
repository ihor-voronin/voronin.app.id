import html
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from fastapi.testclient import TestClient
from test_accounts import GOOGLE_A, IDPS, TG_A, TG_B, FakeApi

from id_bridge import account_web, signed
from id_bridge.account_web import LOGIN_COOKIE, SESSION_COOKIE, Context, Oidc, account_context
from id_bridge.app import app
from id_bridge.zitadel_api import Intent, Link

KEY = b"cookie-key-for-tests"
NOW = 1_800_000_000.0


class WebApi(FakeApi):
    """FakeApi plus the intent calls; an intent resolves to whatever the test put in `next_intent`."""

    def __init__(self) -> None:
        super().__init__()
        self.next_intent: Intent | None = None
        self.started: list[str] = []

    def start_intent(self, idp_id: str, success_url: str, failure_url: str) -> tuple[str, str]:
        intent_id = f"9{len(self.started)}"
        self.started.append(idp_id)
        return f"https://idp.example/auth?state={intent_id}", intent_id

    def retrieve_intent(self, intent_id: str, token: str) -> Intent:
        assert token == "intent-token"
        assert self.next_intent is not None
        return self.next_intent


class FakeOidc:
    def __init__(self) -> None:
        self.sub = "me"

    def authorize_url(self, *, state: str, nonce: str, verifier: str, fresh: bool) -> str:
        return f"https://id.example/authorize?state={state}&fresh={int(fresh)}"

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
    rows = text(page).split("Способи входу</h2>")[1].split("Є ще один акаунт?")[0]
    # Google is linked: shown as linked (with whose it is), not offered; Telegram and Discord are offered.
    assert rows.count("Прив'язати</button>") == 2
    assert rows.count("vo-method-state\">Прив'язано") == 1 and "a@gmail.com" in rows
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
    assert "Усі доступні способи входу вже прив'язані." in page
    rows = page.split("Способи входу</h2>")[1].split("Є ще один акаунт?")[0]
    assert "Прив'язати</button>" not in rows and rows.count("vo-method-state\">Прив'язано") == 3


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
    for subset in ("cyrillic", "latin"):
        for weight in (400, 500):
            mono = client.get(f"/account/assets/jetbrains-mono-{subset}-{weight}-normal.woff2")
            assert mono.status_code == 200 and mono.headers["content-type"] == "font/woff2"
            assert mono.content.startswith(b"wOF2")
    for name in ("tokens.css", "components.css"):
        css = client.get(f"/account/assets/{name}")
        assert css.status_code == 200 and css.headers["content-type"].startswith("text/css")
    assert "--accent: #6ad7e5" in client.get("/account/assets/tokens.css").text
    assert client.get("/account/assets/voronin-app-logo.svg").content.startswith(b"<svg")
