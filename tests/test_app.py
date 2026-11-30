import hashlib
import hmac
import html
import json
import time

import pytest
from fastapi.testclient import TestClient

from id_bridge.app import app

INTENT_KEY = "intent-key"
USERINFO_KEY = "userinfo-key"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("ID_BRIDGE_KEY_INTENT", INTENT_KEY)
    monkeypatch.setenv("ID_BRIDGE_KEY_USERINFO", USERINFO_KEY)
    monkeypatch.delenv("ID_SERVICE_EMAIL_DOMAIN", raising=False)
    monkeypatch.setenv("ID_IDPS", "telegram=1,google=2")
    return TestClient(app)


def signed(body: dict, key: str) -> tuple[bytes, dict[str, str]]:
    raw = json.dumps(body).encode()
    t = int(time.time())
    v1 = hmac.new(key.encode(), f"{t}.".encode() + raw, hashlib.sha256).hexdigest()
    return raw, {"ZITADEL-Signature": f"t={t},v1={v1}", "Content-Type": "application/json"}


INTENT_CALL = {
    "fullMethod": "/zitadel.user.v2.UserService/RetrieveIdentityProviderIntent",
    "request": {"idpIntentId": "1"},
    "response": {
        "idpInformation": {"idpId": "1", "rawInformation": {"sub": "s", "id": 42, "name": "Bob"}},
        "createUser": {"human": {"email": {"email": ""}, "profile": {}}},
    },
}


def test_intent_signed_request_patched(client):
    raw, headers = signed(INTENT_CALL, INTENT_KEY)
    response = client.post("/bridge/intent", content=raw, headers=headers)
    assert response.status_code == 200
    human = response.json()["createUser"]["human"]
    assert human["email"] == {"email": "tg42@users.id.voronin.app", "isVerified": True}


def test_intent_email_domain_from_env(client, monkeypatch):
    monkeypatch.setenv("ID_SERVICE_EMAIL_DOMAIN", "users.id.localhost")
    raw, headers = signed(INTENT_CALL, INTENT_KEY)
    human = client.post("/bridge/intent", content=raw, headers=headers).json()["createUser"]["human"]
    assert human["email"]["email"] == "tg42@users.id.localhost"


def test_intent_bad_signature_400(client):
    raw, headers = signed(INTENT_CALL, "not-the-key")
    response = client.post("/bridge/intent", content=raw, headers=headers)
    assert response.status_code == 400
    assert "createUser" not in response.text


def test_intent_signed_with_userinfo_key_refused(client):
    raw, headers = signed(INTENT_CALL, USERINFO_KEY)
    assert client.post("/bridge/intent", content=raw, headers=headers).status_code == 400


def test_bad_json_400(client):
    t = int(time.time())
    raw = b"not json"
    v1 = hmac.new(INTENT_KEY.encode(), f"{t}.".encode() + raw, hashlib.sha256).hexdigest()
    response = client.post("/bridge/intent", content=raw, headers={"ZITADEL-Signature": f"t={t},v1={v1}"})
    assert response.status_code == 400


def test_userinfo_signed_request(client):
    body = {"function": "function/preuserinfo", "user_metadata": [{"key": "telegram_id", "value": "NDI="}]}
    raw, headers = signed(body, USERINFO_KEY)
    response = client.post("/bridge/userinfo", content=raw, headers=headers)
    assert response.status_code == 200
    assert response.json() == {"append_claims": [{"key": "telegram_id", "value": "42"}]}


def test_missing_key_env_is_500_not_bypass(client, monkeypatch):
    monkeypatch.delenv("ID_BRIDGE_KEY_INTENT")
    raw, headers = signed(INTENT_CALL, "")
    response = client.post("/bridge/intent", content=raw, headers=headers)
    assert response.status_code == 500
    assert "createUser" not in response.text


def test_healthz(client):
    assert client.get("/healthz").json() == {"ok": True}


def test_privacy_page_in_ukrainian(client):
    response = client.get("/privacy")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    text = response.text
    assert "Політика конфіденційності" in text
    for word in ("Telegram", "Google", "telegram_id", "видал"):
        assert word in text
    assert "/account/assets/tokens.css" in text and 'class="vo-footer"' in text  # the brand's page


def test_privacy_page_covers_the_familys_analytics_and_errors(client):
    """The family's one privacy policy (voronin.app.brand docs/guide/analytics.md): GA4 only with
    consent, how to withdraw it, Sentry's error reports, and which sites have no analytics."""
    text = html.unescape(client.get("/privacy").text)
    no_analytics = "id.voronin.app, home.voronin.app, media.voronin.app і stats.voronin.app аналітики не мають"
    for words in ("Google Analytics 4", "<code>_ga</code>", "14 місяців", "Налаштування cookies",
                  "<code>vo_consent</code>", "Sentry", "90 днів", no_analytics):  # fmt: skip
        assert words in text, words
    assert "реклами чи аналітики" not in text and "не потрапляють в аналітику" in text
    # Enhanced measurement (voronin.app.brand #17): what GA4 gets, said plainly.
    flat = " ".join(text.split())
    search = "текст пошуку на сайті (до 100 знаків, без схожих на email чи телефон)"
    for words in ("адресу сторінки (без параметрів)", "модель пристрою", "прокручування", "без їхнього вмісту", search,
                  "чи вміст форм"):  # fmt: skip
        assert words in flat, words


def test_privacy_contact_is_escaped(client, monkeypatch):
    monkeypatch.setenv("ID_PRIVACY_CONTACT", "<b>me@example.com</b>")
    text = client.get("/privacy").text
    assert "&lt;b&gt;me@example.com&lt;/b&gt;" in text and "<b>me@example.com" not in text
