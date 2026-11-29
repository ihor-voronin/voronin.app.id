import base64
import json
import time
from urllib.parse import parse_qs

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from fastapi.testclient import TestClient

from id_bridge import telegram
from id_bridge.app import app, telegram_adapter
from id_bridge.telegram import (
    TELEGRAM_ISSUER,
    TELEGRAM_JWKS,
    TELEGRAM_TOKEN,
    Adapter,
    Signer,
    TelegramError,
    TelegramKeys,
    discovery,
    reissue,
)

CLIENT_ID = "9121182173"
ISSUER = "https://id.voronin.app/bridge/telegram"
TG_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
BRIDGE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
K1_KEY = ec.generate_private_key(ec.SECP256K1())


def jwk_of(key, kid: str, alg: str) -> dict:
    data = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()) if alg == "RS256"
                      else jwt.algorithms.ECAlgorithm.to_jwk(key.public_key()))  # fmt: skip
    return {**data, "kid": kid, "alg": alg, "use": "sig"}


# The shape of Telegram's real set: an RSA key next to a secp256k1 one (and an unreadable entry).
TELEGRAM_SET = {
    "keys": [
        jwk_of(TG_KEY, "oidc-1", "RS256"),
        {**jwk_of(K1_KEY, "oidc-es256k-1", "ES256K"), "crv": "secp256k1"},
        {"kty": "EC", "crv": "brainpoolP512t1", "x": "AA", "y": "AA", "kid": "weird"},
    ]
}


def telegram_token(**overrides) -> str:
    now = int(time.time())
    claims = {
        "iss": TELEGRAM_ISSUER,
        "aud": CLIENT_ID,
        "sub": "tg-sub-1",
        "id": 123456789,
        "name": "Ihor",
        "nonce": "n-1",
        "iat": now,
        "exp": now + 300,
        "at_hash": "telegram-alg-specific",
    } | overrides
    return jwt.encode(claims, TG_KEY, algorithm="RS256", headers={"kid": "oidc-1"})


def signer() -> Signer:
    pem = BRIDGE_KEY.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return Signer.from_env_value(base64.b64encode(pem).decode())


class FakeTelegram:
    def __init__(self, token_answer: tuple[int, dict] | None = None) -> None:
        self.token_answer = token_answer or (200, {"access_token": "at", "token_type": "Bearer",
                                                   "id_token": telegram_token()})  # fmt: skip
        self.calls: list[httpx.Request] = []
        self.jwks_status = 200

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        if str(request.url) == TELEGRAM_JWKS:
            return httpx.Response(self.jwks_status, json=TELEGRAM_SET)
        if str(request.url) == TELEGRAM_TOKEN:
            status, body = self.token_answer
            return httpx.Response(status, json=body)
        return httpx.Response(404)

    def jwks_calls(self) -> int:
        return sum(str(call.url) == TELEGRAM_JWKS for call in self.calls)


def adapter(fake: FakeTelegram) -> Adapter:
    return Adapter(httpx.Client(transport=httpx.MockTransport(fake)), signer(), client_id=CLIENT_ID, issuer=ISSUER)


def bridge_claims(token: str, bridge: Signer) -> dict:
    key = jwt.PyJWK(bridge.jwks()["keys"][0])
    assert jwt.get_unverified_header(token)["kid"] == bridge.kid
    return jwt.decode(token, key, algorithms=["RS256"], audience=CLIENT_ID, issuer=ISSUER)


def test_discovery_sends_the_browser_to_telegram():
    doc = discovery(ISSUER)
    assert doc["issuer"] == ISSUER
    assert doc["authorization_endpoint"] == "https://oauth.telegram.org/auth"
    assert doc["token_endpoint"] == f"{ISSUER}/token"
    assert doc["jwks_uri"] == f"{ISSUER}/jwks"
    assert doc["id_token_signing_alg_values_supported"] == ["RS256"]


def test_signer_jwks_is_public_only():
    keys = signer().jwks()["keys"]
    assert len(keys) == 1
    assert keys[0]["kty"] == "RSA" and keys[0]["alg"] == "RS256" and keys[0]["kid"]
    assert not {"d", "p", "q", "dp", "dq", "qi"} & set(keys[0])


@pytest.mark.parametrize("value", ["not base64!", base64.b64encode(b"not a pem").decode()])
def test_signer_rejects_bad_key(value):
    with pytest.raises(ValueError, match="ID_BRIDGE_TELEGRAM_KEY"):
        Signer.from_env_value(value)


def test_signer_rejects_non_rsa_key():
    pem = K1_KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                               serialization.NoEncryption())  # fmt: skip
    with pytest.raises(ValueError, match="RSA"):
        Signer.from_env_value(base64.b64encode(pem).decode())


def test_reissue_keeps_claims_and_changes_issuer():
    fake, bridge = FakeTelegram(), signer()
    keys = TelegramKeys(httpx.Client(transport=httpx.MockTransport(fake)))
    token = reissue(telegram_token(), keys=keys, client_id=CLIENT_ID, issuer=ISSUER, signer=bridge)
    claims = bridge_claims(token, bridge)
    assert claims["iss"] == ISSUER
    assert (claims["sub"], claims["id"], claims["name"], claims["nonce"]) == ("tg-sub-1", 123456789, "Ihor", "n-1")
    assert "at_hash" not in claims


@pytest.mark.parametrize(
    ("token", "reason"),
    [
        (telegram_token(aud="someone-else"), "InvalidAudienceError"),
        (telegram_token(iss="https://evil.example"), "InvalidIssuerError"),
        (telegram_token(exp=int(time.time()) - 3600), "ExpiredSignatureError"),
        (
            jwt.encode(
                {"iss": TELEGRAM_ISSUER},
                rsa.generate_private_key(public_exponent=65537, key_size=2048),
                algorithm="RS256",
                headers={"kid": "oidc-1"},
            ),
            "InvalidSignatureError",
        ),
        (
            jwt.encode({"iss": TELEGRAM_ISSUER}, "x" * 32, algorithm="HS256", headers={"kid": "oidc-1"}),
            "InvalidAlgorithmError",
        ),
        ("not-a-jwt", "DecodeError"),
    ],
)
def test_reissue_rejects(token, reason):
    keys = TelegramKeys(httpx.Client(transport=httpx.MockTransport(FakeTelegram())))
    with pytest.raises(TelegramError, match=reason):
        reissue(token, keys=keys, client_id=CLIENT_ID, issuer=ISSUER, signer=signer())


def test_reissue_unknown_kid():
    token = jwt.encode({"iss": TELEGRAM_ISSUER}, TG_KEY, algorithm="RS256", headers={"kid": "rotated-away"})
    keys = TelegramKeys(httpx.Client(transport=httpx.MockTransport(FakeTelegram())))
    with pytest.raises(TelegramError, match="no usable Telegram key"):
        reissue(token, keys=keys, client_id=CLIENT_ID, issuer=ISSUER, signer=signer())


def test_keys_cached_and_refreshed_for_unknown_kid_at_most_once_a_minute():
    fake, clock = FakeTelegram(), [1000.0]
    keys = TelegramKeys(httpx.Client(transport=httpx.MockTransport(fake)), now=lambda: clock[0])
    keys.get("oidc-1")
    keys.get("oidc-1")
    assert fake.jwks_calls() == 1
    with pytest.raises(TelegramError):
        keys.get("new-kid")
    assert fake.jwks_calls() == 1  # fetched less than a minute ago
    clock[0] += 61
    with pytest.raises(TelegramError):
        keys.get("new-kid")
    assert fake.jwks_calls() == 2
    clock[0] += 3601
    keys.get("oidc-1")
    assert fake.jwks_calls() == 3  # older than the TTL


def test_keys_outage_keeps_cached_keys():
    fake, clock = FakeTelegram(), [0.0]
    keys = TelegramKeys(httpx.Client(transport=httpx.MockTransport(fake)), now=lambda: clock[0])
    keys.get("oidc-1")
    fake.jwks_status, clock[0] = 503, 7200
    assert keys.get("oidc-1")


def test_keys_outage_without_cache():
    fake = FakeTelegram()
    fake.jwks_status = 503
    keys = TelegramKeys(httpx.Client(transport=httpx.MockTransport(fake)))
    with pytest.raises(TelegramError, match="unavailable"):
        keys.get("oidc-1")


def test_token_forwards_request_and_reissues():
    fake = FakeTelegram()
    bridge = adapter(fake)
    body = b"grant_type=authorization_code&code=c-1&redirect_uri=https%3A%2F%2Fid.voronin.app%2Fidps%2Fcallback"
    status, answer = bridge.token(body, "Basic Y2xpZW50OnNlY3JldA==")
    assert status == 200
    sent = next(call for call in fake.calls if str(call.url) == TELEGRAM_TOKEN)
    assert sent.content == body
    assert sent.headers["authorization"] == "Basic Y2xpZW50OnNlY3JldA=="
    assert parse_qs(sent.content.decode())["code"] == ["c-1"]
    assert answer["access_token"] == "at"
    assert bridge_claims(answer["id_token"], bridge.signer)["sub"] == "tg-sub-1"


def test_token_error_sent_with_200_becomes_400():
    # What oauth.telegram.org really does with a bad code.
    status, answer = adapter(FakeTelegram((200, {"error": "invalid_grant"}))).token(b"code=x", None)
    assert (status, answer) == (400, {"error": "invalid_grant"})


def test_token_telegram_error_passed_through():
    status, answer = adapter(FakeTelegram((400, {"error": "invalid_grant"}))).token(b"code=x", None)
    assert (status, answer) == (400, {"error": "invalid_grant"})


@pytest.mark.parametrize(
    "answer",
    [(200, {"access_token": "at"}), (200, {"access_token": "at", "id_token": telegram_token(aud="other")})],
)
def test_token_without_valid_id_token_is_502(answer):
    status, body = adapter(FakeTelegram(answer)).token(b"code=x", None)
    assert status == 502
    assert "id_token" not in body


def test_token_telegram_down_is_502():
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down", request=request)

    bridge = Adapter(httpx.Client(transport=httpx.MockTransport(down)), signer(), client_id=CLIENT_ID, issuer=ISSUER)
    assert bridge.token(b"code=x", None)[0] == 502


@pytest.fixture
def client():
    fake = FakeTelegram()
    app.dependency_overrides[telegram_adapter] = lambda: adapter(fake)
    yield TestClient(app)
    app.dependency_overrides.clear()


def test_routes(client):
    doc = client.get("/bridge/telegram/.well-known/openid-configuration").json()
    assert doc["issuer"] == ISSUER
    assert client.get("/bridge/telegram/jwks").json()["keys"][0]["alg"] == "RS256"
    response = client.post("/bridge/telegram/token", content=b"code=x",
                           headers={"Content-Type": "application/x-www-form-urlencoded"})  # fmt: skip
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.json()["id_token"].count(".") == 2


def test_routes_not_configured(monkeypatch):
    monkeypatch.delenv("ID_TELEGRAM_CLIENT_ID", raising=False)
    monkeypatch.delenv("ID_BRIDGE_TELEGRAM_KEY", raising=False)
    telegram_adapter.cache_clear()
    try:
        client = TestClient(app)
        assert client.get("/bridge/telegram/jwks").status_code == 500
        assert client.post("/bridge/telegram/token", content=b"code=x").status_code == 500
    finally:
        telegram_adapter.cache_clear()


def test_adapter_from_env(monkeypatch):
    pem = BRIDGE_KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption())  # fmt: skip
    monkeypatch.setenv("ID_TELEGRAM_CLIENT_ID", CLIENT_ID)
    monkeypatch.setenv("ID_BRIDGE_TELEGRAM_KEY", base64.b64encode(pem).decode())
    monkeypatch.delenv("ID_BRIDGE_TELEGRAM_ISSUER", raising=False)
    telegram_adapter.cache_clear()
    try:
        built = telegram_adapter()
        assert built is not None
        assert built.issuer == telegram.DEFAULT_ISSUER == ISSUER
        assert built.client_id == CLIENT_ID
    finally:
        telegram_adapter.cache_clear()
