"""A thin OIDC provider in front of Telegram, for ZITADEL.

Why: Telegram's key set (https://oauth.telegram.org/.well-known/jwks.json, one set for every bot)
carries an ES256K key on `secp256k1`. go-jose can't parse that curve, and ZITADEL (zitadel/oidc)
then rejects the whole set, so it can't check any Telegram id_token (zitadel/zitadel#12640,
zitadel/oidc#1022, still open on v4.20.0). Until a ZITADEL release skips such keys, its "Telegram"
IdP uses this issuer instead of https://oauth.telegram.org:

    GET  <issuer>/.well-known/openid-configuration  authorization goes straight to Telegram;
                                                    token and keys come from here
    GET  <issuer>/jwks                              this adapter's own RSA public key
    POST <issuer>/token                             forwarded to Telegram as is (the client's
                                                    own credentials, code, PKCE verifier)

Telegram's id_token is checked here (its signature with whichever of Telegram's keys PyJWT can
read, issuer, audience = our client id, expiry), then the same claims are signed again with
this adapter's key and `iss` = the adapter's issuer. `sub`, `id`, `nonce` and the rest stay as
Telegram sent them, so users stay linked when ZITADEL is pointed back at Telegram. `at_hash` and
`c_hash` are dropped: they are optional in the code flow and tied to Telegram's algorithm.
Tokens are never logged.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import time
from collections.abc import Callable
from typing import Any

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

log = logging.getLogger("id_bridge.telegram")

TELEGRAM_ISSUER = "https://oauth.telegram.org"
TELEGRAM_AUTHORIZE = f"{TELEGRAM_ISSUER}/auth"
TELEGRAM_TOKEN = f"{TELEGRAM_ISSUER}/token"
TELEGRAM_JWKS = f"{TELEGRAM_ISSUER}/.well-known/jwks.json"
DEFAULT_ISSUER = "https://id.voronin.app/bridge/telegram"
DROPPED_CLAIMS = frozenset({"at_hash", "c_hash"})
LEEWAY_SECONDS = 60


class TelegramError(Exception):
    """Telegram's answer can't be passed on. The message names the reason, never a token."""


def discovery(issuer: str) -> dict[str, Any]:
    return {
        "issuer": issuer,
        "authorization_endpoint": TELEGRAM_AUTHORIZE,
        "token_endpoint": f"{issuer}/token",
        "jwks_uri": f"{issuer}/jwks",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["openid", "profile", "phone"],
    }


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _uint(number: int) -> str:
    return _b64url(number.to_bytes((number.bit_length() + 7) // 8, "big"))


class Signer:
    """The adapter's RSA key: signs the re-issued id_tokens, publishes its public half."""

    def __init__(self, key: rsa.RSAPrivateKey) -> None:
        self._key = key
        numbers = key.public_key().public_numbers()
        self._public = {"kty": "RSA", "e": _uint(numbers.e), "n": _uint(numbers.n)}
        # RFC 7638 thumbprint as the key id: changes whenever the key does.
        canonical = json.dumps(self._public, separators=(",", ":"), sort_keys=True).encode()
        self.kid = _b64url(hashlib.sha256(canonical).digest())

    @classmethod
    def from_env_value(cls, value: str) -> Signer:
        """`ID_BRIDGE_TELEGRAM_KEY`: a PKCS#8 PEM RSA private key, base64-encoded onto one line."""
        try:
            key = serialization.load_pem_private_key(base64.b64decode(value, validate=True), password=None)
        except ValueError as exc:
            raise ValueError("ID_BRIDGE_TELEGRAM_KEY is not a base64 PEM private key") from exc
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
            raise ValueError("ID_BRIDGE_TELEGRAM_KEY must be an RSA key of at least 2048 bits")
        return cls(key)

    def jwks(self) -> dict[str, Any]:
        return {"keys": [{**self._public, "kid": self.kid, "alg": "RS256", "use": "sig"}]}

    def sign(self, claims: dict[str, Any]) -> str:
        return jwt.encode(claims, self._key, algorithm="RS256", headers={"kid": self.kid})


class TelegramKeys:
    """Telegram's public keys, cached; keys PyJWT can't read (whatever the curve) are skipped."""

    def __init__(self, http: httpx.Client, *, now: Callable[[], float] = time.monotonic,
                 ttl: float = 3600, min_refresh: float = 60) -> None:  # fmt: skip
        self._http, self._now, self._ttl, self._min_refresh = http, now, ttl, min_refresh
        self._keys: dict[str, jwt.PyJWK] = {}
        self._fetched_at: float | None = None

    def _fetch(self) -> None:
        response = self._http.get(TELEGRAM_JWKS)
        response.raise_for_status()
        keys = {}
        for item in response.json().get("keys", []):
            try:
                key = jwt.PyJWK(item)
            except (jwt.PyJWKError, jwt.InvalidKeyError, ValueError, TypeError):
                continue
            if item.get("kid"):
                keys[item["kid"]] = key
        self._keys, self._fetched_at = keys, self._now()

    def get(self, kid: str) -> jwt.PyJWK:
        age = None if self._fetched_at is None else self._now() - self._fetched_at
        stale = age is None or age > self._ttl
        unknown_and_may_refresh = kid not in self._keys and (age is None or age > self._min_refresh)
        if stale or unknown_and_may_refresh:
            try:
                self._fetch()
            except (httpx.HTTPError, ValueError) as exc:
                if not self._keys:
                    raise TelegramError(f"Telegram's keys unavailable: {type(exc).__name__}") from exc
                log.warning("Telegram's keys not refreshed (%s); using the cached ones", type(exc).__name__)
        if kid not in self._keys:
            raise TelegramError(f"no usable Telegram key {kid!r}")
        return self._keys[kid]


def reissue(id_token: str, *, keys: TelegramKeys, client_id: str, issuer: str, signer: Signer) -> str:
    """Check Telegram's id_token and sign the same claims again as `issuer`."""
    try:
        kid = jwt.get_unverified_header(id_token).get("kid") or ""
        key = keys.get(kid)
        claims = jwt.decode(
            id_token,
            key,
            algorithms=[key.algorithm_name],
            audience=client_id,
            issuer=TELEGRAM_ISSUER,
            leeway=LEEWAY_SECONDS,
            options={"require": ["iss", "aud", "sub", "exp", "iat"]},
        )
    except jwt.PyJWTError as exc:
        raise TelegramError(f"Telegram id_token rejected: {type(exc).__name__}: {exc}") from exc
    # Claim names only (never values): shows at once if Telegram moves its user id.
    log.info("Telegram id_token %s (%s) claims: %s", kid, key.algorithm_name, ", ".join(sorted(claims)))
    claims = {name: value for name, value in claims.items() if name not in DROPPED_CLAIMS}
    claims["iss"] = issuer
    return signer.sign(claims)


class Adapter:
    def __init__(self, http: httpx.Client, signer: Signer, *, client_id: str, issuer: str,
                 keys: TelegramKeys | None = None) -> None:  # fmt: skip
        self.http, self.signer, self.client_id, self.issuer = http, signer, client_id, issuer
        self.keys = keys or TelegramKeys(http)

    def token(self, body: bytes, authorization: str | None) -> tuple[int, dict[str, Any]]:
        """Forward a token request to Telegram; re-issue the id_token of a successful answer."""
        headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
        if authorization:
            headers["Authorization"] = authorization
        try:
            response = self.http.post(TELEGRAM_TOKEN, content=body, headers=headers)
            answer = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            log.warning("token call to Telegram failed: %s", type(exc).__name__)
            return 502, {"error": "server_error", "error_description": "Telegram unavailable"}
        if not isinstance(answer, dict):
            return 502, {"error": "server_error", "error_description": "unexpected answer from Telegram"}
        if response.status_code != 200 or "error" in answer:
            # Telegram answers OAuth errors with HTTP 200 ({"error": "invalid_grant"}); RFC 6749 says 400.
            log.warning("Telegram token error: %s", str(answer.get("error"))[:100])
            return (400 if response.status_code == 200 else response.status_code), answer
        if not isinstance(answer.get("id_token"), str):
            return 502, {"error": "server_error", "error_description": "Telegram sent no id_token"}
        try:
            answer["id_token"] = reissue(
                answer["id_token"], keys=self.keys, client_id=self.client_id, issuer=self.issuer, signer=self.signer
            )
        except TelegramError as exc:
            log.warning("%s", exc)
            return 502, {"error": "server_error", "error_description": "Telegram id_token rejected"}
        return 200, answer
