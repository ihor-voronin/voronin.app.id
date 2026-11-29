import hashlib
import hmac

import pytest

from id_bridge.signature import SignatureError, verify

KEY = "target-signing-key"
BODY = b'{"fullMethod": "/zitadel.user.v2.UserService/RetrieveIdentityProviderIntent"}'
NOW = 1_800_000_000.0


def sign(body: bytes, key: str = KEY, t: int = int(NOW)) -> str:
    return hmac.new(key.encode(), f"{t}.".encode() + body, hashlib.sha256).hexdigest()


def test_valid_signature_passes():
    verify(f"t={int(NOW)},v1={sign(BODY)}", BODY, KEY, now=NOW)


def test_wrong_key_fails():
    with pytest.raises(SignatureError):
        verify(f"t={int(NOW)},v1={sign(BODY, key='other')}", BODY, KEY, now=NOW)


def test_body_changed_fails():
    with pytest.raises(SignatureError):
        verify(f"t={int(NOW)},v1={sign(BODY)}", BODY + b" ", KEY, now=NOW)


def test_stale_timestamp_fails():
    t = int(NOW) - 301
    with pytest.raises(SignatureError):
        verify(f"t={t},v1={sign(BODY, t=t)}", BODY, KEY, now=NOW)


def test_future_timestamp_fails():
    t = int(NOW) + 301
    with pytest.raises(SignatureError):
        verify(f"t={t},v1={sign(BODY, t=t)}", BODY, KEY, now=NOW)


def test_missing_header_fails():
    with pytest.raises(SignatureError):
        verify("", BODY, KEY, now=NOW)


def test_malformed_header_fails():
    with pytest.raises(SignatureError):
        verify("t=abc,v1=zz", BODY, KEY, now=NOW)


def test_second_v1_matches():
    verify(f"t={int(NOW)},v1={'0' * 64},v1={sign(BODY)}", BODY, KEY, now=NOW)


def test_empty_key_never_passes():
    with pytest.raises(SignatureError):
        verify(f"t={int(NOW)},v1={sign(BODY, key='')}", BODY, "", now=NOW)
