import hashlib
import hmac
import json
import time

import pytest
from fastapi.testclient import TestClient

from id_bridge import account_web
from id_bridge.app import app
from id_bridge.single_account import close_other_accounts
from id_bridge.zitadel_api import ZitadelError

KEY = "session-key"


class Sessions:
    """ZITADEL sessions: id -> (user id, browser fingerprint)."""

    def __init__(self, **sessions: tuple[str, str]) -> None:
        self.sessions = dict(sessions)
        self.deleted: list[str] = []

    def session(self, session_id: str) -> tuple[str, str]:
        return self.sessions[session_id]

    def browser_sessions(self, fingerprint_id: str) -> list[tuple[str, str]]:
        return [(sid, user) for sid, (user, fp) in self.sessions.items() if fp == fingerprint_id]

    def delete_session(self, session_id: str) -> None:
        if session_id not in self.sessions:
            raise ZitadelError("DELETE", "/v2/sessions", 404, "not found")
        del self.sessions[session_id]
        self.deleted.append(session_id)


def test_other_accounts_in_the_same_browser_are_closed():
    api = Sessions(new=("bob", "browser-1"), old=("alice", "browser-1"), again=("bob", "browser-1"),
                   pending=("", "browser-1"), elsewhere=("alice", "browser-2"))  # fmt: skip
    assert close_other_accounts(api, "new") == ["old"]
    assert set(api.sessions) == {"new", "again", "pending", "elsewhere"}


def test_session_without_user_or_browser_does_nothing():
    api = Sessions(a=("", "browser-1"), b=("alice", "browser-1"), c=("bob", ""))
    assert close_other_accounts(api, "a") == []
    assert close_other_accounts(api, "c") == []
    assert api.deleted == []


def signed(body: dict) -> tuple[bytes, dict]:
    raw = json.dumps(body).encode()
    t = int(time.time())
    v1 = hmac.new(KEY.encode(), f"{t}.".encode() + raw, hashlib.sha256).hexdigest()
    return raw, {"ZITADEL-Signature": f"t={t},v1={v1}", "Content-Type": "application/json"}


@pytest.fixture
def api(monkeypatch):
    api = Sessions(new=("bob", "b1"), old=("alice", "b1"))
    context = account_web.Context(api=api, oidc=None, idps=None, cookie_key=b"k", base_url="https://id.example")
    monkeypatch.setenv("ID_BRIDGE_KEY_SESSION", KEY)
    monkeypatch.setattr("id_bridge.app.account_context", lambda: context)
    return api


def test_event_target(api):
    raw, headers = signed({"aggregateID": "new", "event_type": "session.user.checked"})
    response = TestClient(app).post("/bridge/session", content=raw, headers=headers)
    assert response.status_code == 200 and response.json() == {"closed": 1}
    assert api.deleted == ["old"]


def test_event_target_needs_the_signature(api):
    raw, headers = signed({"aggregateID": "new"})
    headers["ZITADEL-Signature"] = headers["ZITADEL-Signature"][:-2] + "00"
    assert TestClient(app).post("/bridge/session", content=raw, headers=headers).status_code == 400
    assert api.deleted == []
