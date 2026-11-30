import base64
import hashlib
import hmac
import json
import time
from datetime import UTC, date, datetime

import pytest
from fastapi.testclient import TestClient

from id_bridge import account_web, services
from id_bridge.app import app

KEY = "service-key"
MAP = "dnd=client-dnd,homebrew=client-hb"


class Meta:
    """User metadata, as the services module sees it."""

    def __init__(self, **users: dict[str, str]) -> None:
        self.users = {user: dict(meta) for user, meta in users.items()}
        self.writes = 0

    def metadata(self, user_id: str) -> dict[str, str]:
        return dict(self.users.setdefault(user_id, {}))

    def set_metadata(self, user_id: str, key: str, value: str) -> None:
        self.users.setdefault(user_id, {})[key] = value
        self.writes += 1


def at(text: str) -> datetime:
    return datetime.fromisoformat(text).replace(tzinfo=UTC)


def test_record_keeps_the_first_and_the_last_sign_in():
    api = Meta()
    services.record(api, "u1", "dnd", at("2026-03-12T10:00:00"))
    services.record(api, "u1", "dnd", at("2026-11-30T08:00:00"))
    services.record(api, "u1", "dnd", at("2026-05-01T08:00:00"))  # in between: changes nothing
    assert api.users["u1"]["service_dnd"] == "2026-03-12T10:00:00Z|2026-11-30T08:00:00Z"
    assert api.writes == 2
    first, last = services.seen(api.users["u1"])["dnd"]
    assert (first, last) == (at("2026-03-12T10:00:00"), at("2026-11-30T08:00:00"))


def test_unite_widens_the_survivor_with_the_alias():
    api = Meta(old={"service_dnd": "2026-05-01T00:00:00Z|2026-06-01T00:00:00Z"})
    alias = {"service_dnd": "2026-03-01T00:00:00Z|2026-04-01T00:00:00Z",
             "service_homebrew": "2026-07-01T00:00:00Z|2026-07-02T00:00:00Z", "telegram_id": "1"}  # fmt: skip
    services.unite(api, "old", api.metadata("old"), alias)
    assert api.users["old"]["service_dnd"] == "2026-03-01T00:00:00Z|2026-06-01T00:00:00Z"
    assert api.users["old"]["service_homebrew"] == "2026-07-01T00:00:00Z|2026-07-02T00:00:00Z"
    assert "telegram_id" not in api.users["old"]


def test_event_payload_base64_or_object():
    payload = {"userID": "u1", "clientID": "client-dnd", "authTime": "2026-11-30T08:39:57Z"}
    encoded = {"event_payload": base64.b64encode(json.dumps(payload).encode()).decode(),
               "created_at": "2026-11-30T08:40:00Z"}  # fmt: skip
    assert services.event_sign_in(encoded) == ("u1", "client-dnd", at("2026-11-30T08:40:00"))
    assert services.event_sign_in({"event_payload": payload})[:2] == ("u1", "client-dnd")
    assert services.event_sign_in({"event_payload": "not base64 json"}) is None
    assert services.event_sign_in({"event_payload": {"userID": "u1"}}) is None


def test_human_days_in_kyiv():
    today = date(2026, 11, 30)
    assert services.human_day(at("2026-11-29T23:30:00"), today) == "сьогодні"  # 01:30 in Kyiv
    assert services.human_day(at("2026-11-29T10:00:00"), today) == "вчора"
    assert services.human_day(at("2026-03-12T10:00:00"), today) == "12 березня"
    assert services.human_day(at("2025-03-12T10:00:00"), today) == "12 березня 2025"


def test_maps_and_projects():
    assert services.parse_map(MAP) == {"client-dnd": "dnd", "client-hb": "homebrew"}
    assert services.format_map({"homebrew": "client-hb", "dnd": "client-dnd"}) == MAP
    dnd = services.projects()["dnd"]
    assert (dnd.name, dnd.host, dnd.url, dnd.icon) == ("Лист персонажа", "dnd.voronin.app", "https://dnd.voronin.app/",
                                                        "project-dnd.svg")  # fmt: skip
    assert services.project_by_host("lol.voronin.app").slug == "lol"


def signed(body: dict) -> tuple[bytes, dict]:
    raw = json.dumps(body).encode()
    t = int(time.time())
    v1 = hmac.new(KEY.encode(), f"{t}.".encode() + raw, hashlib.sha256).hexdigest()
    return raw, {"ZITADEL-Signature": f"t={t},v1={v1}", "Content-Type": "application/json"}


@pytest.fixture
def api(monkeypatch):
    api = Meta()
    context = account_web.Context(api=api, oidc=None, idps=None, cookie_key=b"k", base_url="https://id.example")
    monkeypatch.setenv("ID_BRIDGE_KEY_SERVICE", KEY)
    monkeypatch.setenv("ID_SERVICES", MAP)
    monkeypatch.setattr("id_bridge.app.account_context", lambda: context)
    return api


def event(client_id: str) -> dict:
    payload = {"userID": "u1", "clientID": client_id}
    return {"aggregateID": "V2_1", "event_type": "oidc_session.added", "created_at": "2026-11-30T08:40:00Z",
            "event_payload": base64.b64encode(json.dumps(payload).encode()).decode()}  # fmt: skip


def test_event_target_records_a_service(api):
    raw, headers = signed(event("client-dnd"))
    response = TestClient(app).post("/bridge/service", content=raw, headers=headers)
    assert response.json() == {"recorded": True}
    assert api.users["u1"]["service_dnd"] == "2026-11-30T08:40:00Z|2026-11-30T08:40:00Z"


def test_event_target_skips_the_account_page_and_needs_the_signature(api):
    raw, headers = signed(event("client-account"))
    assert TestClient(app).post("/bridge/service", content=raw, headers=headers).json() == {"recorded": False}
    raw, headers = signed(event("client-dnd"))
    headers["ZITADEL-Signature"] = headers["ZITADEL-Signature"][:-2] + "00"
    assert TestClient(app).post("/bridge/service", content=raw, headers=headers).status_code == 400
    assert api.users == {}


def test_every_project_has_its_icon():
    from importlib.resources import files

    for project in services.projects().values():
        assert files("id_bridge").joinpath("static", project.icon).is_file(), project.slug
