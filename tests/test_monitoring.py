from fastapi.testclient import TestClient

from id_bridge import monitoring
from id_bridge.app import app


def test_metrics_render_counters_without_people():
    counter = monitoring.Counter("x_total", "Help.", ("provider", "stage"))
    counter.inc(provider="google", stage="idp")
    counter.inc(provider="google", stage="idp")
    counter.inc(provider="telegram", stage="start")
    assert list(counter.render()) == [
        "# HELP x_total Help.",
        "# TYPE x_total counter",
        'x_total{provider="google",stage="idp"} 2',
        'x_total{provider="telegram",stage="start"} 1',
    ]


def test_metrics_endpoint_serves_the_text_format():
    monitoring.SIGN_INS.inc(service="dnd")
    response = TestClient(app).get("/metrics")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain; version=0.0.4")
    assert 'id_sign_ins_total{service="dnd"}' in response.text
    assert "# TYPE id_sign_in_errors_total counter" in response.text


def test_errors_stay_off_without_a_dsn(monkeypatch):
    monkeypatch.delenv("ID_SENTRY_DSN", raising=False)
    assert monitoring.init_errors() is False


def test_scrub_keeps_nothing_personal():
    event = {
        "request": {
            "method": "GET",
            "url": "https://id.voronin.app/account/callback?code=secret",
            "cookies": {"__Host-id-account": "s"},
            "headers": {"Authorization": "Bearer t"},
            "query_string": "code=secret",
            "data": {"password": "p"},
        },
        "user": {"id": "401"},
        "extra": {"sub": "401"},
        "breadcrumbs": {"values": [{"message": "GET", "data": {"url": "https://x/?token=t"}}]},
        "exception": {"values": [{"type": "RuntimeError"}]},
    }
    clean = monitoring.scrub(event)
    assert clean["request"] == {"method": "GET", "url": "https://id.voronin.app/account/callback"}
    assert "user" not in clean and "extra" not in clean
    assert clean["breadcrumbs"]["values"] == [{"message": "GET"}]
    assert clean["exception"] == {"values": [{"type": "RuntimeError"}]}
