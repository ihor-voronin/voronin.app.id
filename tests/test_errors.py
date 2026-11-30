from fastapi.testclient import TestClient

from id_bridge import errors
from id_bridge.app import app


@app.get("/account/boom-for-tests")
def _boom() -> None:
    raise RuntimeError("secret detail")


@app.post("/bridge/boom-for-tests")
def _bridge_boom() -> None:
    raise RuntimeError("secret detail")


client = TestClient(app, raise_server_exceptions=False)


def test_unknown_page_is_the_brand_404_with_its_code():
    response = client.get("/account/no-such-page")
    assert response.status_code == 404 and response.headers["content-type"].startswith("text/html")
    assert 'class="vo-status-page"' in response.text and "Помилка 404" in response.text
    assert response.headers["x-robots-tag"] == "noindex"


def test_a_crash_is_the_brand_500_with_a_request_id_and_no_details():
    response = client.get("/account/boom-for-tests")
    assert response.status_code == 500 and "Помилка 500" in response.text
    assert response.headers["cache-control"] == "no-store"
    assert "secret detail" not in response.text and "{request_id}" not in response.text
    assert "Traceback" not in response.text


def test_bridge_errors_are_problem_json():
    missing = client.post("/bridge/no-such-target")
    assert missing.status_code == 404
    assert missing.headers["content-type"].startswith("application/problem+json")
    assert missing.json()["title"] == "Такого немає" and missing.json()["instance"] == "/bridge/no-such-target"
    crash = client.post("/bridge/boom-for-tests")
    assert crash.status_code == 500 and crash.json()["title"] == "Щось зламалося з нашого боку"
    assert "secret detail" not in crash.text


def test_bad_form_on_a_page_is_400_not_raw_json():
    response = client.post("/account/link", data={})
    assert response.status_code == 400 and "Помилка 400" in response.text


def test_every_page_code_has_its_file_and_401_signs_in_here():
    for code in errors.PAGES:
        assert errors.status_page(code).status_code == code
    assert 'href="/account/login"' in errors.status_page(401).body.decode()
    assert errors.page_code(418) == 400 and errors.page_code(503) == 500


def test_status_route_for_caddy():
    response = client.get("/account/status/404")
    assert response.status_code == 404 and "Помилка 404" in response.text
    assert client.get("/account/status/999").status_code == 404


def test_status_pages_load_nothing_from_google():
    for code in errors.PAGES:
        body = errors.status_page(code).body.decode()
        assert "fonts.googleapis" not in body and "fonts.gstatic" not in body, code
