import itertools
import json
from pathlib import Path

import httpx
import pytest

from id_bridge.configure import Settings, Zitadel, configure, write_keys

SECRETS = {"tg-secret-value", "google-secret-value", "admin-pat-value"}


class FakeZitadel:
    """The few ZITADEL endpoints id-configure uses, with the shapes seen on v4.20.0."""

    def __init__(self) -> None:
        self.ids = (str(n) for n in itertools.count(100))
        self.idps: dict[str, dict] = {}
        self.policy_idps: list[str] = []
        self.targets: dict[str, dict] = {}
        self.executions: list[dict] = []
        self.writes: list[tuple[str, str]] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:  # noqa: PLR0911, PLR0912 - one branch per endpoint
        assert request.headers["authorization"] == "Bearer admin-pat-value"
        body = json.loads(request.content or b"{}")
        method, path = request.method, request.url.path
        if method != "POST" or not path.endswith(("_search", "/search")):
            self.writes.append((method, path))
        if (method, path) == ("POST", "/admin/v1/idps/templates/_search"):
            return httpx.Response(200, json={"result": list(self.idps.values())})
        for kind in ("generic_oidc", "google"):
            if (method, path) == ("POST", f"/admin/v1/idps/{kind}"):
                idp_id = next(self.ids)
                self.idps[idp_id] = self._template(idp_id, kind, body)
                return httpx.Response(200, json={"id": idp_id})
            if method == "PUT" and path.startswith(f"/admin/v1/idps/{kind}/"):
                idp_id = path.rsplit("/", 1)[1]
                self.idps[idp_id] = self._template(idp_id, kind, body)
                return httpx.Response(200, json={})
        if (method, path) == ("POST", "/admin/v1/policies/login/idps/_search"):
            return httpx.Response(200, json={"result": [{"idpId": i} for i in self.policy_idps]})
        if (method, path) == ("POST", "/admin/v1/policies/login/idps"):
            self.policy_idps.append(body["idpId"])
            return httpx.Response(200, json={})
        if (method, path) == ("POST", "/v2/actions/targets/search"):
            # Like ZITADEL: `false` is left out of the answer.
            shown = [{**t, "restCall": {k: v for k, v in t["restCall"].items() if v}} for t in self.targets.values()]
            return httpx.Response(200, json={"targets": shown})
        if (method, path) == ("POST", "/v2/actions/targets"):
            target_id = next(self.ids)
            key = f"key-{body['name']}-{target_id}"
            self.targets[target_id] = {"id": target_id, "signingKey": key, **body}
            return httpx.Response(200, json={"id": target_id, "signingKey": key})
        if method == "POST" and path.startswith("/v2/actions/targets/"):
            target = self.targets[path.rsplit("/", 1)[1]]
            # Like ZITADEL v4.20.0: interruptOnError=false in an update is taken as "not set".
            rest = {k: v for k, v in (body.pop("restCall", None) or {}).items() if v}
            target.update(body)
            target["restCall"].update(rest)
            return httpx.Response(200, json={})
        if method == "DELETE" and path.startswith("/v2/actions/targets/"):
            del self.targets[path.rsplit("/", 1)[1]]
            return httpx.Response(200, json={})
        if (method, path) == ("POST", "/v2/actions/executions/search"):
            return httpx.Response(200, json={"executions": self.executions})
        if (method, path) == ("PUT", "/v2/actions/executions"):
            self.executions = [e for e in self.executions if e["condition"] != body["condition"]] + [body]
            return httpx.Response(200, json={})
        return httpx.Response(404, json={"message": f"unexpected {method} {path}"})

    @staticmethod
    def _template(idp_id: str, kind: str, body: dict) -> dict:
        config = {"options": body["providerOptions"]}
        if kind == "generic_oidc":
            config["oidc"] = {
                "issuer": body["issuer"],
                "clientId": body["clientId"],
                "scopes": body["scopes"],
                "isIdTokenMapping": body["isIdTokenMapping"],
                "usePkce": body.get("usePkce", False),
            }
        else:
            config["google"] = {"clientId": body["clientId"], "scopes": body["scopes"]}
        return {"id": idp_id, "name": body["name"], "config": config}


SETTINGS = Settings(
    zitadel_url="https://id.voronin.app",
    admin_pat="admin-pat-value",
    telegram_client_id="7000000001",
    telegram_client_secret="tg-secret-value",
    google_client_id="google-id.apps.googleusercontent.com",
    google_client_secret="google-secret-value",
)


@pytest.fixture
def fake() -> FakeZitadel:
    return FakeZitadel()


@pytest.fixture
def zitadel(fake) -> Zitadel:
    client = httpx.Client(base_url=SETTINGS.zitadel_url, transport=httpx.MockTransport(fake))
    return Zitadel(client, SETTINGS.admin_pat)


def test_first_run_creates_everything(fake, zitadel, tmp_path: Path):
    configure(zitadel, SETTINGS, tmp_path / "prod.env")
    names = sorted(idp["name"] for idp in fake.idps.values())
    assert names == ["Google", "Telegram"]
    telegram = next(i for i in fake.idps.values() if i["name"] == "Telegram")["config"]["oidc"]
    assert telegram == {
        "issuer": "https://id.voronin.app/bridge/telegram",
        "clientId": "7000000001",
        "scopes": ["openid", "profile"],
        "isIdTokenMapping": True,
        "usePkce": True,
    }
    assert sorted(fake.policy_idps) == sorted(fake.idps)
    endpoints = sorted(t["endpoint"] for t in fake.targets.values())
    assert endpoints == ["https://id.voronin.app/bridge/intent", "https://id.voronin.app/bridge/userinfo"]
    by_name = {t["name"]: t for t in fake.targets.values()}
    assert all(t["timeout"] == "10s" for t in by_name.values())
    # Without the intent target a Telegram user can't be created anyway: stop there.
    assert by_name["bridge-intent"]["restCall"] == {"interruptOnError": True}
    # The telegram_id claim must never block a token (the console's own sign-in included).
    assert by_name["bridge-userinfo"]["restCall"] == {"interruptOnError": False}
    conditions = sorted(json.dumps(e["condition"], sort_keys=True) for e in fake.executions)
    assert conditions == [
        json.dumps({"function": {"name": "preuserinfo"}}, sort_keys=True),
        json.dumps({"response": {"method": "/zitadel.user.v2.UserService/RetrieveIdentityProviderIntent"}}),
    ]


def test_telegram_moved_to_the_adapter_is_updated(fake, zitadel, tmp_path: Path):
    configure(zitadel, SETTINGS, tmp_path / "prod.env")
    telegram = next(i for i in fake.idps.values() if i["name"] == "Telegram")
    telegram["config"]["oidc"]["issuer"] = "https://oauth.telegram.org"
    fake.writes.clear()
    report = configure(zitadel, SETTINGS, tmp_path / "prod.env")
    assert fake.writes == [("PUT", f"/admin/v1/idps/generic_oidc/{telegram['id']}")]
    assert "IdP Telegram: updated" in report
    assert fake.idps[telegram["id"]]["config"]["oidc"]["issuer"] == "https://id.voronin.app/bridge/telegram"


def test_interrupt_change_recreates_target_with_new_key(fake, zitadel, tmp_path: Path):
    # What PR #2 met live: bridge-userinfo created with interruptOnError=true, an update to false ignored.
    prod = tmp_path / "prod.env"
    configure(zitadel, SETTINGS, prod)
    old = next(t for t in fake.targets.values() if t["name"] == "bridge-userinfo")
    old["restCall"]["interruptOnError"] = True
    fake.writes.clear()
    report = configure(zitadel, SETTINGS, prod)
    new = next(t for t in fake.targets.values() if t["name"] == "bridge-userinfo")
    assert new["id"] != old["id"]
    assert new["restCall"] == {"interruptOnError": False}
    assert "target bridge-userinfo: recreated (new signing key)" in report
    execution = next(e for e in fake.executions if e["condition"] == {"function": {"name": "preuserinfo"}})
    assert execution["targets"] == [new["id"]]
    assert f"ID_BRIDGE_KEY_USERINFO={new['signingKey']}" in prod.read_text(encoding="utf-8").splitlines()
    fake.writes.clear()
    configure(zitadel, SETTINGS, prod)
    assert fake.writes == []


def test_second_run_writes_nothing(fake, zitadel, tmp_path: Path):
    configure(zitadel, SETTINGS, tmp_path / "prod.env")
    fake.writes.clear()
    configure(zitadel, SETTINGS, tmp_path / "prod.env")
    assert fake.writes == []


def test_changed_endpoint_updates_target(fake, zitadel, tmp_path: Path):
    configure(zitadel, SETTINGS, tmp_path / "prod.env")
    target = next(t for t in fake.targets.values() if t["name"] == "bridge-intent")
    target["endpoint"] = "http://old:8000/intent"
    fake.writes.clear()
    configure(zitadel, SETTINGS, tmp_path / "prod.env")
    assert fake.writes == [("POST", f"/v2/actions/targets/{target['id']}")]
    assert target["endpoint"] == "https://id.voronin.app/bridge/intent"


def test_rotate_idp_secrets_puts_both(fake, zitadel, tmp_path: Path):
    configure(zitadel, SETTINGS, tmp_path / "prod.env")
    fake.writes.clear()
    configure(zitadel, SETTINGS, tmp_path / "prod.env", rotate_idp_secrets=True)
    assert sorted(method for method, _ in fake.writes) == ["PUT", "PUT"]


def test_keys_written_to_prod_env_and_kept_lines(fake, zitadel, tmp_path: Path):
    prod = tmp_path / "prod.env"
    prod.write_text("# prod\nZITADEL_MASTERKEY=abc\nID_BRIDGE_KEY_INTENT=stale\n", encoding="utf-8")
    configure(zitadel, SETTINGS, prod)
    lines = prod.read_text(encoding="utf-8").splitlines()
    assert "ZITADEL_MASTERKEY=abc" in lines
    assert any(line.startswith("ID_BRIDGE_KEY_INTENT=key-bridge-intent-") for line in lines)
    assert any(line.startswith("ID_BRIDGE_KEY_USERINFO=key-bridge-userinfo-") for line in lines)
    assert sum(line.startswith("ID_BRIDGE_KEY_INTENT=") for line in lines) == 1


def test_report_has_no_secrets(fake, zitadel, tmp_path: Path):
    report = "\n".join(configure(zitadel, SETTINGS, tmp_path / "prod.env"))
    assert report
    for secret in [*SECRETS, "key-bridge-intent", "key-bridge-userinfo"]:
        assert secret not in report


def test_write_keys_keeps_line_order(tmp_path: Path):
    prod = tmp_path / "prod.env"
    prod.write_text("A=1\nID_BRIDGE_KEY_INTENT=a\nB=2\n", encoding="utf-8")
    assert write_keys(prod, {"ID_BRIDGE_KEY_INTENT": "a"}) is False
    assert write_keys(prod, {"ID_BRIDGE_KEY_INTENT": "b", "C": "3"}) is True
    assert prod.read_text(encoding="utf-8") == "A=1\nID_BRIDGE_KEY_INTENT=b\nB=2\nC=3\n"


def test_write_keys_reports_change(tmp_path: Path):
    prod = tmp_path / "prod.env"
    assert write_keys(prod, {"ID_BRIDGE_KEY_INTENT": "a"}) is True
    assert write_keys(prod, {"ID_BRIDGE_KEY_INTENT": "a"}) is False


def test_api_error_does_not_leak_request_body(tmp_path: Path):
    def broken(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"message": "bad"})

    client = Zitadel(httpx.Client(base_url="https://id.voronin.app", transport=httpx.MockTransport(broken)), "pat")
    with pytest.raises(RuntimeError) as error:
        configure(client, SETTINGS, tmp_path / "prod.env")
    for secret in SECRETS:
        assert secret not in str(error.value)
