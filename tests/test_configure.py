import dataclasses
import itertools
import json
from pathlib import Path

import httpx
import pytest

from id_bridge.configure import LOGIN_POLICY_FIELDS, Settings, Zitadel, configure, write_keys

SECRETS = {"tg-secret-value", "google-secret-value", "admin-pat-value", "discord-secret-value", "account-pat-1"}


class FakeZitadel:
    """The few ZITADEL endpoints id-configure uses, with the shapes seen on v4.20.0."""

    def __init__(self) -> None:
        self.ids = (str(n) for n in itertools.count(100))
        self.idps: dict[str, dict] = {}
        self.policy_idps: list[str] = []
        self.targets: dict[str, dict] = {}
        self.executions: list[dict] = []
        self.writes: list[tuple[str, str]] = []
        self.projects: dict[str, str] = {"1": "ZITADEL"}  # id -> name; every instance has the console's project
        self.project_flags: dict[str, dict] = {"1": {"name": "ZITADEL"}}
        self.project_roles: dict[str, list[str]] = {}
        self.iam_members: list[dict] = [{"userId": "owner-1", "userType": "TYPE_HUMAN"},
                                        {"userId": "configure-1", "userType": "TYPE_MACHINE"}]  # fmt: skip
        self.user_grants: dict[tuple[str, str], dict] = {}  # (user, project) -> {"id", "roleKeys"}
        self.apps: dict[str, dict] = {}  # app id -> {"name", "project", "oidcConfig"}
        self.machines: dict[str, str] = {}  # id -> user name
        self.members: dict[str, list[str]] = {}
        self.pats = 0
        self.label_active: dict = {"primaryColor": "#5469d4", "hideLoginNameSuffix": True}
        self.label_preview: dict = dict(self.label_active)
        # As ZITADEL v4.20.0 answers it for a new instance (false flags left out).
        self.login_policy: dict = {
            "allowUsernamePassword": True, "allowRegister": True, "allowExternalIdp": True,
            "passwordlessType": "PASSWORDLESS_TYPE_ALLOWED", "isDefault": True,
            "passwordCheckLifetime": "864000s", "secondFactors": ["SECOND_FACTOR_TYPE_OTP"],
            "idps": [], "allowDomainDiscovery": True,
        }  # fmt: skip
        self.uploads: list[str] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:  # noqa: PLR0911, PLR0912 - one branch per endpoint
        assert request.headers["authorization"] == "Bearer admin-pat-value"
        method, path = request.method, request.url.path
        if path.startswith("/assets/v1/instance/policy/label/"):
            assert b'name="file"' in request.content
            asset = path.removeprefix("/assets/v1/instance/policy/label/")
            fields = {"logo": "logoUrl", "logo/dark": "logoUrlDark", "icon": "iconUrl", "icon/dark": "iconUrlDark"}
            field = fields[asset]
            self.label_preview[field] = f"https://id.voronin.app/assets/{asset}"
            self.uploads.append(asset)
            self.writes.append((method, path))
            return httpx.Response(200, json={})
        body = json.loads(request.content or b"{}")
        is_read = method == "GET" or (method == "POST" and path.endswith(("_search", "/search")))
        if not is_read and (method, path) != ("POST", "/v2/users"):
            self.writes.append((method, path))
        if (method, path) == ("GET", "/admin/v1/policies/label"):
            return httpx.Response(200, json={"policy": self.label_active})
        if (method, path) == ("PUT", "/admin/v1/policies/label"):
            assets = {k: v for k, v in self.label_preview.items() if k.endswith(("Url", "UrlDark"))}
            self.label_preview = body | assets
            return httpx.Response(200, json={})
        if (method, path) == ("POST", "/admin/v1/policies/label/_activate"):
            self.label_active = dict(self.label_preview)
            return httpx.Response(200, json={})
        answer = (self._account(method, path, body) or self._login_policy(method, path, body)
                  or self._console(method, path, body))  # fmt: skip
        if answer is not None:
            return answer
        if (method, path) == ("POST", "/admin/v1/idps/templates/_search"):
            return httpx.Response(200, json={"result": list(self.idps.values())})
        for kind in ("generic_oidc", "google", "generic_oauth"):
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
            shown = [
                {**t, **({"restCall": {k: v for k, v in t["restCall"].items() if v}} if "restCall" in t else {})}
                for t in self.targets.values()
            ]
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
            if "restCall" in target:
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

    def _console(self, method: str, path: str, body: dict) -> httpx.Response | None:  # noqa: PLR0911
        parts = path.split("/")
        if method == "POST" and path.endswith("/roles/_search"):
            keys = self.project_roles.get(parts[4], [])
            return httpx.Response(200, json={"result": [{"key": k} for k in keys]} if keys else {})
        if method == "POST" and path.startswith("/management/v1/projects/") and path.endswith("/roles"):
            self.project_roles.setdefault(parts[4], []).append(body["roleKey"])
            return httpx.Response(200, json={})
        if (method, path) == ("POST", "/admin/v1/members/_search"):
            return httpx.Response(200, json={"result": self.iam_members})
        if (method, path) == ("POST", "/management/v1/users/grants/_search"):
            user = body["queries"][0]["userIdQuery"]["userId"]
            project = body["queries"][1]["projectIdQuery"]["projectId"]
            grant = self.user_grants.get((user, project))
            return httpx.Response(200, json={"result": [grant]} if grant else {})
        if method == "POST" and path.startswith("/management/v1/users/") and path.endswith("/grants"):
            if not set(body["roleKeys"]) <= set(self.project_roles.get(body["projectId"], [])):
                return httpx.Response(400, json={"message": "role not found"})
            self.user_grants[(parts[4], body["projectId"])] = {"id": next(self.ids), "roleKeys": body["roleKeys"]}
            return httpx.Response(200, json={})
        if method == "PUT" and "/grants/" in path:
            grant = next(g for g in self.user_grants.values() if g["id"] == parts[6])
            grant["roleKeys"] = body["roleKeys"]
            return httpx.Response(200, json={})
        if method == "GET" and path.startswith("/management/v1/projects/"):
            flags = {k: v for k, v in self.project_flags[parts[4]].items() if v is not False}
            return httpx.Response(200, json={"project": {"id": parts[4], **flags}})
        if method == "PUT" and path.startswith("/management/v1/projects/"):
            self.project_flags[parts[4]] = body
            return httpx.Response(200, json={})
        return None

    def _login_policy(self, method: str, path: str, body: dict) -> httpx.Response | None:
        if (method, path) == ("GET", "/admin/v1/policies/login"):
            return httpx.Response(200, json={"policy": self.login_policy})
        if (method, path) == ("PUT", "/admin/v1/policies/login"):
            # The whole policy is replaced: a flag left out becomes false.
            unknown = set(body) - set(LOGIN_POLICY_FIELDS)
            if unknown:
                return httpx.Response(400, json={"message": f"unknown fields {sorted(unknown)}"})
            kept = {k: self.login_policy[k] for k in ("isDefault", "secondFactors", "idps") if k in self.login_policy}
            self.login_policy = kept | {k: v for k, v in body.items() if v is not False}
            return httpx.Response(200, json={})
        return None

    def _account(self, method: str, path: str, body: dict) -> httpx.Response | None:  # noqa: PLR0911
        if (method, path) == ("POST", "/management/v1/projects/_search"):
            name = body["queries"][0]["nameQuery"]["name"]
            found = [{"id": i, "name": n} for i, n in self.projects.items() if n == name]
            return httpx.Response(200, json={"result": found} if found else {})
        if (method, path) == ("POST", "/management/v1/projects"):
            project_id = next(self.ids)
            self.projects[project_id] = body["name"]
            return httpx.Response(200, json={"id": project_id})
        if method == "POST" and path.endswith("/apps/_search"):
            project = path.split("/")[4]
            # Like ZITADEL: default enum values are left out.
            defaults = {"appType": "OIDC_APP_TYPE_WEB", "accessTokenType": "OIDC_TOKEN_TYPE_BEARER"}
            found = [
                {"id": i, **a, "oidcConfig": {k: v for k, v in a["oidcConfig"].items() if defaults.get(k) != v}}
                for i, a in self.apps.items()
                if a["project"] == project
            ]
            return httpx.Response(200, json={"result": found} if found else {})
        if method == "POST" and path.endswith("/apps/oidc"):
            app_id = next(self.ids)
            config = {k: v for k, v in body.items() if k != "name"} | {"clientId": f"client-{app_id}"}
            self.apps[app_id] = {"name": body["name"], "project": path.split("/")[4], "oidcConfig": config}
            return httpx.Response(200, json={"appId": app_id, "clientId": f"client-{app_id}"})
        if method == "PUT" and path.endswith("/oidc_config"):
            self.apps[path.split("/")[6]]["oidcConfig"].update(body)
            return httpx.Response(200, json={})
        if (method, path) == ("POST", "/v2/users"):
            name = body["queries"][0]["userNameQuery"]["userName"]
            found = [{"userId": i, "username": n} for i, n in self.machines.items() if n == name]
            return httpx.Response(200, json={"result": found} if found else {})
        if (method, path) == ("POST", "/management/v1/users/machine"):
            user_id = next(self.ids)
            self.machines[user_id] = body["userName"]
            return httpx.Response(200, json={"userId": user_id})
        if (method, path) == ("POST", "/management/v1/orgs/me/members/_search"):
            user_id = body["queries"][0]["userIdQuery"]["userId"]
            found = [{"userId": user_id, "roles": self.members[user_id]}] if user_id in self.members else []
            return httpx.Response(200, json={"result": found} if found else {})
        if (method, path) == ("POST", "/management/v1/orgs/me/members"):
            if body["userId"] in self.members:
                return httpx.Response(409, json={"message": "Errors.Org.Member.AlreadyExists"})
            self.members[body["userId"]] = body["roles"]
            return httpx.Response(200, json={})
        if method == "POST" and path.endswith("/pats"):
            self.pats += 1
            return httpx.Response(200, json={"token": f"account-pat-{self.pats}", "tokenId": str(self.pats)})
        return None

    @staticmethod
    def _template(idp_id: str, kind: str, body: dict) -> dict:
        config = {"options": body["providerOptions"]}
        if kind == "generic_oauth":
            keys = ("clientId", "authorizationEndpoint", "tokenEndpoint", "userEndpoint", "scopes", "idAttribute",
                    "usePkce")  # fmt: skip
            config["oauth"] = {key: body[key] for key in keys}
        elif kind == "generic_oidc":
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
    assert endpoints == [
        "https://id.voronin.app/bridge/intent",
        "https://id.voronin.app/bridge/session",
        "https://id.voronin.app/bridge/userinfo",
    ]
    by_name = {t["name"]: t for t in fake.targets.values()}
    assert all(t["timeout"] == "10s" for t in by_name.values())
    # Without the intent target a Telegram user can't be created anyway: stop there.
    assert by_name["bridge-intent"]["restCall"] == {"interruptOnError": True}
    # The telegram_id claim must never block a token (the console's own sign-in included).
    assert by_name["bridge-userinfo"]["restCall"] == {"interruptOnError": False}
    # One account per browser: called after the event, nothing waits for it.
    assert by_name["bridge-session"]["restAsync"] == {} and "restCall" not in by_name["bridge-session"]
    conditions = sorted(json.dumps(e["condition"], sort_keys=True) for e in fake.executions)
    assert conditions == [
        json.dumps({"event": {"event": "session.user.checked"}}, sort_keys=True),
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


def env_lines(path: Path) -> dict[str, str]:
    return dict(line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines() if "=" in line)


def test_account_page_settings_written_once(fake, zitadel, tmp_path: Path):
    prod = tmp_path / "prod.env"
    report = configure(zitadel, SETTINGS, prod)
    values = env_lines(prod)
    telegram_id = next(i for i, idp in fake.idps.items() if idp["name"] == "Telegram")
    google_id = next(i for i, idp in fake.idps.items() if idp["name"] == "Google")
    assert values["ID_IDPS"] == f"telegram={telegram_id},google={google_id}"
    app = next(a for a in fake.apps.values() if a["name"] == "account")
    assert values["ID_ACCOUNT_CLIENT_ID"] == app["oidcConfig"]["clientId"]
    assert app["oidcConfig"]["redirectUris"] == ["https://id.voronin.app/account/callback"]
    assert app["oidcConfig"]["authMethodType"] == "OIDC_AUTH_METHOD_TYPE_NONE"
    assert "backChannelLogoutUri" not in app["oidcConfig"]
    assert sorted(fake.projects.values()) == ["ZITADEL", "dnd.voronin.app", "id.voronin.app"]
    assert list(fake.machines.values()) == ["id-account"]
    assert list(fake.members.values()) == [["ORG_USER_MANAGER"]]
    assert values["ID_ACCOUNT_PAT"] == "account-pat-1"
    assert len(values["ID_ACCOUNT_COOKIE_KEY"]) >= 32
    assert "IdP Discord: not configured (no ID_DISCORD_CLIENT_ID in configure.env)" in report
    # A second run keeps the PAT and the cookie key and creates nothing.
    fake.writes.clear()
    configure(zitadel, SETTINGS, prod)
    assert fake.writes == []
    assert fake.pats == 1
    assert env_lines(prod) == values


def test_discord_when_configured(fake, zitadel, tmp_path: Path):
    settings = dataclasses.replace(SETTINGS, discord_client_id="1234", discord_client_secret="discord-secret-value")
    prod = tmp_path / "prod.env"
    report = "\n".join(configure(zitadel, settings, prod))
    discord_id, discord = next((i, idp) for i, idp in fake.idps.items() if idp["name"] == "Discord")
    assert discord["config"]["oauth"] == {
        "clientId": "1234",
        "authorizationEndpoint": "https://discord.com/oauth2/authorize",
        "tokenEndpoint": "https://discord.com/api/oauth2/token",
        "userEndpoint": "https://discord.com/api/users/@me",
        "scopes": ["identify", "email"],
        "idAttribute": "id",
        "usePkce": True,
    }
    assert discord_id in fake.policy_idps
    assert env_lines(prod)["ID_IDPS"].endswith(f",discord={discord_id}")
    assert "discord-secret-value" not in report
    fake.writes.clear()
    configure(zitadel, settings, prod)
    assert fake.writes == []


def test_discord_needs_both_values():
    env = {"ID_ZITADEL_URL": "u", "ID_ADMIN_PAT": "p", "ID_TELEGRAM_CLIENT_ID": "1", "ID_TELEGRAM_CLIENT_SECRET": "s",
           "ID_GOOGLE_CLIENT_ID": "g", "ID_GOOGLE_CLIENT_SECRET": "s", "ID_DISCORD_CLIENT_ID": "1"}  # fmt: skip
    with pytest.raises(SystemExit, match="Discord"):
        Settings.from_env(env)
    del env["ID_DISCORD_CLIENT_ID"]
    assert Settings.from_env(env).discord_client_id == ""


def test_dnd_client(fake, zitadel, tmp_path: Path):
    report = configure(zitadel, SETTINGS, tmp_path / "prod.env")
    project = next(i for i, name in fake.projects.items() if name == "dnd.voronin.app")
    app = next(a for a in fake.apps.values() if a["name"] == "dnd-web")
    assert app["project"] == project
    config = app["oidcConfig"]
    assert config["redirectUris"] == ["https://dnd.voronin.app/api/v1/auth/callback"]
    assert config["postLogoutRedirectUris"] == ["https://dnd.voronin.app/"]
    assert config["backChannelLogoutUri"] == "https://dnd.voronin.app/api/v1/auth/backchannel-logout"
    assert config["authMethodType"] == "OIDC_AUTH_METHOD_TYPE_NONE"
    assert config["idTokenUserinfoAssertion"] is True  # names and telegram_id in the id_token
    assert f"app dnd-web: created, client id {config['clientId']}" in report
    # Not id-bridge's business: dnd's client id stays out of id's prod.env.
    assert config["clientId"] not in (tmp_path / "prod.env").read_text(encoding="utf-8")


def test_session_target_created_async_and_replaced_if_it_was_a_call(fake, zitadel, tmp_path: Path):
    prod = tmp_path / "prod.env"
    configure(zitadel, SETTINGS, prod)
    old = next(t for t in fake.targets.values() if t["name"] == "bridge-session")
    del old["restAsync"]
    old["restCall"] = {"interruptOnError": False}
    report = configure(zitadel, SETTINGS, prod)
    new = next(t for t in fake.targets.values() if t["name"] == "bridge-session")
    assert new["id"] != old["id"] and new["restAsync"] == {}
    assert "target bridge-session: recreated (new signing key)" in report
    assert f"ID_BRIDGE_KEY_SESSION={new['signingKey']}" in prod.read_text(encoding="utf-8").splitlines()


def test_self_registration_off_rest_kept(fake, zitadel, tmp_path: Path):
    report = configure(zitadel, SETTINGS, tmp_path / "prod.env")
    policy = fake.login_policy
    assert not policy.get("allowRegister")
    # Password sign-in (the admin), IdPs and the rest of the policy stay as they were.
    assert policy["allowUsernamePassword"] is True and policy["allowExternalIdp"] is True
    assert policy["passwordlessType"] == "PASSWORDLESS_TYPE_ALLOWED"
    assert policy["passwordCheckLifetime"] == "864000s" and policy["allowDomainDiscovery"] is True
    assert "login policy: self-registration off (new people only through an IdP)" in report
    fake.writes.clear()
    configure(zitadel, SETTINGS, tmp_path / "prod.env")
    assert ("PUT", "/admin/v1/policies/login") not in fake.writes


def test_branding_colours_assets_and_activation(fake, zitadel, tmp_path: Path):
    report = configure(zitadel, SETTINGS, tmp_path / "prod.env")
    active = fake.label_active
    assert active["primaryColorDark"] == "#6ad7e5"
    assert active["backgroundColorDark"] == "#0c111b"
    assert active["backgroundColor"] == "#0c111b"  # dark only: the light variant is dark too
    assert active["disableWatermark"] is True
    assert active["hideLoginNameSuffix"] is True  # kept: not ours
    assert sorted(fake.uploads) == ["icon", "icon/dark", "logo", "logo/dark"]
    assert all(active[f] for f in ("logoUrl", "logoUrlDark", "iconUrl", "iconUrlDark"))
    assert "branding: activated" in report


def test_branding_left_alone_when_already_set(fake, zitadel, tmp_path: Path):
    configure(zitadel, SETTINGS, tmp_path / "prod.env")
    fake.writes.clear()
    fake.uploads.clear()
    report = configure(zitadel, SETTINGS, tmp_path / "prod.env")
    assert not [w for w in fake.writes if "label" in w[1]]
    assert not any(line.startswith("branding") for line in report)


def test_branding_colour_drift_is_put_back(fake, zitadel, tmp_path: Path):
    configure(zitadel, SETTINGS, tmp_path / "prod.env")
    fake.label_active["primaryColorDark"] = "#ff0000"
    fake.uploads.clear()
    report = configure(zitadel, SETTINGS, tmp_path / "prod.env")
    assert fake.label_active["primaryColorDark"] == "#6ad7e5"
    assert fake.uploads == []  # the logo and icon stay
    assert "branding: colours of voronin.app «Сигнал»" in report


def test_console_only_for_human_instance_members(fake, zitadel, tmp_path: Path):
    report = configure(zitadel, SETTINGS, tmp_path / "prod.env")
    assert fake.project_roles["1"] == ["console"]
    assert fake.user_grants[("owner-1", "1")]["roleKeys"] == ["console"]
    assert ("configure-1", "1") not in fake.user_grants  # machines use PATs, not the console
    assert fake.project_flags["1"] == {"name": "ZITADEL", "projectRoleCheck": True}
    assert "console: only admins (projectRoleCheck on)" in report
    # The grant comes before the check, and a second run changes nothing.
    writes = [w for w in fake.writes if "/projects/1" in w[1] or "/grants" in w[1]]
    assert writes[-1] == ("PUT", "/management/v1/projects/1")
    fake.writes.clear()
    configure(zitadel, SETTINGS, tmp_path / "prod.env")
    assert fake.writes == []


def test_console_role_added_to_an_existing_grant(fake, zitadel, tmp_path: Path):
    fake.project_roles["1"] = ["console", "other"]
    fake.user_grants[("owner-1", "1")] = {"id": "g1", "roleKeys": ["other"]}
    configure(zitadel, SETTINGS, tmp_path / "prod.env")
    assert fake.user_grants[("owner-1", "1")]["roleKeys"] == ["console", "other"]


def test_console_check_stays_off_without_a_human_admin(fake, zitadel, tmp_path: Path):
    fake.iam_members = [{"userId": "configure-1", "userType": "TYPE_MACHINE"}]
    report = configure(zitadel, SETTINGS, tmp_path / "prod.env")
    assert "projectRoleCheck" not in fake.project_flags["1"]
    assert "console: no human instance member, the role check stays off" in report
