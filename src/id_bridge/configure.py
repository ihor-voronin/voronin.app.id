"""`id-configure`: the instance settings of id.voronin.app, as code.

    uv run id-configure                      # reads deploy/secrets/configure.env
    uv run id-configure --rotate-idp-secrets # also re-sends the Telegram and Google client secrets

Brings ZITADEL to this state, creating or updating by name and never duplicating:

- IdP "Telegram": generic OIDC, scopes openid profile, claims from the id_token (Telegram has no
  UserInfo endpoint), PKCE. Its issuer is id-bridge's adapter https://id.voronin.app/bridge/telegram,
  not https://oauth.telegram.org: ZITADEL v4.20.0 can't read Telegram's key set
  (id_bridge.telegram says why). Once a ZITADEL release can, set TELEGRAM_ISSUER to
  https://oauth.telegram.org and run this again; users stay linked (same `sub`);
- IdP "Google": scopes openid email profile;
- both on the default login policy; for both, linking, creation, auto-creation, auto-update on;
- Actions v2 targets bridge-intent and bridge-userinfo (https://id.voronin.app/bridge/...,
  10 s; only bridge-intent interrupts on error; a change of that flag recreates the target, as
  ZITADEL ignores `false` in an update) and their executions: the response of
  UserService/RetrieveIdentityProviderIntent and the function preuserinfo.

The targets' signing keys go straight into deploy/secrets/prod.env (git-crypt) as
ID_BRIDGE_KEY_INTENT / ID_BRIDGE_KEY_USERINFO: commit and deploy after a change. Nothing secret is
printed. Endpoints as checked against ZITADEL v4.20.0.
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

OPTIONS = {"isLinkingAllowed": True, "isCreationAllowed": True, "isAutoCreation": True, "isAutoUpdate": True}
TARGETS = {
    "bridge-intent": {"response": {"method": "/zitadel.user.v2.UserService/RetrieveIdentityProviderIntent"}},
    "bridge-userinfo": {"function": {"name": "preuserinfo"}},
}
KEY_ENV = {"bridge-intent": "ID_BRIDGE_KEY_INTENT", "bridge-userinfo": "ID_BRIDGE_KEY_USERINFO"}
# Whether a failing bridge call stops ZITADEL. The intent target: yes, a Telegram user can't be
# created without its email anyway. preuserinfo runs for every token, the console's included:
# a bridge that is down must only drop the telegram_id claim, never block sign-in.
INTERRUPT = {"bridge-intent": True, "bridge-userinfo": False}


@dataclass(frozen=True, slots=True)
class Settings:
    zitadel_url: str
    admin_pat: str
    telegram_client_id: str
    telegram_client_secret: str
    google_client_id: str
    google_client_secret: str

    @property
    def bridge_url(self) -> str:
        return f"{self.zitadel_url.rstrip('/')}/bridge"

    @property
    def telegram_issuer(self) -> str:
        return f"{self.bridge_url}/telegram"

    @classmethod
    def from_env(cls, env: dict[str, str]) -> Settings:
        names = {
            "zitadel_url": "ID_ZITADEL_URL",
            "admin_pat": "ID_ADMIN_PAT",
            "telegram_client_id": "ID_TELEGRAM_CLIENT_ID",
            "telegram_client_secret": "ID_TELEGRAM_CLIENT_SECRET",
            "google_client_id": "ID_GOOGLE_CLIENT_ID",
            "google_client_secret": "ID_GOOGLE_CLIENT_SECRET",
        }
        missing = [variable for variable in names.values() if not env.get(variable)]
        if missing:
            raise SystemExit(f"id-configure: missing {', '.join(missing)} (deploy/secrets/configure.env)")
        return cls(**{field: env[variable] for field, variable in names.items()})


class Zitadel:
    """The ZITADEL API with the admin PAT. Errors carry the path and ZITADEL's message only."""

    def __init__(self, client: httpx.Client, pat: str) -> None:
        self.client = client
        self.client.headers["Authorization"] = f"Bearer {pat}"

    def call(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        response = self.client.request(method, path, json=body if body is not None else {})
        if response.status_code >= 400:
            try:
                message = response.json().get("message", "")
            except ValueError:
                message = response.text[:200]
            raise RuntimeError(f"{method} {path}: {response.status_code} {message}")
        return response.json() if response.content else {}


def _ensure_idp(z: Zitadel, kind: str, body: dict[str, Any], same: dict[str, Any], rotate: bool) -> tuple[str, str]:
    templates = z.call("POST", "/admin/v1/idps/templates/_search").get("result", [])
    existing = next((i for i in templates if i["name"] == body["name"]), None)
    if existing is None:
        return z.call("POST", f"/admin/v1/idps/{kind}", body)["id"], "created"
    config = existing.get("config", {})
    current = {key: config.get(section, {}).get(key) for section, key in same}
    current_options = {key: config.get("options", {}).get(key, False) for key in OPTIONS}
    wanted = {key: body[key] for _, key in same}
    if rotate or current != wanted or current_options != OPTIONS:
        z.call("PUT", f"/admin/v1/idps/{kind}/{existing['id']}", body)
        return existing["id"], "updated"
    return existing["id"], "unchanged"


def _interrupts(target: dict[str, Any]) -> bool:
    # ZITADEL leaves `false` out of its answers: {"restCall": {}} means "don't interrupt".
    return bool((target.get("restCall") or {}).get("interruptOnError", False))


def _ensure_target(z: Zitadel, name: str, endpoint: str) -> tuple[str, str, str]:
    interrupt = INTERRUPT[name]
    wanted = {"endpoint": endpoint, "timeout": "10s", "restCall": {"interruptOnError": interrupt}}
    targets = z.call("POST", "/v2/actions/targets/search").get("targets", [])
    existing = next((t for t in targets if t["name"] == name), None)
    if existing is not None and _interrupts(existing) != interrupt:
        # ZITADEL v4.20.0 reads interruptOnError=false in an update as "not set": it answers 200 and
        # keeps true. Only a new target changes it, with a new signing key (written to prod.env).
        z.call("DELETE", f"/v2/actions/targets/{existing['id']}")
        created = z.call("POST", "/v2/actions/targets", {"name": name, **wanted})
        return created["id"], created["signingKey"], "recreated (new signing key)"
    if existing is None:
        created = z.call("POST", "/v2/actions/targets", {"name": name, **wanted})
        return created["id"], created["signingKey"], "created"
    if existing.get("endpoint") != endpoint or existing.get("timeout") != wanted["timeout"]:
        z.call("POST", f"/v2/actions/targets/{existing['id']}", wanted)
        return existing["id"], existing["signingKey"], "updated"
    return existing["id"], existing["signingKey"], "unchanged"


def write_keys(path: Path, keys: dict[str, str]) -> bool:
    """Set `keys` in an env file: in place where the name is already there, at the end otherwise."""
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    new, seen = [], set()
    for line in lines:
        name = line.split("=", 1)[0]
        if name not in keys:
            new.append(line)
        elif name not in seen:
            new.append(f"{name}={keys[name]}")
            seen.add(name)
    new += [f"{name}={value}" for name, value in keys.items() if name not in seen]
    if new == lines:
        return False
    path.write_text("\n".join(new) + "\n", encoding="utf-8", newline="\n")
    return True


def configure(z: Zitadel, s: Settings, prod_env: Path, *, rotate_idp_secrets: bool = False) -> list[str]:
    report: list[str] = []
    telegram = {
        "name": "Telegram",
        "issuer": s.telegram_issuer,
        "clientId": s.telegram_client_id,
        "clientSecret": s.telegram_client_secret,
        "scopes": ["openid", "profile"],
        "isIdTokenMapping": True,
        "usePkce": True,
        "providerOptions": OPTIONS,
    }
    telegram_same = [("oidc", "issuer"), ("oidc", "clientId"), ("oidc", "scopes"), ("oidc", "isIdTokenMapping"),
                     ("oidc", "usePkce")]  # fmt: skip
    google = {
        "name": "Google",
        "clientId": s.google_client_id,
        "clientSecret": s.google_client_secret,
        "scopes": ["openid", "email", "profile"],
        "providerOptions": OPTIONS,
    }
    idp_ids = []
    for kind, body, same in (("generic_oidc", telegram, telegram_same),
                             ("google", google, [("google", "clientId"), ("google", "scopes")])):  # fmt: skip
        idp_id, what = _ensure_idp(z, kind, body, same, rotate_idp_secrets)
        idp_ids.append(idp_id)
        report.append(f"IdP {body['name']}: {what}")

    linked = {item["idpId"] for item in z.call("POST", "/admin/v1/policies/login/idps/_search").get("result", [])}
    for idp_id in idp_ids:
        if idp_id not in linked:
            z.call("POST", "/admin/v1/policies/login/idps", {"idpId": idp_id})
            report.append(f"login policy: IdP {idp_id} added")

    executions = z.call("POST", "/v2/actions/executions/search").get("executions", [])
    keys = {}
    for name, condition in TARGETS.items():
        target_id, key, what = _ensure_target(z, name, f"{s.bridge_url}/{name.removeprefix('bridge-')}")
        keys[KEY_ENV[name]] = key
        report.append(f"target {name}: {what}")
        current = next((e for e in executions if e.get("condition") == condition), None)
        if current is None or current.get("targets") != [target_id]:
            z.call("PUT", "/v2/actions/executions", {"condition": condition, "targets": [target_id]})
            report.append(f"execution for {name}: set")
    if write_keys(prod_env, keys):
        report.append(f"{prod_env}: bridge signing keys written; commit and deploy")
    return report


def read_env_file(path: Path) -> dict[str, str]:
    values = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            name, value = line.split("=", 1)
            values[name.strip()] = value.strip()
    return values


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Bring id.voronin.app's ZITADEL settings to the state in code.")
    parser.add_argument("--env", type=Path, default=Path("deploy/secrets/configure.env"))
    parser.add_argument("--prod-env", type=Path, default=Path("deploy/secrets/prod.env"))
    parser.add_argument("--rotate-idp-secrets", action="store_true")
    args = parser.parse_args(argv)
    settings = Settings.from_env(read_env_file(args.env))
    with httpx.Client(base_url=settings.zitadel_url, timeout=30) as client:
        try:
            report = configure(Zitadel(client, settings.admin_pat), settings, args.prod_env,
                               rotate_idp_secrets=args.rotate_idp_secrets)  # fmt: skip
        except RuntimeError as error:
            sys.exit(f"id-configure: {error}")
    print("\n".join(report))
