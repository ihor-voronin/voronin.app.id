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
- IdP "Discord" (generic OAuth, scopes identify email, id attribute `id`), only when
  configure.env has ID_DISCORD_CLIENT_ID and ID_DISCORD_CLIENT_SECRET;
- all of them on the default login policy; linking, creation, auto-creation, auto-update on;
- the default login policy without self-registration (allowRegister off): nobody signs up with a
  login and a password; new people come only through an IdP (its auto-creation doesn't depend on
  allowRegister). Signing in with a password stays (the instance admin uses it);
- Actions v2 targets bridge-intent and bridge-userinfo (https://id.voronin.app/bridge/...,
  10 s; only bridge-intent interrupts on error; a change of that flag recreates the target, as
  ZITADEL ignores `false` in an update) and their executions: the response of
  UserService/RetrieveIdentityProviderIntent and the function preuserinfo; bridge-session
  (async) on the event session.user.checked: one account per browser;
- the client apps (CLIENTS: one project + one OIDC app per site, web, code + PKCE, no secret):
  "account" (the account page, docs/accounts.md) and "dnd-web" (dnd.voronin.app, with
  back-channel logout); every client id is in the report;
- the machine user "id-account" with ORG_USER_MANAGER on the org and a PAT;
- the instance admins: every user id in configure.env ID_ADMINS is an instance member with
  IAM_OWNER (the console, the account page's admin parts); nobody is ever removed here;
- the instance branding (label policy) in the colours of the voronin.app brand «Сигнал», dark
  in both of ZITADEL's variants (BRANDING; values from ihor-voronin/voronin.app.brand tokens/tokens.json), the ZITADEL
  watermark off, activated; the logo and the icon (deploy/branding/) uploaded when the active
  policy has none.

What id-bridge needs goes straight into deploy/secrets/prod.env (git-crypt): the targets' signing
keys ID_BRIDGE_KEY_INTENT / ID_BRIDGE_KEY_USERINFO, ID_IDPS (kind=IdP id), ID_ACCOUNT_CLIENT_ID,
ID_ACCOUNT_PAT (made only when prod.env has none) and ID_ACCOUNT_COOKIE_KEY (generated once).
Commit and deploy after a change. Nothing secret is printed. Endpoints as checked against
ZITADEL v4.20.0.
"""

from __future__ import annotations

import argparse
import secrets
import socket
import sys
from dataclasses import dataclass
from dataclasses import field as dc_field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

from id_bridge import services as svc
from id_bridge.providers import DISCORD, GOOGLE, TELEGRAM, Idps
from id_bridge.services import format_map

# isAutoUpdate off: a name the person set on /account stays; Telegram or Google don't write it back on
# every sign-in (the profile is filled once, when the account is made).
OPTIONS = {"isLinkingAllowed": True, "isCreationAllowed": True, "isAutoCreation": True, "isAutoUpdate": False}
TARGETS = {
    "bridge-intent": {"response": {"method": "/zitadel.user.v2.UserService/RetrieveIdentityProviderIntent"}},
    "bridge-userinfo": {"function": {"name": "preuserinfo"}},
    # One account per browser: after a sign-in, the bridge closes the browser's sessions of other
    # accounts (id_bridge.single_account).
    "bridge-session": {"event": {"event": "session.user.checked"}},
    # The services a person signed in to (id_bridge.services): a site got tokens for someone.
    "bridge-service": {"event": {"event": "oidc_session.added"}},
}
KEY_ENV = {
    "bridge-intent": "ID_BRIDGE_KEY_INTENT",
    "bridge-userinfo": "ID_BRIDGE_KEY_USERINFO",
    "bridge-session": "ID_BRIDGE_KEY_SESSION",
    "bridge-service": "ID_BRIDGE_KEY_SERVICE",
}
# Whether a failing bridge call stops ZITADEL. The intent target: yes, a Telegram user can't be
# created without its email anyway. preuserinfo runs for every token, the console's included:
# a bridge that is down must only drop the telegram_id claim, never block sign-in.
# bridge-session is called asynchronously after the event (restAsync): nothing to interrupt.
INTERRUPT = {"bridge-intent": True, "bridge-userinfo": False, "bridge-session": None, "bridge-service": None}

# The voronin.app brand «Сигнал» (voronin.app.brand tokens/tokens.json). The brand is dark only,
# so ZITADEL's light variant gets the dark values too: the login is dark whatever the system says.
# primary = accent, background = bg, warn = danger, font = ink. All text pairs pass WCAG AA.
_DARK = {"primaryColor": "#6ad7e5", "backgroundColor": "#0c111b", "warnColor": "#ff8f8a", "fontColor": "#e6ecf5"}
BRANDING = {**_DARK, **{f"{k}Dark": v for k, v in _DARK.items()}, "disableWatermark": True}
BRANDING_DIR = Path(__file__).resolve().parents[2] / "deploy" / "branding"
# Asset path under /assets/v1/instance/policy/label/ → file in deploy/branding, and the label
# policy field that shows it is set.
BRANDING_ASSETS = {
    "logo": ("logo-dark.png", "logoUrl"),
    "logo/dark": ("logo-dark.png", "logoUrlDark"),
    "icon": ("icon.png", "iconUrl"),
    "icon/dark": ("icon.png", "iconUrlDark"),
}


# The default login policy: what this code owns. A PUT replaces the whole policy, so the rest is
# copied from the active one (LOGIN_POLICY_FIELDS: the fields UpdateLoginPolicyRequest takes).
LOGIN_POLICY = {"allowRegister": False}
LOGIN_POLICY_FIELDS = (
    "allowUsernamePassword", "allowRegister", "allowExternalIdp", "forceMfa", "passwordlessType",
    "hidePasswordReset", "ignoreUnknownUsernames", "defaultRedirectUri", "passwordCheckLifetime",
    "externalLoginCheckLifetime", "mfaInitSkipLifetime", "secondFactorCheckLifetime",
    "multiFactorCheckLifetime", "allowDomainDiscovery", "disableLoginWithEmail", "disableLoginWithPhone",
    "forceMfaLocalOnly",
)  # fmt: skip


@dataclass(frozen=True, slots=True)
class Settings:
    zitadel_url: str
    admin_pat: str
    telegram_client_id: str
    telegram_client_secret: str
    google_client_id: str
    google_client_secret: str
    discord_client_id: str = ""
    discord_client_secret: str = ""
    env: dict[str, str] = dc_field(default_factory=dict)  # all of configure.env, for per-client options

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
        discord = (env.get("ID_DISCORD_CLIENT_ID", ""), env.get("ID_DISCORD_CLIENT_SECRET", ""))
        if any(discord) and not all(discord):
            raise SystemExit("id-configure: Discord needs both ID_DISCORD_CLIENT_ID and ID_DISCORD_CLIENT_SECRET")
        values = {field: env[variable] for field, variable in names.items()}
        return cls(**values, discord_client_id=discord[0], discord_client_secret=discord[1], env=dict(env))


class ApiError(RuntimeError):
    def __init__(self, text: str, status: int) -> None:
        super().__init__(text)
        self.status = status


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
            raise ApiError(f"{method} {path}: {response.status_code} {message}", response.status_code)
        return response.json() if response.content else {}

    def upload(self, path: str, name: str, content: bytes, media_type: str) -> None:
        response = self.client.post(path, files={"file": (name, content, media_type)})
        if response.status_code >= 400:
            raise ApiError(f"POST {path}: {response.status_code} {response.text[:200]}", response.status_code)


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
    kind = {"restAsync": {}} if interrupt is None else {"restCall": {"interruptOnError": interrupt}}
    wanted = {"endpoint": endpoint, "timeout": "10s", **kind}
    targets = z.call("POST", "/v2/actions/targets/search").get("targets", [])
    existing = next((t for t in targets if t["name"] == name), None)
    wrong_kind = existing is not None and (
        ("restAsync" in existing) != (interrupt is None)
        or (interrupt is not None and _interrupts(existing) != interrupt)
    )
    if wrong_kind:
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


ACCOUNT_USER = "id-account"


@dataclass(frozen=True, slots=True)
class ClientApp:
    """A site that signs in through id.voronin.app: one ZITADEL project with one OIDC app.

    A client is a web app with code + PKCE and no secret (its tokens never leave its own server,
    and there is no secret to hand over or rotate). A new site (lol, homebrew, media) is a row in
    CLIENTS. A tool that insists on a secret (Grafana) gets one (`secret_to`): ZITADEL shows it
    only once, so id-configure writes it straight into that site's own git-crypt env file.
    A client with `roles` gets them as a project with role assertion (roles in the id_token and
    at /userinfo, `urn:zitadel:iam:org:project:roles`), and the users listed in configure.env under
    `grant_env` get every one of them. Who may in is the site's own check of that claim: ZITADEL's
    projectRoleCheck stays off (docs/accounts.md says why).
    """

    project: str
    app: str
    redirect_uris: tuple[str, ...]
    post_logout_uris: tuple[str, ...]
    backchannel_logout_uri: str = ""
    env: str = ""  # where id-bridge needs the client id (prod.env), "" for none
    service: str = ""  # its slug in voronin.app.brand projects.json: listed in «Сервіси» on /account
    secret_to: tuple[str, str, str] = ()  # (env file, client id variable, secret variable)
    roles: tuple[tuple[str, str], ...] = ()  # (key, display name)
    grant_env: str = ""  # configure.env variable: user ids (comma) who get every role

    def config(self) -> dict[str, Any]:
        config: dict[str, Any] = {
            "redirectUris": list(self.redirect_uris),
            "responseTypes": ["OIDC_RESPONSE_TYPE_CODE"],
            "grantTypes": ["OIDC_GRANT_TYPE_AUTHORIZATION_CODE"],
            "appType": "OIDC_APP_TYPE_WEB",
            "authMethodType": "OIDC_AUTH_METHOD_TYPE_BASIC" if self.secret_to else "OIDC_AUTH_METHOD_TYPE_NONE",
            "postLogoutRedirectUris": list(self.post_logout_uris),
            "accessTokenType": "OIDC_TOKEN_TYPE_BEARER",
            # The profile claims and our own (telegram_id, merged_subs from preuserinfo) inside the
            # id_token too, not only at /userinfo: services read the id_token they already checked.
            "idTokenUserinfoAssertion": True,
        }
        if self.backchannel_logout_uri:
            config["backChannelLogoutUri"] = self.backchannel_logout_uri
        if self.roles:
            config["idTokenRoleAssertion"] = True
        return config


# voronin.app.stats's own secrets, next to this checkout (id-configure runs from its root).
STATS_ENV = "../voronin.app.stats/deploy/secrets/prod.env"


def clients(base: str) -> tuple[ClientApp, ...]:
    return (
        # id.voronin.app's own account page (docs/accounts.md).
        ClientApp(
            "id.voronin.app",
            "account",
            (f"{base}/account/callback",),
            (f"{base}/account/signed-out",),
            env="ID_ACCOUNT_CLIENT_ID",
        ),
        # dnd.voronin.app (dnd-sheet): its client id goes into dnd-sheet's own prod.env as
        # DNDSHEET_ID_CLIENT_ID (the report prints it; it is not a secret).
        ClientApp(
            "dnd.voronin.app",
            "dnd-web",
            ("https://dnd.voronin.app/api/v1/auth/callback",),
            ("https://dnd.voronin.app/",),
            "https://dnd.voronin.app/api/v1/auth/backchannel-logout",
            service="dnd",
        ),
        # homebrew.voronin.app (voronin.app.homebrew): open to every id account, no roles yet; its
        # client id goes into its own prod.env as HOMEBREW_ID_CLIENT_ID.
        ClientApp(
            "homebrew.voronin.app",
            "homebrew-web",
            ("https://homebrew.voronin.app/api/v1/auth/callback",),
            ("https://homebrew.voronin.app/",),
            "https://homebrew.voronin.app/api/v1/auth/backchannel-logout",
            service="homebrew",
        ),
        # home.voronin.app (voronin.app.home), «Дім»: the family's private service. A public client like
        # dnd's; only the role `family` lets in (its own check, a 403 otherwise). telegram_id is in the
        # id_token as for every client. Who is family: configure.env ID_HOME_FAMILY.
        ClientApp(
            "home.voronin.app",
            "home",
            ("https://home.voronin.app/auth/callback",),
            ("https://home.voronin.app/",),
            "https://home.voronin.app/auth/backchannel-logout",
            service="home",
            roles=(("family", "Сім'я"),),
            grant_env="ID_HOME_FAMILY",
        ),
        # stats.voronin.app (voronin.app.stats): the owner's Grafana. Grafana's Generic OAuth wants a
        # secret, and lets in only the role `admin` (role_attribute_strict, its own check).
        ClientApp(
            "stats.voronin.app",
            "grafana",
            ("https://stats.voronin.app/login/generic_oauth",),
            ("https://stats.voronin.app/login",),
            secret_to=(STATS_ENV, "STATS_OIDC_CLIENT_ID", "STATS_OIDC_CLIENT_SECRET"),
            roles=(("admin", "Адміністратор"),),
            grant_env="ID_STATS_ADMINS",
        ),
    )


def _idps(z: Zitadel, s: Settings, rotate: bool, report: list[str]) -> Idps:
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
    wanted = [(TELEGRAM, "generic_oidc", telegram, telegram_same),
              (GOOGLE, "google", google, [("google", "clientId"), ("google", "scopes")])]  # fmt: skip
    if s.discord_client_id:
        # Discord has no OIDC discovery: plain OAuth 2, the user from /users/@me, its id in `id`.
        discord = {
            "name": "Discord",
            "clientId": s.discord_client_id,
            "clientSecret": s.discord_client_secret,
            "authorizationEndpoint": "https://discord.com/oauth2/authorize",
            "tokenEndpoint": "https://discord.com/api/oauth2/token",
            "userEndpoint": "https://discord.com/api/users/@me",
            "scopes": ["identify", "email"],
            "idAttribute": "id",
            "usePkce": True,
            "providerOptions": OPTIONS,
        }
        same = [("oauth", key) for key in ("clientId", "authorizationEndpoint", "tokenEndpoint", "userEndpoint",
                                           "scopes", "idAttribute", "usePkce")]  # fmt: skip
        wanted.append((DISCORD, "generic_oauth", discord, same))
    else:
        report.append("IdP Discord: not configured (no ID_DISCORD_CLIENT_ID in configure.env)")
    by_id = {}
    for provider, kind, body, same in wanted:
        idp_id, what = _ensure_idp(z, kind, body, same, rotate)
        by_id[idp_id] = provider
        report.append(f"IdP {body['name']}: {what}")
    linked = {item["idpId"] for item in z.call("POST", "/admin/v1/policies/login/idps/_search").get("result", [])}
    for idp_id in by_id:
        if idp_id not in linked:
            z.call("POST", "/admin/v1/policies/login/idps", {"idpId": idp_id})
            report.append(f"login policy: IdP {idp_id} added")
    return Idps(by_id)


def _targets(z: Zitadel, s: Settings, report: list[str]) -> dict[str, str]:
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
    return keys


def _host(url: str) -> str:
    return urlparse(url).hostname or ""


def _resolves(url: str) -> bool:
    try:
        socket.getaddrinfo(_host(url), 443)
    except OSError:
        return False
    return True


def _ensure_client(z: Zitadel, client: ClientApp, report: list[str], env: dict[str, str] | None = None) -> str:
    """The client's project and OIDC app, created or brought to `client`. Returns its client id."""
    secret_file = Path(client.secret_to[0]) if client.secret_to else None
    if secret_file is not None and not secret_file.exists():
        report.append(f"app {client.app}: skipped, {secret_file} not found (its secret would be lost)")
        return ""
    query = {"queries": [{"nameQuery": {"name": client.project, "method": "TEXT_QUERY_METHOD_EQUALS"}}]}
    project = next(iter(z.call("POST", "/management/v1/projects/_search", query).get("result", [])), None)
    if project is None:
        project_id = z.call("POST", "/management/v1/projects", {"name": client.project})["id"]
        report.append(f"project {client.project}: created")
    else:
        project_id = project["id"]
    config = client.config()
    if client.backchannel_logout_uri and not _resolves(client.backchannel_logout_uri):
        # ZITADEL refuses a back-channel logout URL whose host doesn't resolve yet
        # (Errors.Project.App.Blocked.BackchannelLogoutURL): a site set up before its DNS gets the
        # app without it, and the next run after the DNS adds it.
        del config["backChannelLogoutUri"]
        report.append(f"app {client.app}: back-channel logout left out until {_host(client.backchannel_logout_uri)} "
                      "resolves; run id-configure again then")  # fmt: skip
    if client.roles:
        _ensure_roles(z, project_id, client, (env or {}).get(client.grant_env, ""), report)
    apps = z.call("POST", f"/management/v1/projects/{project_id}/apps/_search").get("result", [])
    app = next((a for a in apps if a.get("name") == client.app), None)
    if app is None:
        created = z.call("POST", f"/management/v1/projects/{project_id}/apps/oidc", {"name": client.app, **config})
        report.append(f"app {client.app}: created, client id {created['clientId']}")
        if secret_file is not None:
            _write_secret(secret_file, client, created["clientId"], created["clientSecret"], report)
        return created["clientId"]
    if secret_file is not None and not read_env_file(secret_file).get(client.secret_to[2]):
        # The secret is shown only once: a lost one is replaced by a new one.
        secret = z.call(
            "POST", f"/management/v1/projects/{project_id}/apps/{app['id']}/oidc_config/_generate_client_secret"
        )
        _write_secret(secret_file, client, app["oidcConfig"]["clientId"], secret["clientSecret"], report)
    current = app.get("oidcConfig") or {}
    # ZITADEL leaves enum values that are the default (WEB, BEARER, BASIC) out of its answers.
    defaults = {"appType": "OIDC_APP_TYPE_WEB", "accessTokenType": "OIDC_TOKEN_TYPE_BEARER",
                "authMethodType": "OIDC_AUTH_METHOD_TYPE_BASIC"}  # fmt: skip
    if any(current.get(key, defaults.get(key)) != value for key, value in config.items()):
        z.call("PUT", f"/management/v1/projects/{project_id}/apps/{app['id']}/oidc_config", config)
        report.append(f"app {client.app}: updated, client id {current['clientId']}")
    else:
        report.append(f"app {client.app}: unchanged, client id {current['clientId']}")
    return current["clientId"]


PROJECT_FIELDS = ("name", "projectRoleAssertion", "projectRoleCheck", "hasProjectCheck", "privateLabelingSetting")


def _ensure_roles(z: Zitadel, project_id: str, client: ClientApp, users: str, report: list[str]) -> None:
    """The client's roles, asserted into tokens, and granted (all of them) to `users`."""
    have = {
        r.get("key") for r in z.call("POST", f"/management/v1/projects/{project_id}/roles/_search").get("result", [])
    }
    for key, name in client.roles:
        if key not in have:
            z.call("POST", f"/management/v1/projects/{project_id}/roles", {"roleKey": key, "displayName": name})
            report.append(f"project {client.project}: role {key} created")
    project = z.call("GET", f"/management/v1/projects/{project_id}").get("project", {})
    if not project.get("projectRoleAssertion"):  # ZITADEL leaves `false` out of its answers
        keep = {k: project[k] for k in PROJECT_FIELDS if k in project}
        z.call("PUT", f"/management/v1/projects/{project_id}", keep | {"projectRoleAssertion": True})
        report.append(f"project {client.project}: roles in tokens")
    keys = sorted(key for key, _ in client.roles)
    for user_id in (u.strip() for u in users.split(",") if u.strip()):
        query = {"queries": [{"userIdQuery": {"userId": user_id}}, {"projectIdQuery": {"projectId": project_id}}]}
        grants = z.call("POST", "/management/v1/users/grants/_search", query).get("result", [])
        if not grants:
            z.call("POST", f"/management/v1/users/{user_id}/grants", {"projectId": project_id, "roleKeys": keys})
        elif not set(keys) <= set(grants[0].get("roleKeys", [])):
            have_keys = set(grants[0].get("roleKeys", []))
            z.call(
                "PUT",
                f"/management/v1/users/{user_id}/grants/{grants[0]['id']}",
                {"roleKeys": sorted(have_keys | set(keys))},
            )
        else:
            continue
        report.append(f"project {client.project}: {', '.join(keys)} granted to {user_id}")


def _write_secret(path: Path, client: ClientApp, client_id: str, secret: str, report: list[str]) -> None:
    write_keys(path, {client.secret_to[1]: client_id, client.secret_to[2]: secret})
    report.append(f"app {client.app}: client id and secret written to {path}; commit there")


def _instance_admins(z: Zitadel, users: str, report: list[str]) -> None:
    """Every user id in `users` (configure.env ID_ADMINS) an instance member with IAM_OWNER."""
    members = {m["userId"]: m.get("roles", []) for m in z.call("POST", "/admin/v1/members/_search").get("result", [])}
    for user_id in (u.strip() for u in users.split(",") if u.strip()):
        if user_id not in members:
            z.call("POST", "/admin/v1/members", {"userId": user_id, "roles": ["IAM_OWNER"]})
        elif "IAM_OWNER" not in members[user_id]:
            z.call("PUT", f"/admin/v1/members/{user_id}", {"roles": sorted({*members[user_id], "IAM_OWNER"})})
        else:
            continue
        report.append(f"instance admin: {user_id} (IAM_OWNER)")


def _account_user(z: Zitadel, have_pat: bool, report: list[str]) -> str | None:
    """The service user of the account page. Returns a new PAT, or None when prod.env has one."""
    query = {"queries": [{"userNameQuery": {"userName": ACCOUNT_USER, "method": "TEXT_QUERY_METHOD_EQUALS"}}]}
    user = next(iter(z.call("POST", "/v2/users", query).get("result", [])), None)
    if user is None:
        user_id = z.call("POST", "/management/v1/users/machine", {
            "userName": ACCOUNT_USER, "name": ACCOUNT_USER, "accessTokenType": "ACCESS_TOKEN_TYPE_BEARER",
            "description": "id-bridge: the account page (links, merges)",
        })["userId"]  # fmt: skip
        report.append(f"user {ACCOUNT_USER}: created")
    else:
        user_id = user["userId"]
    members = z.call("POST", "/management/v1/orgs/me/members/_search",
                     {"queries": [{"userIdQuery": {"userId": user_id}}]}).get("result", [])  # fmt: skip
    roles = {role for member in members for role in member.get("roles", [])}
    if not members:
        z.call("POST", "/management/v1/orgs/me/members", {"userId": user_id, "roles": ["ORG_USER_MANAGER"]})
        report.append(f"user {ACCOUNT_USER}: ORG_USER_MANAGER granted")
    elif "ORG_USER_MANAGER" not in roles:
        z.call("PUT", f"/management/v1/orgs/me/members/{user_id}", {"roles": sorted(roles | {"ORG_USER_MANAGER"})})
        report.append(f"user {ACCOUNT_USER}: ORG_USER_MANAGER granted")
    if have_pat:
        return None
    report.append(f"user {ACCOUNT_USER}: new PAT")
    return z.call("POST", f"/management/v1/users/{user_id}/pats", {})["token"]


# Login v2's texts on the sign-in page, as the brand's LoginCard has them (voronin.app.brand
# docs/components/LoginCard.md). Only these keys are ours; the rest stay Login v2's own.
LOGIN_TEXTS = {
    "uk": {
        "common": {"title": "Вхід · voronin.app"},  # the browser tab, as id-bridge's pages
        "loginname": {
            "title": "Вхід",
            "description": "Один акаунт для всіх сервісів voronin.app. Пароль не потрібен.",
        },
        "idp": {"processing": {"message": "Завершуємо вхід…"}},  # back from Google or Telegram
    },
    "en": {
        "common": {"title": "Sign in · voronin.app"},
        "loginname": {
            "title": "Sign in",
            "description": "One account for every voronin.app service. No password needed.",
        },
        "idp": {"processing": {"message": "Finishing sign-in…"}},
    },
}
# The legal links Login v2 and the console show: ours, not ZITADEL's docs.
PRIVACY = {"privacyLink": "https://id.voronin.app/privacy", "tosLink": "", "helpLink": "", "docsLink": "",
           "supportEmail": "", "customLink": "", "customLinkText": ""}  # fmt: skip


def _covers(have: Any, want: Any) -> bool:
    """Every text of `want` is in `have` as it is (Login v2 keeps its own for the rest)."""
    if isinstance(want, dict):
        return isinstance(have, dict) and all(_covers(have.get(k), v) for k, v in want.items())
    return have == want


def _login_texts(z: Zitadel, report: list[str]) -> None:
    service = "/zitadel.settings.v2.SettingsService"
    for locale, texts in LOGIN_TEXTS.items():
        current = z.call("POST", f"{service}/GetHostedLoginTranslation", {"locale": locale, "instance": True})
        if _covers(current.get("translations") or {}, texts):
            continue
        z.call(
            "POST", f"{service}/SetHostedLoginTranslation", {"locale": locale, "instance": True, "translations": texts}
        )
        report.append(f"login texts ({locale}): the brand's «{texts['loginname']['title']}»")
    active = z.call("GET", "/admin/v1/policies/privacy").get("policy", {})
    if any(active.get(k, "") != v for k, v in PRIVACY.items()):
        z.call("PUT", "/admin/v1/policies/privacy", PRIVACY)
        report.append("privacy policy: our links")


def _login_policy(z: Zitadel, report: list[str]) -> None:
    """No self-registration on the default login policy; everything else as it is."""
    active = z.call("GET", "/admin/v1/policies/login").get("policy", {})
    # ZITADEL leaves `false` out of its answers: a missing flag is false.
    if all(active.get(k, False) == v for k, v in LOGIN_POLICY.items()):
        return
    keep = {k: active[k] for k in LOGIN_POLICY_FIELDS if k in active}
    z.call("PUT", "/admin/v1/policies/login", keep | LOGIN_POLICY)
    report.append("login policy: self-registration off (new people only through an IdP)")


def _branding(z: Zitadel, report: list[str]) -> None:
    """The label policy: brand colours, no watermark, logo and icon; activated after any change."""
    active = z.call("GET", "/admin/v1/policies/label").get("policy", {})
    changed = False
    if any(str(active.get(k, "")).lower() != str(v).lower() for k, v in BRANDING.items()):
        # A PUT replaces the whole policy: keep the fields this code doesn't own.
        keep = {k: active[k] for k in ("hideLoginNameSuffix", "themeMode") if k in active}
        z.call("PUT", "/admin/v1/policies/label", keep | BRANDING)
        report.append("branding: colours of voronin.app «Сигнал»")
        changed = True
    for asset, (file, field) in BRANDING_ASSETS.items():
        if not active.get(field):
            content = (BRANDING_DIR / file).read_bytes()
            z.upload(f"/assets/v1/instance/policy/label/{asset}", file, content, "image/png")
            report.append(f"branding: {asset} uploaded")
            changed = True
    if changed:
        z.call("POST", "/admin/v1/policies/label/_activate", {})
        report.append("branding: activated")


def configure(z: Zitadel, s: Settings, prod_env: Path, *, rotate_idp_secrets: bool = False) -> list[str]:
    report: list[str] = []
    current = read_env_file(prod_env) if prod_env.exists() else {}
    keys = {"ID_IDPS": _idps(z, s, rotate_idp_secrets, report).format()}
    _login_policy(z, report)
    _login_texts(z, report)
    _instance_admins(z, s.env.get("ID_ADMINS", ""), report)
    keys |= _targets(z, s, report)
    services = {}
    for client in clients(s.zitadel_url.rstrip("/")):
        client_id = _ensure_client(z, client, report, s.env)
        if client.env:
            keys[client.env] = client_id
        if client.service:
            services[client.service] = client_id
    keys["ID_SERVICES"] = format_map(services)
    pat = _account_user(z, bool(current.get("ID_ACCOUNT_PAT")), report)
    keys["ID_ACCOUNT_PAT"] = pat or current["ID_ACCOUNT_PAT"]
    keys["ID_ACCOUNT_COOKIE_KEY"] = current.get("ID_ACCOUNT_COOKIE_KEY") or secrets.token_urlsafe(32)
    _branding(z, report)
    if write_keys(prod_env, keys):
        report.append(f"{prod_env}: id-bridge settings written; commit and deploy")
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
    parser.add_argument("--backfill-services", action="store_true",
                        help="also fill in «Сервіси» from ZITADEL's event history (safe to repeat)")  # fmt: skip
    args = parser.parse_args(argv)
    settings = Settings.from_env(read_env_file(args.env))
    with httpx.Client(base_url=settings.zitadel_url, timeout=30) as client:
        try:
            report = configure(Zitadel(client, settings.admin_pat), settings, args.prod_env,
                               rotate_idp_secrets=args.rotate_idp_secrets)  # fmt: skip
            if args.backfill_services:
                report += backfill_services(client, settings.admin_pat, read_env_file(args.prod_env))
        except RuntimeError as error:
            sys.exit(f"id-configure: {error}")
    print("\n".join(report))


def backfill_services(client: httpx.Client, admin_pat: str, prod: dict[str, str]) -> list[str]:
    """«Сервіси» for sign-ins from before bridge-service: every `oidc_session.added` in ZITADEL's
    event history, recorded the same way the event target records a new one."""
    from id_bridge.zitadel_api import Zitadel as AccountApi  # noqa: PLC0415 - only this option needs it

    by_client = svc.parse_map(prod.get("ID_SERVICES", ""))
    api = AccountApi(client, admin_pat)
    query = {"asc": True, "limit": 1000, "eventTypes": ["oidc_session.added"]}
    events = api.call("POST", "/admin/v1/events/_search", query).get("events", [])
    seen: dict[tuple[str, str], list] = {}
    for event in events:
        payload = event.get("payload") or {}
        user, slug = str(payload.get("userID") or ""), by_client.get(str(payload.get("clientID") or ""))
        at = svc.span(str(event.get("creationDate") or ""))
        if user and slug and at:
            seen.setdefault((user, slug), []).append(at[0])
    for (user, slug), moments in seen.items():
        for moment in (min(moments), max(moments)):
            try:
                svc.record(api, user, slug, moment)
            except RuntimeError as error:  # a user deleted since: nothing to show
                print(f"backfill: user {user}: {error}", file=sys.stderr)
    note = " (the first 1000 only: run again)" if len(events) == 1000 else ""
    return [f"services: {len(seen)} (user, service) pairs from {len(events)} sign-ins{note}"]
