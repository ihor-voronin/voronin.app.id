"""https://id.voronin.app/account: the person's own page (docs/accounts.md).

Sections: linked accounts (IdPs: link, unlink, merge), password and security (only for an account
with a password; passkeys and two-factor only for admins, as status with a link to the console),
roles (read only), administration (admins only). The gate /account/gate/console keeps the ZITADEL
console to admins (deploy/site.caddy asks it before every page of /ui/console).

The page signs in through ZITADEL like any service (OIDC code + PKCE, public client
ID_ACCOUNT_CLIENT_ID) and keeps `sub` + `auth_time` in the signed cookie `__Host-id-account`.
ZITADEL calls go out as the service user `id-account` (ID_ACCOUNT_PAT). Every POST needs the
CSRF token bound to the cookie and is refused when `Sec-Fetch-Site` names another site.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import re
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache
from importlib.resources import files
from typing import Annotated, Any
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import APIRouter, Depends, Form, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from jinja2 import Environment, PackageLoader, select_autoescape

from id_bridge import accounts, errors, services, signed
from id_bridge.accounts import LinkDecision, MergeRefused
from id_bridge.monitoring import SIGN_IN_ERRORS
from id_bridge.providers import Idps
from id_bridge.zitadel_api import Link, User, Zitadel, ZitadelError

log = logging.getLogger("id_bridge.account")
router = APIRouter()

SESSION_COOKIE = "__Host-id-account"
LOGIN_COOKIE = "__Host-id-account-login"
SESSION_SECONDS = 3600
LOGIN_SECONDS = 600
FRESH_SECONDS = 600  # both proofs of a merge, as in the concept
# The Notice after an action: tone, title (what happened), text (what it means now).
NOTICES = {
    "linked": ("ok", "Спосіб входу прив'язано", "Тепер можна входити будь-яким із прив'язаних способів."),
    "already": ("info", "Цей спосіб входу вже прив'язаний", "Він і так веде у ваш акаунт. Нічого не змінено."),
    "unlinked": ("ok", "Спосіб входу відв'язано", "Ним більше не можна увійти в цей акаунт."),
    "merged": ("ok", "Акаунти об'єднано", "Усі способи входу тепер ведуть у цей акаунт."),
    "password": ("ok", "Пароль змінено", "Наступного разу входьте з новим паролем."),
    "name": ("ok", "Ім'я змінено", "Сервіси побачать його, коли ви наступного разу в них увійдете."),
}
PASSWORD, PASSKEY = "AUTHENTICATION_METHOD_TYPE_PASSWORD", "AUTHENTICATION_METHOD_TYPE_PASSKEY"
METHOD_LABELS = {PASSWORD: "Пароль", PASSKEY: "Ключ доступу"}
# Second factors (ZITADEL's authentication methods besides a password, a passkey and IdPs).
MFA_LABELS = {
    "AUTHENTICATION_METHOD_TYPE_TOTP": "Застосунок-автентифікатор",
    "AUTHENTICATION_METHOD_TYPE_U2F": "Ключ безпеки",
    "AUTHENTICATION_METHOD_TYPE_OTP_SMS": "Код в SMS",
    "AUTHENTICATION_METHOD_TYPE_OTP_EMAIL": "Код на пошту",
}
# Administrative roles (memberships) as the roles section names them; others show their key.
ADMIN_ROLE_LABELS = {
    "IAM_OWNER": "Адміністратор",
    "IAM_OWNER_VIEWER": "Перегляд",
    "ORG_OWNER": "Власник організації",
    "ORG_USER_MANAGER": "Керування користувачами",
    "PROJECT_OWNER": "Власник проєкту",
}
# Role keys the services use, in people's words; a key not here shows as the key itself.
ROLE_LABELS = {"admin": "Адміністратор", "gm": "Майстер", "player": "Гравець", "owner": "Власник", "family": "Сім'я"}
ACCENT_ROLES = {"admin", "gm", "owner"}
CONSOLE = "/ui/console"
# The console's own project: its role `console` (id-configure) is plumbing, not a role to show.
CONSOLE_PROJECT = "ZITADEL"
# ZITADEL's error when the current password is wrong (SetPassword with currentPassword).
WRONG_PASSWORD = "COMMAND-3M0fs"
# The brand's order of providers (Google first); other kinds go after, a password or passkey last.
ORDER = ("google", "telegram", "discord")
MONTHS = ("січня", "лютого", "березня", "квітня", "травня", "червня", "липня", "серпня", "вересня", "жовтня",
          "листопада", "грудня")  # fmt: skip

templates = Environment(loader=PackageLoader("id_bridge", "templates"), autoescape=select_autoescape(["html"]))


@cache
def asset_url(name: str) -> str:
    """/account/assets/<name>?v=<hash of its bytes>: the files are cached for a day, and a new
    version (the brand's CSS, say) must reach browsers on the next page load, not a day later."""
    digest = hashlib.sha256(files("id_bridge").joinpath("static", name).read_bytes()).hexdigest()[:10]
    return f"/account/assets/{name}?v={digest}"


templates.globals["asset"] = asset_url


def now() -> float:
    return time.time()


# Wiring ------------------------------------------------------------------------------------


class Oidc:
    """ZITADEL as the page's own OpenID provider."""

    def __init__(self, http: httpx.Client, base_url: str, client_id: str) -> None:
        self.http, self.base_url, self.client_id = http, base_url, client_id
        self.redirect_uri = f"{base_url}/account/callback"
        self._jwks = jwt.PyJWKClient(f"{base_url}/oauth/v2/keys", cache_keys=True, timeout=10)

    def authorize_url(self, *, state: str, nonce: str, verifier: str, fresh: bool, login_hint: str = "") -> str:
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        query = {
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "response_type": "code",
            "scope": "openid profile",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if fresh:
            query["prompt"] = "login"
        if login_hint:  # Login v2 goes straight to this account's password page
            query["login_hint"] = login_hint
        return f"{self.base_url}/oauth/v2/authorize?{urlencode(query)}"

    def exchange(self, code: str, verifier: str, nonce: str) -> tuple[dict[str, Any], str]:
        """(checked claims, the raw id_token): the token is kept as the logout's id_token_hint."""
        response = self.http.post(f"{self.base_url}/oauth/v2/token", data={
            "grant_type": "authorization_code", "code": code, "redirect_uri": self.redirect_uri,
            "client_id": self.client_id, "code_verifier": verifier,
        })  # fmt: skip
        response.raise_for_status()
        id_token = response.json()["id_token"]
        key = self._jwks.get_signing_key_from_jwt(id_token)
        claims = jwt.decode(id_token, key, algorithms=["RS256"], audience=self.client_id, issuer=self.base_url,
                            options={"require": ["sub", "exp", "iat"]})  # fmt: skip
        if claims.get("nonce") != nonce:
            raise jwt.InvalidTokenError("nonce")
        return claims, id_token

    def end_session_url(self, id_token_hint: str = "") -> str:
        """Without id_token_hint ZITADEL can't tell which session to end and Login v2 shows a page
        to pick one; with it ZITADEL ends that session (its `sid`) and comes straight back."""
        query = {"client_id": self.client_id, "post_logout_redirect_uri": f"{self.base_url}/account/signed-out"}
        if id_token_hint:
            query["id_token_hint"] = id_token_hint
        return f"{self.base_url}/oidc/v1/end_session?{urlencode(query)}"


@dataclass(frozen=True, slots=True)
class Context:
    api: Zitadel
    oidc: Oidc
    idps: Idps
    cookie_key: bytes
    base_url: str


@cache
def account_context() -> Context | None:
    env = {name: os.environ.get(name, "") for name in
           ("ID_ACCOUNT_CLIENT_ID", "ID_ACCOUNT_PAT", "ID_ACCOUNT_COOKIE_KEY", "ID_IDPS")}  # fmt: skip
    if not all(env.values()):
        log.error("account page off: %s not set", ", ".join(name for name, value in env.items() if not value))
        return None
    base_url = (os.environ.get("ID_PUBLIC_URL") or "https://id.voronin.app").rstrip("/")
    http = httpx.Client(timeout=15, headers={"User-Agent": "id-bridge"})
    return Context(
        api=Zitadel(httpx.Client(base_url=base_url, timeout=15), env["ID_ACCOUNT_PAT"]),
        oidc=Oidc(http, base_url, env["ID_ACCOUNT_CLIENT_ID"]),
        idps=Idps.parse(env["ID_IDPS"]),
        cookie_key=env["ID_ACCOUNT_COOKIE_KEY"].encode(),
        base_url=base_url,
    )


Ctx = Annotated[Context | None, Depends(account_context)]


# Pages and cookies -------------------------------------------------------------------------


def render(name: str, **values: Any) -> str:
    return templates.get_template(name).render(year=datetime.now(UTC).year, **values)


def page(name: str, status: int = 200, **values: Any) -> HTMLResponse:
    return HTMLResponse(render(name, **values), status_code=status, headers={"Cache-Control": "no-store"})


def message(title: str, text: str = "", *, status: int = 200, tone: str = "", **values: Any) -> HTMLResponse:
    """A state page: one Notice (the title says what happened, the text what to do) and its actions.

    The tone is `error` for a failed request and `info` otherwise, unless given (`warn`, `ok`)."""
    notice = {"tone": tone or ("error" if status >= 400 else "info"), "title": title, "text": text}
    return page("message.html", status=status, title="Акаунт", notice=notice, **values)


def not_configured() -> HTMLResponse:
    return message("Сторінка акаунта ще не налаштована", "Спробуйте трохи пізніше.", status=503)


def read_session(request: Request, ctx: Context) -> dict[str, Any] | None:
    data = signed.loads(request.cookies.get(SESSION_COOKIE), ctx.cookie_key, now=now())
    return data if data and isinstance(data.get("sub"), str) else None


def save_session(response: Response, ctx: Context, session: dict[str, Any]) -> Response:
    value = signed.dumps(session, ctx.cookie_key, max_age=SESSION_SECONDS, now=now())
    response.set_cookie(SESSION_COOKIE, value, max_age=SESSION_SECONDS, secure=True, httponly=True, samesite="lax")
    return response


def drop_session(response: Response) -> Response:
    response.delete_cookie(SESSION_COOKIE, secure=True, httponly=True, samesite="lax")
    return response


def redirect(url: str) -> RedirectResponse:
    return RedirectResponse(url, status_code=303, headers={"Cache-Control": "no-store"})


def to_login(next_path: str = "/account", *, fresh: bool = False) -> RedirectResponse:
    query = {"next": next_path} | ({"fresh": "1"} if fresh else {})
    return redirect(f"/account/login?{urlencode(query)}")


def post_allowed(request: Request, session: dict[str, Any], csrf: str) -> bool:
    if request.headers.get("sec-fetch-site", "same-origin") not in {"same-origin", "none"}:
        return False
    return bool(csrf) and secrets.compare_digest(csrf, str(session.get("csrf", "")))


def day(created: str) -> str:
    """A date as people write it: «12 березня 2026»."""
    try:
        moment = datetime.fromisoformat(created.replace("Z", "+00:00"))
    except ValueError:
        return ""
    return f"{moment.day} {MONTHS[moment.month - 1]} {moment.year}"


def _kind(idps: Idps, idp_id: str) -> str:
    provider = idps.provider(idp_id)
    return provider.kind if provider else "other"


def _order(row: dict[str, Any]) -> int:
    return ORDER.index(row["kind"]) if row["kind"] in ORDER else len(ORDER) + (row["kind"] == "key")


def methods(user: User, idps: Idps) -> list[dict[str, Any]]:
    """The user's sign-in methods, Google first: linked IdPs, then a password or passkey (kind `key`)."""
    rows = [
        {"kind": _kind(idps, item.idp_id), "label": idps.label(item.idp_id), "name": item.username, "linked": True,
         "idp_id": item.idp_id, "external_id": item.external_id, "can_unlink": accounts.can_unlink(user, item)}
        for item in user.links
    ]  # fmt: skip
    rows += [{"kind": "key", "label": label, "name": "", "linked": True}
             for method, label in METHOD_LABELS.items() if method in user.methods]  # fmt: skip
    return sorted(rows, key=_order)


def method_rows(user: User, idps: Idps) -> list[dict[str, Any]]:
    """The linked-accounts MethodRows: every provider of this instance, linked or not, Google first.

    A password and passkeys are not here: they are in the section «Пароль та безпека»."""
    linked = {item.idp_id for item in user.links}
    offers = [{"kind": p.kind, "label": p.label, "name": "", "linked": False}
              for idp_id, p in idps.by_id.items() if idp_id not in linked]  # fmt: skip
    return sorted([m for m in methods(user, idps) if m["kind"] != "key"] + offers, key=_order)


def is_admin(user: User) -> bool:
    """An admin: a person with any membership (instance, org or project). Only admins see the
    console, passkeys and two-factor, and the administration section."""
    return user.is_member and not user.machine


def security(user: User) -> dict[str, Any] | None:
    """The section «Пароль та безпека»: only for an account with a password (the owner, people
    made in the console). Google and Telegram accounts have none and don't see it. Passkeys and
    two-factor are shown to admins only, for now (docs/accounts.md, "Not yet")."""
    if PASSWORD not in user.methods:
        return None
    admin = is_admin(user)
    return {
        "passkey": admin and PASSKEY in user.methods,
        "mfa": [label for method, label in MFA_LABELS.items() if method in user.methods] if admin else [],
        "admin": admin,
    }


def _tags(roles: list[str]) -> list[dict[str, Any]]:
    return [{"label": ROLE_LABELS[k], "tone": "accent" if k in ACCENT_ROLES else ""} if k in ROLE_LABELS
            else {"label": k, "tone": "quiet", "key": True} for k in roles]  # fmt: skip


def service_rows(user: User, grants: list[tuple[str, list[str]]], now: datetime | None = None) -> list[dict[str, Any]]:
    """«Сервіси»: every voronin.app service the person signed in to (newest sign-in first), with
    their roles there, then services where they have a role but never signed in, then
    id.voronin.app itself, only for an admin. Names, hosts and icons: the brand's projects.json."""
    today = services.today_in_kyiv(now)
    roles = {project: keys for project, keys in grants if keys and project != CONSOLE_PROJECT}
    rows = []
    for slug, (first, last) in sorted(services.seen(user.metadata).items(), key=lambda item: item[1][1],
                                      reverse=True):  # fmt: skip
        project = services.projects().get(slug)
        if project is None or slug == "id":
            continue
        text = f"Востаннє {services.human_day(last, today)}"
        if services.human_day(first, today) != services.human_day(last, today):
            text += f", вперше {services.human_day(first, today)}"
        rows.append({"title": project.name, "host": project.host, "icon": project.icon, "url": project.url,
                     "text": text, "tags": _tags(roles.pop(project.host, []))})  # fmt: skip
    for host, keys in sorted(roles.items()):
        project = services.project_by_host(host)
        if project and project.slug != "id":
            rows.append({"title": project.name, "host": host, "icon": project.icon, "url": project.url, "text": "",
                         "tags": _tags(keys)})  # fmt: skip
        elif not project:
            # Not in the brand's projects.json yet: the host as the title, the brand's neutral icon.
            rows.append({"title": host, "host": "", "icon": "service.svg", "url": "", "text": "", "tags": _tags(keys)})
    admin = [{"label": ADMIN_ROLE_LABELS.get(role, role), "tone": "accent"} for role in user.admin_roles]
    if admin and not user.machine:
        project = services.projects()["id"]
        rows.append({"title": project.name, "host": project.host, "icon": project.icon, "url": "", "text": "",
                     "tags": admin})  # fmt: skip
    return rows


def password_errors(current: str, new: str, repeat: str, rules: dict[str, Any]) -> dict[str, str]:
    """Each field's error, by the instance's complexity policy: what to fix, in plain words
    («Додайте цифру.»). The mismatch belongs under the repeat field."""
    errors = {}
    if not current:
        errors["current"] = "Введіть поточний пароль."
    length = int(rules.get("minLength") or 8)
    missing = [f"щонайменше {length} символів"] if len(new) < length else []
    checks = (("requiresUppercase", str.isupper, "велику літеру"), ("requiresLowercase", str.islower, "малу літеру"),
              ("requiresNumber", str.isdigit, "цифру"))  # fmt: skip
    missing += [what for flag, test, what in checks if rules.get(flag) and not any(map(test, new))]
    if rules.get("requiresSymbol") and all(c.isalnum() for c in new):
        missing.append("символ (не літеру й не цифру)")
    if missing:
        errors["new"] = f"Додайте {', '.join(missing)}." if len(new) >= length else f"Потрібно {', '.join(missing)}."
    if new != repeat:
        errors["repeat"] = "Паролі не збігаються."
    return errors


def rules_hint(rules: dict[str, Any]) -> str:
    """The policy as one line under the field: «Щонайменше 8 символів: великі й малі літери, цифра, символ.»"""
    cases = (("requiresUppercase", "великі"), ("requiresLowercase", "малі"))
    letters = [what for flag, what in cases if rules.get(flag)]
    extra = [f"{' й '.join(letters)} літери"] if letters else []
    extra += [what for flag, what in (("requiresNumber", "цифра"), ("requiresSymbol", "символ")) if rules.get(flag)]
    text = f"Щонайменше {int(rules.get('minLength') or 8)} символів"
    return f"{text}: {', '.join(extra)}." if extra else f"{text}."


def card(user: User, idps: Idps) -> dict[str, Any]:
    return {"id": user.id, "name": user.display_name, "created": day(user.created), "methods": methods(user, idps)}


def fresh(at: Any) -> bool:
    return isinstance(at, int | float) and now() - at <= FRESH_SECONDS


# Routes ------------------------------------------------------------------------------------


@router.get("/account")
def account(request: Request, ctx: Ctx, done: str = "") -> Response:
    if ctx is None:
        return not_configured()
    session = read_session(request, ctx)
    if session is None:
        return to_login()
    try:
        user = ctx.api.user(session["sub"])
    except ZitadelError as exc:
        if exc.status == 404:
            return drop_session(to_login())
        raise
    if not user.active:
        return drop_session(message("Цей акаунт об'єднано з іншим або вимкнено", "Увійдіть ще раз.", login=True))
    tone, title, text = NOTICES.get(done, ("", "", ""))
    return account_page(ctx, session, user, notice={"tone": tone, "title": title, "text": text} if title else None)


NAME_MAX = 80


def full_name(given: str, family: str) -> str:
    return " ".join(part for part in (given.strip(), family.strip()) if part and part != "-")


def account_page(ctx: Context, session: dict[str, Any], user: User, *,  # noqa: PLR0913
                 notice: dict[str, str] | None = None,
                 password_errors: dict[str, str] | None = None, name_errors: dict[str, str] | None = None,
                 names: dict[str, str] | None = None, status: int = 200) -> HTMLResponse:  # fmt: skip
    # Every provider of this instance: a linked one shows as linked (with whose it is), not as an offer.
    rows = method_rows(user, ctx.idps)
    secure = security(user)
    names = names or {"given": user.given_name, "family": "" if user.family_name == "-" else user.family_name}
    return page("account.html", status=status, user=card(user, ctx.idps), rows=rows, names=names,
                name_errors=name_errors or {},
                can_link=any(not r["linked"] for r in rows), security=secure,
                rules=rules_hint(ctx.api.password_rules()) if secure else "", password_errors=password_errors or {},
                services=service_rows(user, ctx.api.roles(user.id)), admin=is_admin(user), console=f"{CONSOLE}/",
                notice=notice, csrf=session["csrf"])  # fmt: skip


@router.post("/account/name")
def change_name(request: Request, ctx: Ctx, csrf: Annotated[str, Form()], given: Annotated[str, Form()] = "",
                family: Annotated[str, Form()] = "") -> Response:  # fmt: skip
    """The name the services see: given_name, family_name and name in the tokens."""
    if ctx is None:
        return not_configured()
    session = read_session(request, ctx)
    if session is None:
        return to_login()
    if not post_allowed(request, session, csrf):
        return message("Запит відхилено", "Оновіть сторінку й спробуйте ще раз.", status=403, back=True)
    user = ctx.api.user(session["sub"])
    given, family = " ".join(given.split()), " ".join(family.split())
    errors = {}
    if not given:
        errors["given"] = "Напишіть ім'я: так вас бачитимуть у сервісах."
    elif len(given) > NAME_MAX:
        errors["given"] = f"Не довше за {NAME_MAX} символів."
    if len(family) > NAME_MAX:
        errors["family"] = f"Не довше за {NAME_MAX} символів."
    if errors:
        typed = {"given": given, "family": family}
        return account_page(ctx, session, user, name_errors=errors, names=typed, status=400)
    ctx.api.set_name(user.id, given, family, full_name(given, family))
    log.info("account %s: name changed", user.id)
    return redirect("/account?done=name#profile")


@router.post("/account/password")
def change_password(request: Request, ctx: Ctx, csrf: Annotated[str, Form()],  # noqa: PLR0913, PLR0917
                    current: Annotated[str, Form()] = "", new: Annotated[str, Form()] = "",
                    repeat: Annotated[str, Form()] = "") -> Response:  # fmt: skip
    if ctx is None:
        return not_configured()
    session = read_session(request, ctx)
    if session is None:
        return to_login()
    if not post_allowed(request, session, csrf):
        return message("Запит відхилено", "Оновіть сторінку й спробуйте ще раз.", status=403, back=True)
    user = ctx.api.user(session["sub"])
    if PASSWORD not in user.methods:
        return message("У цього акаунта немає пароля", "Він входить через Google чи Telegram.", status=400,
                       back=True)  # fmt: skip
    errors = password_errors(current, new, repeat, ctx.api.password_rules())
    if not errors:
        try:
            ctx.api.set_password(user.id, current, new)
        except ZitadelError as exc:
            if WRONG_PASSWORD in exc.message:
                errors["current"] = "Поточний пароль не підходить. Перевірте розкладку й спробуйте ще раз."
            else:
                log.warning("account %s: password not changed: %s", user.id, exc)
                errors["new"] = "ZITADEL не прийняв цей пароль. Спробуйте інший."
        else:
            log.info("account %s: password changed", user.id)
            return redirect("/account?done=password#security")
    return account_page(ctx, session, user, password_errors=errors, status=400)


def gate_target(request: Request) -> str:
    """The console page Caddy asks about (X-Forwarded-Uri), only inside the console."""
    uri = request.headers.get("x-forwarded-uri", "")
    return uri if uri.startswith(f"{CONSOLE}/") and "\\" not in uri else f"{CONSOLE}/"


@router.get("/account/gate/console")
def console_gate(request: Request, ctx: Ctx) -> Response:
    """Caddy's forward_auth before /ui/console (deploy/site.caddy): 2xx lets the request through.

    Only pages are checked (Sec-Fetch-Dest: document, or no such header): the console's scripts are
    ZITADEL's public code, and what it shows or changes is ZITADEL's own permission check (a person
    without a membership sees only their own profile there). Not signed in: the page's sign-in, then
    back. Signed in as someone else: a page saying the console is for the admin."""
    if request.headers.get("sec-fetch-dest", "document") != "document":
        return Response(status_code=204)
    if ctx is None:
        return not_configured()
    session = read_session(request, ctx)
    if session is None or "admin" not in session:
        return to_login(gate_target(request))
    if session["admin"]:
        return Response(status_code=204, headers={"Cache-Control": "no-store"})
    return errors.status_page(403)  # the brand's «Немає доступу … лише для адміністратора voronin.app»


@router.get("/account/login")
def login(ctx: Ctx, next: str = "/account", fresh: str = "", idp: str = "", hint: str = "") -> Response:
    """Start the page's sign-in. Login v2 shows only Google and Telegram (deploy/login/login-card.css);
    a sign-in on the way to the console first gets a choice: those, or a login name, which goes to
    ZITADEL as login_hint and lands on that account's password page. Nowhere else asks for one."""
    if ctx is None:
        return not_configured()
    if not next.startswith(("/account", f"{CONSOLE}/")) or next.startswith("//") or "\\" in next:
        next = "/account"
    hint = " ".join(hint.split())[:200]
    if not next.startswith(f"{CONSOLE}/"):
        hint = ""
    elif not idp and not hint:
        idp_url = "/account/login?" + urlencode({"next": next, "idp": "1"})
        return page("console_login.html", title="Вхід у консоль", next=next, idp_url=idp_url)
    state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    response = redirect(ctx.oidc.authorize_url(state=state, nonce=nonce, verifier=verifier, fresh=bool(fresh),
                                               login_hint=hint))  # fmt: skip
    value = signed.dumps({"state": state, "nonce": nonce, "verifier": verifier, "next": next}, ctx.cookie_key,
                         max_age=LOGIN_SECONDS, now=now())  # fmt: skip
    response.set_cookie(LOGIN_COOKIE, value, max_age=LOGIN_SECONDS, secure=True, httponly=True, samesite="lax")
    return response


# The sign-in page ---------------------------------------------------------------------------
#
# Login v2's first page (/ui/v2/login/loginname) for a service's OIDC request is this one: the
# brand's LoginCard (voronin.app.brand docs/components/LoginCard.md). Caddy sends it here
# (deploy/site.caddy); every later step (the IdP's return, sign-up, the callback to the service)
# stays Login v2's. A button starts the IdP intent the way Login v2 itself would, with Login v2's
# own return pages, so ZITADEL hands the result back to Login v2 and nothing else changes.

REQUEST_ID = re.compile(r"oidc_V2_[0-9]{1,30}")
ORG_ID = re.compile(r"[0-9]{1,30}")
CLIENT_ID = re.compile(r"[0-9]{1,30}")
CLIENT_COOKIE = "id_client"  # the client_id of the last /oauth/v2/authorize (set by Caddy)
# The providers of the card, in its order, and Login v2's slug of each one's IdP type
# (idpTypeToSlug: Google's own type, Telegram is a generic OIDC IdP).
SIGNIN_PROVIDERS = {"google": "google", "telegram": "oidc"}
PROVIDER_NAMES = {"google": "Google", "telegram": "Telegram"}


def signin_service(request: Request) -> services.Project | None:
    """The service that asked for this sign-in, for «Після входу повернетесь на»: Caddy keeps the
    client_id of /oauth/v2/authorize in a cookie, ID_SERVICES names its service. None for the
    account page's own sign-in, the console, or anyone who came straight here."""
    client = request.cookies.get(CLIENT_COOKIE, "")
    if not CLIENT_ID.fullmatch(client):
        return None
    slug = services.parse_map(os.environ.get("ID_SERVICES", "")).get(client)
    project = services.projects().get(slug or "")
    return None if project is None or project.slug == "id" else project


def signin_request(request_id: str, organization: str) -> dict[str, str] | None:
    """Login v2's request (`oidc_V2_…`) and its organization, as the query of its own pages."""
    if not REQUEST_ID.fullmatch(request_id) or (organization and not ORG_ID.fullmatch(organization)):
        return None
    return {"requestId": request_id, "organization": organization}


def broken_signin() -> HTMLResponse:
    return message("Посилання для входу неповне", "Поверніться на сайт, з якого прийшли, і натисніть «Увійти» ще раз.",
                   status=400, tone="error")  # fmt: skip


def signin_page(request: Request, ctx: Context, query: dict[str, str], *, failed: str = "",
                status: int = 200) -> HTMLResponse:  # fmt: skip
    error = None
    if failed:
        error = {"title": f"Не вдалося увійти через {PROVIDER_NAMES[failed]}",
                 "text": "Спробуйте ще раз або оберіть інший спосіб."}  # fmt: skip
    return page("signin.html", status=status, title="Вхід", bare=True, service=signin_service(request), error=error,
                providers=[kind for kind in SIGNIN_PROVIDERS if ctx.idps.idp_id(kind)],
                request_id=query["requestId"], organization=query["organization"])  # fmt: skip


def login_v2_url(ctx: Context, path: str, query: dict[str, str]) -> str:
    return f"{ctx.base_url}/ui/v2/login{path}?{urlencode({k: v for k, v in query.items() if v})}"


@router.get("/account/signin")
def signin(request: Request, ctx: Ctx, requestId: str = "", organization: str = "", failed: str = "") -> Response:
    if ctx is None:
        return not_configured()
    query = signin_request(requestId, organization)
    if query is None:
        return broken_signin()
    failed = failed if failed in SIGNIN_PROVIDERS else ""
    if failed:
        SIGN_IN_ERRORS.inc(provider=failed, stage="idp")
    return signin_page(request, ctx, query, failed=failed)


@router.post("/account/signin")
def signin_start(request: Request, ctx: Ctx, request_id: Annotated[str, Form()],
                 provider: Annotated[str, Form()], organization: Annotated[str, Form()] = "") -> Response:  # fmt: skip
    if ctx is None:
        return not_configured()
    query = signin_request(request_id, organization)
    if query is None:
        return broken_signin()
    slug = SIGNIN_PROVIDERS.get(provider)
    idp_id = ctx.idps.idp_id(provider) if slug else None
    if idp_id is None:
        return signin_page(request, ctx, query, status=400)
    # As Login v2's own buttons: its process page finishes the sign-in, its loginname (this card)
    # takes an error back.
    success = login_v2_url(ctx, f"/idp/{slug}/process", query | {"postErrorRedirectUrl": "/loginname"})
    failure = login_v2_url(ctx, "/loginname", query | {"failed": provider})
    try:
        auth_url, _ = ctx.api.start_intent(idp_id, success, failure)
    except ZitadelError as error:
        log.error("sign-in via %s: %s", provider, error)
        SIGN_IN_ERRORS.inc(provider=provider, stage="start")
        return signin_page(request, ctx, query, failed=provider, status=502)
    return redirect(auth_url)


@router.get("/account/callback")
async def callback(request: Request, ctx: Ctx, code: str = "", state: str = "") -> Response:
    if ctx is None:
        return not_configured()
    pending = signed.loads(request.cookies.get(LOGIN_COOKIE), ctx.cookie_key, now=now())
    if not pending or not code or not secrets.compare_digest(state, str(pending.get("state", ""))):
        return message("Вхід не вдався або застарів", "Спробуйте ще раз.", status=400, login=True)
    try:
        claims, id_token = await run_in_threadpool(ctx.oidc.exchange, code, pending["verifier"], pending["nonce"])
    except (httpx.HTTPError, jwt.PyJWTError, KeyError, ValueError) as exc:
        log.warning("account sign-in failed: %s", type(exc).__name__)
        return message("Не вдалося увійти", "Спробуйте ще раз.", status=400, login=True)
    old = read_session(request, ctx)
    session = {"sub": claims["sub"], "auth_time": int(claims.get("auth_time") or now()),
               "csrf": secrets.token_urlsafe(24), "id_token": id_token}  # fmt: skip
    try:  # for the console gate: an admin for the hour this cookie lives
        session["admin"] = is_admin(await run_in_threadpool(ctx.api.user, claims["sub"]))
    except ZitadelError as exc:
        log.warning("account sign-in: admin check failed: %s", exc)
        session["admin"] = False
    if old and old.get("sub") == session["sub"] and old.get("merge"):
        session["merge"] = old["merge"]  # signing in again to confirm a merge keeps it
    response = save_session(redirect(pending.get("next") or "/account"), ctx, session)
    response.delete_cookie(LOGIN_COOKIE, secure=True, httponly=True, samesite="lax")
    return response


@router.post("/account/link")
def start_link(request: Request, ctx: Ctx, kind: Annotated[str, Form()], csrf: Annotated[str, Form()]) -> Response:
    if ctx is None:
        return not_configured()
    session = read_session(request, ctx)
    if session is None:
        return to_login()
    if not post_allowed(request, session, csrf):
        return message("Запит відхилено", "Оновіть сторінку й спробуйте ще раз.", status=403, back=True)
    idp_id = ctx.idps.idp_id(kind)
    if idp_id is None:
        return message("Такого способу входу немає", "Виберіть інший на сторінці акаунта.", status=400, back=True)
    auth_url, intent_id = ctx.api.start_intent(idp_id, f"{ctx.base_url}/account/link/done",
                                               f"{ctx.base_url}/account/link/failed")  # fmt: skip
    session["intent"] = {"id": intent_id, "idp": idp_id, "at": int(now())}
    return save_session(redirect(auth_url), ctx, session)


@router.get("/account/link/done")
def link_done(request: Request, ctx: Ctx, id: str = "", token: str = "") -> Response:  # noqa: PLR0911
    if ctx is None:
        return not_configured()
    session = read_session(request, ctx)
    if session is None:
        return to_login()
    pending = session.pop("intent", None) or {}
    # Only the intent this session started, and only fresh: else someone else's identity could be
    # slipped in through a callback link.
    if not id or id != pending.get("id") or not fresh(pending.get("at")):
        return save_session(message("Посилання прив'язки недійсне або застаріло", "Почніть прив'язку ще раз.",
                                    status=400, back=True), ctx, session)  # fmt: skip
    intent = ctx.api.retrieve_intent(id, token)
    if intent.idp_id != pending.get("idp"):
        return save_session(message("Не вдалося прив'язати спосіб входу", "Почніть прив'язку ще раз.", status=400,
                                    back=True), ctx, session)  # fmt: skip
    current = ctx.api.user(session["sub"])
    decision = accounts.decide_link(current, intent)
    label = ctx.idps.label(intent.idp_id)
    if decision is LinkDecision.LINK:
        accounts.link(ctx.api, ctx.idps, current.id, intent)
        log.info("account %s: linked %s", current.id, label)
        return save_session(redirect("/account?done=linked"), ctx, session)
    if decision is LinkDecision.ALREADY:
        return save_session(redirect("/account?done=already"), ctx, session)
    if decision is LinkDecision.TYPE_TAKEN:
        text = "Спершу відв'яжіть його, потім прив'яжіть новий."
        return save_session(message(f"У вашому акаунті вже є інший {label}", text, tone="warn", back=True), ctx,
                            session)  # fmt: skip
    other = ctx.api.user(intent.user_id)
    try:
        accounts.plan_merge(current, other, ctx.idps)
    except MergeRefused as refusal:
        return save_session(message(f"Цей {label} належить іншому акаунту", str(refusal), tone="warn", back=True),
                            ctx, session)  # fmt: skip
    session["merge"] = {
        "other": other.id,
        "at": int(now()),
        "links": {u.id: [[x.idp_id, x.external_id, x.username] for x in u.links] for u in (current, other)},
    }
    return save_session(redirect("/account/merge"), ctx, session)


@router.get("/account/link/failed")
def link_failed() -> Response:
    return message("Прив'язку не завершено", "Вхід перервано, нічого не змінено. Спробуйте ще раз.", tone="warn",
                   back=True)  # fmt: skip


def _merge_state(ctx: Context, session: dict[str, Any]) -> tuple[accounts.MergePlan, User] | Response:
    pending = session.get("merge") or {}
    if not fresh(pending.get("at")):
        session.pop("merge", None)
        return save_session(message("Час на підтвердження минув", "Почніть прив'язку ще раз.", tone="warn",
                                    back=True), ctx, session)  # fmt: skip
    current, other = ctx.api.user(session["sub"]), ctx.api.user(pending["other"])
    # Done only when the alias is also switched off: a merge that stopped halfway has `merged_into`
    # already (its first step) and must stay repeatable.
    if any(accounts.MERGED_INTO in u.metadata and not u.active for u in (current, other)):
        session.pop("merge", None)
        return save_session(message("Ці акаунти вже об'єднано", "Увійдіть ще раз.", login=True), ctx, session)
    try:
        return accounts.plan_merge(current, other, ctx.idps), current
    except MergeRefused as refusal:
        session.pop("merge", None)
        return save_session(message("Ці акаунти не можна об'єднати", str(refusal), tone="warn", back=True), ctx,
                            session)  # fmt: skip


@router.get("/account/merge")
def merge_page(request: Request, ctx: Ctx) -> Response:
    if ctx is None:
        return not_configured()
    session = read_session(request, ctx)
    if session is None:
        return to_login()
    state = _merge_state(ctx, session)
    if isinstance(state, Response):
        return state
    plan, current = state
    return page("merge.html", survivor=card(plan.survivor, ctx.idps), alias=card(plan.alias, ctx.idps),
                alias_is_current=plan.alias.id == current.id, stale=not fresh(session.get("auth_time")),
                alias_has_own=bool(plan.alias.methods & {"AUTHENTICATION_METHOD_TYPE_PASSWORD",
                                                         "AUTHENTICATION_METHOD_TYPE_PASSKEY"}),
                csrf=session["csrf"])  # fmt: skip


@router.post("/account/merge")
def merge(request: Request, ctx: Ctx, csrf: Annotated[str, Form()]) -> Response:  # noqa: PLR0911
    if ctx is None:
        return not_configured()
    session = read_session(request, ctx)
    if session is None:
        return to_login()
    if not post_allowed(request, session, csrf):
        return message("Запит відхилено", "Оновіть сторінку й спробуйте ще раз.", status=403, back=True)
    if not fresh(session.get("auth_time")):
        return to_login("/account/merge", fresh=True)
    state = _merge_state(ctx, session)
    if isinstance(state, Response):
        return state
    plan, current = state
    snapshot = (session["merge"].get("links") or {}).get(plan.alias.id) or []
    try:
        accounts.execute_merge(ctx.api, plan, alias_links=[Link(*item) for item in snapshot])
    except ZitadelError as exc:
        log.error("merge %s into %s failed: %s", plan.alias.id, plan.survivor.id, exc)
        return page("merge_failed.html", status=502, csrf=session["csrf"])
    session.pop("merge", None)
    if plan.survivor.id == current.id:
        return save_session(redirect("/account?done=merged"), ctx, session)
    text = (f"Лишився старший акаунт: {plan.survivor.display_name}, створений {day(plan.survivor.created)}. "
            "Увійдіть ще раз будь-яким його способом входу.")  # fmt: skip
    return drop_session(message("Акаунти об'єднано", text, tone="ok", login=True))


@router.post("/account/merge/cancel")
def merge_cancel(request: Request, ctx: Ctx, csrf: Annotated[str, Form()]) -> Response:
    if ctx is None:
        return not_configured()
    session = read_session(request, ctx)
    if session is None:
        return to_login()
    if post_allowed(request, session, csrf):
        session.pop("merge", None)
    return save_session(redirect("/account"), ctx, session)


@router.post("/account/unlink")
def unlink(request: Request, ctx: Ctx, idp_id: Annotated[str, Form()], external_id: Annotated[str, Form()],
           csrf: Annotated[str, Form()]) -> Response:  # fmt: skip
    if ctx is None:
        return not_configured()
    session = read_session(request, ctx)
    if session is None:
        return to_login()
    if not post_allowed(request, session, csrf):
        return message("Запит відхилено", "Оновіть сторінку й спробуйте ще раз.", status=403, back=True)
    user = ctx.api.user(session["sub"])
    target = next((x for x in user.links if (x.idp_id, x.external_id) == (idp_id, external_id)), None)
    if target is None:
        return redirect("/account")
    if not accounts.can_unlink(user, target):
        return message("Це єдиний спосіб входу в акаунт", "Спершу прив'яжіть інший.", tone="warn", back=True)
    accounts.unlink(ctx.api, ctx.idps, user, target)
    log.info("account %s: unlinked %s", user.id, ctx.idps.label(idp_id))
    return redirect("/account?done=unlinked")


@router.post("/account/logout")
def logout(request: Request, ctx: Ctx, csrf: Annotated[str, Form()]) -> Response:
    if ctx is None:
        return not_configured()
    session = read_session(request, ctx)
    if session is None or not post_allowed(request, session, csrf):
        return drop_session(redirect("/account/signed-out"))
    return drop_session(redirect(ctx.oidc.end_session_url(str(session.get("id_token") or ""))))


ASSETS = {
    "telegram-logo.svg": "image/svg+xml",
    "og.png": "image/png",  # the link preview (voronin.app.brand assets/icons/og.png), also at /og.png
    "account.js": "text/javascript; charset=utf-8",
    # The services' favicons (voronin.app.brand assets/projects/<slug>/favicon-32.svg) for «Ролі».
    # Every project of the brand's projects.json: a new service needs that file and its icon only.
    **{project.icon: "image/svg+xml" for project in services.projects().values()},
    "service.svg": "image/svg+xml",  # a service not in projects.json yet (voronin.app.brand assets/icons)
    # JetBrains Mono (OFL, The JetBrains Mono Project Authors): eyebrows, addresses, role keys.
    **{
        f"jetbrains-mono-{subset}-{weight}-normal.woff2": "font/woff2"
        for subset in ("cyrillic", "latin")
        for weight in (400, 500)
    },
    # The voronin.app brand (ihor-voronin/voronin.app.brand): its tokens and component styles, the
    # IV mark (32 and 16 px grids, the touch icon), the logo, Onest (OFL, The Onest Project Authors).
    "tokens.css": "text/css; charset=utf-8",
    "components.css": "text/css; charset=utf-8",
    "iv.svg": "image/svg+xml",
    "iv-app-icon.svg": "image/svg+xml",
    # Roboto Medium (OFL) for the provider buttons on Login v2's page (deploy/login/login-card.css).
    "roboto-cyrillic-500-normal.woff2": "font/woff2",
    "roboto-latin-500-normal.woff2": "font/woff2",  # the header mark (voronin.app.brand assets/icons/iv-app-icon.svg)
    "iv-16.svg": "image/svg+xml",
    "apple-touch-icon.png": "image/png",
    "voronin-app-logo.svg": "image/svg+xml",
    **{
        f"onest-{subset}-{weight}-normal.woff2": "font/woff2"
        for subset in ("cyrillic", "latin")
        for weight in (400, 500, 600)
    },
}


@router.get("/account/assets/{name}")
def asset(name: str) -> Response:
    """Static files for pages ZITADEL draws (Login v2's CSP allows images from this origin only)."""
    if name not in ASSETS:
        return Response(status_code=404)
    body = files("id_bridge").joinpath("static", name).read_bytes()
    return Response(body, media_type=ASSETS[name], headers={"Cache-Control": "public, max-age=86400"})


@router.get("/account/status/{code}")
def status(code: int) -> Response:
    """A brand error page by its code, with that status: for Caddy's stand-in when ZITADEL answers a
    browser with its own 404 (deploy/site.caddy). Codes without a page get none."""
    return errors.status_page(code if code in errors.PAGES else 404)


@router.get("/account/signed-out")
def signed_out() -> Response:
    return message("Ви вийшли", "Щоб повернутися до акаунта, увійдіть ще раз.", login=True)
