"""https://id.voronin.app/account: the person's own page (docs/accounts.md).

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
import secrets
import time
from dataclasses import dataclass
from datetime import datetime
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

from id_bridge import accounts, signed
from id_bridge.accounts import LinkDecision, MergeRefused
from id_bridge.providers import Idps
from id_bridge.zitadel_api import Link, User, Zitadel, ZitadelError

log = logging.getLogger("id_bridge.account")
router = APIRouter()

SESSION_COOKIE = "__Host-id-account"
LOGIN_COOKIE = "__Host-id-account-login"
SESSION_SECONDS = 3600
LOGIN_SECONDS = 600
FRESH_SECONDS = 600  # both proofs of a merge, as in the concept
NOTICES = {
    "linked": "Спосіб входу прив'язано.",
    "already": "Цей спосіб входу вже прив'язаний до вашого акаунта.",
    "unlinked": "Спосіб входу відв'язано.",
    "merged": "Акаунти об'єднано.",
}
METHOD_LABELS = {"AUTHENTICATION_METHOD_TYPE_PASSWORD": "Пароль", "AUTHENTICATION_METHOD_TYPE_PASSKEY": "Passkey"}

templates = Environment(loader=PackageLoader("id_bridge", "templates"), autoescape=select_autoescape(["html"]))


def now() -> float:
    return time.time()


# Wiring ------------------------------------------------------------------------------------


class Oidc:
    """ZITADEL as the page's own OpenID provider."""

    def __init__(self, http: httpx.Client, base_url: str, client_id: str) -> None:
        self.http, self.base_url, self.client_id = http, base_url, client_id
        self.redirect_uri = f"{base_url}/account/callback"
        self._jwks = jwt.PyJWKClient(f"{base_url}/oauth/v2/keys", cache_keys=True, timeout=10)

    def authorize_url(self, *, state: str, nonce: str, verifier: str, fresh: bool) -> str:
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


def page(name: str, status: int = 200, **values: Any) -> HTMLResponse:
    html = templates.get_template(name).render(**values)
    return HTMLResponse(html, status_code=status, headers={"Cache-Control": "no-store"})


def message(text: str, *, status: int = 200, title: str = "Акаунт", **values: Any) -> HTMLResponse:
    return page("message.html", status=status, title=title, text=text, **values)


def not_configured() -> HTMLResponse:
    return message("Сторінка акаунта ще не налаштована.", status=503)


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
    try:
        return datetime.fromisoformat(created.replace("Z", "+00:00")).strftime("%d.%m.%Y")
    except ValueError:
        return ""


def methods(user: User, idps: Idps) -> list[dict[str, Any]]:
    rows = [
        {"label": idps.label(item.idp_id), "name": item.username, "idp_id": item.idp_id,
         "external_id": item.external_id, "can_unlink": accounts.can_unlink(user, item)}
        for item in user.links
    ]  # fmt: skip
    rows += [{"label": label, "name": ""} for method, label in METHOD_LABELS.items() if method in user.methods]
    return rows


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
        return drop_session(message("Цей акаунт об'єднано з іншим або вимкнено. Увійдіть ще раз.", login=True))
    # Every provider of this instance: a linked one shows as linked (with whose it is), not as an offer.
    names = {item.idp_id: item.username for item in user.links}
    providers = [{"kind": p.kind, "label": p.label, "linked": idp_id in names, "name": names.get(idp_id, "")}
                 for idp_id, p in ctx.idps.by_id.items()]  # fmt: skip
    can_link = [p for p in providers if not p["linked"]]
    return page("account.html", user=card(user, ctx.idps), providers=providers, can_link=can_link,
                notice=NOTICES.get(done, ""), csrf=session["csrf"])  # fmt: skip


@router.get("/account/login")
def login(ctx: Ctx, next: str = "/account", fresh: str = "") -> Response:
    if ctx is None:
        return not_configured()
    if not next.startswith("/account") or next.startswith("//"):
        next = "/account"
    state, nonce, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    response = redirect(ctx.oidc.authorize_url(state=state, nonce=nonce, verifier=verifier, fresh=bool(fresh)))
    value = signed.dumps({"state": state, "nonce": nonce, "verifier": verifier, "next": next}, ctx.cookie_key,
                         max_age=LOGIN_SECONDS, now=now())  # fmt: skip
    response.set_cookie(LOGIN_COOKIE, value, max_age=LOGIN_SECONDS, secure=True, httponly=True, samesite="lax")
    return response


@router.get("/account/callback")
async def callback(request: Request, ctx: Ctx, code: str = "", state: str = "") -> Response:
    if ctx is None:
        return not_configured()
    pending = signed.loads(request.cookies.get(LOGIN_COOKIE), ctx.cookie_key, now=now())
    if not pending or not code or not secrets.compare_digest(state, str(pending.get("state", ""))):
        return message("Вхід не вдався або застарів. Спробуйте ще раз.", status=400, login=True)
    try:
        claims, id_token = await run_in_threadpool(ctx.oidc.exchange, code, pending["verifier"], pending["nonce"])
    except (httpx.HTTPError, jwt.PyJWTError, KeyError, ValueError) as exc:
        log.warning("account sign-in failed: %s", type(exc).__name__)
        return message("Вхід не вдався. Спробуйте ще раз.", status=400, login=True)
    old = read_session(request, ctx)
    session = {"sub": claims["sub"], "auth_time": int(claims.get("auth_time") or now()),
               "csrf": secrets.token_urlsafe(24), "id_token": id_token}  # fmt: skip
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
        return message("Запит відхилено. Оновіть сторінку й спробуйте ще раз.", status=403)
    idp_id = ctx.idps.idp_id(kind)
    if idp_id is None:
        return message("Такого способу входу немає.", status=400)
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
        return save_session(message("Посилання прив'язки недійсне або застаріло. Почніть ще раз.", status=400,
                                    back=True), ctx, session)  # fmt: skip
    intent = ctx.api.retrieve_intent(id, token)
    if intent.idp_id != pending.get("idp"):
        return save_session(message("Прив'язка не вдалася. Почніть ще раз.", status=400, back=True), ctx, session)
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
        text = f"У вашому акаунті вже є інший {label}. Спершу відв'яжіть його, потім прив'яжіть новий."
        return save_session(message(text, back=True), ctx, session)
    other = ctx.api.user(intent.user_id)
    try:
        accounts.plan_merge(current, other, ctx.idps)
    except MergeRefused as refusal:
        return save_session(message(f"Цей {label} належить іншому акаунту. {refusal}", back=True), ctx, session)
    session["merge"] = {
        "other": other.id,
        "at": int(now()),
        "links": {u.id: [[x.idp_id, x.external_id, x.username] for x in u.links] for u in (current, other)},
    }
    return save_session(redirect("/account/merge"), ctx, session)


@router.get("/account/link/failed")
def link_failed() -> Response:
    return message("Вхід у сервіс не завершено. Нічого не змінено.", back=True)


def _merge_state(ctx: Context, session: dict[str, Any]) -> tuple[accounts.MergePlan, User] | Response:
    pending = session.get("merge") or {}
    if not fresh(pending.get("at")):
        session.pop("merge", None)
        return save_session(message("Час на підтвердження минув. Почніть прив'язку ще раз.", back=True), ctx, session)
    current, other = ctx.api.user(session["sub"]), ctx.api.user(pending["other"])
    # Done only when the alias is also switched off: a merge that stopped halfway has `merged_into`
    # already (its first step) and must stay repeatable.
    if any(accounts.MERGED_INTO in u.metadata and not u.active for u in (current, other)):
        session.pop("merge", None)
        return save_session(message("Ці акаунти вже об'єднано. Увійдіть ще раз.", login=True), ctx, session)
    try:
        return accounts.plan_merge(current, other, ctx.idps), current
    except MergeRefused as refusal:
        session.pop("merge", None)
        return save_session(message(str(refusal), back=True), ctx, session)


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
        return message("Запит відхилено. Оновіть сторінку й спробуйте ще раз.", status=403)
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
    text = (f"Акаунти об'єднано. Лишився старший акаунт ({plan.survivor.display_name}, від "
            f"{day(plan.survivor.created)}). Увійдіть ще раз будь-яким його способом входу.")  # fmt: skip
    return drop_session(message(text, login=True))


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
        return message("Запит відхилено. Оновіть сторінку й спробуйте ще раз.", status=403)
    user = ctx.api.user(session["sub"])
    target = next((x for x in user.links if (x.idp_id, x.external_id) == (idp_id, external_id)), None)
    if target is None:
        return redirect("/account")
    if not accounts.can_unlink(user, target):
        return message("Це єдиний спосіб входу в акаунт. Спершу прив'яжіть інший.", back=True)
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
    # The voronin.app brand (ihor-voronin/voronin.app.brand): its tokens and component styles, the
    # IV mark (32 and 16 px grids, the touch icon), the logo, Onest (OFL, The Onest Project Authors).
    "tokens.css": "text/css; charset=utf-8",
    "components.css": "text/css; charset=utf-8",
    "iv.svg": "image/svg+xml",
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


@router.get("/account/signed-out")
def signed_out() -> Response:
    return message("Ви вийшли.", login=True)
