"""id-bridge over HTTP: the ZITADEL Actions v2 targets.

    POST /bridge/intent    response target of UserService/RetrieveIdentityProviderIntent
    POST /bridge/userinfo  function target `preuserinfo`
    POST /bridge/session   async event target `session.user.checked`: one account per browser
    /bridge/telegram/...   an OIDC provider in front of Telegram (see id_bridge.telegram)
    /account...            the person's own page: sign-in methods, linking, merging (account_web)
    GET  /privacy          the privacy policy (linked from Google's consent screen)
    GET  /healthz

ZITADEL reaches it at https://id.voronin.app/bridge/... through the edge Caddy: its default
deny list blocks private addresses, so the call goes out and back in on the public name.
Every call must carry a valid `ZITADEL-Signature` for that target's own key
(`ID_BRIDGE_KEY_INTENT`, `ID_BRIDGE_KEY_USERINFO`); without a configured key the bridge answers
500 instead of passing anything through. Bodies hold tokens: they are never logged.
"""

from __future__ import annotations

import html
import json
import logging
import os
import time
from collections.abc import Callable
from functools import cache
from importlib.resources import files
from string import Template
from typing import Annotated, Any

import httpx
from fastapi import Depends, FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse

from id_bridge.account_web import account_context, message
from id_bridge.account_web import router as account_router
from id_bridge.intent import patch_intent
from id_bridge.providers import Idps
from id_bridge.signature import SignatureError, verify
from id_bridge.single_account import close_other_accounts
from id_bridge.telegram import DEFAULT_ISSUER, Adapter, Signer, discovery
from id_bridge.userinfo import append_claims
from id_bridge.zitadel_api import ZitadelError

log = logging.getLogger("id_bridge")
app = FastAPI(title="id-bridge", docs_url=None, redoc_url=None, openapi_url=None)
app.include_router(account_router)


@app.exception_handler(ZitadelError)
async def zitadel_failed(request: Request, exc: ZitadelError) -> HTMLResponse:
    log.error("%s: ZITADEL call failed: %s", request.url.path, exc)
    return message("Сервер входу зараз не відповідає як слід. Спробуйте трохи пізніше.", status=502, back=True)


DEFAULT_EMAIL_DOMAIN = "users.id.voronin.app"


async def _handle(request: Request, key_env: str, answer: Callable[[dict[str, Any]], Any]) -> JSONResponse:
    key = os.environ.get(key_env, "")
    if not key:
        log.error("%s is not set: refusing the call", key_env)
        return JSONResponse({"error": "bridge not configured"}, status_code=500)
    body = await request.body()
    try:
        verify(request.headers.get("zitadel-signature", ""), body, key, now=time.time())
        payload = json.loads(body)
    except SignatureError as exc:
        log.warning("%s: rejected call: %s", request.url.path, exc)
        return JSONResponse({"error": "bad signature"}, status_code=400)
    except ValueError:
        return JSONResponse({"error": "bad json"}, status_code=400)
    if not isinstance(payload, dict):
        return JSONResponse({"error": "bad json"}, status_code=400)
    return JSONResponse(answer(payload))


def idps() -> Idps:
    """This instance's IdPs (ID_IDPS, written by id-configure). Without them no sign-up is patched."""
    return Idps.parse(os.environ.get("ID_IDPS", ""))


def _patch(payload: dict[str, Any]) -> dict[str, Any]:
    response = payload.get("response") or {}
    idp_id = str((response.get("idpInformation") or {}).get("idpId", ""))
    domain = os.environ.get("ID_SERVICE_EMAIL_DOMAIN") or DEFAULT_EMAIL_DOMAIN
    return patch_intent(response, email_domain=domain, provider=idps().provider(idp_id))


@app.post("/bridge/intent")
async def intent(request: Request) -> JSONResponse:
    return await _handle(request, "ID_BRIDGE_KEY_INTENT", _patch)


@app.post("/bridge/session")
async def session_signed_in(request: Request) -> JSONResponse:
    """A session got its user: end the same browser's sessions of other accounts."""
    key = os.environ.get("ID_BRIDGE_KEY_SESSION", "")
    if not key:
        log.error("ID_BRIDGE_KEY_SESSION is not set: refusing the call")
        return JSONResponse({"error": "bridge not configured"}, status_code=500)
    body = await request.body()
    try:
        verify(request.headers.get("zitadel-signature", ""), body, key, now=time.time())
        payload = json.loads(body)
    except SignatureError as exc:
        log.warning("%s: rejected call: %s", request.url.path, exc)
        return JSONResponse({"error": "bad signature"}, status_code=400)
    except ValueError:
        return JSONResponse({"error": "bad json"}, status_code=400)
    session_id = str(payload.get("aggregateID") or "") if isinstance(payload, dict) else ""
    ctx = account_context()
    if not session_id or ctx is None:
        return JSONResponse({"error": "nothing to do" if ctx else "bridge not configured"},
                            status_code=400 if ctx else 500)  # fmt: skip
    closed = await run_in_threadpool(close_other_accounts, ctx.api, session_id)
    return JSONResponse({"closed": len(closed)})


@app.post("/bridge/userinfo")
async def userinfo(request: Request) -> JSONResponse:
    return await _handle(request, "ID_BRIDGE_KEY_USERINFO", append_claims)


@cache
def telegram_adapter() -> Adapter | None:
    """Built once from the environment; None (and every Telegram route answers 500) when unset."""
    client_id = os.environ.get("ID_TELEGRAM_CLIENT_ID", "")
    key = os.environ.get("ID_BRIDGE_TELEGRAM_KEY", "")
    if not client_id or not key:
        log.error("ID_TELEGRAM_CLIENT_ID or ID_BRIDGE_TELEGRAM_KEY is not set: Telegram sign-in is off")
        return None
    issuer = os.environ.get("ID_BRIDGE_TELEGRAM_ISSUER") or DEFAULT_ISSUER
    http = httpx.Client(timeout=10, headers={"User-Agent": "id-bridge"})
    return Adapter(http, Signer.from_env_value(key), client_id=client_id, issuer=issuer)


TelegramAdapter = Annotated[Adapter | None, Depends(telegram_adapter)]
NOT_CONFIGURED = JSONResponse({"error": "server_error", "error_description": "bridge not configured"}, 500)
NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


@app.get("/bridge/telegram/.well-known/openid-configuration")
def telegram_discovery(adapter: TelegramAdapter) -> JSONResponse:
    if adapter is None:
        return NOT_CONFIGURED
    return JSONResponse(discovery(adapter.issuer), headers={"Cache-Control": "public, max-age=300"})


@app.get("/bridge/telegram/jwks")
def telegram_jwks(adapter: TelegramAdapter) -> JSONResponse:
    if adapter is None:
        return NOT_CONFIGURED
    return JSONResponse(adapter.signer.jwks(), headers={"Cache-Control": "public, max-age=300"})


@app.post("/bridge/telegram/token")
async def telegram_token(request: Request, adapter: TelegramAdapter) -> JSONResponse:
    if adapter is None:
        return NOT_CONFIGURED
    body = await request.body()
    status, answer = await run_in_threadpool(adapter.token, body, request.headers.get("authorization"))
    return JSONResponse(answer, status_code=status, headers=NO_STORE)


@app.get("/privacy", response_class=HTMLResponse)
async def privacy() -> HTMLResponse:
    """The privacy policy Google's consent screen links to (https://id.voronin.app/privacy)."""
    contact = os.environ.get("ID_PRIVACY_CONTACT") or "адреса підтримки, яку показує екран входу Google"
    page = Template(files("id_bridge").joinpath("privacy.html").read_text(encoding="utf-8"))
    return HTMLResponse(page.safe_substitute(contact=html.escape(contact)))


@app.get("/healthz")
async def healthz() -> dict[str, bool]:
    return {"ok": True}


def main() -> None:
    import uvicorn  # noqa: PLC0415 - only the server entry point needs it

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s %(message)s")
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8000")), access_log=False)
