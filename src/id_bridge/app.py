"""id-bridge over HTTP: the ZITADEL Actions v2 targets.

    POST /bridge/intent    response target of UserService/RetrieveIdentityProviderIntent
    POST /bridge/userinfo  function target `preuserinfo`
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
from importlib.resources import files
from string import Template
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

from id_bridge.intent import patch_intent
from id_bridge.signature import SignatureError, verify
from id_bridge.userinfo import append_claims

log = logging.getLogger("id_bridge")
app = FastAPI(title="id-bridge", docs_url=None, redoc_url=None, openapi_url=None)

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


@app.post("/bridge/intent")
async def intent(request: Request) -> JSONResponse:
    domain = os.environ.get("ID_SERVICE_EMAIL_DOMAIN") or DEFAULT_EMAIL_DOMAIN
    return await _handle(
        request,
        "ID_BRIDGE_KEY_INTENT",
        lambda payload: patch_intent(payload.get("response") or {}, email_domain=domain),
    )


@app.post("/bridge/userinfo")
async def userinfo(request: Request) -> JSONResponse:
    return await _handle(request, "ID_BRIDGE_KEY_USERINFO", append_claims)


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
