"""Error pages in the voronin.app brand, and problem+json for the Actions targets.

The pages are voronin.app.brand's `pages/id/<code>.html` (docs/guide/errors.md), copied to
static/status/ as they are: self-contained, so they show even when nothing else of the page loads.
id-bridge answers with them and the real status code; a 500 carries a request id that is also in
the log with the traceback (the page itself never shows one). /bridge/* is machine-to-machine:
there an error is `application/problem+json` (RFC 9457) with a Ukrainian title, never HTML.
The edge's own 502/503/504 and «Вхід оновлюється» come from vps-infra (`import status id`).
"""

from __future__ import annotations

import html
import logging
import secrets
from functools import cache
from importlib.resources import files

from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

log = logging.getLogger("id_bridge.errors")

PAGES = (400, 401, 403, 404, 410, 413, 429, 500)
TITLES = {
    400: "Запит не вдалося обробити", 401: "Потрібно увійти", 403: "Немає доступу", 404: "Такого немає",
    405: "Цей метод тут не приймають", 410: "Цього більше немає", 413: "Запит завеликий",
    422: "Запит не вдалося обробити",
    429: "Забагато запитів", 500: "Щось зламалося з нашого боку",
}  # fmt: skip


@cache
def _page(code: int) -> str:
    return files("id_bridge").joinpath("static", "status", f"{code}.html").read_text(encoding="utf-8")


def page_code(status: int) -> int:
    """The brand page for a status: its own where there is one, else 400 for 4xx and 500 for 5xx."""
    if status in PAGES:
        return status
    return 500 if status >= 500 else 400


def status_page(status: int, request_id: str = "") -> HTMLResponse:
    body = _page(page_code(status))
    if request_id:
        body = body.replace("{request_id}", html.escape(request_id))
    headers = {"X-Robots-Tag": "noindex", "Cache-Control": "no-store" if status >= 500 else "no-cache"}
    return HTMLResponse(body, status_code=status, headers=headers)


def problem(request: Request, status: int, detail: str = "") -> JSONResponse:
    body = {"type": "about:blank", "status": status, "title": TITLES.get(status, TITLES[page_code(status)]),
            "instance": request.url.path}  # fmt: skip
    if detail:
        body["detail"] = detail
    return JSONResponse(body, status_code=status, media_type="application/problem+json",
                        headers={"Cache-Control": "no-store"})  # fmt: skip


def is_api(request: Request) -> bool:
    return request.url.path.startswith("/bridge/")


def http_error(request: Request, status: int) -> Response:
    return problem(request, status) if is_api(request) else status_page(status)


def server_error(request: Request, exc: Exception) -> Response:
    request_id = secrets.token_hex(6)
    log.error("request %s %s failed (id %s)", request.method, request.url.path, request_id, exc_info=exc)
    if is_api(request):
        return problem(request, 500, f"Ідентифікатор запиту {request_id}.")
    return status_page(500, request_id)
