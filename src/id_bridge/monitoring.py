"""Errors to Sentry (EU region, the project id-bridge) and the counters for /metrics.

Errors (voronin.app.stats docs/errors.md): only when ID_SENTRY_DSN is set (prod, deploy/compose.yml),
5xx only, no traces. id.voronin.app handles accounts, so nothing personal leaves: no request body,
query, cookies or headers (codes, tokens and session ids live there), no frame locals, no user;
Sentry's organisation scrubs IPs, emails, `sub`, user ids and tokens again before it stores anything.

Metrics: a few counters in Prometheus' text format, scraped by stats on id-bridge:8000/metrics
inside the edge network (Caddy doesn't route /metrics to id-bridge). Labels are kinds, never people:
the service, the provider, the stage that failed. They start at zero when the process restarts,
which Prometheus' rate() takes as a counter reset.
"""

from __future__ import annotations

import logging
import os
import threading
from collections.abc import Iterable
from typing import Any

log = logging.getLogger("id_bridge.monitoring")


def init_errors() -> bool:
    dsn = os.environ.get("ID_SENTRY_DSN", "")
    if not dsn:
        return False
    import sentry_sdk  # noqa: PLC0415 - only a server with a DSN needs it

    sentry_sdk.init(
        dsn=dsn,
        release=os.environ.get("ID_RELEASE") or None,
        environment="production",
        traces_sample_rate=0,
        send_default_pii=False,
        include_local_variables=False,
        max_request_body_size="never",
        before_send=scrub,
        before_send_transaction=lambda *_: None,
    )
    log.info("errors go to %s", dsn.split("@")[-1])
    return True


def report(exc: BaseException) -> None:
    """A 5xx our own handlers answer: Sentry's integrations don't see those, so it goes explicitly
    (the SDK drops a second report of the same exception)."""
    try:
        import sentry_sdk  # noqa: PLC0415

        sentry_sdk.capture_exception(exc)
    except Exception:
        log.exception("could not report an error")


def scrub(event: dict[str, Any], _hint: Any = None) -> dict[str, Any]:
    """Keep the method and path of the request; drop everything that can name or authenticate someone."""
    request = event.get("request")
    if isinstance(request, dict):
        url = str(request.get("url") or "").split("?")[0]
        event["request"] = {"method": request.get("method"), "url": url}
    event.pop("user", None)
    event.pop("extra", None)
    for crumb in (event.get("breadcrumbs") or {}).get("values") or []:
        crumb.pop("data", None)
    return event


class Counter:
    def __init__(self, name: str, help_text: str, labels: tuple[str, ...]) -> None:
        self.name, self.help, self.labels = name, help_text, labels
        self.values: dict[tuple[str, ...], int] = {}
        self.lock = threading.Lock()

    def inc(self, **labels: str) -> None:
        key = tuple(labels[name] for name in self.labels)
        with self.lock:
            self.values[key] = self.values.get(key, 0) + 1

    def render(self) -> Iterable[str]:
        yield f"# HELP {self.name} {self.help}"
        yield f"# TYPE {self.name} counter"
        with self.lock:
            items = sorted(self.values.items())
        for key, value in items:
            pairs = ",".join(f'{name}="{label}"' for name, label in zip(self.labels, key, strict=True))
            yield f"{self.name}{{{pairs}}} {value}"


SIGN_INS = Counter("id_sign_ins_total", "Sign-ins a voronin.app service got tokens for (oidc_session.added).",
                   ("service",))  # fmt: skip
IDP_SIGN_INS = Counter("id_idp_sign_ins_total", "Identities a provider handed back (sign-ins, sign-ups, links).",
                       ("provider",))  # fmt: skip
SIGN_IN_ERRORS = Counter("id_sign_in_errors_total",
                         "Sign-ins that failed: start = ZITADEL refused to start the provider, idp = the provider "
                         "came back with an error.", ("provider", "stage"))  # fmt: skip
COUNTERS = (SIGN_INS, IDP_SIGN_INS, SIGN_IN_ERRORS)


def exposition() -> str:
    return "\n".join(line for counter in COUNTERS for line in counter.render()) + "\n"
