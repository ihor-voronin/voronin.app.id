"""The ZITADEL calls of the account page, as the service user `id-account` (ORG_USER_MANAGER).

Paths and shapes as checked against ZITADEL v4.20.0 (docs/accounts.md). Metadata values are
base64 on the wire; this module takes and returns plain strings. Errors carry the path and
ZITADEL's message, never a request body.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

# Methods that let a person in on their own (a second factor alone doesn't).
OWN_WAYS_IN = frozenset({"AUTHENTICATION_METHOD_TYPE_PASSWORD", "AUTHENTICATION_METHOD_TYPE_PASSKEY"})


class ZitadelError(RuntimeError):
    def __init__(self, method: str, path: str, status: int, message: str) -> None:
        super().__init__(f"{method} {path}: {status} {message}")
        self.status = status
        self.message = message


@dataclass(frozen=True, slots=True)
class Link:
    idp_id: str
    external_id: str
    username: str


@dataclass(slots=True)
class User:
    id: str
    state: str
    created: str  # RFC 3339, as ZITADEL sends it
    display_name: str
    username: str
    machine: bool
    given_name: str = ""
    family_name: str = ""  # "-" when the IdP had none (ZITADEL requires one)
    links: list[Link] = field(default_factory=list)
    methods: set[str] = field(default_factory=set)
    metadata: dict[str, str] = field(default_factory=dict)
    is_member: bool = False
    admin_roles: list[str] = field(default_factory=list)  # IAM_OWNER, ORG_OWNER, … of its memberships

    @property
    def active(self) -> bool:
        return self.state == "USER_STATE_ACTIVE"


@dataclass(frozen=True, slots=True)
class Intent:
    idp_id: str
    external_id: str
    username: str
    raw: dict[str, Any]
    user_id: str  # the ZITADEL user this identity is linked to, "" if none


def _b64(value: str) -> str:
    return base64.b64encode(value.encode()).decode()


class Zitadel:
    def __init__(self, client: httpx.Client, pat: str) -> None:
        self.client = client
        self.client.headers["Authorization"] = f"Bearer {pat}"

    def call(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        kwargs = {} if method in {"GET", "DELETE"} else {"json": body or {}}
        response = self.client.request(method, path, **kwargs)
        if response.status_code >= 400:
            try:
                message = str(response.json().get("message", ""))[:200]
            except ValueError:
                message = response.text[:200]
            raise ZitadelError(method, path, response.status_code, message)
        return response.json() if response.content else {}

    # Intents -------------------------------------------------------------------------------

    def start_intent(self, idp_id: str, success_url: str, failure_url: str) -> tuple[str, str]:
        """Returns (auth URL, intent id).

        ZITADEL doesn't return the intent id here, but it is the `state` it sends to the IdP (it
        finds the intent by it on /idps/callback) and the `id` of the success redirect.
        """
        urls = {"successUrl": success_url, "failureUrl": failure_url}
        answer = self.call("POST", "/v2/idp_intents", {"idpId": idp_id, "urls": urls})
        url = answer["authUrl"]
        state = parse_qs(urlparse(url).query).get("state", [""])[0]
        if not state.isdigit():
            raise ZitadelError("POST", "/v2/idp_intents", 200, "no intent id in the auth URL")
        return url, state

    def retrieve_intent(self, intent_id: str, token: str) -> Intent:
        answer = self.call("POST", f"/v2/idp_intents/{intent_id}", {"idpIntentToken": token})
        info = answer.get("idpInformation") or {}
        return Intent(
            idp_id=str(info.get("idpId", "")),
            external_id=str(info.get("userId", "")),
            username=str(info.get("userName", "")),
            raw=info.get("rawInformation") or {},
            user_id=str(answer.get("userId", "")),
        )

    # Users ---------------------------------------------------------------------------------

    def user(self, user_id: str) -> User:
        data = self.call("GET", f"/v2/users/{user_id}")["user"]
        human = data.get("human") or {}
        profile = human.get("profile") or {}
        user = User(
            id=data["userId"],
            state=data.get("state", ""),
            created=(data.get("details") or {}).get("creationDate", ""),
            display_name=profile.get("displayName") or data.get("username", ""),
            username=data.get("username", ""),
            machine="machine" in data,
            given_name=profile.get("givenName", ""),
            family_name=profile.get("familyName", ""),
        )
        user.links = self.links(user_id)
        user.methods = set(self.call("GET", f"/v2/users/{user_id}/authentication_methods").get("authMethodTypes", []))
        user.metadata = self.metadata(user_id)
        memberships = self.call("POST", f"/management/v1/users/{user_id}/memberships/_search").get("result", [])
        user.is_member = bool(memberships)
        user.admin_roles = sorted({role for m in memberships for role in m.get("roles", [])})
        return user

    def roles(self, user_id: str) -> list[tuple[str, list[str]]]:
        """The user's roles in the services: (project name, role keys), as the account page shows them."""
        result = self.call("POST", "/management/v1/users/grants/_search",
                           {"queries": [{"userIdQuery": {"userId": user_id}}]}).get("result", [])  # fmt: skip
        return sorted((str(r.get("projectName", "")), list(r.get("roleKeys", []))) for r in result)

    def password_rules(self) -> dict[str, Any]:
        """The instance's password complexity: minLength, requiresUppercase/Lowercase/Number/Symbol."""
        return self.call("GET", "/v2/settings/password/complexity").get("settings") or {}

    def set_name(self, user_id: str, given: str, family: str, display: str) -> None:
        """The name services see (given_name, family_name, name). ZITADEL needs a family name: "-"."""
        body = {"profile": {"givenName": given, "familyName": family or "-", "displayName": display}}
        self.call("POST", f"/v2/users/human/{user_id}", body)

    def set_password(self, user_id: str, current: str, new: str) -> None:
        """ZITADEL checks `current` itself (COMMAND-3M0fs when it is wrong) and the complexity policy."""
        body = {"newPassword": {"password": new, "changeRequired": False}, "currentPassword": current}
        self.call("POST", f"/v2/users/{user_id}/password", body)

    def links(self, user_id: str) -> list[Link]:
        result = self.call("POST", f"/v2/users/{user_id}/links/_search").get("result", [])
        return [Link(r["idpId"], r["userId"], r.get("userName", "")) for r in result]

    def add_link(self, user_id: str, link: Link) -> None:
        body = {"idpLink": {"idpId": link.idp_id, "userId": link.external_id, "userName": link.username}}
        self.call("POST", f"/v2/users/{user_id}/links", body)

    def remove_link(self, user_id: str, link: Link) -> None:
        self.call("DELETE", f"/v2/users/{user_id}/links/{link.idp_id}/{link.external_id}")

    def metadata(self, user_id: str) -> dict[str, str]:
        result = self.call("POST", f"/management/v1/users/{user_id}/metadata/_search").get("result", [])
        return {r["key"]: base64.b64decode(r.get("value", "")).decode(errors="replace") for r in result}

    def set_metadata(self, user_id: str, key: str, value: str) -> None:
        self.call("POST", f"/management/v1/users/{user_id}/metadata/{key}", {"value": _b64(value)})

    def remove_metadata(self, user_id: str, key: str) -> None:
        self.call("DELETE", f"/management/v1/users/{user_id}/metadata/{key}")

    def grants(self, user_id: str) -> dict[str, tuple[str, list[str]]]:
        """project id -> (grant id, role keys)."""
        result = self.call("POST", "/management/v1/users/grants/_search",
                           {"queries": [{"userIdQuery": {"userId": user_id}}]}).get("result", [])  # fmt: skip
        return {r["projectId"]: (r["id"], list(r.get("roleKeys", []))) for r in result}

    def add_grant(self, user_id: str, project_id: str, roles: list[str]) -> None:
        self.call("POST", f"/management/v1/users/{user_id}/grants", {"projectId": project_id, "roleKeys": roles})

    def update_grant(self, user_id: str, grant_id: str, roles: list[str]) -> None:
        self.call("PUT", f"/management/v1/users/{user_id}/grants/{grant_id}", {"roleKeys": roles})

    def end_sessions(self, user_id: str) -> None:
        sessions = self.call("POST", "/v2/sessions/search",
                             {"queries": [{"userIdQuery": {"id": user_id}}]}).get("sessions", [])  # fmt: skip
        for session in sessions:
            self.call("DELETE", f"/v2/sessions/{session['id']}")

    def session(self, session_id: str) -> tuple[str, str]:
        """(user id, browser fingerprint id) of a session; "" where it has none yet."""
        data = self.call("GET", f"/v2/sessions/{session_id}").get("session") or {}
        user = ((data.get("factors") or {}).get("user") or {}).get("id", "")
        return str(user), str((data.get("userAgent") or {}).get("fingerprintId", ""))

    def browser_sessions(self, fingerprint_id: str) -> list[tuple[str, str]]:
        """(session id, user id) of every session of one browser (ZITADEL's user agent cookie)."""
        query = {"queries": [{"userAgentQuery": {"fingerprintId": fingerprint_id}}]}
        sessions = self.call("POST", "/v2/sessions/search", query).get("sessions", [])
        return [(s["id"], str(((s.get("factors") or {}).get("user") or {}).get("id", ""))) for s in sessions]

    def delete_session(self, session_id: str) -> None:
        self.call("DELETE", f"/v2/sessions/{session_id}")

    def deactivate(self, user_id: str) -> None:
        self.call("POST", f"/v2/users/{user_id}/deactivate")
