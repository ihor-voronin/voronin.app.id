"""One account per browser on id.voronin.app.

ZITADEL's Login v2 keeps every account a browser signed in to and offers a picker. The owner wants
one account at a time ("щоб можна було лише 1 залогованим бути"), and ZITADEL has no setting for it.
So the Actions v2 event `session.user.checked` (a session has just got its user) calls the bridge
asynchronously, and the bridge ends the sessions of the same browser (the same `fingerprintId`,
ZITADEL's user agent cookie) that belong to another user. Ending them ends the services' sessions
too (back-channel logout). Sessions of the same user and sessions with no user yet stay.
"""

from __future__ import annotations

import logging

from id_bridge.zitadel_api import Zitadel, ZitadelError

log = logging.getLogger("id_bridge.single_account")


def close_other_accounts(api: Zitadel, session_id: str) -> list[str]:
    """End this browser's sessions of other users. Returns the ids it ended."""
    user_id, fingerprint = api.session(session_id)
    if not user_id or not fingerprint:
        return []
    closed = []
    for other_id, other_user in api.browser_sessions(fingerprint):
        if other_id == session_id or not other_user or other_user == user_id:
            continue
        try:
            api.delete_session(other_id)
        except ZitadelError as exc:
            if exc.status != 404:  # already gone
                raise
        closed.append(other_id)
    if closed:
        log.info("session %s: closed %d session(s) of other accounts in the same browser", session_id, len(closed))
    return closed
