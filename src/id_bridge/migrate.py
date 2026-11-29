"""`id-migrate`: the platform's migrate step for ZITADEL (vps-infra deploy_app.py, step 4).

Runs in a one-shot container of this image on the `pg` network, as the OWNER role
(ZITADEL_DATABASE_POSTGRES_DSN from migrate.env), never the app role:

1. `zitadel init schema`   schemas and base tables (no superuser needed: the DB and roles exist)
2. `zitadel setup`         migrations and projections; on the very first run also the instance,
                           its human owner and the PATs (FirstInstance, migrate-zitadel.env),
                           written to /state, which vps-infra mounts from /opt/id/state
3. grants.sql              data rights for the app role in ZITADEL's schemas

Every step is idempotent, so it runs on every deploy. The first failure stops the deploy before
the new containers start (the old ones keep running).
"""

from __future__ import annotations

import os
import subprocess
import sys
from importlib.resources import files

import psycopg

CONFIG = "/etc/zitadel/zitadel.yaml"


def zitadel_commands(config: str) -> list[list[str]]:
    return [
        ["zitadel", "init", "schema", "--config", config],
        ["zitadel", "setup", "--config", config, "--masterkeyFromEnv", "--init-projections=true"],
    ]


def apply_grants(dsn: str, app_role: str) -> None:
    sql = files("id_bridge").joinpath("grants.sql").read_text(encoding="utf-8")
    with psycopg.connect(dsn, autocommit=True) as connection:
        connection.execute("SELECT set_config('id.app_role', %s, false)", (app_role,))
        connection.execute(sql)


def main() -> None:
    config = os.environ.get("ID_ZITADEL_CONFIG", CONFIG)
    dsn = os.environ.get("ZITADEL_DATABASE_POSTGRES_DSN", "")
    if not dsn:
        sys.exit("id-migrate: ZITADEL_DATABASE_POSTGRES_DSN is not set (deploy/secrets/migrate.env)")
    for command in zitadel_commands(config):
        print("id-migrate:", " ".join(command), flush=True)  # noqa: T201 - the deploy log
        result = subprocess.run(command, check=False)
        if result.returncode != 0:
            sys.exit(result.returncode)
    apply_grants(dsn, os.environ.get("ID_APP_ROLE", "id_app"))
    print("id-migrate: grants for the app role applied", flush=True)  # noqa: T201


if __name__ == "__main__":
    main()
