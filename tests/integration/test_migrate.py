"""id-migrate against a real PostgreSQL 18 set up exactly like the platform does it.

fixtures/ holds copies of vps-infra's postgres/postgresql.conf and postgres/create-project.sql;
keep them in step with vps-infra. Needs Docker and the image `id:local`
(`docker build --target runtime -t id:local .`). Run: `pytest -m integration`.
"""

from __future__ import annotations

import secrets
import subprocess
import time
import uuid
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
ZITADEL = "ghcr.io/zitadel/zitadel:v4.20.0"


def docker(*args: str, check: bool = True, stdin: bytes | None = None) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(["docker", *args], input=stdin, capture_output=True, check=False)
    out = subprocess.CompletedProcess(result.args, result.returncode, result.stdout.decode(), result.stderr.decode())
    if check and result.returncode != 0:
        raise AssertionError(f"docker {' '.join(args)} failed:\n{out.stdout}\n{out.stderr}")
    return out


def wait(probe, seconds: int) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if probe():
            return True
        time.sleep(1)
    return False


@pytest.fixture(scope="module")
def stack():
    name = f"idtest-{uuid.uuid4().hex[:8]}"
    passwords = {key: secrets.token_urlsafe(16) for key in ("superuser", "owner", "app")}
    masterkey = secrets.token_hex(16)
    pg, net, state = f"{name}-pg", f"{name}-net", f"{name}-state"
    docker("network", "create", net)
    docker("volume", "create", state)
    try:
        docker(
            "run", "-d", "--name", pg, "--network", net, "--network-alias", "pg",
            "-e", f"POSTGRES_PASSWORD={passwords['superuser']}",
            "-v", f"{FIXTURES / 'postgresql.conf'}:/etc/postgresql/postgresql.conf:ro",
            "postgres:18.7-alpine", "postgres", "-c", "config_file=/etc/postgresql/postgresql.conf",
        )  # fmt: skip

        # Over TCP: the image's entrypoint first runs a temporary server on the socket only, then
        # restarts it; a socket check can catch the temporary one and the restart kills psql.
        def pg_ready() -> bool:
            return docker("exec", pg, "pg_isready", "-h", "127.0.0.1", "-U", "postgres", check=False).returncode == 0

        assert wait(pg_ready, 60)
        docker(
            "exec", "-i", pg, "psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-v", "project=id",
            "-v", f"owner_password={passwords['owner']}", "-v", f"app_password={passwords['app']}", "-f", "-",
            stdin=(FIXTURES / "create-project.sql").read_bytes(),
        )  # fmt: skip
        env = {
            "ZITADEL_MASTERKEY": masterkey,
            "ZITADEL_EXTERNALDOMAIN": "localhost",
            "ZITADEL_EXTERNALPORT": "8080",
            "ZITADEL_EXTERNALSECURE": "false",
            "ZITADEL_DEFAULTINSTANCE_FEATURES_LOGINV2_BASEURI": "http://localhost:8080/ui/v2/login/",
        }
        first_instance = {
            "ZITADEL_FIRSTINSTANCE_ORG_NAME": "voronin.app",
            "ZITADEL_FIRSTINSTANCE_ORG_HUMAN_USERNAME": "owner",
            "ZITADEL_FIRSTINSTANCE_ORG_HUMAN_PASSWORD": "Test-Owner-Password-1!",
            "ZITADEL_FIRSTINSTANCE_ORG_HUMAN_PASSWORDCHANGEREQUIRED": "false",
            "ZITADEL_FIRSTINSTANCE_ORG_MACHINE_MACHINE_USERNAME": "admin-pat",
            "ZITADEL_FIRSTINSTANCE_ORG_MACHINE_MACHINE_NAME": "admin (id-configure)",
            "ZITADEL_FIRSTINSTANCE_ORG_MACHINE_PAT_EXPIRATIONDATE": "2099-01-01T00:00:00Z",
            "ZITADEL_FIRSTINSTANCE_PATPATH": "/state/admin.pat",
            "ZITADEL_FIRSTINSTANCE_LOGINCLIENTPATPATH": "/state/login-client.pat",
            "ZITADEL_FIRSTINSTANCE_ORG_LOGINCLIENT_MACHINE_USERNAME": "login-client",
            "ZITADEL_FIRSTINSTANCE_ORG_LOGINCLIENT_MACHINE_NAME": "login client",
            "ZITADEL_FIRSTINSTANCE_ORG_LOGINCLIENT_PAT_EXPIRATIONDATE": "2099-01-01T00:00:00Z",
        }
        owner_dsn = f"postgresql://id:{passwords['owner']}@pg:5432/id"
        app_dsn = f"postgresql://id_app:{passwords['app']}@pg:5432/id"

        def migrate() -> subprocess.CompletedProcess[str]:
            # As vps-infra's deploy_app.py runs it: one-shot, network pg, the state dir mounted.
            flags = [f"-e{key}={value}" for key, value in {**env, **first_instance}.items()]
            return docker(
                "run", "--rm", "--network", net, "--user", "0", "-v", f"{state}:/state",
                f"-eZITADEL_DATABASE_POSTGRES_DSN={owner_dsn}", *flags, "id:local", "id-migrate",
                check=False,
            )  # fmt: skip

        yield {"docker": docker, "migrate": migrate, "net": net, "state": state, "env": env, "app_dsn": app_dsn,
               "name": name}  # fmt: skip
    finally:
        names = docker("ps", "-aq", "--filter", f"name={name}", check=False).stdout.split()
        if names:
            docker("rm", "-f", *names, check=False)
        docker("volume", "rm", "-f", state, check=False)
        docker("network", "rm", net, check=False)


def test_migrate_then_start_as_app_role(stack):
    first = stack["migrate"]()
    assert first.returncode == 0, first.stdout + first.stderr
    assert "grants for the app role applied" in first.stdout

    pats = docker("run", "--rm", "-v", f"{stack['state']}:/state", "alpine", "ls", "/state", check=False).stdout
    assert "admin.pat" in pats
    assert "login-client.pat" in pats

    zitadel = f"{stack['name']}-zitadel"
    flags = [f"-e{key}={value}" for key, value in stack["env"].items()]
    docker(
        "run", "-d", "--name", zitadel, "--network", stack["net"],
        "-v", f"{ROOT / 'deploy' / 'zitadel.yaml'}:/zitadel.yaml:ro",
        f"-eZITADEL_DATABASE_POSTGRES_DSN={stack['app_dsn']}", *flags,
        ZITADEL, "start", "--config", "/zitadel.yaml", "--masterkeyFromEnv",
    )  # fmt: skip

    def ready() -> bool:
        probe = docker("exec", zitadel, "/app/zitadel", "ready", "--config", "/zitadel.yaml", check=False)
        return probe.returncode == 0

    became_ready = wait(ready, 90)
    logs = docker("logs", zitadel, check=False)
    output = logs.stdout + logs.stderr
    assert became_ready, output[-4000:]
    assert "permission denied" not in output.lower(), output[-4000:]


def test_migrate_twice_is_noop(stack):
    again = stack["migrate"]()
    assert again.returncode == 0, again.stdout + again.stderr
