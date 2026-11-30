"""The deploy files keep the platform's rules (vps-infra docs/platform.md) and the plan's limits."""

import re
import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"
VERSION = "v4.20.0"
LIMITS = {"id-zitadel": "384m", "id-login": "192m", "id-bridge": "128m"}


def compose() -> dict:
    return yaml.safe_load((DEPLOY / "compose.yml").read_text(encoding="utf-8"))


def test_compose_services_limits_and_logging():
    services = compose()["services"]
    assert set(services) == set(LIMITS)
    for name, service in services.items():
        assert service["container_name"] == name
        assert service["mem_limit"] == LIMITS[name]
        assert service["logging"] == {"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}}
        assert service["restart"] == "unless-stopped"


def test_compose_images_pinned():
    services = compose()["services"]
    assert services["id-zitadel"]["image"] == f"ghcr.io/zitadel/zitadel:{VERSION}"
    assert services["id-login"]["image"] == f"ghcr.io/zitadel/zitadel-login:{VERSION}"
    assert services["id-bridge"]["image"] == "${DEPLOY_IMAGE:-id:local}"
    assert f"ARG ZITADEL_VERSION={VERSION}" in (ROOT / "Dockerfile").read_text(encoding="utf-8")


def test_containers_reading_platform_files_run_as_root():
    # vps-infra writes /opt/id/<files> and /opt/id/state as root with mode 600/700.
    services = compose()["services"]
    assert services["id-zitadel"]["user"] == "0"  # ./zitadel.yaml
    assert services["id-login"]["user"] == "0"  # ./state/login-client.pat


def test_compose_networks():
    data = compose()
    assert data["networks"] == {"edge": {"external": True}, "pg": {"external": True}}
    assert data["services"]["id-zitadel"]["networks"] == ["edge", "pg"]
    assert data["services"]["id-login"]["networks"] == ["edge"]
    assert data["services"]["id-bridge"]["networks"] == ["edge"]


def test_secrets_only_where_needed():
    services = compose()["services"]
    zitadel_env = services["id-zitadel"]["environment"]
    assert zitadel_env == {"ZITADEL_MASTERKEY": "${ZITADEL_MASTERKEY:?}"}
    assert services["id-zitadel"]["env_file"] == ["database.env"]
    assert "ZITADEL_MASTERKEY" not in str(services["id-login"]) + str(services["id-bridge"])
    assert "database.env" not in str(services["id-login"]) + str(services["id-bridge"])
    assert services["id-login"]["volumes"] == ["./state:/state:ro", "./telegram-icon.css:/patch/telegram-icon.css:ro",
                                               "./one-account.css:/patch/one-account.css:ro",
                                               "./login-card.css:/patch/login-card.css:ro",
                                               "./login-layout.css:/patch/login-layout.css:ro"]  # fmt: skip
    bridge_env = services["id-bridge"]["environment"]
    assert bridge_env["ID_BRIDGE_TELEGRAM_KEY"] == "${ID_BRIDGE_TELEGRAM_KEY:?}"
    assert bridge_env["ID_TELEGRAM_CLIENT_ID"] == "${ID_TELEGRAM_CLIENT_ID:?}"
    assert "ID_BRIDGE_TELEGRAM_KEY" not in str(services["id-zitadel"]) + str(services["id-login"])
    for name in ("ID_IDPS", "ID_ACCOUNT_CLIENT_ID", "ID_ACCOUNT_PAT", "ID_ACCOUNT_COOKIE_KEY"):
        assert bridge_env[name] == f"${{{name}:?}}"
        assert name not in str(services["id-zitadel"]) + str(services["id-login"])


def test_prod_env_has_what_compose_requires():
    # compose refuses to start without the `:?` variables; prod.env is the .env it reads.
    prod = DEPLOY / "secrets" / "prod.env"
    raw = prod.read_bytes()
    if b"GITCRYPT" in raw[:16]:
        return  # encrypted checkout (no key): CI checks the encryption itself
    names = {line.split("=", 1)[0] for line in raw.decode().splitlines() if "=" in line and not line.startswith("#")}
    required = set(re.findall(r"\$\{(\w+):\?\}", (DEPLOY / "compose.yml").read_text(encoding="utf-8")))
    assert required <= names


def test_project_file():
    project = tomllib.loads((DEPLOY / "project.toml").read_text(encoding="utf-8"))
    assert project["slug"] == "id"
    assert project["image"] == "id:local"
    assert project["container"] == "id-zitadel"
    assert project["health_url"] == "https://id.voronin.app/debug/healthz"
    assert project["migrate"] == ["id-migrate"]
    assert project["migrate_env"] == [
        "deploy/secrets/migrate.env",
        "deploy/secrets/prod.env",
        "deploy/secrets/migrate-zitadel.env",
    ]
    assert project["migrate_state"] is True
    assert project["files"] == {
        ".env": "deploy/secrets/prod.env",
        "database.env": "deploy/secrets/database.env",
        "zitadel.yaml": "deploy/zitadel.yaml",
        "telegram-icon.css": "deploy/login/telegram-icon.css",
        "one-account.css": "deploy/login/one-account.css",
        "login-card.css": "deploy/login/login-card.css",
        "login-layout.css": "deploy/login/login-layout.css",
    }


def test_site_routes():
    site = (DEPLOY / "site.caddy").read_text(encoding="utf-8")
    assert re.search(r"^id\.voronin\.app \{", site, re.MULTILINE)
    assert re.search(r"handle /ui/v2/login\* \{\s*reverse_proxy id-login:3000", site)
    assert re.search(r"handle /bridge/\* \{\s*reverse_proxy id-bridge:8000", site)
    assert "reverse_proxy h2c://id-zitadel:8080" in site
    assert 'X-Frame-Options "DENY"' in site
    assert "respond /debug/metrics 404" in site
    assert re.search(r"handle /privacy \{\s*reverse_proxy id-bridge:8000", site)
    assert re.search(r"handle /account\* \{\s*reverse_proxy id-bridge:8000", site)


def test_sign_out_with_hint_forgets_login_v2_sessions():
    site = (DEPLOY / "site.caddy").read_text(encoding="utf-8")
    matcher = site.split("@end_session_with_hint {\n", 1)[1].split("\n\t}\n", 1)[0]
    assert "path /oidc/v1/end_session" in matcher
    assert 'expression {query.id_token_hint} != ""' in matcher
    block = site.split("handle @end_session_with_hint {\n", 1)[1].split("\n\t}\n", 1)[0]
    assert 'header +Set-Cookie "sessions=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"' in block
    assert "reverse_proxy h2c://id-zitadel:8080" in block
    # Before the catch-all handle, which would otherwise take the request.
    assert site.index("handle @end_session_with_hint") < site.index("\thandle {\n\t\treverse_proxy h2c")


def test_login_gets_the_telegram_icon():
    login = compose()["services"]["id-login"]
    script = login["entrypoint"][-1]
    # Appended once (the marker), then Login v2's own entrypoint and command, unchanged.
    assert 'grep -qF "$$(head -n 1 "$$p")"' in script and "/patch/telegram-icon.css" in script
    assert script.rstrip().endswith("exec /app/entrypoint.sh node apps/login/server.js")
    css = (DEPLOY / "login" / "telegram-icon.css").read_text(encoding="utf-8")
    assert css.startswith("/* voronin-telegram-icon")
    assert 'form:has(input[name="provider"][value="oidc"])' in css
    # Login v2's CSP: img-src 'self' (no data: URLs), so the logo comes from id-bridge.
    assert 'url("/account/assets/telegram-logo.svg")' in css and 'url("data:' not in css


def test_console_only_through_the_gate():
    site = (DEPLOY / "site.caddy").read_text(encoding="utf-8")
    block = site.split("handle /ui/console* {\n", 1)[1].split("\n\t}\n", 1)[0]
    assert re.search(r"forward_auth id-bridge:8000 \{\s*uri /account/gate/console\s*\}", block)
    assert block.index("forward_auth") < block.index("reverse_proxy h2c://id-zitadel:8080")
    assert site.index("handle /ui/console*") < site.index("\thandle {\n\t\treverse_proxy h2c")
    assert "redir / /account 302" in site


def test_no_account_switching_in_login_v2():
    site = (DEPLOY / "site.caddy").read_text(encoding="utf-8")
    assert "@login_accounts path /ui/v2/login/accounts /ui/v2/login/accounts/*" in site
    assert "redir @login_accounts /ui/v2/login/loginname?{query} 302" in site
    assert site.index("redir @login_accounts") < site.index("handle /ui/v2/login*")
    css = (DEPLOY / "login" / "one-account.css").read_text(encoding="utf-8")
    assert css.startswith("/* voronin-one-account")
    assert 'a[href^="/ui/v2/login/accounts"]' in css
    script = yaml.safe_load((DEPLOY / "compose.yml").read_text(encoding="utf-8"))["services"]["id-login"][
        "entrypoint"
    ][2]
    assert "/patch/one-account.css" in script and "/patch/telegram-icon.css" in script


def test_nothing_indexed_and_a_link_preview():
    site = (DEPLOY / "site.caddy").read_text(encoding="utf-8")
    assert 'X-Robots-Tag "noindex, nofollow"' in site
    assert re.search(r'handle /robots\.txt \{.*?respond "User-agent: \*\nDisallow: /\n" 200', site, re.DOTALL)
    assert re.search(r"handle /og\.png \{\s*rewrite \* /account/assets/og\.png\s*reverse_proxy id-bridge:8000", site)


def test_every_served_asset_ships_in_the_package():
    """The image installs the package: a static file outside package-data is missing there (and a
    page that links it fails), though it is found in a checkout."""
    from fnmatch import fnmatch

    from id_bridge.account_web import ASSETS

    patterns = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]["package-data"]
    shipped = patterns["id_bridge"]
    for name in ASSETS:
        assert any(fnmatch(f"static/{name}", pattern) for pattern in shipped), name


def test_every_variable_the_bridge_reads_reaches_its_container():
    """compose passes id-bridge's environment by name: a variable the code reads but compose
    leaves out is silently empty in production (configure.py and migrate.py run elsewhere)."""
    files = [p for p in Path("src/id_bridge").glob("*.py") if p.name not in {"configure.py", "migrate.py"}]
    source = "".join(p.read_text(encoding="utf-8") for p in files)
    read = set(re.findall(r'os\.environ(?:\.get)?\(\s*"(ID_[A-Z_]+)"', source))
    # These have defaults in the code.
    optional = {
        "ID_PUBLIC_URL",
        "ID_PRIVACY_CONTACT",
        "ID_BRIDGE_TELEGRAM_ISSUER",
        "ID_SERVICE_EMAIL_DOMAIN",
        "ID_RELEASE",
    }  # the release of an error report: the deploy gives none yet
    missing = sorted(read - set(compose()["services"]["id-bridge"]["environment"]) - optional)
    assert missing == [], missing


def test_edge_status_pages():
    site = (DEPLOY / "site.caddy").read_text(encoding="utf-8")
    assert re.search(r"^id\.voronin\.app \{.*?^\timport status id$", site, re.MULTILINE | re.DOTALL)


def test_zitadel_404_for_a_browser_is_the_brand_page():
    site = (DEPLOY / "site.caddy").read_text(encoding="utf-8")
    block = site.split("handle @page_request {\n", 1)[1].split("\n\t}\n", 1)[0]
    assert "@not_found status 404" in block and "rewrite * /account/status/404" in block
    assert site.index("handle @page_request") < site.index("\thandle {\n\t\treverse_proxy h2c")


def test_login_card_patch():
    css = (DEPLOY / "login" / "login-card.css").read_text(encoding="utf-8")
    assert css.startswith("/* voronin-login-card")
    assert 'form:has(input[data-testid="username-text-input"])' in css
    assert 'form:has(input[name="provider"][value="google"])' in css
    script = compose()["services"]["id-login"]["entrypoint"][-1]
    assert "/patch/login-card.css" in script


def test_login_patches_reach_the_container_and_the_browser():
    """A changed patch must recreate id-login (compose sees a new ID_LOGIN_PATCHES) and must not
    sit in a browser's year-long cache of Next.js's stylesheet."""
    import hashlib

    names = ("telegram-icon.css", "one-account.css", "login-card.css", "login-layout.css")
    patches = b"".join((DEPLOY / "login" / n).read_bytes().replace(b"\r\n", b"\n") for n in names)
    digest = hashlib.sha256(patches).hexdigest()[:12]
    env = compose()["services"]["id-login"]["environment"]
    assert env["ID_LOGIN_PATCHES"] == digest, f"update ID_LOGIN_PATCHES in deploy/compose.yml to {digest}"
    site = (DEPLOY / "site.caddy").read_text(encoding="utf-8")
    assert "@login_css path /ui/v2/login/_next/static/chunks/*.css" in site
    assert 'header_down Cache-Control "no-cache"' in site
    assert site.index("handle @login_css") < site.index("handle /ui/v2/login*")


def test_the_sign_in_card_takes_login_v2s_first_page():
    """Login v2's loginname for a service's request goes to id-bridge's LoginCard (account_web.signin),
    before Caddy's catch-all for Login v2; the authorize request leaves its client id for the badge."""
    site = (DEPLOY / "site.caddy").read_text(encoding="utf-8")
    assert "path /ui/v2/login/loginname" in site
    assert 'expression {query.requestId}.startsWith("oidc_") && {query.classic} == ""' in site
    assert "rewrite * /account/signin?{query}" in site
    assert site.index("handle @signin_card") < site.index("handle /ui/v2/login*")
    assert 'expression {query.client_id}.matches("^[0-9]{1,30}$")' in site
    assert "id_client={query.client_id}; Path=/ui/v2/login; Max-Age=900; Secure; HttpOnly; SameSite=Lax" in site
    assert site.index("handle @authorize") < site.index("handle @page_request")


def test_login_layout_patch():
    """Every Login v2 page in the LoginCard's frame (deploy/login/login-layout.css)."""
    css = (DEPLOY / "login" / "login-layout.css").read_text(encoding="utf-8")
    assert css.startswith("/* voronin-login-layout")
    assert 'img[alt="logo"] { height: 28px !important; width: auto !important; }' in css
    assert "/account/assets/onest-cyrillic-400-normal.woff2" in css
    script = " ".join(compose()["services"]["id-login"]["entrypoint"])
    assert "/patch/login-layout.css" in script
