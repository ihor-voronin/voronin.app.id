# voronin.app.id

**id.voronin.app**: one sign-in (SSO) for every service on voronin.app. It runs
[ZITADEL](https://zitadel.com) as the OpenID Connect provider, with sign-in through Telegram and
Google, plus `id-bridge`, the small piece ZITADEL doesn't do by itself. The services
(dnd.voronin.app and the next ones) are ordinary OIDC clients with their own sessions.

- Concept and decisions: https://claude.ai/artifact/6xYtRUshfP3PsxrgQQckFu
- Stage 1 plan: [docs/superpowers/plans/2026-11-29-stage-1.md](docs/superpowers/plans/2026-11-29-stage-1.md)
- Platform (server, Postgres, edge Caddy, deploys): [vps-infra](https://github.com/ihor-voronin/vps-infra)

## What runs

| Container | What | Memory limit |
| --- | --- | --- |
| `id-zitadel` | `ghcr.io/zitadel/zitadel:v4.20.0`, `start` as the app role `id_app` (no DDL, caches in memory) | 384m |
| `id-login` | `ghcr.io/zitadel/zitadel-login:v4.20.0`, Login v2 at `/ui/v2/login` | 192m |
| `id-bridge` | this repository's image: the Actions v2 targets at `/bridge/*`, the account page at `/account` | 128m |

**id-bridge.** Telegram OIDC gives no email, and ZITADEL won't create a user without one. The
target on `RetrieveIdentityProviderIntent` fills `tg<telegram id>@users.id.voronin.app`
(verified, never mailed), the names, and user metadata `telegram_id`. The function target
`preuserinfo` turns that metadata into a plain `telegram_id` claim. A user without Telegram gets
no claim, and services read that as "Telegram features off". Every call must be signed by
ZITADEL (`ZITADEL-Signature`).

**Providers** (`src/id_bridge/providers.py`): Telegram, Google and Discord, each with what the
rest needs (its own id as `<kind>_id` metadata and claim, the service email prefix). Adding one
is a `Provider` there plus its IdP in `id-configure`. Discord is laid in: `id-configure` creates
its IdP once `configure.env` has `ID_DISCORD_CLIENT_ID` and `ID_DISCORD_CLIENT_SECRET`
(Discord Developer Portal → OAuth2, redirect `https://id.voronin.app/idps/callback`).

**No sign-up with a password**: `id-configure` keeps self-registration off on the default login
policy (`allowRegister`), so Login v2 has no «register» link and refuses that action. New people
come only through a provider (IdP auto-creation doesn't depend on it). Signing in with a
password stays, for the instance admin.

**The sign-in page is the brand's LoginCard** (`account_web.signin`, `templates/signin.html`): Caddy
sends Login v2's first page of a service's sign-in (`/ui/v2/login/loginname?requestId=oidc_…`) to
id-bridge, which draws voronin.app.brand's LoginCard: «Після входу повернетесь на <service>»
(the client id Caddy keeps from `/oauth/v2/authorize` in the `id_client` cookie, named by
`ID_SERVICES`), Google and Telegram. A button starts the IdP intent as Login v2's own would, with
Login v2's `/idp/<type>/process` as its return, so every later step stays Login v2's.
`?classic=1` on that address shows Login v2's own page instead.

**Errors and counters for stats.voronin.app** (`src/id_bridge/monitoring.py`): 5xx errors go to
Sentry, EU (project `id-bridge`, `ID_SENTRY_DSN` in deploy/compose.yml) without request bodies,
queries, cookies, headers, frame locals or users. `id-bridge:8000/metrics` (edge network only)
counts `id_sign_ins_total{service}`, `id_idp_sign_ins_total{provider}` and
`id_sign_in_errors_total{provider,stage}`; labels are kinds, never people.

**One account per browser** (`src/id_bridge/single_account.py`): Login v2 would keep every
account a browser signed in to and offer a picker. The async target on the event
`session.user.checked` makes the bridge end that browser's sessions of other accounts, so a
browser is signed in to one account at a time (services get back-channel logout).
No switching either: Login v2's account picker («Додати інший обліковий запис») sends whoever lands
on it to the sign-in page (deploy/site.caddy), and the switch arrow on its avatar chip is hidden
(deploy/login/one-account.css). Another account means «Вийти», then signing in with it.

**The console is for admins only** (docs/accounts.md, "The console: admins only"): id-bridge's gate
in front of `/ui/console`. Everyone else has the account page.

**The services a person used** (`src/id_bridge/services.py`): the async event target on
`oidc_session.added` records, per person, which voronin.app service they signed in to and when;
the account page lists them in «Сервіси» with their roles there.

**Error pages** (`src/id_bridge/errors.py`): id-bridge answers 4xx and 500 with voronin.app.brand's
`pages/id/<code>.html` (in `static/status/`) and the real status code; a 500 has a request id that is
also in the log, never details. `/bridge/*` answers `application/problem+json`. The edge serves the
brand's 502/503/504 and «Вхід оновлюється» during a deploy (`import status id`, vps-infra).

**The account page** (`https://id.voronin.app/account`, [docs/accounts.md](docs/accounts.md)): the
person's sign-in methods, "Прив'язати …" for each provider, unlinking, and merging two accounts
(the older one stays, services get `merged_subs`).

**The Telegram adapter** (`/bridge/telegram`, `src/id_bridge/telegram.py`). ZITADEL v4.20.0 can't
read Telegram's key set: it has an ES256K key on `secp256k1`, go-jose fails on it and ZITADEL
drops the whole set ([zitadel/zitadel#12640](https://github.com/zitadel/zitadel/issues/12640),
fix pending in [zitadel/oidc#1022](https://github.com/zitadel/oidc/pull/1022)). So the IdP
"Telegram" points at `https://id.voronin.app/bridge/telegram`, a minimal OIDC provider: the
browser still goes straight to `oauth.telegram.org/auth`, the token call goes through the bridge,
which checks Telegram's id_token and signs the same claims again with its own RSA key
(`ID_BRIDGE_TELEGRAM_KEY`). When a ZITADEL release has the fix, point the IdP back at
`https://oauth.telegram.org` in `id-configure` and delete the adapter; users stay linked
(same `sub`).

**id-migrate** (the platform's migrate step, as the owner role `id`) runs `zitadel init schema`,
`zitadel setup`, then gives `id_app` data rights in ZITADEL's schemas (`src/id_bridge/grants.sql`).

**id-configure** sets the instance up as code: the IdPs, the login policy, the Actions v2 targets
and executions, the client apps and the account page's service user `id-account`. It writes what
id-bridge needs into `deploy/secrets/prod.env`.

## Clients (sites that sign in through id.voronin.app)

`clients()` in `src/id_bridge/configure.py`: one ZITADEL project and one OIDC web app each, code +
PKCE, no secret. `id-configure` prints every client id; it goes into that site's own config.

| Site | Project / app | Redirect | Back-channel logout |
| --- | --- | --- | --- |
| id.voronin.app/account | `id.voronin.app` / `account` | `/account/callback` | none |
| dnd.voronin.app | `dnd.voronin.app` / `dnd-web` | `/api/v1/auth/callback` | `/api/v1/auth/backchannel-logout` |
| homebrew.voronin.app | `homebrew.voronin.app` / `homebrew-web` | `/api/v1/auth/callback` | `/api/v1/auth/backchannel-logout` |

A new site (lol, homebrew, media) is one more `ClientApp` row. What a client gets in its tokens:
`sub`, `sid`, the profile claims, `telegram_id` (absent without Telegram), `discord_id`, and
`merged_subs` (docs/accounts.md). Stage 2 plan: docs/superpowers/plans/2026-11-29-stage-2-dnd.md.

Signing out: a client sends its id_token as `id_token_hint` to `/oidc/v1/end_session` (with
`client_id` and `post_logout_redirect_uri`). ZITADEL then ends that session (`sid`) and comes
straight back; without the hint Login v2 shows a page to pick which session to end. On that
request Caddy also drops Login v2's `sessions` cookie (deploy/site.caddy), so the next sign-in
opens the sign-in page, not an account picker with the ended session.

## Names (voronin.app convention)

Repo `voronin.app.id`, domain `id.voronin.app`, slug `id` (database `id`, roles `id`/`id_app`,
`/opt/id`), containers `id-*`, Telegram login bot `@voronin_id_bot`.

## Rules for main (only the owner merges)

Two rulesets in `.github/rulesets/`, the same model as dnd-sheet and vps-infra (the voronin.app
standard, vps-infra docs/platform.md section 6):

| Ruleset | What it does |
| --- | --- |
| `main.json` | main changes only through a PR; required checks `checks` and `integration`; the branch up to date with main; conversations resolved; squash only, linear history; no force-push or deletion. Nobody bypasses it, the owner included |
| `main-merge.json` | blocks every update of main; the only bypass is the Repository admin role, and only through a PR. In a personal repository the owner is the only admin, so only the owner merges |

To apply them: Settings → Rules → Rulesets → New ruleset → Import a ruleset, once per file.
When a CI job is renamed or added, edit the existing ruleset to match.

## Develop

```powershell
uv sync
uv run ruff check . ; uv run ruff format --check . ; uv run pytest
docker build --target runtime -t id:local . ; uv run pytest -m integration
```

The integration tests need Docker: PostgreSQL 18 set up like vps-infra does it
(`tests/integration/fixtures` are copies of its `postgresql.conf` and `create-project.sql`; keep
them in step), then `id-migrate`, then `zitadel start` as the app role.

## Secrets (`deploy/secrets/`, git-crypt)

| File | What | Written by |
| --- | --- | --- |
| `database.env` / `migrate.env` | `ZITADEL_DATABASE_POSTGRES_DSN`: app role / owner role | vps-infra `scripts/new_project_secrets.py` |
| `prod.env` | `ZITADEL_MASTERKEY` (never changes), `ID_LOGIN_COOKIE_SECRET`, `ID_BRIDGE_KEY_*` (intent, userinfo, session, service), `ID_BRIDGE_TELEGRAM_KEY` (base64 PEM RSA key of the Telegram adapter), `ID_TELEGRAM_CLIENT_ID`, `ID_IDPS`, `ID_SERVICES`, `ID_ACCOUNT_CLIENT_ID`, `ID_ACCOUNT_PAT` (service user `id-account`), `ID_ACCOUNT_COOKIE_KEY` | generated once; `ID_BRIDGE_KEY_*`, `ID_IDPS`, `ID_SERVICES` and `ID_ACCOUNT_*` by `id-configure` |
| `migrate-zitadel.env` | the first instance: org, human `owner` and its password, PAT paths | generated once |
| `configure.env` | admin PAT, Telegram and Google client ID and secret; Discord's when it is on | the owner |
| `telegram-bot.env` | `ID_TELEGRAM_BOT_TOKEN` of `@voronin_id_bot`; no container uses it yet | the owner (BotFather) |
| `google-oauth-client.json` | the OAuth client as Google Cloud downloads it (project `voronin-app`); a copy of what `configure.env` holds | the owner (Google Cloud) |
| `server.toml`, `ssh/deploy_ed25519` | where and how to deploy | the owner |

## First deploy (owner runbook)

1. **Repository.** Add the git-crypt key as the Actions secret `GIT_CRYPT_KEY`
   (`git-crypt export-key` → base64, as in dnd-sheet). Create the deploy key:
   `ssh-keygen -t ed25519 -C id-deploy -f deploy/secrets/ssh/deploy_ed25519`.
2. **vps-infra.** Run
   `python scripts/new_project_secrets.py id --app-repo ../voronin.app.id --url-env ZITADEL_DATABASE_POSTGRES_DSN`.
   Merge the PR with `projects/id.toml` and the migrate options (`migrate_env` list,
   `migrate_state`), then move the `v1` tag. Run `terraform apply` (DNS `id`), then the platform deploy.
3. **Telegram.** In @BotFather, create `@voronin_id_bot` («Вхід · voronin.app»). Under Bot
   Settings → Login Widget, set Allowed URLs `https://id.voronin.app` and
   `https://id.voronin.app/idps/callback`. Put the Client ID and Secret into `configure.env`.
   The bot never writes to anyone, so its profile is all people see of it; set it in the voice
   of the voronin.app brand: `/setuserpic` with `assets/icons/telegram-avatar.png` from
   voronin.app.brand, `/setdescription` «Привіт. Це бот входу voronin.app: він підтверджує вхід
   через Telegram і більше нічого не пише.», `/setabouttext` «Вхід у сервіси voronin.app через
   Telegram. Більше нічого не пише.».
4. **Google.** In Google Cloud, create an OAuth client (Web) with redirect URI
   `https://id.voronin.app/idps/callback`. Set the consent screen to "In production" and the
   scopes to `openid email profile`. Put the Client ID and Secret into `configure.env`.
5. **Deploy.** Set the repository variable `DEPLOY_ENABLED` to `true` (Settings → Secrets and
   variables → Actions → Variables); until then deploy.yml does nothing. Then press Deploy or
   push to main. The first `setup` creates the instance and writes `/opt/id/state/admin.pat`
   and `login-client.pat`.
6. **Configure.** Copy the admin PAT into `configure.env`
   (`ssh root@<server> cat /opt/id/state/admin.pat`). Run `uv run id-configure`, commit
   `prod.env` (it now has the bridge keys), and deploy again.
7. **Check.** Sign in at https://id.voronin.app/ui/console with Telegram and with Google. A
   second sign-in must give the same user. The user's metadata must have `telegram_id`.

Later decisions (concept doc): turning off password registration once the owner has Telegram or
Google linked, passkeys, the Mini App sign-in, dnd-sheet as the first client (with the
`account.merged` event and the services' summary endpoints, docs/accounts.md).
