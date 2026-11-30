# Account page: linking sign-in methods and merging accounts

The concept doc ("Об'єднання двох акаунтів", "Вхід без Telegram і Telegram-функції") says what
must happen; this is how id.voronin.app does it on top of ZITADEL v4.20.0, and where it differs.

## What the person sees

`https://id.voronin.app/account` (id-bridge) is everyone's profile page: the ZITADEL console is
for admins only (below), and its own profile page can't be reshaped, only coloured. Who is signed
in, **Вийти**, and these sections (links at the top):

| Section | Who sees it | What is in it |
| --- | --- | --- |
| **Сервіси** (first) | everyone | every voronin.app service the person signed in to through id, newest sign-in first: its icon, name and address, «Востаннє …, вперше …», their roles there as tags («Звичайний користувач» without one), «Відкрити». Then services where they only have a role; id.voronin.app itself last and only for an admin. Nothing yet: «Ще жодного сервісу» with a link to dnd |
| **Прив'язані акаунти** | everyone | every provider of this instance: linked ones with the account name and **Відв'язати**, the rest with **Прив'язати**; the card «Є ще один акаунт?» (merging) |
| **Пароль та безпека** | an account with a password: the owner, people made in the console (Google and Telegram accounts have none) | changing the password (the current one, the new one twice; the instance's complexity policy as the hint, errors per field). Admins also see passkeys and two-factor as a status with **Керувати в консолі** |
| **Адміністрування** | admins | the link to the ZITADEL console (users, role assignments, metadata, settings) |

An **admin** is a person with any membership (instance, org or project). Passkeys and two-factor
are hidden from everyone else for now (Not yet, below).

## Services the person signed in to

ZITADEL writes `oidc_session.added` (user, client, time) whenever a site gets tokens for someone.
The async event target `bridge-service` (`POST /bridge/service`, id-configure) brings it to
id-bridge, which keeps one user metadata entry per service: `service_<slug>` =
`<first sign-in>|<last sign-in>` (RFC 3339, UTC). Which client is which service: `ID_SERVICES` in
prod.env (`dnd=<client id>,…`, written by id-configure from `ClientApp.service`); the account page's
own client is not a service. Names, addresses and icons come from voronin.app.brand
`tokens/projects.json` (copied to `static/projects.json`, icons as `static/project-<slug>.svg`).

- A merge unites them (the earliest first sign-in, the latest last one).
- Sign-ins from before the target: `uv run id-configure --backfill-services` reads ZITADEL's event
  history and records them the same way (safe to repeat).
- A new service: `service="<slug>"` on its `ClientApp`, its entry in the brand's projects.json and
  icon, `id-configure`, commit prod.env, deploy.

## The console: admins only

Nobody but an admin opens https://id.voronin.app/ui/console:

- **id-bridge's gate.** Caddy asks `GET /account/gate/console` (`forward_auth`, deploy/site.caddy)
  before every page of `/ui/console`. The account page's cookie says whether its person is an
  admin (checked at sign-in, kept for the cookie's hour). An admin goes through; nobody signed in
  goes to the account page's sign-in and back to the console page; anyone else gets «Консоль
  доступна лише адміністратору» with a link to their account. Only pages are checked
  (`Sec-Fetch-Dest: document`): the console's scripts are ZITADEL's public code. The bare
  `https://id.voronin.app/` goes to `/account`, not to the console.
- **ZITADEL's own permissions** decide what the console can read or change: without a membership a
  person sees only their own profile there, as in any ZITADEL.
- **Not used: `projectRoleCheck` on the project ZITADEL** (a role `console` for admins only). Tried
  on 2026-11-30: ZITADEL v4.20.0 then refused every sign-in of people without that role, the
  services' included (dnd.voronin.app: `Errors.User.GrantRequired` on the callback), so it was
  turned off within minutes. Don't turn it on again.

## Providers

Telegram, Google and Discord are rows of one table (`src/id_bridge/providers.py`): a kind, a
label, the metadata key and claim with the provider's own user id (`telegram_id`, `discord_id`;
none for Google) and the prefix of the service email for a sign-up without a usable email. The
page's buttons, the "one method of each type" rule, the merge's moving of `<kind>_id`, the
sign-up patch and the claims all follow from it. `ID_IDPS` (written by id-configure) says which
ZITADEL IdP is which provider: the sign-up patch never guesses from the claims, since Telegram and
Discord both send a numeric `id`.

**Discord** is laid in but off until it has credentials: an application in the Discord Developer
Portal, OAuth2 redirect `https://id.voronin.app/idps/callback`, then `ID_DISCORD_CLIENT_ID` and
`ID_DISCORD_CLIENT_SECRET` in configure.env and `uv run id-configure`. ZITADEL talks to it as
generic OAuth (Discord has no OIDC discovery): `/oauth2/authorize`, `/api/oauth2/token`, the user
from `/api/users/@me`, scopes `identify email`, its id in `id`. A verified Discord email becomes
the account's email; otherwise the service email `discord<id>@users.id.voronin.app`.

A new provider: one `Provider` row, its IdP in `id-configure`, and (if services need its own id)
nothing more: the claim `<kind>_id` appears by itself.

## Sign-in to the page

The page is an OIDC client of ZITADEL itself: project `id.voronin.app`, app `account` (web,
code + PKCE, no secret), redirect `https://id.voronin.app/account/callback`. `id-configure`
creates both and writes `ID_ACCOUNT_CLIENT_ID` into prod.env. The bridge checks the id_token
(ZITADEL's JWKS, issuer, audience, nonce) and keeps `sub` and `auth_time` in a signed cookie
`__Host-id-account` (HMAC, `ID_ACCOUNT_COOKIE_KEY`, 1 h). Every POST carries a CSRF token
bound to that cookie and is refused when `Sec-Fetch-Site` says it came from another site.

## The service user

`id-account`, a machine user with `ORG_USER_MANAGER` on the org `voronin.app`, does the ZITADEL
calls (intents, links, metadata, grants, deactivation, sessions). `id-configure` creates it and
its PAT (`ID_ACCOUNT_PAT`, prod.env; a new PAT only when prod.env has none). The IdP ids go to
prod.env too (`ID_IDPS`, e.g. `telegram=401…,google=401…`).

## Linking

1. **Прив'язати X** (POST): the bridge starts an IdP intent (`POST /v2/idp_intents`) and keeps
   its id in the session cookie: the callback is accepted only with that id, at most 10 min
   later. Without this, someone could start linking *their* Google and send the victim the
   callback link.
2. The person signs in at Telegram/Google; ZITADEL sends them to `/account/link/done?id=&token=`.
3. The bridge reads the intent (`POST /v2/idp_intents/{id}`) and decides:

| The identity from the intent | What happens |
| --- | --- |
| belongs to nobody | linked to this account (`AddIDPLink`); for Telegram/Discord also metadata `telegram_id`/`discord_id` |
| already this account's | "вже прив'язано" |
| this account already has another identity of that type | refused: one method of each type, unlink the other first |
| belongs to another account | the merge screen (below) |

**Unlinking** (POST): refused when it would leave the account without a way in (no other IdP
link, password or passkey). Unlinking Telegram removes `telegram_id`: Telegram features go off.

## Merging

The person has just proved both accounts: the current one by the page's session (signed in at
most 10 min ago, else the page asks to sign in again) and the other one by the intent.

**Who stays:** the older account (creation date), as in the concept. Its `sub` is the one that
lives on; the other becomes an alias.

**Refused, with the reason on screen:**

- both accounts have the same type of method with different identities (two Telegrams: Telegram
  defines chat_id and group membership; two Googles likewise);
- the disappearing account is deactivated or locked (else it is a way around a block);
- either account has an administrative role (instance, org or project member). The concept asks
  for an extra confirmation here; until there is one, the owner does such merges by hand.

**The confirmation screen** shows both accounts (name, sign-in methods, creation date) and says
which one stays, that the password and passkeys of the disappearing account don't move (ZITADEL
binds them to their user) and that there is no undo. Counts of data per service ("dnd: 3
персонажі") need the services' summary endpoints: they come with the first service.

**What the merge does**, in this order, each step safe to repeat:

1. survivor metadata `merged_subs` ∪= the alias and the alias's own `merged_subs`; every one of
   those gets metadata `merged_into` = survivor (no chains A → B → C);
2. every IdP link of the alias moves to the survivor (remove from the alias, add to the
   survivor: ZITADEL allows one user per identity); `telegram_id`/`discord_id` move if the
   survivor has none;
3. the alias's project grants are added to the survivor (roles united);
4. the alias's sessions are ended (best effort) and the alias is deactivated (not deleted: the
   alias stays resolvable).

A failure halfway shows the error and "Спробувати ще раз", which runs the same steps again.

## What services get

- the claim `merged_subs` (list of old `sub`s) in the survivor's tokens, from `preuserinfo`
  (like `telegram_id`). A service that sees a `sub` from that list in its own data moves that
  data to the token's `sub`, idempotently, before anything else.
- Still to come with the first service (dnd-sheet, stage 2): the back-channel event
  `account.merged {from_sub, into_sub}` with retries, `GET /internal/users/{sub}` answering
  `merged_into` for an alias, and the services' summary endpoints for the confirmation screen.
  With no service on id.voronin.app yet, the claim covers it: a service's data only matters
  when the person signs in there, and that sign-in carries `merged_subs`.

## Not yet

- passkeys and two-factor on the account page for everyone (ZITADEL has both; today only admins
  see their status, and they set them up in the console). Passkeys need a WebAuthn flow on the
  page (`/v2/users/{id}/passkeys`), two-factor TOTP/U2F registration likewise;
- role names instead of role keys in «Ролі» (the project's role display names);
- the Telegram message to both accounts after a merge (needs `telegram:bot_access`);
- passkeys and passwords moving with a merge (ZITADEL can't);
- the extra confirmation that would allow merging an admin's account.
