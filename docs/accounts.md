# Account page: linking sign-in methods and merging accounts

The concept doc ("Об'єднання двох акаунтів", "Вхід без Telegram і Telegram-функції") says what
must happen; this is how id.voronin.app does it on top of ZITADEL v4.20.0, and where it differs.

## What the person sees

`https://id.voronin.app/account` (id-bridge; ZITADEL has no self-service page for this):

- who is signed in, the account's sign-in methods (Telegram `@name`, Google `mail`, password,
  passkey) with **Відв'язати** next to each IdP;
- **Прив'язати Telegram** / **Google** / **Discord** for each provider of this instance the
  account doesn't have yet;
- **Вийти**.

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

- the Telegram message to both accounts after a merge (needs `telegram:bot_access`);
- passkeys and passwords moving with a merge (ZITADEL can't);
- the extra confirmation that would allow merging an admin's account.
