# dsh-liveshare-relay

Self-hosted relay for **DeepSeek Harness LiveShare** sessions: share one DSH Session through a
relay you control, with real owner authentication, per-share ACL, and opaque forwarding.

DSH ships the owner half of LiveShare (`@deepseek-ai/dsh-experimental-liveshare`) but not the relay
that carries viewer traffic to it. This is that relay — a plain Node service, no Cordis, no plugin
runtime.

## Why this exists

The other public relay implementation (`dsh-crossdesk-relay`) leaves `/__liveshare/owner-authorize`
unauthenticated: three anonymous requests are enough to obtain an owner credential, and the identity
inside it can be chosen freely. PKCE does not help there because the attacker picks both the
challenge and the verifier.

This relay requires a real owner login before any credential is issued, signs and hashes every
owner credential, and binds every share to the owner that claimed it. Viewers sign in too; there is
no anonymous viewer path.

## Features

- Owner login (password, scrypt) + PKCE authorization; short-lived single-use codes.
- Viewer login with a separate cookie name and session scope on the same origin; every request
  re-checks the share ACL.
- `open` (any signed-in viewer) and `selected` (allowlist) share modes, `view` / `write` tiers,
  fork switch, share expiry.
- Opaque forwarding of `call` / `stream-*` frames and page assets; the relay never parses tool
  traffic and never forwards viewer-supplied identity.
- Per-share `watch-only` policy: the relay drops the session-input viewer → host `call`s
  (`session/prompt`, `session/cancel`; they never reach the host) and answers
  `403 {"error":{"code":"liveshare/watch-only-denied","message":"…"}}` with a localized,
  human-readable `message`; stream reads and the session reads that also travel over `call` keep
  working.
- Viewer-facing policy feedback: the viewer page gets a top-center notice banner (driven by the
  additive `capabilities.policy` / `capabilities.watchOnly` fields of `/__liveshare/context`), the
  share directory badges `watch-only` shares, and the refusal above explains itself instead of
  `Relay answered HTTP 403`.
- Full rc.5 viewer contract, including `GET /__liveshare/context` (page state: mode, reason, owner
  identity, online flag) and viewer sign-in entry `GET /__liveshare/auth/start`.
- Viewer share directory at `/` (the target of DSH's "back to share list" and brand links).
- Bounded resources: asset cache (64 MB), per-viewer/per-share stream limits with LRU eviction,
  request body and WebSocket payload caps, login rate limiting, stream idle TTL below the owner's.
- SQLite storage (Node's built-in `node:sqlite`); credentials and sessions are stored hashed only.
- User directory in SQLite with roles `owner`, `viewer`, `watch-only` (deprecated), `banned`,
  `admin`; `users.yaml` is merged on every start (new accounts are added, existing rows are never
  overwritten) and can be exported again.
- Web admin panel at `/__liveshare/admin-ui/*` (off by default): users, invitations, user card,
  audit — with its own login for accounts holding the `admin` role.
- Invite-only registration at `/__liveshare/register`: an admin issues a single-use link, the
  recipient chooses their own login, password and roles.
- Self-service profile at `/__liveshare/profile`: display name, password, roles and the
  "Connect your DSH" setup block.
- Admin REST API guarded by a separate `RELAY_ADMIN_TOKEN` (loopback-only by default); every
  admin action is audited.
- Optional structured logging, disabled by default, with secret redaction.
- Pluggable authentication: `local-password` today, with a documented provider contract reserved
  for OIDC/Keycloak, WebAuthn, magic-link and mTLS.
- Optional key-based sign-in (Nostr, NIP-07 browser signer, `RELAY_AUTH_METHODS=nostr`): the browser
  signs a one-time challenge and the relay verifies the signature (`secp256k1.schnorr`) — no
  password, and the private key never leaves the browser.

## Requirements

- Node.js **>= 24** (uses the built-in `node:sqlite`)
- A `users.yaml` with at least one user; an account needs the `owner` role to authorize a DSH host
- A TLS reverse proxy in front (Caddy/nginx) — the default bind is loopback and the relay speaks
  plain HTTP, so a non-loopback `RELAY_HOST` publishes it without TLS

## Install

```sh
npm install -g dsh-liveshare-relay
dsh-liveshare-relay --version
```

Or run it without installing:

```sh
npx dsh-liveshare-relay --help
```

## Quick start

```sh
# 1. signing secret (base64url, >= 32 bytes)
export RELAY_SIGNING_SECRET="$(node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))")"

# 2. users.yaml (the hash must be the real output, not the placeholder)
mkdir -p ./data
HASH="$(dsh-liveshare-relay hash-password 'owner-password')"
cat > ./data/users.yaml <<YAML
users:
  alice:
    subjectId: alice
    displayName: Alice
    password: "$HASH"
    roles:
      - owner
      - viewer
YAML

# 3. run
RELAY_PUBLIC_URL=https://relay.example.com dsh-liveshare-relay

# 4. check
curl -s http://127.0.0.1:8787/__liveshare/health
```

Then in the DSH share dialog enter `https://relay.example.com` once. DSH stores that relay address
and produces links of the form `https://relay.example.com/?shareId=...`.

## Configuration

All configuration is environment variables. Required values are validated at startup and the relay
refuses to start when one is missing or invalid.

Optional values are not guessed: if `RELAY_PUBLIC_URL` is empty (or not `https://`) the session
cookies are issued without the `Secure` flag, which only matters if the relay is reached over plain
HTTP.

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `RELAY_SIGNING_SECRET` | yes | — | base64url, >= 32 bytes. Signs owner credentials. Sessions are random tokens stored as SHA-256 hashes, so rotating this does not invalidate them. |
| `RELAY_USERS_FILE` | no | `./data/users.yaml` | User directory |
| `RELAY_DATABASE_PATH` | no | `./data/relay.db` | SQLite database file |
| `RELAY_HOST` | no | `127.0.0.1` | Listen address |
| `RELAY_PORT` | no | `8787` | Listen port |
| `RELAY_PUBLIC_URL` | no | — | Public base URL; decides the `Secure` cookie flag and is required for invite links (`${RELAY_PUBLIC_URL}/__liveshare/register?token=…`). The relay does not build share links, DSH does. |
| `RELAY_TRUST_PROXY` | no | `false` | Trust `X-Forwarded-For` / `X-Forwarded-Proto` |
| `RELAY_RELEASE_ID` | no | package version | Reported by `/health` and `/__liveshare/health` as `release_id` |
| `RELAY_STREAM_IDLE_TTL_MS` | no | `90000` | Must be < 120000 (the owner's own TTL) |
| `RELAY_MAX_STREAMS_PER_VIEWER` | no | `64` | Tracked streams per viewer (LRU eviction, then hard limit) |
| `RELAY_MAX_STREAMS_PER_SHARE` | no | `256` | Hard per-share stream ceiling |
| `RELAY_DENIED_FRAME_MAX_ATTEMPTS` | no | `60` | Watch-only refusals per viewer per window before `429` |
| `RELAY_DENIED_FRAME_WINDOW_MS` | no | `60000` | Window for the watch-only refusal limit |
| `RELAY_ASSET_CACHE_MAX_BYTES` | no | `67108864` | Asset cache budget (0 disables) |
| `RELAY_ASSET_CACHE_ENTRY_MAX_BYTES` | no | `2097152` | Largest cached asset |
| `RELAY_MAX_REQUEST_BODY_BYTES` | no | `4194304` | HTTP request body cap |
| `RELAY_MAX_WS_PAYLOAD_BYTES` | no | `33554432` | Owner WebSocket frame cap (plugin bundle frames can exceed 32 MB) |
| `RELAY_OWNER_CREDENTIAL_TTL_MS` | no | `604800000` | Owner credential lifetime (7 days) |
| `RELAY_OWNER_AUTH_CODE_TTL_MS` | no | `60000` | Authorization code lifetime |
| `RELAY_SESSION_TTL_MS` | no | `43200000` | Login session lifetime (12 hours) |
| `RELAY_LOGIN_MAX_ATTEMPTS` | no | `10` | Failed logins per IP per window |
| `RELAY_LOGIN_WINDOW_MS` | no | `900000` | Login rate-limit window |
| `RELAY_ADMIN_TOKEN` | no | — | Enables the admin API. Empty disables it (404). |
| `RELAY_ADMIN_LOCALHOST_ONLY` | no | `true` | Restrict the admin API to loopback addresses (`127.0.0.0/8`, `::1`). With `RELAY_TRUST_PROXY` the client from `X-Forwarded-For` must be loopback too, so proxied requests need `false` (or an SSH tunnel). |
| `RELAY_ADMIN_UI_ENABLED` | no | `false` | Enables the web admin panel `/__liveshare/admin-ui/*`. `false` answers `404` for everyone, admins included. |
| `RELAY_INVITE_TTL_MS` | no | `604800000` | Default invite lifetime (7 days). Accepted range: 1 hour … 365 days; an invite may set its own lifetime within that range. |
| `RELAY_LOG_ENABLED` | no | `false` | Enable structured logging. |
| `RELAY_LOG_LEVEL` | no | `info` | `error` / `warn` / `info` / `debug` / `trace`. |
| `RELAY_LOG_FORMAT` | no | `json` | `json` or `text`. |
| `RELAY_LOG_DEST` | no | `stderr` | `stdout`, `stderr`, or a file path. |
| `RELAY_LOG_INCLUDE_META` | no | `true` | Include request context (ip, userId, shareId). |
| `RELAY_AUTH_PROVIDERS` | no | `local-password` | Enabled auth provider ids. |
| `RELAY_AUTH_METHODS` | no | — (empty = off) | Comma-separated **alternative** sign-in methods: sign-in with a key the user owns (challenge–response, no password). Currently `nostr`. A method works only when listed here explicitly; an unknown id stops the start, and `nostr` requires a non-empty `RELAY_PUBLIC_URL` (the signed message carries the relay address — use the external `https://` URL). See “Sign in with Nostr” below. |

## User store and roles

Users live in SQLite (`users` / `user_roles` tables). `users.yaml` is an import/export format:
**merged on every start** — new accounts are added, existing rows (including soft-deleted ones)
are never overwritten, and duplicated `subject_id` values are skipped with a warning. So a demoted,
banned or deleted account does not come back from a restart: restoring is an explicit action
(`Restore` in the panel or `user restore`). Manage users afterwards with the CLI, the admin API or
the web panel.

```yaml
users:
  alice:
    subjectId: alice
    displayName: Alice
    password: scrypt$<salt>$<hash>
    roles:
      - owner
      - viewer
```

Generate the hash with `dsh-liveshare-relay hash-password 'your-password'` and paste the whole
output into `password:` — the file above is a format sketch, the literal `scrypt$<salt>$<hash>` will
not authenticate.

Roles:

| Role | Meaning |
|---|---|
| `owner` | May authorize a DSH host and publish shares; also shows the "Connect your DSH" block. In the self-service profile a user may grant or drop `owner` on their own. |
| `viewer` | May sign in to read and interact with shared sessions. |
| `watch-only` | **Deprecated** — use the per-share policy instead (see “Share policy” below). May sign in, but the relay drops the session-input calls for this user on any share (read-only). |
| `banned` | Authentication is refused outright. |
| `admin` | Opens the web admin panel `/__liveshare/admin-ui/*` when `RELAY_ADMIN_UI_ENABLED=true`. It does **not** authenticate the JSON admin API — the sole credential there is `RELAY_ADMIN_TOKEN`. It also counts for the last-admin guard below. |

One account may hold several roles (an owner usually also reads its own shares). Startup only needs
at least one user; the `owner` role is checked at login time.

A user entry may also carry `disabled: true`. A disabled account signs in nowhere and keeps no
capabilities: `user disable` deletes its web sessions in the same transaction, and the capability
lookup treats a disabled account as banned, so a stale cookie cannot view or interact even if it
were somehow still around. `user export` writes `disabled: true` for such users and `user import`
honours it. Exported scalars are written as plain values when safe and as JSON strings otherwise, so
a `displayName` with spaces round-trips. The merge runs in a single transaction. A malformed file
stops the start only while the user table is empty; with an existing table the error is logged
(`users.import.failed`) and the relay keeps serving from the database.

A user entry may also carry `nostrPubkey: npub1…` (64 hex characters are accepted too): a public key
of a Nostr identity to link on import (`user_auth_methods`, method `nostr`). The link is created in
the same transaction as the new account and **only for a new user** — existing rows are never
overwritten, like any other field. The key must be free on the relay (a key already linked to another
account makes the record skipped with a warning) and is validated at import: a malformed key stops
the start while the user table is empty and skips the record with a warning otherwise. Linking to a
method that is disabled in `RELAY_AUTH_METHODS` is allowed — the link sleeps until the method is
enabled. `user export` writes the key back in the `npub1…` form.

### Share policy: interactive vs watch-only

A share carries a `policy` of `interactive` (default) or `watch-only`. A host may declare it with the
`policy` registration query parameter; DSH never sends one (`registration-url.ts`), and the host has
no policy concept of its own. An **absent** parameter therefore means *keep*: a re-registration — a
DSH restart or a tunnel reconnect — leaves the stored policy untouched, and a brand-new share starts
as `interactive`. A policy a host does declare is applied, and when it differs from the stored one it
is audited as `share.policy.changed` with `detail: policy=<value> via=register`.

In `watch-only`, the relay drops the viewer → host session-input `call`s — endpoints
`session/prompt` and `session/cancel` — **before forwarding**: the host never receives them, and
the viewer gets `403 {"error":{"code":"liveshare/watch-only-denied","message":"…"}}`. The `message`
is localized from `Accept-Language` (`ru` / `en` / `zh`) and phrased in user terms ("this
session's access policy is “View only”: the message was not sent"); the `code` matches the
carrier's `codeShaped`, so the DSH client renders that message instead of
`Relay answered HTTP 403 (liveshare/relay-error)`. Stream reads
(`stream-open` / `stream-next` / `stream-cancel`), page assets and the read-only `call`s
(`/api/session/list`, `/api/session/state`, `/api/session/page`, …) keep working, so the viewer
still lists sessions and sees output and state. The effective mode is
`watch-only` when the share policy is `watch-only` **or** the user lacks `canInteract`
(roles `watch-only` / `banned`).

This is **not** DSH's `sessionMode: view`: `view` only hides the composer client-side, while
`watch-only` is enforced at the relay. See [docs/protocol-notes.md](docs/protocol-notes.md) for the
channel classification.

Change the policy without a restart via the CLI (the admin fallback; the policy is relay state and
survives re-registrations):

```sh
dsh-liveshare-relay share set-policy <shareId> watch-only|interactive
```

Refused frames are audited (`viewer.frame.denied`; op and, for `call`, the normalized
endpoint `/api/<endpoint>` — no query, fragment or body contents, and the detail is truncated —
plus type/user/share) and rate limited per viewer
(`RELAY_DENIED_FRAME_MAX_ATTEMPTS` / `RELAY_DENIED_FRAME_WINDOW_MS`).

### What the viewer sees under `watch-only`

DSH does not know about the relay policy, so the relay surfaces it on its own surfaces:

- `GET /__liveshare/context` carries two additive capability fields: `policy` (`interactive` /
  `watch-only`) and `watchOnly` (effective: the share policy is `watch-only` **or** the user lacks
  `canInteract`). The rc.5 client ignores unknown fields; the relay's own notice script reads them.
- The relay injects a small notice script into the viewer page as the second `<script>` in
  `<head>`, right after the carrier. While `watchOnly` is true it renders a fixed top-center banner
  `#liveshare-policy-notice` below DSH's own status banner (`#liveshare-viewer-status`) when that
  one is visible: “This session's access policy is “View only”…”, «Действует политика доступа к
  сеансу «Только просмотр»…», 当前会话的访问策略为「仅限查看」… (the language follows the page's
  `<html lang>`). It re-reads the context on `focus` / `visibilitychange`, so flipping the policy
  back to `interactive` removes the banner without a reload. Its colors use the same DSH platform
  tokens as DSH's own banner (`--dsw-alias-bg-layer-2` / `--dsw-alias-label-primary` /
  `--dsw-alias-border-l2`, with `Canvas` / `CanvasText` system-color fallbacks), so it stays
  readable in the light and dark DSH themes and recolors on a theme switch without a reload. The
  composer itself is **not** disabled: DSH's `ctx.conversation.blocks` registry has one slot per
  session and DSH's own viewer plugin overwrites it on every publish.
- A viewer who sends anyway gets the localized refusal message described above.
- `GET /` badges `watch-only` shares (`Только просмотр` / `View only` / `仅限查看`, chosen from
  `Accept-Language`, falling back to Chinese) with a tooltip explaining the effect.

### Owner policy API (owner-authenticated)

A DSH-side plugin can read and change a share's policy without the admin token, authenticating with
the same owner credential the host already holds. The endpoint lives next to the other owner routes
and checks that the caller owns the share.

| Method | Path | Body | Purpose |
|---|---|---|---|
| `GET` | `/__liveshare/share/policy?shareId=…` | — | Read the policy (`{shareId, policy, accessVersion}`) |
| `PUT` | `/__liveshare/share/policy?shareId=…` | `{policy}` | Set the policy (`watch-only` / `interactive`) |

Both require the `x-liveshare-owner-credential` header. A missing/expired/revoked credential is
`401`, a share owned by another owner is `403`, an unknown share is `404`, an unknown policy value
is `400`, and any other HTTP method is `405`. `410` (`share-stopped` / `share-expired`) is returned
by `PUT` only, and ownership is checked before the share state, so a foreign owner never learns
whether someone else's share is stopped. `GET` returns the stored policy of any existing own share,
including a stopped or expired one. Every change is audited as `share.policy.changed` with the owner
as the actor. No static management token is used or required.

The flat ACL snapshot returned by `GET /__liveshare/requests` also carries the current `policy`
(additive), so a host can read it through the route it already uses.

### User CLI

```sh
dsh-liveshare-relay user add <id> [--password <p>] [--no-password] [--npub <npub|hex>] [--display-name <n>] [--role <role>...]
dsh-liveshare-relay user remove <id>            # soft delete: the row, roles and password are kept
dsh-liveshare-relay user restore <id>           # bring a soft-deleted account back
dsh-liveshare-relay user purge <id> --force     # permanent delete (irreversible, needs --force; also remove the entry from users.yaml)
dsh-liveshare-relay user list [--deleted]       # active users / soft-deleted users
dsh-liveshare-relay user reset-password <id> [--password <p>]
dsh-liveshare-relay user set-role <id> --role <role> [--remove]
dsh-liveshare-relay user disable <id>
dsh-liveshare-relay user enable <id>
dsh-liveshare-relay user invite [--ttl 30m|12h|7d]   # issue an invite link (needs RELAY_PUBLIC_URL)
dsh-liveshare-relay user invites                     # list invites: id, created, expires, status, usedBy
dsh-liveshare-relay user invite-revoke <inviteId>    # revoke a pending invite
dsh-liveshare-relay user import <path>
dsh-liveshare-relay user export <path>
dsh-liveshare-relay user bind <id> <npub|hex> [--method nostr]    # link a sign-in key
dsh-liveshare-relay user unbind <id> <npub|hex> [--method nostr]  # unlink a sign-in key
dsh-liveshare-relay user methods <id>            # password: set|not set + linked keys
dsh-liveshare-relay share set-policy <shareId> watch-only|interactive
dsh-liveshare-relay share show-policy <shareId>
```

When `--password` is omitted, a random password is generated and printed. `--no-password` creates an
account without a local password: it waits for activation until a password is assigned with
`user reset-password` (or by an admin in the panel). `--role watch-only` / `set-role --role
watch-only` still work but print `watch-only is deprecated; prefer per-share policy`; no web form
offers that role any more. The CLI refuses to remove, disable, ban or demote the last account that
can still authorize a host (`owner`) or administer the relay (`admin`). Holders are counted by
capability among **active** accounts: a disabled or banned account does not count, so the only
working owner cannot be disabled, banned or deleted even if other owner rows exist.

`--npub` (or `user bind`) links a Nostr public key to the account; with `--npub` and no `--password`
no password is generated at all — the account is activated by the key. `user bind`/`user unbind`
accept `npub1…` or hex and print the canonical `npub1…`; a method known to the build may be linked
even while it is disabled in `RELAY_AUTH_METHODS` (the link sleeps until the method is enabled).
`user unbind` refuses to remove the last sign-in method of an account without a password
(`last-credential`). `user methods <id>` prints `password: set|not set` and then one line per linked
key (`method`, `npub1…`, linked, last used). `user import` links `nostrPubkey` from the file and
`user export` writes it back as `npub1…`.

### Soft deletion and restore

`user remove` (the `Delete` button in the panel, `DELETE /__liveshare/admin/users/:id`) is a **soft
delete**: the row, its roles and the password hash stay in the database, only `deleted_at` is set and
the account's web sessions are dropped in the same transaction. A deleted account cannot sign in and
is not re-imported from `users.yaml` on the next start. `user restore` (or `Restore` on the card in
the panel's **Deleted** tab) brings it back with the same roles and password — a fresh sign-in is
required because the old sessions are gone. `subject_id` uniqueness spans deleted rows too, so a
freed login cannot be re-registered and re-bound to someone else's old ACL entries: the account must
be restored. `user purge <id> --force` is the irreversible hard delete (roles and credentials go with
it); it is CLI-only and the panel never offers it, and it prints a reminder that the row is gone for
good. If the same login is still listed in `users.yaml`, the next start re-imports it as a new
account (`bootstrapUsersFromYaml` skips only rows that still exist, soft-deleted ones included) — remove
the entry from the file as well before purging. Invites are not tied to accounts, so deleting or
restoring a user leaves pending invites untouched.

### Admin API

The admin API is disabled while `RELAY_ADMIN_TOKEN` is empty. When set, it is reachable at
`/__liveshare/admin/*` and authenticated with `Authorization: Bearer <token>` or
`X-Relay-Admin-Token`. **That token is the only credential**: no role in the user store — `admin`
included — authenticates the admin API, and an owner or viewer session cookie is not accepted here.
With `RELAY_ADMIN_LOCALHOST_ONLY=true` (the default) the request must come from loopback; when
`RELAY_TRUST_PROXY=true` the client named in `X-Forwarded-For` must be loopback as well, so a reverse
proxy running on the same machine does not widen the boundary. Every action is written to the audit
log by the admin service itself (the same records the panel and the CLI produce, only `actorKey`
differs: `admin`, `relay:default:<subjectId>` or `cli`); the `detail` is also capped at 256 UTF-8
bytes in the store, so a client-supplied string can never bloat an audit row (rows are kept for the
retention period).

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/__liveshare/admin/users` | List active users (`?deleted=1` — soft-deleted ones) |
| `POST` | `/__liveshare/admin/users` | Create a user |
| `GET` | `/__liveshare/admin/users/:id` | Read one user (including a deleted one) |
| `PATCH` | `/__liveshare/admin/users/:id` | Update `displayName` / `disabled` (`subjectId` is immutable) |
| `DELETE` | `/__liveshare/admin/users/:id` | Soft-delete a user (the row, roles and password are kept) |
| `POST` | `/__liveshare/admin/users/:id/restore` | Restore a soft-deleted user |
| `POST` | `/__liveshare/admin/users/:id/password` | Reset (or set) the password — sessions are revoked |
| `PUT` | `/__liveshare/admin/users/:id/roles` | Replace the role set |
| `GET` | `/__liveshare/admin/users/:id/auth-methods` | Sign-in methods: `{password, methods}` |
| `POST` | `/__liveshare/admin/users/:id/auth-methods` | Link a key (`{method, externalId}`; `npub` or hex), answers the canonical hex |
| `DELETE` | `/__liveshare/admin/users/:id/auth-methods` | Unlink a key (`{method, externalId}`) |
| `POST` | `/__liveshare/admin/invites` | Issue an invite link (`{ttlMs?}`; the URL is returned once) |
| `GET` | `/__liveshare/admin/invites` | List invites with status and `usedBy` (no tokens) |
| `DELETE` | `/__liveshare/admin/invites/:inviteId` | Revoke a pending invite |
| `PUT` | `/__liveshare/admin/shares/:id/policy` | Set a share policy (`{policy}`) |
| `GET` | `/__liveshare/admin/audit` | Recent audit events |
| `GET` | `/__liveshare/admin/health` | Liveness probe |

The panel below is a **separate contour** with its own login and its own cookie; the token API and
the panel share the service, the guards and the audit, not the credentials.

`POST /__liveshare/admin/users` accepts an optional `authMethods: [{method, externalId}]` (with
`externalId` as `npub1…` or hex): the bindings are created in the same transaction as the account, so
the password may be omitted and the account is activated right away. User objects in responses carry
`hasPassword`, `authMethods` and `pendingActivation` (`true` only while the account has neither a
password nor a linked key). `POST`/`DELETE …/auth-methods` answer `invalid-external-id` (`400`),
`method-unavailable` (`409`), `external-id-taken` (`409`), `auth-method-not-found` (`404`) and
`last-credential` (`409`), exactly like the panel and the CLI.

### Logging

Logging is off by default. Enable it with `RELAY_LOG_ENABLED=true` and tune `RELAY_LOG_LEVEL`,
`RELAY_LOG_FORMAT`, `RELAY_LOG_DEST`, `RELAY_LOG_INCLUDE_META`. Secrets (passwords, tokens,
credentials, cookies, the admin token) are redacted before output; frame contents are never logged,
only metadata. A log destination that cannot be written (missing directory, read-only file system,
disk full) is reported once on stderr and then skipped — the relay keeps serving instead of dying
because of its own log file.

### Authentication providers

The current password + scrypt path is one provider (`local-password`) behind a registry. Set
`RELAY_AUTH_PROVIDERS` to a comma-separated list of provider ids; `local-password` is always
available. Reserved ids for future providers — `oidc`, `webauthn`, `magic-link`, `mtls` — are
registered as stubs and report `provider-unavailable` until implemented. The provider contract is
documented in `src/auth/providers/types.ts`.

Signing in with a key the user owns is a **separate contour**, not a provider: the contract above is
one-step and needs the login up front, while a key identifies the account by itself and takes two
steps (challenge, then signature). It lives in `src/auth/alt/*` and is enabled by
`RELAY_AUTH_METHODS` — see “Sign in with Nostr” below.

## Identifiers

A login (`userId`) and its `subjectId` follow one rule:

    ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$

— 1 to 64 Latin letters, digits, `_`, `.` or `-`, starting with a letter or digit. `:`, `/`, `%`,
spaces and non-ASCII are rejected on purpose: the ACL key is built as `relay:default:<subjectId>`,
and separators inside an identifier would make it ambiguous.

- `subjectId` always equals the login for new accounts (registration, CLI `user add`, JSON API); the
  `subjectId` field in `users.yaml` stays for compatibility and for importing existing data. A
  key-activated account is no exception: the public key does not affect `subjectId`, so linking,
  unlinking or replacing a key never changes `relay:default:<subjectId>` and never breaks the access
  it was granted.
- `subjectId` is unique across the whole table — soft-deleted rows included — and is set once:
  `PATCH` rejects `subjectId`, and the panel shows it read-only. Reusing a freed identifier would
  silently re-bind old `relay:default:<subjectId>` ACL entries to another person; the account has to
  be restored instead.
- Existing values that do not match the rule (an old `user@example.com` or `Alice`) keep working and
  are only marked `non-standard identifier` in the panel; the rule applies to new and changed values.
- Lookups do not apply the rule: a legacy id opens by URL in the panel as well.

## Admin web panel

The panel lives at `/__liveshare/admin-ui/*` and is **off by default**: `RELAY_ADMIN_UI_ENABLED=true`
turns it on; while it is `false` the whole prefix answers `404` for everyone, admins included.

- **Who gets in**: an account with the `admin` role (active, not disabled or banned) and a valid
  admin session. The panel has its own login page `/__liveshare/admin-ui/login`, its own cookie
  `relay_admin_session` (HttpOnly, SameSite=Lax, 12 h TTL) and its own scope: a viewer or owner
  session cookie does not open it, and an admin cookie does not open the owner/viewer protocol. The
  `admin` role grants nothing in the JSON admin API — that one stays token-only.
- **Sign-in**: the login form authenticates through the `local-password` provider (the same one as
  owner/viewer login, with the same `RELAY_LOGIN_MAX_ATTEMPTS` limiter), so keep `local-password` in
  `RELAY_AUTH_PROVIDERS`. Right credentials without the `admin` role get `403` and no cookie. When an
  alternative method is enabled (`RELAY_AUTH_METHODS=nostr`) the login page also shows a **Sign in
  with Nostr** button below the password form; an account without the `admin` role gets `not-allowed`
  (`403`) and no session, exactly like a wrong password.
- **What is there**:
  - the user list (`/__liveshare/admin-ui/`): `Active` / `Deleted` tabs, `?q=` search over login,
    subject id and display name, columns Login, Display name, Roles, Status, Created, and status
    badges `pending activation`, `disabled`, `banned`, `deleted`, `non-standard identifier`,
    `watch-only (deprecated)`;
  - the invitations page (`/__liveshare/admin-ui/invitations`): the issue form and the invite table
    with `pending` / `used` / `revoked` / `expired` tabs and **Revoke**;
  - the user card (`/__liveshare/admin-ui/users/:id`): roles, display name, Disable/Enable,
    Reset/Set password, soft Delete with a confirmation checkbox and **Restore** for a deleted
    account, **Sign-in methods** (password `set`/`not set`, linked keys with `npub1…`, the **Link
    key** form and **Unlink**), the "Connect your DSH" block for owners and a link to the audit log;
  - the audit page (`/__liveshare/admin-ui/audit`): the last 100 events, filterable by `?user=<id>`.
- **What is not there**: the panel does not create accounts. Accounts appear through an invite link
  (the next section) or an operator path (CLI `user add`, JSON API `POST /__liveshare/admin/users`),
  so the login, password and roles are always chosen by their owner.
- **Guards**: the last-capability guard (`canAuthorizeHost` / `canAdmin`) applies to every panel
  mutation exactly as it does to the CLI and the JSON API — the last working owner or admin cannot be
  demoted, disabled, banned or deleted. Every mutation is a `POST` with a CSRF token of the admin
  session; panel pages are served with `x-frame-options: DENY`, `no-store`, `nosniff` and
  `no-referrer`; the actor in the audit log is the admin's own key `relay:default:<subjectId>`.
- **Losing the role**: removing `admin` from a signed-in account takes effect on the very next
  request — the panel answers `403`, clears the cookie and revokes the session.
- **Startup checks**: with `RELAY_ADMIN_UI_ENABLED=true` the relay verifies on every start that the
  panel is actually reachable. An empty user table logs a critical `admin.ui.no-users` (“at least one
  user with the `admin` role is required; add one via `users.yaml` or `relay user add`”); a non-empty
  table without an active account holding `canAdmin` logs `admin.ui.no-admin` (“no active user has
  the `admin` role; the web panel is unreachable until one is granted”). A disabled, banned or
  soft-deleted administrator does not count. With logging off (the default) both lines still go to
  `stderr` as `relay: warn: admin.ui.no-admin: …` / `relay: error: admin.ui.no-users: …`, so the
  problem is visible on the very first start.
- **Sign-in methods** (the card block): the administrator links a key by `npub1…` or hex **without a
  signature** — like a manual password reset, the owner of the key still has to sign a challenge to
  get in, and every link and unlink is written to the audit log (`admin.user.auth.link` /
  `admin.user.auth.unlink`). Linking to a method that is disabled in `RELAY_AUTH_METHODS` is allowed
  and marked “method … is not enabled”. **Unlink** refuses to remove the last credential of an
  account without a password (`last-credential`). For a deleted account the block is read-only.

## Invitations and registration

Accounts created by people themselves start with a one-time invite link:

```sh
dsh-liveshare-relay user invite [--ttl 30m|12h|7d]
```

— or **Create invite link** on the panel's `/__liveshare/admin-ui/invitations`, or
`POST /__liveshare/admin/invites` with an optional `{ttlMs}`. The link is
`${RELAY_PUBLIC_URL}/__liveshare/register?token=…`, so `RELAY_PUBLIC_URL` is required; without it no
invite is issued and the answer is `Set RELAY_PUBLIC_URL to issue invite links`.

- **Lifetime**: `RELAY_INVITE_TTL_MS` by default (7 days); the CLI `--ttl`, the panel's
  `Valid for (days)` and the API `ttlMs` may set another value within 1 hour … 365 days. There are
  no perpetual invites.
- **Single-use**: the token is shown once and only its SHA-256 hash is stored. The relay can list an
  invite's status (`pending` / `used` / `revoked` / `expired`) and `usedBy`, but cannot show the link
  again; tokens never reach the audit log. Revoking (`Revoke` in the panel, `user invite-revoke`,
  `DELETE /__liveshare/admin/invites/:inviteId`) works while the invite is `pending`.
- **Not bound to an account**: an invite is a ticket to create one account. On
  `/__liveshare/register` the recipient chooses the login, an optional display name, the roles
  (`Viewer` is checked by default; `owner` is a separate opt-in — "Use this account to sign in to a
  Harness host (owner)") and the password twice (at least 8 characters). `subjectId` is not asked:
  it equals the login.
- **Form errors** (invalid or taken login, no role selected, short or mismatched password) bring the
  same form back with the message and the entered values (never the passwords), and the invite stays
  `pending`.
- **A dead link** — no token, unknown, expired, revoked or already used — always shows one neutral
  page: `400` "This registration link is invalid or has expired" with no hint at the reason. A second
  registration with the same token (including two parallel submissions) loses the same way: the
  account is created in the transaction that consumes the invite.
- **Success** issues a `relay_viewer_session` cookie and redirects to `/__liveshare/profile?welcome=1`,
  where the new account sees the banner and, with `owner`, the DSH setup block.
- **Activating with a key** (when an alternative method is enabled): the page shows an *or activate
  with a key* block with **Activate with Nostr** next to the password form — the user chooses one of
  the two. No password is set in that case; the login comes from the form (if the field is left
  empty the relay generates `u-…` and shows it on the profile page), `displayName` defaults to the
  login and the roles come from the same checkboxes. The invite is consumed in the same transaction
  that creates the account and links the key.

## Self-service profile

`/__liveshare/profile` is available to any signed-in account (admin, owner or viewer session) and
does not depend on `RELAY_ADMIN_UI_ENABLED`.

- **Display name** — changeable: trimmed, 1–120 characters.
- **Password** — the current password is required; after the change every session of the account is
  revoked and the current device gets a fresh cookie in the same scope, so other devices are signed
  out. An account without a local password sees a hint instead of the form: only an administrator can
  set it (panel **Set password**, CLI `user reset-password`).
- **Roles** — only `owner` and `viewer` are shown. A user grants or drops `owner` on their own: the
  last-owner guard is deliberately not applied here, so a relay owner can step down without asking
  anybody. Removing `owner` requires ticking the confirmation checkbox; the role set cannot be made
  empty. `admin` and `banned` are neither shown nor changed, and the deprecated `watch-only` role is
  listed (with a **Remove** button) only while the account still has it.
- **Sign-in methods** — the list of what the account signs in with: `Password` (`set` / `not set`)
  and every linked key (`Nostr`, `npub1…`, linked, last used) with an **Unlink** button, plus a **Link
  <label>** button for every enabled method that is not linked yet. Linking proves possession of the
  key by a signature (see “Sign in with Nostr” below), so a key cannot be attached by typing its `npub`
  here;
  an administrator does that in the panel. The last sign-in method of an account without a password
  cannot be unlinked (`last-credential`: “Add a password or another key before unlinking the last
  one.”). The block appears only when at least one method is enabled or the account already has
  links, so a disabled method never hides something that has to be unlinked. Success flashes
  `?linked=<method>` / `?unlinked=1`; unlinking revokes every session and issues a fresh cookie for
  the current device, exactly like a password change.
- **Sign out** revokes every session of the account and clears all three session cookies.
- Changes are audited with the user's own key `relay:default:<subjectId>`: `user.profile.update`,
  `user.password.changed`, `user.profile.roles`, `user.sessions.revoked`, `user.auth.link`,
  `user.auth.unlink`.
- The page shows nothing about other accounts: no user list, no shares, no invites.

## Sign in with Nostr

Besides login + password the relay can let a user sign in with a key they own: the browser asks a
Nostr signer extension to sign a one-time challenge and the relay verifies the signature. The private
key never reaches the relay — it receives only the signed event (`kind 22242`, NIP-42 shape) and
checks it with `secp256k1.schnorr` (BIP-340).

**No external Nostr relay is needed.** This relay plays the role of the Nostr relay itself: it
issues the challenge, verifies the signature and expects its own `RELAY_PUBLIC_URL` in the `relay`
tag of the signed event. Nothing has to be connected — no public `wss://` relay, no self-hosted Nostr
node — and the relay makes no outbound calls for sign-in. The user only needs a browser extension
with NIP-07 (nos2x, Alby, …): it keeps the key on their machine, answers as `window.nostr` and shows
the relay's domain when it asks to sign (which is why `RELAY_PUBLIC_URL` must be the real external
URL).

**Enable it.** Nothing is on by default:

```sh
RELAY_AUTH_METHODS=nostr
RELAY_PUBLIC_URL=https://relay.example.com
```

`RELAY_AUTH_METHODS` is the only switch: a method is enabled only by listing its id (currently
`nostr`) and an unknown id stops the start. `nostr` also needs `RELAY_PUBLIC_URL` — the signed
message carries the relay address (`relay` tag), so without it no challenge can be verified; use the
external `https://` URL. While the method is off the sign-in endpoints answer `method-unavailable`
(`409`) and no page shows a button.

**What the user sees.** A separator `or` and a **Sign in with Nostr** button under the password form
on `/__liveshare/owner-login`, `/__liveshare/viewer-login` and `/__liveshare/admin-ui/login` (the
admin page still requires the `admin` role, exactly as with a password), and **Activate with Nostr**
on `/__liveshare/register` (see “Invitations and registration”). The button needs a NIP-07 signer
extension (nos2x, Alby, …): without `window.nostr` the hint under it says which extension to install
and no request is made.

**Linking a key.** An account may hold several keys, and a key belongs to exactly one account:

- the user links it in the profile (**Link Nostr**, see “Self-service profile”) — the flow proves
  possession of the key by a signature;
- an administrator links it in the panel's **Sign-in methods** block, or with
  `dsh-liveshare-relay user bind <id> <npub|hex>` — without a signature, in the audit log;
- a new account can be created with the key: by an invite link activated with **Activate with
  Nostr**, or by `user add --npub …`, `users.yaml` `nostrPubkey`, or JSON API
  `POST /__liveshare/admin/users` with `authMethods`.

**Unlinking.** `Unlink` (panel, profile), `user unbind` or `DELETE …/auth-methods` removes a link; the
last sign-in method of an account without a password cannot be removed (`last-credential`) — add a
password or another key first. Unlinking revokes the account's sessions, because a stale session
would otherwise outlive the credential that created it. A key may be linked while the method is
disabled in `RELAY_AUTH_METHODS`: the link sleeps until the method is enabled, and existing links of
a disabled method stay visible so they can be unlinked.

**What the relay stores and audits.** Only the public key (`user_auth_methods.external_id`, canonical
hex, shown as `npub1…`); no private key, seed or `nsec` is ever accepted or logged. Audit events:
`user.signin.alt` (`user=<id> method=nostr scope=<scope>`), `user.auth.link` / `user.auth.unlink`
(by the user), `admin.user.auth.link` / `admin.user.auth.unlink` (by an administrator or the CLI).
The challenge lives 5 minutes, is single-use and is bound to the browser by an HttpOnly
`relay_auth_nonce` cookie; failures answer one neutral code (`proof-invalid`, or `not-linked` for
“no such key / deleted / disabled / banned”), so the endpoint cannot be used to enumerate accounts.
`RELAY_LOGIN_MAX_ATTEMPTS` / `RELAY_LOGIN_WINDOW_MS` apply here too: a series of bad signatures ends
in `429`. `challenge` is anonymous and writes a row to `auth_challenges`, so it has its own per-IP
quota — 60 requests per minute (any request counts, malformed ones included); over the quota the
endpoint answers `429` with `retry-after`; password sign-ins and `verify` requests are not counted
against that quota. Changing `RELAY_PUBLIC_URL` invalidates challenges issued in the previous five minutes —
the page simply asks for a new one.

**Turning the method off.** Removing `nostr` from `RELAY_AUTH_METHODS` and restarting hides the
buttons and closes the endpoints; the links in `user_auth_methods` stay, and accounts with a password
keep signing in as before.

## Connect your DSH

An account with the `owner` role can authorize a DSH host. The plugin matches the owner by the triple
`ownerIdentityProvider` / `ownerIdentityTenant` / `ownerIdentitySubject`, and the relay always issues
credentials as `relay` / `default` / the user's `subjectId`. The profile page and the user card in the
panel show the ready block (with the real `subjectId`); it looks like this:

```yaml
# ~/.dsh/profiles/<profile>/cordis.patch.yml
- insert:
    - id: liveshare-share-host
      name: '@deepseek-ai/dsh-experimental-liveshare'
      config:
        ownerIdentityProvider: relay
        ownerIdentityTenant: default
        ownerIdentitySubject: <subjectId>
        allowedSubjectIds: []
        ownerStateFile: /home/<user>/.dsh/liveshare/owner-shares.json
```

Enable the plugin in any one of the three ways:

1. In DSH open **Plugins → Add plugin**, enter `@deepseek-ai/dsh-experimental-liveshare` and press
   **Enable now**. The package ships with DSH, but no profile selects it until you enable it.
2. Add `"@deepseek-ai/dsh-experimental-liveshare"` to `dsh.profile.bundles` in
   `$DSH_HOME/profiles/<profile>/package.json`.
3. Paste the `- insert:` patch above into `$DSH_HOME/profiles/<profile>/cordis.patch.yml` (the
   profile you start with `dsh --profile <profile>`).

The plugin appears under **Experimental plugins** once the profile is recomposed (at once with HMR,
otherwise on the next `dsh` start). Then open the DSH Share dialog, enter the relay address
(`RELAY_PUBLIC_URL`) and press **Sign in**: DSH opens `/__liveshare/owner-login`, you sign in with
your relay login and password, and the dialog shows the confirmed identity — create a share and send
the link to viewers.

Notes:

- The relay address is **not** part of the config: there is no `relayUrl` field; DSH stores the
  address it was given in `ownerStateFile`.
- `ownerStateFile` must be an absolute path — YAML does not expand `~` inside a value.
- `allowedSubjectIds` stays empty: who may watch a share is decided on the relay, not in this file.
- If a profile still has `ownerIdentityProvider: keycloak`, replace it: this relay issues credentials
  as `relay`.
- Owner, viewer and relay protocol versions must match; changing the relay address while signing in
  cancels the sign-in (DSH behaviour); the display name on a share comes from the relay credential.

## How it works

```
DSH host (owner)                 relay                         viewer browser
   |                              |                                 |
   |-- owner login + PKCE ------> |                                 |
   |<- signed credential -------- |                                 |
   |== WebSocket registration ==> |  (shareId + gateway token)      |
   |                              | <--- share link, sign in ------ |
   |                              | --- /__liveshare/context -----> |  page state
   | <---- opaque call/stream --- | <--- /__share/rpc ------------- |
   | --- assets (index, JS) ----> | --- viewer page --------------> |
```

The relay serves the viewer page by fetching the owner's index document over the tunnel and
injecting the protocol carrier script; all subsequent page assets and API calls are forwarded
opaquely. Share state (ACL, stopped, expiry) lives in the relay's SQLite database.

### Owner login polling

DSH 0.3.0-rc.4 requests `mode=poll` on `/__liveshare/owner-authorize`. After owner
sign-in the relay holds the request for five minutes. Confirm only requests you started
yourself. The host posts `{state, instanceKey}` to `/__liveshare/owner-login-poll`
and receives `expired` (including before sign-in), `pending`, or `issued` with a code.
The host exchanges the code at `/__liveshare/owner-credential` using PKCE. Older
clients without `mode=poll` still receive the code through the browser opener.

Route browser and host requests to the same relay process. Up to 1024 attempts live
in memory, at most 64 per owner: the client picks `state`, so without the per-owner cap a
single signed-in account could fill the whole pool and make `beginPoll` refuse everyone
else (`409 Authorization unavailable`). Restarting the process requires a new sign-in for
unfinished attempts.
Polling is bounded twice: 10 polls per second per attempt and 10 polls per second per owner across
all of that owner's attempts (extra polls answer `503 {error:"retry-later"}` without invalidating the
attempt), so opening more login forms does not multiply the load one client can cause.
Issued codes use the configured authorization code lifetime. Avoid logging authorization
query strings and poll responses.

## Deployment

See [deploy/README.md](deploy/README.md) for a systemd + Caddy walkthrough, and
[deploy/relay.env.example](deploy/relay.env.example) for a commented environment file.

Behind a reverse proxy set `RELAY_TRUST_PROXY=true`, `RELAY_PUBLIC_URL=https://...`, and make sure
WebSocket upgrades are forwarded (Caddy does this by default).

## Security model

- **No anonymous credentials.** `/__liveshare/owner-authorize` requires an owner session and CSRF;
  codes are single-use and PKCE (S256) bound.
- **Credentials are signed and hashed.** The DSH owner can decode the payload for display, while the
  relay stores only a SHA-256 hash. The store has a revoke operation and a revoked-at column, but
  `0.1.x` exposes no endpoint or CLI to invoke it, so revocation is currently a schema capability
  rather than a feature.
- **Viewer identity is asserted by the relay**, never taken from the request body; share ownership
  is checked on WebSocket registration, so one owner cannot hijack another's share id.
- **Viewer reads are re-authorized per request**; stopping a share or revoking a viewer takes effect
  immediately on the next call. The capability check (`canView`, `canInteract`) is repeated on every
  request, so disabling, banning or deleting an account cuts off its live sessions at once, and the
  watch-only decision is re-taken *after* the request body has been read — together with the viewer
  session and `canView` — so a policy flip from the CLI or the admin API, or a ban that lands while
  the body is still on the wire, is honoured before the frame is forwarded.
- **The admin panel is a separate contour.** `RELAY_ADMIN_UI_ENABLED=false` by default (`404` for
  everyone); access requires an active account with the `admin` role plus a valid
  `relay_admin_session`, re-checked on every request; every mutation is a CSRF-checked `POST`; pages
  are sent with `x-frame-options: DENY`; losing the role ends the session on the next request.
- **Invite links are single-use and hashed.** Only the SHA-256 of the token is stored; a dead link
  (unknown, expired, revoked or used) always gets the same neutral `400` page; tokens never reach
  the audit log; the account is created in the transaction that consumes the invite, so parallel
  submissions produce exactly one account.
- **Soft deletion does not free the identity.** `subject_id` uniqueness spans deleted rows, so a
  removed login cannot be re-registered and inherit the old ACL key; restoring is explicit. A deleted
  account keeps its roles and password hash but holds no capabilities and cannot sign in.
- **Bounded resources** keep a hostile viewer from growing the relay's memory or owning unlimited
  owner-side streams.
- The relay is not a general-purpose proxy: only page assets (`index.html`, `assets/`, `plugins/`,
  three top-level icons), viewer RPC frames, and owner protocol endpoints are served. Source maps
  are never forwarded.

## Viewer experience notes

The viewer page is the owner's DSH web client (that is what LiveShare forwards), so it looks like
DSH. Two relay-owned surfaces help navigation:

- `GET /` (no `shareId`) is a relay-rendered directory of the signed-in account's own active
  shares. DSH's "back to share list" and brand links target it.
- `GET /__liveshare/context` tells the page its state. Stopped/expired/denied shares are reported as
  `200` with `capabilities.sessionModeReason` because the rc.5 client only maps `404`/`401` statuses
  itself; denied responses are redacted to the reason, the share's access tier, and the reader's own
  identity — never the owner's name, the allowlist, or the online flag. For readers who may view it
  also carries the additive `capabilities.policy` / `capabilities.watchOnly` fields that feed the
  relay's own policy notice (see “What the viewer sees under `watch-only`”); DSH ignores them.
- Relay `watch-only` is enforced server-side and is independent of the page's DSH `sessionMode`: a
  `view` tier only hides the composer, it does not stop a crafted `call` to `/api/session/prompt`
  from reaching the host. Only the relay policy (and the `watch-only` role) drop it. The relay
  classifies `call` by endpoint, so narrowing a share to `watch-only` does not hide the session
  list or output from the viewer.

Plugin panels that call owner-only host routes (for example a third-party subscription manager that
registers raw `/api/...` fetch routes) cannot be authorized by LiveShare; the owner refuses them and
the viewer sees a one-time "plugin not available in this share" notice. Only Typert Remote methods
can be exposed to viewers, and only when the share enables plugin access.

## Development

These commands need a checkout: the published package ships `lib/`, `bin/`, `deploy/` and the docs,
but not `src/`, `test/` or the `tsconfig` files.

```sh
npm install
npm run type-check
npm test
npm run build
```

`npm test` runs the unit suite; the browser popup test lives in `test/browser-popup.e2e.ts` and is
run separately.

The relay deliberately does not import Cordis or run inside a Cordis composition. The protocol
package (`@deepseek-ai/dsh-experimental-liveshare-protocol`) is used only for frame codecs, identity
helpers, and the viewer carrier script, which are plain functions.

See [docs/protocol-gaps.md](docs/protocol-gaps.md) for the wire facts this relay relies on and the
ones still unverified. See [docs/protocol-notes.md](docs/protocol-notes.md) for the viewer → host
channel classification that backs the `watch-only` filter.

## Compatibility

- LiveShare wire protocol version **1**.
- Developed and verified against DSH `0.2.2-rc.5` (viewer client and owner host).
- The relay needs no code from DSH itself; keep the protocol dependency reasonably close to the
  owner's version and rebuild when DSH changes the LiveShare contract.

## License

MIT
