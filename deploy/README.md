# Deployment

The relay is a single Node process (Node >= 24) that only needs a writable data directory.
Put a TLS reverse proxy in front of it; the relay does its own authentication.

## 1. Install

```sh
sudo useradd --system --home /var/lib/dsh-liveshare-relay --shell /usr/sbin/nologin relay
sudo mkdir -p /etc/dsh-liveshare-relay /var/lib/dsh-liveshare-relay
sudo chown relay:relay /var/lib/dsh-liveshare-relay
sudo chmod 700 /var/lib/dsh-liveshare-relay

# either from npm (recommended) — /opt/dsh-liveshare-relay must NOT exist yet,
# otherwise `ln -s` creates the link *inside* it and systemd cannot find lib/main.js
sudo npm install -g dsh-liveshare-relay
sudo ln -s "$(sudo npm root -g)/dsh-liveshare-relay" /opt/dsh-liveshare-relay
test -f /opt/dsh-liveshare-relay/lib/main.js && echo "entrypoint ok"

# or from a checkout — `npm run build` needs typescript, so install dev deps first
sudo rsync -a --exclude node_modules --exclude .git ./ /opt/dsh-liveshare-relay/
cd /opt/dsh-liveshare-relay && sudo npm ci && sudo npm run build && sudo npm prune --omit=dev
```

## 2. Configure

`deploy/` ships with the package, so the commands below work either from a checkout or
from the installed copy at `/opt/dsh-liveshare-relay/deploy`.

```sh
sudo cp /opt/dsh-liveshare-relay/deploy/relay.env.example /etc/dsh-liveshare-relay/relay.env
sudo chmod 600 /etc/dsh-liveshare-relay/relay.env
# edit RELAY_SIGNING_SECRET and RELAY_PUBLIC_URL
```

Generate a password hash for `users.yaml`:

```sh
sudo cp /opt/dsh-liveshare-relay/deploy/users.yaml.example /etc/dsh-liveshare-relay/users.yaml
dsh-liveshare-relay hash-password 'your-password'   # paste the output into users.yaml
# systemd reads relay.env as root, but the relay process reads users.yaml as User=relay:
sudo chown root:relay /etc/dsh-liveshare-relay/users.yaml
sudo chmod 640 /etc/dsh-liveshare-relay/users.yaml
test -r /etc/dsh-liveshare-relay/users.yaml && echo "readable by you; systemd user needs 'relay' group"
```

## 3. Run under systemd

```sh
sudo cp /opt/dsh-liveshare-relay/deploy/dsh-liveshare-relay.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now dsh-liveshare-relay
curl -s http://127.0.0.1:8787/__liveshare/health
```

The unit uses `WorkingDirectory=/opt/dsh-liveshare-relay` and the relative entry point
`lib/main.js`, which works for both the symlink and the copy layout above. Adjust `User=`,
`WorkingDirectory=`, `EnvironmentFile=` and `ReadWritePaths=` if you use different paths.

## 4. TLS reverse proxy (Caddy example)

```
relay.example.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:8787 {
        header_up Host {host}
        header_up X-Forwarded-For {http.request.remote.host}
        header_up X-Forwarded-Proto {scheme}
    }
}
```

```sh
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

Do **not** add HTTP Basic Auth in front of this relay: it authenticates owners itself
(login + PKCE + signed credentials). A proxy-level password would only break the DSH
share popup and does not add a second security boundary.

The admin API is token-only: `RELAY_ADMIN_TOKEN` is the sole credential and no role in
the user store authenticates it. Keep `RELAY_ADMIN_LOCALHOST_ONLY=true` (the default)
on a proxied deployment: the relay then accepts admin requests only when both the TCP
peer and, with `RELAY_TRUST_PROXY=true`, the `X-Forwarded-For` client are loopback, so
`https://relay.example.com/__liveshare/admin/*` from the internet is refused with `403`
before the token is even looked at. Operate the admin API locally instead — on the relay
host, over an SSH tunnel (`ssh -L 8787:127.0.0.1:8787 relay-host`), or from a shell that
runs the CLI. Set `RELAY_ADMIN_LOCALHOST_ONLY=false` only if the admin API really has to
be reachable through the proxy; the token is then the only boundary.

The web panel below is a separate contour and does not need the token: it signs accounts
holding the `admin` role in on its own login page and is off unless
`RELAY_ADMIN_UI_ENABLED=true`.

## 5. Point DSH at the relay

In the DSH share dialog, enter the relay base URL (`https://relay.example.com`) once; the
owner state file keeps it for later shares. The share link that DSH produces looks like
`https://relay.example.com/?shareId=...`.

## 6. Admin panel, invitations and restore

The browser panel is **off by default**. Turn it on in `/etc/dsh-liveshare-relay/relay.env`:

```sh
RELAY_ADMIN_UI_ENABLED=true
# invite links are built from this URL, so it must be the external https one
RELAY_PUBLIC_URL=https://relay.example.com
```

```sh
sudo systemctl restart dsh-liveshare-relay
```

The panel admits accounts holding the `admin` role: give one account that role in
`users.yaml` (see `deploy/users.yaml.example` — `carol`) or with
`dsh-liveshare-relay user set-role <id> --role admin`. Then open
`https://relay.example.com/__liveshare/admin-ui/` and sign in on its own login page. Panel
password sign-in uses the `local-password` provider, so keep it in `RELAY_AUTH_PROVIDERS`.
The panel sends `x-frame-options: DENY` itself; the reverse proxy needs no extra headers.

With the panel on, the relay checks at every start that it is reachable and complains on `stderr`
even when logging is off: `relay: error: admin.ui.no-users: …` when the user table is empty and
`relay: warn: admin.ui.no-admin: …` when no active account holds the `admin` role (a disabled,
banned or deleted administrator does not count). Watch the first start after enabling the panel —
`journalctl -u dsh-liveshare-relay -n 20` — and grant the role if the warning is there.

Invite somebody:

1. Open **Create invite link** (or `/__liveshare/admin-ui/invitations`), optionally fill
   *Valid for (days)* (1–365; empty means `RELAY_INVITE_TTL_MS`, 7 days) and press
   **Create invite link**.
2. Copy the link from the page — it is shown **only once** (the relay stores just the
   SHA-256 of the token). The CLI produces the same link: `dsh-liveshare-relay user invite
   --ttl 7d`.
3. Send it to the person: on `/__liveshare/register` they choose their own login, password
   and roles; the invite is single-use and expires.
4. `Invitations` lists every link with its status (`pending` / `used` / `revoked` /
   `expired`) and `usedBy` — the account created with it. A pending link can be revoked
   there; an expired or used one cannot be revived.

Restore a deleted user: deletion in the panel is a **soft delete** — the account moves to
the **Deleted** tab with its roles and password kept. Open the account there and press
**Restore** (or run `dsh-liveshare-relay user restore <id>`). A permanent removal is
CLI-only: `dsh-liveshare-relay user purge <id> --force`. The purge deletes the row for good,
but if the same login is still listed in `users.yaml` the next start re-imports it — remove
that entry from the file too (the CLI prints the same reminder).

`RELAY_PUBLIC_URL` must be the external URL in every invite link — behind a proxy that is
`https://relay.example.com`, not `http://127.0.0.1:8787`. Without it no invite is issued:
the panel answers `Set RELAY_PUBLIC_URL to issue invite links`, and the CLI fails with the
same hint. The CLI reads the variable from its own environment, so run it as
`RELAY_PUBLIC_URL=https://relay.example.com dsh-liveshare-relay user invite` if the shell
does not have it.

## 7. Nostr sign-in (optional)

Signing in with a key the user owns (a NIP-07 browser signer such as nos2x or Alby) is **off by
default**.

Nothing else has to be installed or connected: **no external Nostr relay or node is involved**. This
relay plays the part of the Nostr relay in NIP-42 itself — it issues the challenge, verifies the
Schnorr signature and expects its own address (`RELAY_PUBLIC_URL`) in the `relay` tag of the signed
event (`kind 22242`). There is no `wss://` upstream, no `strfry` / `nostr-rs-relay` to deploy, and no
outbound network access for sign-in. What a user needs is a browser extension with NIP-07 (nos2x,
Alby, …): it keeps the key on their machine, answers as `window.nostr` and shows the relay's domain
when it asks to sign.

To turn it on, add two lines to `/etc/dsh-liveshare-relay/relay.env`:

```sh
RELAY_AUTH_METHODS=nostr
# the signed message carries the relay address, so this must be the external https URL
RELAY_PUBLIC_URL=https://relay.example.com
```

```sh
sudo systemctl restart dsh-liveshare-relay
curl -s https://relay.example.com/__liveshare/owner-login | grep -o "Sign in with Nostr"
```

The last command should print `Sign in with Nostr`: the button now appears under the password form on
`/__liveshare/owner-login`, `/__liveshare/viewer-login` and `/__liveshare/admin-ui/login`, and
**Activate with Nostr** shows up on invite registration pages. An empty `RELAY_AUTH_METHODS` (or no
line at all) turns the buttons and the endpoints off again; an unknown method id, or `nostr` without
`RELAY_PUBLIC_URL`, makes the relay refuse to start.

Link a key for an existing account from the relay host (`npub1…` or hex):

```sh
dsh-liveshare-relay user bind <id> <npub|hex>
dsh-liveshare-relay user methods <id>
```

or from the **Sign-in methods** block on the user card in the panel. Users can also link a key
themselves in `/__liveshare/profile` with a signature from their signer.

Changing `RELAY_PUBLIC_URL` invalidates the challenges issued in the previous five minutes (their
`relay` tag no longer matches), so a sign-in started right before the change has to be retried — the
page asks for a new challenge on the next click, nothing else breaks.

## 8. Verify

```sh
# health
curl -s https://relay.example.com/__liveshare/health

# anonymous authorization must be refused
curl -s -o /dev/null -w "%{http_code}\n" -X POST \
  https://relay.example.com/__liveshare/owner-authorize \
  -d "state=s&code_challenge=c&instance=i&origin=http://a.com"
# expect 401
```

Then create a share in DSH, open the link in another browser, sign in as a viewer, and
confirm the shared Session renders.

## Upgrade and rollback

```sh
sudo npm install -g dsh-liveshare-relay@latest
sudo systemctl restart dsh-liveshare-relay
```

Shares live in the relay's SQLite database and are re-registered by the owning DSH host on
reconnect, so a relay restart does not invalidate links. Keep the data directory when
rolling back: a newer schema is migrated forward in place (migrations are additive).

## Differences from `dsh-crossdesk-relay`

| Topic | `dsh-crossdesk-relay` | this relay |
|---|---|---|
| Owner authentication | none (anyone can obtain a 30-day credential) | real login + PKCE |
| Viewer authentication | automatic guest | real login |
| Share ownership | unbound | bound to the owner row |
| Login rate limiting | none | yes |
| Asset cache bound | none (observed 3.3 GB RSS) | 64 MB default |
| Stream limits | none | bounded per viewer and per share |
| Source available | library only | this repository |
