# PerfectLingua-Gateway

**PerfectLingua-Gateway** is the backend login, proxy, and web dashboard for the **PerfectLingua** language server. It is a small Go service that sits in front of the local engine and makes it safe to share with a team.

[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go)](https://go.dev)
[![CI](https://github.com/AuchenDevs/PerfectLingua-Gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/AuchenDevs/PerfectLingua-Gateway/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-LGPL--2.1--or--later-blue.svg)](LICENSE)

> [!IMPORTANT]
> This repository is only the gateway/authentication layer. The language server itself lives in the `PerfectLingua` repository.
> PerfectLingua itself is a fork of [LingoTweaker](https://github.com/fiduswriter/LingoTweaker); this gateway is not affiliated with LanguageTool.

## Index

- [Features](#features)
- [How it fits together](#how-it-fits-together)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Google OAuth2](#google-oauth2)
- [Admin panel & generated passwords](#admin-panel--generated-passwords)
- [Docker](#docker)
- [API & extension use](#api--extension-use)
- [Testing & build](#testing--build)
- [Contributing, issues & security](#contributing-issues--security)
- [License](#license)

## Features

- **Password login** with Argon2id hashes and CSRF-protected admin sessions.
- **Google OAuth2** login for the email domains you configure, subdomains included. Existing accounts can link Google from Settings after confirming their password.
- **Password onboarding** — first-time Google users set a password before using the app.
- **Admin panel** — create/edit/delete users, grant or remove admin rights, reset or generate one-time passwords with copy-to-clipboard, inspect and revoke any device token, and view global stats.
- **Per-user device tokens** — hashed at rest, owner-scoped, revocable, rate-limited, and usable with the LanguageTool browser extension via `/api/<token>/v2`.
- **Built-in editor** — Markdown editor with the corrections beside the text, live preview, light and dark themes, automatic checks, and a debug playground.
- **Stats** — words, mistakes and checks from the editor and the extension. Re-checking the same text counts only what is new in it. Text is never stored.
- **Security defaults** — HttpOnly/Secure/SameSite cookies, CSP-friendly static JS, bounded request bodies, upstream allowlist, login lockout, and no secret content in logs.

## How it fits together

```text
Browser / extension  ──►  PerfectLingua-Gateway (127.0.0.1:8090)
                              │  auth, sessions, token proxy
                              ▼
                         PerfectLingua server (127.0.0.1:8081)
```

## Quick start

Requirements: Go **1.26+**, and a running PerfectLingua server (`.env.example` expects it at `http://127.0.0.1:8081`).

```sh
git clone https://github.com/AuchenDevs/PerfectLingua-Gateway.git
cd PerfectLingua-Gateway

cp .env.example .env
# Generate an Argon2id hash for your admin password:
read -r -s -p 'Password: ' PW; echo
printf '%s' "$PW" | go run . -hash-password
unset PW
# Paste the hash into GATEWAY_ADMINS in .env (keep the single quotes).

set -a; . ./.env; set +a
go test ./...
go run .
```

Open [http://127.0.0.1:8090](http://127.0.0.1:8090) and sign in with the admin account. Use `GATEWAY_COOKIE_SECURE=false` for local HTTP and `true` behind HTTPS.

## Configuration

Copy [`.env.example`](.env.example) to `.env` (ignored by git) and export the values for local runs. Key settings:

| Variable | Default | Purpose |
|---|---|---|
| `GATEWAY_LISTEN_ADDR` | `127.0.0.1:8090` | Loopback listen address |
| `GATEWAY_UPSTREAM` | `http://127.0.0.1:8083` | Loopback PerfectLingua server origin |
| `GATEWAY_TRUST_CF_HEADERS` | `false` | Read the visitor's address from `CF-Connecting-IP`. Turn on behind Cloudflare only |
| `GATEWAY_TRUST_FORWARDED_FOR` | `false` | Read it from the last `X-Forwarded-For` entry. For nginx, Caddy or Traefik |
| `GATEWAY_ALLOW_NON_LOOPBACK` | `false` | Allow other listen and upstream addresses. For containers |
| `GATEWAY_PUBLIC_ORIGIN` | `http://127.0.0.1:8090` | Public URL used for redirects/cookies |
| `GATEWAY_STATE_FILE` | `./state.json` | Local state file (gitignored; keep `0600`) |
| `GATEWAY_ADMINS` | required | `user:argon2id-hash` bootstrap administrator(s) |
| `GATEWAY_COOKIE_SECURE` | `true` in prod; `false` in example | HTTPS-only session cookies |
| `GATEWAY_GOOGLE_ALLOWED_DOMAINS` | required with Google | Comma-separated OAuth email domains |
| `GATEWAY_GOOGLE_REQUIRE_WORKSPACE` | `false` | Accept only accounts managed by the domain's Google Workspace |

Behind a reverse proxy, turn on the one header setting that matches it. Without it every visitor shares the proxy's address, and with it the same sign-in limit.

`GATEWAY_ADMINS` creates the first administrators on an empty state file. Later it only restores admin rights to local accounts with those names; it never changes a password or promotes an account that came from Google.

The state file stores users, Argon2id password hashes, hashed tokens, and sessions; it is a local database-style file and is **never committed**. Add your own persistence/backup process if needed.

## Google OAuth2

Google login is disabled until both `GATEWAY_GOOGLE_CLIENT_ID` and `GATEWAY_GOOGLE_CLIENT_SECRET` are set (unless explicitly disabled). Then:

1. Register `GATEWAY_PUBLIC_ORIGIN + /auth/google/callback` in Google Cloud Console.
2. Set `GATEWAY_GOOGLE_ALLOWED_DOMAINS`. The gateway does not start with Google enabled and no domains.
3. Restart the gateway. Allowed emails are verified, linked case-insensitively, and new accounts are created as non-admin users in a pending-password state until they finish `/auth/complete`.

Each account remembers Google's permanent account ID. If an address is later reassigned to someone else, that person cannot enter the old account until its owner unlinks Google or an administrator deletes it.

> [!NOTE]
> Google OAuth endpoints are configurable for tests via `GATEWAY_GOOGLE_AUTH_URL`, `GATEWAY_GOOGLE_TOKEN_URL`, and `GATEWAY_GOOGLE_USERINFO_URL`.

## Admin panel & generated passwords

- Admin-only `/dashboard/admin` manages accounts and tokens.
- Use **Generate password** to create a 24-character random password; it is shown once with a copy button and stored only as an Argon2id hash.
- Generating or resetting a password also ends that user's sessions and revokes their device tokens.
- Every password field has a Show/Hide toggle (`static/app.js`, no inline scripts).
- Google-created users get the same onboarding flow and can later sign in with password or Google.

### Locked out, or adding an administrator from the shell

Stop the gateway first: it keeps the state in memory and would overwrite the change.

```sh
read -r -s -p 'Password: ' PW; echo
printf '%s' "$PW" | GATEWAY_STATE_FILE=./state.json ./perfectlingua-gateway -set-admin admin
unset PW
```

This creates the account, or resets its password if it exists, and makes it an administrator.

## Docker

[`compose.example.yml`](compose.example.yml) builds the gateway and the language server and keeps both on a private network. Copy it to `compose.yml`, fill in `.env`, and run `docker compose up -d --build`. The gateway is published on the host's loopback only, so it still needs an HTTPS proxy or tunnel. `GET /healthz` answers `ok` while the gateway is running.

## API & extension use

- Dashboard/editor is served at `/` after login.
- Token-authenticated LanguageTool-compatible base URL: `http://127.0.0.1:8090/api/<token>/v2`
  - Example: `POST /api/<token>/v2/check` with `language=es-ES` and `text=...`
- Every user creates and revokes their own tokens from the dashboard, up to 50 active ones. Administrators can revoke anyone's. Revoked and expired tokens are deleted after 90 days.

## Testing & build

```sh
gofmt -w *.go
go vet ./...
go test -count=1 ./...
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w" -o perfectlingua-gateway .
```

`perfectlingua-gateway.service` is a starter systemd unit that runs without root and keeps its state in `/var/lib/perfectlingua-gateway`. When upgrading from an older unit, stop the service and copy your `state.json` there. Never put real secrets in the unit or repository.

## Contributing, issues & security

Read [`CONTRIBUTING.md`](CONTRIBUTING.md), use the issue templates, and report vulnerabilities privately per [`SECURITY.md`](SECURITY.md). Never commit `.env`, `state.json`, database files, tokens, or password hashes.

## License

LGPL-2.1-or-later — see [`LICENSE`](LICENSE). Upstream Go dependencies retain their own licenses.

Maintained by [@craciu25yt](https://github.com/craciu25yt).
