<p align="center"><img src="static/PL.png" alt="PerfectLingua logo" width="96"></p>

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
- [API & extension use](#api--extension-use)
- [Testing & build](#testing--build)
- [Contributing, issues & security](#contributing-issues--security)
- [License](#license)

## Features

- **Password login** with Argon2id hashes and CSRF-protected admin sessions.
- **Google OAuth2** login for the configured email domain(s) — defaults to `tecnocampus.cat` and its subdomains (for example `@edu.tecnocampus.cat`). Sign-in opens in a popup; errors and password onboarding stay in the main window. Disallowed accounts are told they cannot register.
- **Password onboarding** — first-time Google users set a password before using the app; TecnoCampus students get a welcome message and Catalan by default.
- **Interface languages** — English, Spanish and Catalan (`/lang/en`, `/lang/es`, `/lang/ca`). Browser `Accept-Language` is used until a language is picked.
- **Privacy policy** — `/privacy` in English, Spanish and Catalan, covering Swiss hosting under the FADP / nFADP and, where applicable, the GDPR.
- **Admin panel** — create/edit/delete users, reset or generate one-time passwords with copy-to-clipboard, inspect per-user tokens, and view global stats.
- **Per-user device tokens** — hashed at rest, owner-scoped, revocable, rate-limited, and usable with the LanguageTool browser extension via `/api/<token>/v2`.
- **Built-in editor** — Markdown editor with live preview, inline suggestions, 2.5-second auto-check polling, and a debug playground.
- **Security defaults** — HttpOnly/Secure/SameSite cookies, CSP-friendly static JS, bounded request bodies, upstream allowlist, login lockout, and no secret content in logs.

## How it fits together

```text
Browser / extension  ──►  PerfectLingua-Gateway (127.0.0.1:8090)
                              │  auth, sessions, token proxy
                              ▼
                         PerfectLingua server (127.0.0.1:8083)
```

## Quick start

Requirements: Go **1.26+**, and a running PerfectLingua server (default upstream `http://127.0.0.1:8083`).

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
| `GATEWAY_PUBLIC_ORIGIN` | `http://127.0.0.1:8090` | Public URL used for redirects/cookies |
| `GATEWAY_STATE_FILE` | `./state.json` | Local state file (gitignored; keep `0600`) |
| `GATEWAY_ADMINS` | required | `user:argon2id-hash` bootstrap administrator(s) |
| `GATEWAY_COOKIE_SECURE` | `true` in prod; `false` in example | HTTPS-only session cookies |
| `GATEWAY_GOOGLE_ALLOWED_DOMAINS` | required when Google is enabled | Comma-separated OAuth email domains; e.g. `tecnocampus.cat` also allows subdomains |
| `GATEWAY_GOOGLE_REQUIRE_WORKSPACE` | `false` | Also require Google Workspace `hd` claim |
| `GATEWAY_TRUST_CF_HEADERS` | `false` | Trust `CF-Connecting-IP` from loopback Cloudflare Tunnel |
| `GATEWAY_IP_RATE_PER_MIN` | `600` | Per-client-IP request budget (tokens per minute; 0 disables) |
| `GATEWAY_IP_BURST` | `180` | Per-client-IP request burst; `/healthz` and `/static/` are exempt |
| `GATEWAY_COMPARE_UPSTREAM` | unset | Optional official LanguageTool origin for debug comparison (e.g. `http://127.0.0.1:8084`) |
| `GATEWAY_TRUST_FORWARDED_FOR` | `false` | Trust `X-Forwarded-For` from loopback nginx/Caddy/Traefik; mutually exclusive with Cloudflare option |
| `GATEWAY_ALLOW_NON_LOOPBACK` | `false` | Allow non-loopback listen/upstream addresses for container use |

The state file stores users, Argon2id password hashes, hashed tokens, and sessions; it is a local database-style file and is **never committed**. Add your own persistence/backup process if needed.

## Google OAuth2

Google login is disabled until both `GATEWAY_GOOGLE_CLIENT_ID` and `GATEWAY_GOOGLE_CLIENT_SECRET` are set (unless explicitly disabled). Then:

1. Register `GATEWAY_PUBLIC_ORIGIN + /auth/google/callback` in Google Cloud Console.
2. Set `GATEWAY_GOOGLE_ALLOWED_DOMAINS`; startup fails if Google is enabled and no domain allowlist is configured (for example `tecnocampus.cat`).
3. Restart the gateway. Allowed emails are verified, linked case-insensitively, and new accounts are created as non-admin users in a pending-password state until they finish `/auth/complete`.

> [!NOTE]
> Google OAuth endpoints are configurable for tests via `GATEWAY_GOOGLE_AUTH_URL`, `GATEWAY_GOOGLE_TOKEN_URL`, and `GATEWAY_GOOGLE_USERINFO_URL`.

## Admin panel & generated passwords

- Admin-only `/dashboard/admin` manages accounts and tokens.
- Use **Generate password** to create a 24-character random password; it is shown once with a copy button and stored only as an Argon2id hash.
- Every password field has a Show/Hide eye toggle (`static/app.js`, no inline scripts). New passwords need at least 8 characters.
- Google-created users get the same onboarding flow and can later sign in with password or Google. Google accounts are bound to their permanent Google account ID; admins cannot promote Google-registered users by name match, and users can link/unlink Google from Settings after confirming their password.
- Admin password resets and `-set-admin <username>` revoke the target's sessions and device tokens. `/healthz` returns `ok`. Each user can hold at most 50 active tokens; revoked/expired tokens are pruned after 90 days.
- Behind Cloudflare Tunnel or another reverse proxy, set exactly one of `GATEWAY_TRUST_CF_HEADERS` or `GATEWAY_TRUST_FORWARDED_FOR`; otherwise every visitor shares one login-limit address and one per-IP request-budget bucket (which can cause 429s for shared addresses).

### Debug comparison

When `GATEWAY_COMPARE_UPSTREAM` is set, the Debug playground shows a **Compare with official LanguageTool 6.8** checkbox. Enabling it sends the same text and language to both PerfectLingua and the official LanguageTool server and shows both result lists side by side. Debug checks are never added to user statistics.

## API & extension use

- Dashboard/editor is served at `/` after login.
- Token-authenticated LanguageTool-compatible base URL: `http://127.0.0.1:8090/api/<token>/v2`
  - Example: `POST /api/<token>/v2/check` with `language=es-ES` and `text=...`
- Admin users can create and revoke tokens from the dashboard.

## Testing & build

```sh
gofmt -w *.go
go vet ./...
go test -count=1 ./...
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w" -o perfectlingua-gateway .
```

`perfectlingua-gateway.service` is a starter systemd unit; update paths and environment file for your host. Never put real secrets in the unit or repository.

## Contributing, issues & security

Read [`CONTRIBUTING.md`](CONTRIBUTING.md), use the issue templates, and report vulnerabilities privately per [`SECURITY.md`](SECURITY.md). Never commit `.env`, `state.json`, database files, tokens, or password hashes.

## License

LGPL-2.1-or-later — see [`LICENSE`](LICENSE). Upstream Go dependencies retain their own licenses.

Maintained by [@craciu25yt](https://github.com/craciu25yt).

Contributors: [@u0f](https://github.com/u0f) — security hardening, authentication and token fixes, administration improvements, and gateway review (adapted in #7).
