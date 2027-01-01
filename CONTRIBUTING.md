# Contributing to PerfectLingua-Gateway

Thanks for helping improve the login, proxy, and dashboard layer!

## Local setup

```sh
git clone https://github.com/<your-user>/PerfectLingua-Gateway.git
cd PerfectLingua-Gateway
cp .env.example .env
# Add an Argon2id admin hash to GATEWAY_ADMINS in .env
set -a; . ./.env; set +a
go test ./...
go run .
```

The sibling language server should be running on `GATEWAY_UPSTREAM` (default `http://127.0.0.1:8083`).

## Before opening a PR

1. Run `gofmt -w *.go`, `go vet ./...`, and `go test -count=1 ./...`.
2. Add or update tests for auth, OAuth, session, token, and proxy behavior.
3. Keep secrets out of source, tests, logs, and templates. Use test fixtures only.
4. Do not commit `.env`, `state.json`, databases, generated binaries, or tokens.
5. Keep UI changes accessible and CSP-compatible (no inline JS).

## Commit and PR style

- Use clear messages such as `fix(auth): reject expired OAuth state`.
- Describe security impact and test coverage in the PR template.