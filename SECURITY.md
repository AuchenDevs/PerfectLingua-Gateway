# Security Policy

## Reporting a vulnerability

Please report security issues privately to the repository maintainers through GitHub security advisories or a private contact channel. Do not open public issues for exploitable vulnerabilities.

## Deployment hygiene

- Keep `.env`, `state.json`, databases, admin hashes, tokens, and OAuth secrets out of git and logs.
- Use HTTPS in production and set `GATEWAY_COOKIE_SECURE=true`.
- Restrict `GATEWAY_UPSTREAM` to a loopback address.
- Back up state securely; the state file is stored with `0600` permissions.
- Rotate admin passwords and OAuth credentials if exposure is suspected.