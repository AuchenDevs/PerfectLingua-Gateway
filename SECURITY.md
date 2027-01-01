# Security Policy

## Reporting a vulnerability

Please report security issues privately to the repository maintainers through GitHub security advisories or a private contact channel. Do not open public issues for exploitable vulnerabilities.

## Deployment hygiene

- Keep `.env`, `state.json`, databases, admin hashes, tokens, and OAuth secrets out of git and logs.
- Use HTTPS in production and set `GATEWAY_COOKIE_SECURE=true`.
- Keep the language server on a loopback address or a private container network. It has no authentication of its own.
- Behind a reverse proxy, turn on the one header setting that matches it (`GATEWAY_TRUST_CF_HEADERS` or `GATEWAY_TRUST_FORWARDED_FOR`), and leave both off otherwise: a trusted header that the proxy does not overwrite lets visitors forge their address.
- Back up state securely; the state file is stored with `0600` permissions.
- Rotate admin passwords and OAuth credentials if exposure is suspected. Resetting a user's password from the admin page also revokes their device tokens.