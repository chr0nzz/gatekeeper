---
title: Settings
sub: file.
description: What you set in the compose file, and what you set in the admin panel.
---

Environment variables are read when GateKeeper starts, so a change needs a restart. Everything else is set in the admin panel.

## Required

| Variable | Example | Description |
|---|---|---|
| `BASE_URL` | `https://auth.example.com` | Public URL. Used as the OIDC issuer and WebAuthn origin. No trailing slash. |
| `SECRET_KEY` | 64 hex chars | At least 32 characters. Encrypts every secret in the database. Do not change it: stored secrets and authenticators stop working. |

Generate a secret key:

```bash
openssl rand -hex 32
```

## Optional

| Variable | Default | Description |
|---|---|---|
| `PORT` | `8282` | Public HTTP port (login, OIDC, ForwardAuth) |
| `ADMIN_PORT` | `8283` | Admin-only HTTP port, served at the root. Keep it off the public internet. |
| `ADMIN_URL` | - | Public URL of the admin panel when it runs on its own subdomain, e.g. `https://admin.auth.example.com`. Enables admin passkeys. |
| `ADMIN_BASE_PATH` | - | Serve the admin under a path prefix (e.g. `/admin`) instead of the root. Leave empty when the admin has its own domain. |
| `REDIRECT_ALLOWED_HOSTS` | - | Comma-separated hosts (or `.domain` suffixes) users may be redirected to after login, for apps outside `COOKIE_DOMAIN` |
| `TRUSTED_PROXIES` | - | Comma-separated addresses or ranges of your proxies. Visitor addresses are only read from them. Empty trusts any private address. |
| `DB_PATH` | `/data/gatekeeper.db` | SQLite database path. Mount a volume here. |
| `PUID` | `10001` | User number GateKeeper runs as. |
| `PGID` | `10001` | Group number GateKeeper runs as. |
| `COOKIE_DOMAIN` | - | Cookie domain for cross-subdomain session sharing, e.g. `.example.com` |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error` |

## Also in the admin panel

These are starting values. What you save in the admin panel wins.

| Variable | Default | Description |
|---|---|---|
| `SMTP_HOST` | - | SMTP server hostname |
| `SMTP_PORT` | `587` | SMTP port |
| `SMTP_USERNAME` | - | SMTP username |
| `SMTP_PASSWORD` | - | SMTP password |
| `SMTP_FROM` | - | From address for outgoing emails |
| `SMTP_TLS` | `starttls` | `starttls`, `tls`, or `none` |
| `SESSION_TTL_HOURS` | `8` | Session lifetime in hours |
| `ALLOWED_EMAIL_DOMAINS` | - | Comma-separated allowed domains, empty = all |

## In the admin panel

Everything else is under [System](/admin/system). Changes work straight away.

## Minimal compose file

```yaml
services:
  gatekeeper:
    image: ghcr.io/chr0nzz/gatekeeper:latest
    environment:
      BASE_URL: "https://auth.example.com"
      SECRET_KEY: "your-secret-key-here"
    volumes:
      - gatekeeper_data:/data

volumes:
  gatekeeper_data:
```
