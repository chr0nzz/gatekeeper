---
title: Install
sub: with Docker.
description: GateKeeper is one container. It makes its own database the first time it starts.
---

## What you need

- Docker and Docker Compose
- A domain with HTTPS
- A mail server, for sign-in codes and password resets. You can add it later.

## 1. Make a compose file

```yaml
services:
  gatekeeper:
    image: ghcr.io/chr0nzz/gatekeeper:latest
    restart: unless-stopped
    environment:
      BASE_URL: "https://auth.example.com"
      ADMIN_URL: "https://admin.auth.example.com"
      SECRET_KEY: "your-64-char-hex-secret"
    volumes:
      - gatekeeper_data:/data
    ports:
      - "8282:8282"
      - "8283:8283"

volumes:
  gatekeeper_data:
```

Make the secret key with this command, and keep a copy somewhere safe. You need it to restore a backup.

```bash
openssl rand -hex 32
```

## 2. Point your domains at it

| Port | What it is | Where to send it |
|---|---|---|
| `8282` | Sign-in, OIDC and forward-auth | Your public domain, such as `auth.example.com` |
| `8283` | The admin panel | A private domain, such as `admin.auth.example.com`. Keep it off the public internet. |

## 3. Start it

```bash
docker compose up -d
```

Open your admin address and make the first admin account. See [First sign-in](/getting-started/first-login).

## Updating

```bash
docker compose pull
docker compose up -d
```

The database is updated by itself when GateKeeper starts. Make a [backup](/admin/backups) first.
