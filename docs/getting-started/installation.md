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

## The user it runs as

From v1.1.3, GateKeeper runs as user and group `1000`, not as root. When the container starts, it gives that user the files in `/data`, so there is nothing to do there when you update.

- **Backups in a folder outside `/data`:** give the user access on the host, with `sudo chown -R 1000:1000 /host/path/backups`. Until you do, backups fail and the Backups page says so.
- **A database outside `/data` (`DB_PATH`):** run the same `chown` on its folder.
- **Dropped capabilities (`cap_drop: ALL`):** set `user: "1000:1000"` and run the `chown` on the data folder yourself.

### Use another user

Set `PUID` (the user number) and `PGID` (the group number) in your compose file. This example uses `1001`:

```yaml
services:
  gatekeeper:
    environment:
      PUID: "1001"
      PGID: "1001"
```

To see the numbers of a user on your server, run `id username`. A number that no user on the server has, such as `10001`, keeps GateKeeper apart from your own account.

Then start it again with `docker compose up -d`. The files in `/data` are changed for you. If you keep backups in another folder, change that one yourself:

```bash
sudo chown -R 1001:1001 /host/path/backups
```
