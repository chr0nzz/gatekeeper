<div align="center">

<img src="web/static/icons/icon-192.png" alt="GateKeeper" width="96" height="96">

# GateKeeper

**A lightweight, self-hosted authentication server.**<br>
Single Docker container, SQLite database, configured entirely through the admin UI.

[![Tests](https://github.com/chr0nzz/gatekeeper/actions/workflows/test.yml/badge.svg)](https://github.com/chr0nzz/gatekeeper/actions/workflows/test.yml)
[![Build and push](https://github.com/chr0nzz/gatekeeper/actions/workflows/docker.yml/badge.svg)](https://github.com/chr0nzz/gatekeeper/actions/workflows/docker.yml)
[![Release](https://img.shields.io/github/v/release/chr0nzz/gatekeeper?color=0b7f66)](https://github.com/chr0nzz/gatekeeper/releases)
[![Go](https://img.shields.io/badge/go-1.26-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License](https://img.shields.io/badge/license-GPL--3.0-blue)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-gatekeeper.xyzlab.dev-0b7f66)](https://gatekeeper.xyzlab.dev)
[![Discord](https://img.shields.io/badge/discord-xyzlab.dev-5865F2?logo=discord&logoColor=white)](https://discord.gg/eUb9CyuqHC)
[![RepoGrade](https://www.repo-grade.com/api/badge/chr0nzz/gatekeeper)](https://www.repo-grade.com/report/chr0nzz/gatekeeper)

[Documentation](https://gatekeeper.xyzlab.dev) &nbsp;·&nbsp;
[Installation](https://gatekeeper.xyzlab.dev/getting-started/installation) &nbsp;·&nbsp;
[Configuration](https://gatekeeper.xyzlab.dev/reference/env-vars) &nbsp;·&nbsp;
[Changelog](https://gatekeeper.xyzlab.dev/reference/changelog) &nbsp;·&nbsp;
[Discord](https://discord.gg/eUb9CyuqHC)

<a href="https://apps.obtainium.imranr.dev/redirect?r=obtainium://app/%7B%22id%22%3A%22dev.xyzlab.gatekeeper%22%2C%22url%22%3A%22https%3A%2F%2Fgithub.com%2Fchr0nzz%2Fgatekeeper%22%2C%22author%22%3A%22chr0nzz%22%2C%22name%22%3A%22GateKeeper%22%2C%22additionalSettings%22%3A%22%7B%5C%22fallbackToOlderReleases%5C%22%3Atrue%2C%5C%22filterReleaseTitlesByRegEx%5C%22%3A%5C%22%5Emobile-v%5C%22%2C%5C%22versionExtractionRegEx%5C%22%3A%5C%22%5Emobile-v%28.%2B%29%24%5C%22%2C%5C%22matchGroupToUse%5C%22%3A%5C%22%241%5C%22%7D%22%7D"><img src=".github/assets/get-it-on-obtainium.png" alt="Get the Android app on Obtainium" height="48"></a>
<a href="https://apps.apple.com/us/app/gatekeeper-by-xyzlab/id6841236949"><img src=".github/assets/download-on-the-app-store.svg" alt="Download on the App Store" height="48"></a>

</div>

## What it does

- **One sign-in for your apps** - apps that support OIDC connect directly. Everything else goes behind Traefik, Caddy or Nginx with forward-auth.
- **Many ways to sign in** - passkeys, a password with an emailed code, an emailed code alone, authenticator apps, a QR code scanned with your phone, or GitHub, Google and Discord.
- **Keys to apps** - see every person and every app on one page, and give or take keys with a click. People can ask for a key.
- **Rules and groups** - rules say who may open an app. Groups are sent to apps that use them.
- **Phone app** - for Android and iOS, with a scanner to sign in on another screen. [Get it](https://gatekeeper.xyzlab.dev/getting-started/mobile-app#get-the-app).
- **Today and Log** - who came in, who was refused and what changed, in plain words.
- **Notifications** - Discord, Slack, Telegram, ntfy, email or any HTTP address.
- **Backups** - encrypted, on a schedule, to a folder or S3 storage.
- **Set up in the admin panel** - no config files.

## Screenshots

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/public/screenshots/showcase-dark.gif">
  <source media="(prefers-color-scheme: light)" srcset="docs/public/screenshots/showcase-light.gif">
  <img alt="GateKeeper: Today, People, Apps, Rules, Log, System, the user home, security and sign-in" src="docs/public/screenshots/showcase-dark.gif" width="100%">
</picture>

<sub>Today · People · Apps · Rules · Log · System · Home · Security · Sign-in</sub>

</div>

Every page follows your theme. The full [screenshot gallery](https://gatekeeper.xyzlab.dev/screenshots) shows the rest.

## Quick start

```yaml
services:
  gatekeeper:
    image: ghcr.io/chr0nzz/gatekeeper:latest
    restart: unless-stopped
    environment:
      BASE_URL: https://auth.example.com
      ADMIN_URL: https://admin.auth.example.com
      SECRET_KEY: your-64-char-hex-secret
    volumes:
      - gatekeeper_data:/data
    ports:
      - "8282:8282"
      - "8283:8283"

volumes:
  gatekeeper_data:
```

Generate a secret key with `openssl rand -hex 32`.

Port `8282` serves login, OIDC, and ForwardAuth. Port `8283` serves the admin panel and should only be reachable from your private network. Visit your admin URL to create the first admin account; everything else is configured from there.

See [Installation](https://gatekeeper.xyzlab.dev/getting-started/installation) for the full walkthrough and [Environment variables](https://gatekeeper.xyzlab.dev/reference/env-vars) for every option.

## Security

Passwords are hashed with argon2id. Sessions, trusted-device tokens, invites, and password-reset tokens are stored hashed. TOTP secrets, injected credentials, and third-party secrets are encrypted with AES-256-GCM. OIDC tokens are signed RS256 with keys that rotate every 30 days, and PKCE is required.

Full detail in the [security documentation](https://gatekeeper.xyzlab.dev/security/overview). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Building from source

Requires Go 1.26 or newer. No CGO.

```bash
git clone https://github.com/chr0nzz/gatekeeper
cd gatekeeper
go build -o gatekeeper ./cmd/gatekeeper
go test ./...
```

The phone apps are in [mobile](mobile).

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, project conventions, and how changes are reviewed.

## License

See [LICENSE](LICENSE).
