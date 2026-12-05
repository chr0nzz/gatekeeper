---
title: Dozzle
description: Put Dozzle behind GateKeeper with forward-auth.
---

[Dozzle](https://dozzle.dev) can hand its sign-in to the proxy in front of it. GateKeeper checks people with forward-auth (your proxy asks GateKeeper before letting a request through) and Dozzle reads who they are from the headers.

::: info Not tested with GateKeeper yet
These settings come from the app's own documentation. If something does not match, [open an issue](https://github.com/chr0nzz/gatekeeper/issues).
:::

## Step 1 - hand the sign-in to GateKeeper

```yaml
environment:
  - DOZZLE_AUTH_PROVIDER=forward-proxy
  - DOZZLE_AUTH_HEADER_USER=X-Auth-Email
  - DOZZLE_AUTH_HEADER_EMAIL=X-Auth-Email
  - DOZZLE_AUTH_HEADER_NAME=X-Auth-Email
```

Dozzle trusts these headers on every request. Never open its port to anyone but your proxy.

## Step 2 - Traefik

```yaml
labels:
  - traefik.http.routers.dozzle.rule=Host(`logs.example.com`)
  - traefik.http.routers.dozzle.middlewares=gk-auth@file
```

The gk-auth middleware must pass X-Auth-Email on, see Reverse proxy auth.
