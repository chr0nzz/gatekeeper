---
title: Traefik dashboard
description: Put the Traefik dashboard behind GateKeeper.
---

The Traefik dashboard shows your whole setup, so it should never be open. Put it behind GateKeeper with [forward-auth](/integrations/traefik-forwardauth).

::: info Not tested with GateKeeper yet
These settings come from the app's own documentation. If something does not match, [open an issue](https://github.com/chr0nzz/gatekeeper/issues).
:::

## Step 1 - Traefik dynamic configuration

```yaml
http:
  routers:
    dashboard:
      rule: "Host(`traefik.example.com`)"
      entryPoints: [https]
      middlewares:
        - gk-auth@file
      service: api@internal
      tls:
        certResolver: cloudflare
```

One router covers both the dashboard and its /api. Keep api.insecure off, so port 8080 is not open without a sign-in.
