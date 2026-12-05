---
title: Uptime Kuma
description: Put Uptime Kuma behind GateKeeper with forward-auth.
---

[Uptime Kuma](https://uptime.kuma.pet) can turn its own login off once GateKeeper guards it with [forward-auth](/integrations/traefik-forwardauth).

::: info Not tested with GateKeeper yet
These settings come from the app's own documentation. If something does not match, [open an issue](https://github.com/chr0nzz/gatekeeper/issues).
:::

## Step 1 - turn off its own login

| Setting | Value |
|---|---|
| Settings > Security | Disable Authentication |

Do this only once GateKeeper guards it, or anyone can open it.

## Step 2 - Traefik routes

```yaml
http:
  routers:
    kuma:
      rule: "Host(`status.example.com`)"
      entryPoints: [https]
      middlewares:
        - gk-auth@file
      service: kuma
      tls:
        certResolver: cloudflare

    kuma-public:
      rule: "Host(`status.example.com`) && (PathPrefix(`/status`) || PathPrefix(`/api/status-page`) || PathPrefix(`/api/push`) || PathPrefix(`/api/badge`) || PathPrefix(`/assets`) || PathPrefix(`/upload`))"
      entryPoints: [https]
      service: kuma
      tls:
        certResolver: cloudflare

  services:
    kuma:
      loadBalancer:
        servers:
          - url: "http://10.0.0.10:3001"
```

The second route keeps status pages, badges and push monitors open. Leave it out if you use none of them.
