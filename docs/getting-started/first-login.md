---
title: First
sub: sign-in.
description: Make the admin account, add email, add people, connect an app.
---

## 1. Make the admin account

Open your admin address, the value of `ADMIN_URL`. GateKeeper asks for an email and a password of at least 12 characters. This page only appears once, and signs you in.

<img class="screenshot dark-only" src="/screenshots/setup-dark.png" alt="Setup">
<img class="screenshot light-only" src="/screenshots/setup-light.png" alt="Setup">

Paths on this site such as `/system` are on the admin address.

## 2. Add email

Open **System**, then **Email**. Fill in your mail server, save, and send yourself a test. Without email, people cannot get sign-in codes or reset a password.

## 3. Protect your account

Open **More**, then **My account**. Add a passkey, or set up an authenticator app.

## 4. Add people

Open **Add**, then **Person**, or make an [invite](/admin/invites) and send the link.

- **With a password**: you choose a first password, and they change it when they sign in.
- **Email code only**: they sign in with a code sent by email.

## 5. Connect an app

- Apps that support OIDC (a standard way for apps to share one sign-in): see [OIDC apps](/admin/oidc-apps).
- Everything else goes behind your proxy with forward-auth: see [Traefik](/integrations/traefik-forwardauth), [Caddy](/integrations/caddy) or [Nginx](/integrations/nginx).

## 6. Try it

Open your public address in a private window and sign in as the person you added.

## Keyboard shortcuts

| Key | Opens |
|---|---|
| `Ctrl K`, `⌘K` or `/` | Search |
| `t` | Today |
| `p` | People |
| `a` | Apps |
| `r` | Rules |
| `l` | Log |
| `s` | System |
| `m` | My account |

They work in the admin panel, and not while you type in a field.
