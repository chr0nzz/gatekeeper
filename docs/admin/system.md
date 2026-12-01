---
title: System
sub: in one place.
description: Everything you can set, on one page of tiles.
---

`/system` shows a tile for each part. Solid is set up, dashed is still on its default, red needs you. Changes work straight away.

## Email

Your mail server, the address to send from, and the sender name. Used for sign-in codes, password resets and notifications by email.

- **Send a test email** sends one to you, with the saved settings.
- **Email design** sets the logo and colour of every email.

## Backups

See [Backups](/admin/backups).

## Social login

See [Social login](/admin/social-login).

## Sign-up

See [Sign-up](/admin/sign-up).

## Passwords

The shortest password allowed (8 to 128, normally 12), and whether it needs a capital letter, a number or a symbol. See [Passwords](/security/password-policy).

## Sessions

| Field | Meaning |
|---|---|
| Sign out after this many hours without use | Normally 8, at most 720 |
| Sign out the phone app after this many days without use | Normally 30, at most 365 |
| Sign in again after this many days | Even for people who use it every day. Normally 30. 0 means no limit. |
| Keep the log for this many days | Normally 90. 0 keeps everything. |

## Notifications

See [Notifications](/admin/notifications).

## Admins

Add and delete admins, or remove another admin's authenticator. If you are the only admin, see [Recovery codes](/auth/totp-recovery).

## Look

The name, the line under the heading, and the logo on the sign-in page. When someone comes from an app, the app's name and icon are shown instead.

## Allowed redirects

Where people may be sent after signing in. You need this for forward-auth apps on another domain than GateKeeper. Press + to add one and - to remove one. Each also allows everything under it, so `example.net` allows `app.example.net`.

Your own domain, the admin domain and everything under the cookie domain are always allowed. See [Apps on another domain](/integrations/cross-domain).

## Signing key

The key that signs the tokens your OIDC apps check. It changes every 30 days by itself.

## Version

The version you run, and whether there is a newer one.

## Environment variables

Some of these can also be set with [environment variables](/reference/env-vars). What you save here wins.
