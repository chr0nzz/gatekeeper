---
title: Sessions
description: How long people stay signed in, and how it is kept safe.
---

## Session model

GateKeeper uses server-side sessions. The session data (user ID, session state) is stored in the SQLite database. The browser only receives an opaque random token (32 bytes of entropy, hex-encoded) stored in a cookie.

This means:

- There is no sensitive data in the cookie itself. An attacker who reads the cookie value gets a token that is valid only until the session expires or is revoked.
- Sessions can be revoked instantly by deleting the database record. The user's cookie becomes useless immediately.

## Cookie flags

Every session cookie is set with:

| Flag | Purpose |
|---|---|
| `HttpOnly` | JavaScript cannot read the cookie, which blocks most XSS-based session theft |
| `Secure` | The cookie is only sent over HTTPS |
| `SameSite=Lax` | The cookie is not sent on cross-site POST requests, which prevents most CSRF attacks |
| `Path=/` | The cookie covers the entire site |

## Session TTL and sliding renewal

Sessions expire after `SESSION_TTL_HOURS` hours (default 8) of inactivity. Every valid request resets this timer, so active users do not get logged out unexpectedly.

Sessions also record a `last_seen` timestamp. The database cleanup job runs every 15 minutes and removes sessions where `expires_at` is in the past.

## Apps on another domain

A session made for a [protected app on another domain](/integrations/cross-domain) only works on that app's address, and ends when the session it came from would reach its longest age.

## Phone app

The app has its own session, separate from the browser. Its token is sent in a header, does not work as a cookie, and only its hash (a one-way fingerprint) is stored. It ends after 30 days without use, and never later than the sign-in it came from. Change the 30 days under [System](/admin/system#sessions).

- **Sign in by address:** the browser hands the app a code that works once, for 2 minutes, and only in the app that asked for it (PKCE, a check that the same app started and finished the sign-in).
- **Add a phone:** the QR code can be scanned once, within 2 minutes. The phone and the web page show the same number, and nothing happens until you say yes on the web page. The phone then shows whose account it is, and gets its token only after you say yes there too.

## Session invalidation

Sessions are revoked (deleted from the database) in these situations:

- The user logs out.
- The user signs out a device under **Devices**, from the web or the phone app.
- An admin signs them out on their page under People.
- The user changes their password (all sessions except the current one are revoked).
- The user completes a password reset via email link (all sessions are revoked).
- The user's account is disabled.

## Longest session

Even someone who keeps using it signs in again after 30 days. Change it under [System](/admin/system#sessions).

## Admin sessions

Admin sessions are separate from user sessions and use a different cookie (`gk_admin`). They expire after 8 hours and are not subject to the `SESSION_TTL_HOURS` environment variable.
