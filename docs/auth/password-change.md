---
title: Change your
sub: password.
description: What you need, and what happens.
---

Open **Security**, then **Change** next to Password.

## What's required

To change your password, you need:

1. Your current password (so someone who steals your session cookie cannot change your password).
2. The new password, entered twice to confirm.
3. If you have a TOTP authenticator app enrolled, your current 6-digit code is also required.

Too many wrong passwords block changing it for 15 minutes. See [Rate limits](/security/rate-limiting).

## What happens after a successful change

- Every other device is signed out, trusted devices are forgotten, and app tokens end.
- GateKeeper sends a notification email to your address confirming the change.
- It is written to the [log](/admin/log).

## Forced password change

When an admin creates an account or directly sets a password, the user is required to change it on their next login. The application redirects them to `/profile/password?forced=1` before they can access anything else.

## Minimum password length

The server checks your [password rules](/security/password-policy).
