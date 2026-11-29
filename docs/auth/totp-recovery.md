---
title: Recovery
sub: codes.
description: Get in when you do not have your authenticator.
---

When you enroll a TOTP authenticator app, GateKeeper generates 8 recovery codes. These are backup codes you can use to log in if you lose access to your authenticator app.

## Using a recovery code

When you are asked for an authenticator code, choose **Use a recovery code** and enter one you saved.

Each code works exactly once. After you use it, it is permanently invalidated.

## Format

Recovery codes look like this: `aB-3x-Qz-7m-Kp`. They are case-sensitive. GateKeeper stores only the argon2id hash of each code, so they cannot be recovered from the database.

## What to do if you run out of codes

If you have used all your recovery codes and cannot log in, an admin can remove your authenticator from your page under People. Then you sign in with an email code and can set it up again.

Another admin can do the same for an admin under System, Admins, with **Remove authenticator**.

If you are the only admin, run this command where GateKeeper runs:

```bash
docker exec gatekeeper ./gatekeeper reset-admin-2fa admin@example.com
```

Then sign in with your password and set up the authenticator again.

## What to do if you lose your codes

If you still have your authenticator app, open **Security**, then **New codes**, and enter a code. You get 8 new recovery codes and the old ones stop working. Admins do this from **My account**.

If you have neither your authenticator app nor your recovery codes, ask your admin to remove your authenticator.

## Keeping codes safe

Store recovery codes in a password manager, printed and locked away, or another secure offline location. The goal is to have them available even if the device with your authenticator app is lost or broken.
