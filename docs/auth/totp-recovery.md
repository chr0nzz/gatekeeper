---
title: TOTP recovery codes
description: What recovery codes are, how to use them, and what to do if you lose them.
---

When you enroll a TOTP authenticator app, GateKeeper generates 8 recovery codes. These are backup codes you can use to log in if you lose access to your authenticator app.

## Using a recovery code

On the TOTP challenge page (`/login/totp`), click **Use a recovery code instead**. Enter one of your saved codes at `/login/totp/recovery`.

Each code works exactly once. After you use it, it is permanently invalidated.

## Format

Recovery codes look like this: `aB-3x-Qz-7m-Kp`. They are case-sensitive. GateKeeper stores only the argon2id hash of each code, so they cannot be recovered from the database.

## What to do if you run out of codes

If you have used all your recovery codes and cannot log in, an admin can revoke your TOTP enrollment from `/users/:id`. After that, you can log in with email OTP and re-enroll TOTP if you want.

Another admin can turn off two-factor login for an admin from `/admins` with **Reset 2FA**.

If you are the only admin, run this command where GateKeeper runs:

```bash
docker exec gatekeeper ./gatekeeper reset-admin-2fa admin@example.com
```

Then sign in with your password and set up the authenticator again.

## What to do if you lose your codes

If you still have your authenticator app, go to `/profile/totp/recovery-codes` and enter a code. You get 8 new recovery codes and the old ones stop working. Admins do this from **My account**.

If you have neither your authenticator app nor your recovery codes, contact your admin to revoke your TOTP enrollment.

## Keeping codes safe

Store recovery codes in a password manager, printed and locked away, or another secure offline location. The goal is to have them available even if the device with your authenticator app is lost or broken.
