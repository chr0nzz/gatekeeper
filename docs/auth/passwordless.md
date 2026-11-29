---
title: Email code
sub: is enough.
description: Sign in with a code sent by email, without a password.
---

Passwordless mode lets a user log in without a password. They enter their email, receive a one-time code, and that's it. This is useful for users who find passwords inconvenient and are comfortable with email-based authentication.

## How it works

1. The person chooses **Email code** on the sign-in page and enters their email.
2. If the account has passwordless mode enabled, GateKeeper accepts this and sends an OTP to their email.
3. The user enters the OTP at `/login/otp`.
4. Someone with an [authenticator](/auth/totp) enters a code from it too, unless the device is remembered.
5. On success, the session is established.

If passwordless mode is not enabled for the account, a missing password is treated as an incorrect password and the login fails.

## Enabling passwordless for a user

Open the person's page under People and turn on **Sign in without a password**.

Passwordless mode is off by default for all users.

## Security note

Passwordless login shifts trust entirely to the user's email inbox. If their email is compromised, their GateKeeper account is too. For high-security accounts, keep passwordless mode off and require both a password and the OTP.

Passkeys are a stronger alternative to passwordless OTP because they use hardware-backed keys tied to a specific device. See [Passkeys](/auth/passkeys) for details.
