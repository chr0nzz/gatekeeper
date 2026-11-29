---
title: Passkeys
sub: instead of passwords.
description: Sign in with your fingerprint, face, device PIN or a security key.
---

A passkey is a cryptographic key stored on your device - your laptop, phone, or a hardware security key. Instead of typing a password and waiting for a code, you authenticate using your device's built-in method: fingerprint, face recognition, or PIN.

Passkeys implement the WebAuthn standard (also called FIDO2). They are phishing-resistant because the key is bound to the specific website it was created for. A passkey created for `auth.example.com` will never work on `auth-example.com`.

## Add a passkey

Sign in another way first.

1. Open **Security**, then **Add a passkey**.
2. Give it a name, such as "MacBook".
3. Use your fingerprint, face, device PIN or security key when the browser asks.

An admin can also email someone a link to add one.

## Sign in

Choose **Use a passkey** on the sign-in page.

Passkey login counts as both factors - there is no code to enter after it.

## Requirements

Passkeys require JavaScript. The login and registration pages load a small JavaScript file (`/static/js/passkey.js`) to handle the WebAuthn API calls. No external scripts are loaded.

Your browser must support WebAuthn. All modern browsers (Chrome, Firefox, Safari, Edge) and most recent mobile browsers support it.

## Multiple passkeys

You can register as many passkeys as you want. This is encouraged - register one on each device you regularly use. If one device is lost, the others still work.

Admins can see and remove someone's passkeys on their page under People.

## Admin on a subdomain

Passkeys are bound to the host in `BASE_URL`. When the admin panel runs on its own subdomain (for example `admin.auth.example.com` while `BASE_URL` is `https://auth.example.com`), set the `ADMIN_URL` environment variable to that admin address. GateKeeper adds it to the list of allowed passkey origins so admin passkeys register and sign in correctly.

The admin subdomain must sit under the same registrable domain as `BASE_URL` (both under `example.com` in the example above). Passkeys cannot be shared across entirely separate domains, such as `.app` and `.live`.
