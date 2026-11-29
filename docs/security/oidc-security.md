---
title: OIDC
sub: security.
description: How tokens are signed and ended.
---

## PKCE required

PKCE (Proof Key for Code Exchange, pronounced "pixie") is a security extension to OAuth 2.0 that prevents authorization code interception. In the standard authorization code flow, an attacker who intercepts the code (for example, through a compromised redirect URI) can exchange it for tokens. PKCE prevents this by requiring the client to prove it initiated the request.

GateKeeper requires PKCE for all authorization requests. Clients that do not send a `code_challenge` parameter will receive an error.

## Implicit flow disabled

The implicit flow returns access tokens directly in the URL fragment, making them visible in browser history and server logs. GateKeeper does not support it. Use the authorization code flow with PKCE.

## Signing keys

OIDC tokens are signed with 2048-bit RSA keys using the RS256 algorithm (RSA with SHA-256).

A key is retired 30 days after it was created and replaced with a freshly generated one. GateKeeper checks hourly, so a restart is never needed for rotation to happen. Only one key signs tokens at a time.

A retired key keeps being published for another 48 hours so that tokens it signed still verify. Access and ID tokens live 15 minutes, so this is far longer than any token can outlast its key. Once that window passes the retired key is deleted.

Public keys are published at `/keys` in JSON Web Key Set (JWKS) format, including retired keys still inside their window. Any client can fetch this to verify token signatures without contacting GateKeeper for each request.

**System**, **Signing key** shows when the key was made and when it changes.

## Token lifetimes

Short-lived tokens limit the window an attacker has if a token is stolen.

| Token | Lifetime |
|---|---|
| Access token | 15 minutes |
| Refresh token | 30 days from the sign-in, or less if people must [sign in again](/admin/settings#sessions) sooner |
| ID token | 15 minutes |

Only a hash (a one-way fingerprint) of each token is stored. Each refresh token works once and needs the client secret. It ends when the person is disabled, signed out everywhere, changes their password or loses the key. Using it issues a new access and refresh token and ends the old pair, so apps must save the new refresh token.

Disabling a user or revoking their sessions deletes their tokens right away. The userinfo and introspection endpoints stop accepting them immediately. An app that checks a token itself, without calling GateKeeper, keeps accepting it until it expires.

## Client authentication

Confidential clients (server-side apps) must authenticate using HTTP Basic Auth with their client ID and secret on the token endpoint. Public clients are not supported.
