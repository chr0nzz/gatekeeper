---
title: OIDC
sub: in short.
description: Let your apps share one sign-in.
---

GateKeeper is a full OIDC identity provider. Any application that supports OIDC can delegate authentication to it - Traefik Manager, Grafana, Portainer, or any custom app. See [Apps](/integrations/apps) for step-by-step guides.

## What this means

Instead of each app managing its own login, they redirect users to GateKeeper. GateKeeper handles authentication (password, passkey, TOTP, email OTP) and returns a verified identity token. Apps never see credentials.

## Endpoints

| Purpose | URL |
|---|---|
| Discovery | `https://auth.example.com/.well-known/openid-configuration` |
| Authorization | `https://auth.example.com/authorize` |
| Token | `https://auth.example.com/oauth/token` |
| Userinfo | `https://auth.example.com/userinfo` |
| JWKS (public keys) | `https://auth.example.com/keys` |
| Issuer | `https://auth.example.com` |

Apps that support OIDC discovery only need the discovery URL - everything else auto-configures.

## Supported flow

Authorization code with PKCE (an extra check that stops a stolen code from being used). The implicit flow is not supported. Services can sign in as themselves with [machine access](/admin/oidc-apps#machine-access).

## Supported scopes

| Scope | What the app gets |
|---|---|
| `openid` | `sub` (user ID) and `groups` |
| `profile` | `name`, and `preferred_username` (the email address, or the [username](/admin/oidc-apps#usernames)) |
| `email` | `email`, and `email_verified` if the address is [verified](/admin/people#verified-email) |
| `offline_access` | A refresh token, so the app can stay signed in. The app must have a client secret. |

The ID token and the userinfo address carry the same values. [Extra claims](/admin/custom-claims) are in both too.

People can change their own name, so an app should not use `name` to tell people apart.

## Add an app

See [OIDC apps](/admin/oidc-apps).

## Configuring an app

Most apps work with just the discovery URL, client ID, and client secret:

```
Discovery URL:  https://auth.example.com/.well-known/openid-configuration
Client ID:      your-client-id
Client Secret:  your-client-secret
Scopes:         openid email profile
```

### Python (authlib)

```python
from authlib.integrations.flask_client import OAuth
oauth = OAuth(app)
oauth.register(
    name='gatekeeper',
    server_metadata_url='https://auth.example.com/.well-known/openid-configuration',
    client_id='myapp',
    client_secret='your-client-secret',
    client_kwargs={'scope': 'openid email profile'},
)
```

### Go (go-oidc)

```go
provider, _ := oidc.NewProvider(ctx, "https://auth.example.com")
config := oauth2.Config{
    ClientID:     "myapp",
    ClientSecret: "your-client-secret",
    Endpoint:     provider.Endpoint(),
    RedirectURL:  "https://myapp.example.com/callback",
    Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
}
```

## The sign-in page

It shows the name and icon of the app people come from.

## Token lifetimes

| Token | Lifetime |
|---|---|
| Access token | 15 minutes |
| Refresh token | 30 days from the sign-in, or less if people must [sign in again](/admin/system#sessions) sooner |
| ID token | 15 minutes |

## Phone and desktop apps

An application that is not a website receives its authorization code on a custom address such as `app.immich:///oauth-callback` instead of an `https://` one.

Register that address as a redirect URI like any other. GateKeeper sees the custom scheme and treats the client as a native application, which is what allows the address to be used. Nothing needs to be switched on, and clients that only use `http` or `https` are unaffected.

A client may mix both. Registering a web address and a mobile address on the same client is the normal arrangement for an app that has a website and a phone app, and both work.

The redirect address is still matched exactly against the registered list, so a custom scheme widens the kind of address that is allowed and never the set of destinations. See [Immich](/integrations/immich) for a full example.

## Signing key

Tokens are signed with RS256. Keys rotate every 30 days automatically, checked hourly with no restart required. The previous key stays published for 48 hours so tokens issued just before rotation remain valid. See [OIDC security](/security/oidc-security#signing-keys).

## Trusted devices

After a user passes 2FA, a 30-day trusted device cookie skips 2FA on return logins from the same device. Works for both OIDC and ForwardAuth flows.
