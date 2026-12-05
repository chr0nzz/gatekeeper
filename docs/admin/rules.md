---
title: Rules
sub: decide who gets in.
description: A rule is a list of people. Link it to apps, and only they have a key.
---

## Make a rule

Open **Add**, then **Rule**. Use a short name with lowercase letters, digits and dashes. It is part of the address in your proxy, so it cannot be changed later.

Open the rule at `/rules` to add people.

## Link it to an app

Open the app and choose the rule under **Who may open it**. This works for OIDC and forward-auth apps. Everyone else sees a page that says they have no key.

A rule cannot be deleted while an app uses it. Taking someone out of a rule ends their tokens for its OIDC apps.

## In your proxy

You can also name the rule in the forward-auth address. If the app is linked to a rule as well, people must be in both. Copy the address from the rule's page, then change the host to match your setup.

```yaml
http:
  middlewares:
    gk-family:
      forwardAuth:
        address: "http://gatekeeper:8282/auth/verify?rule=family"
        authResponseHeaders:
          - X-Auth-User
          - X-Auth-Email
          - X-Auth-Username
          - X-Auth-Groups
```

::: warning Needs v1.1.0
v1.0.1 and older do not know `?rule=` and let everyone who is signed in through. Use `?policy=` there. It still works in newer versions too. Do not use both.
:::

For other proxies see [Caddy](/integrations/caddy) and [Nginx](/integrations/nginx).

## Sign in to the app for them

Some apps ask for a username and password and cannot use GateKeeper. If the app accepts HTTP Basic (the sign-in that makes the browser show its own small window), GateKeeper can send the username and password for them.

::: warning Only HTTP Basic
An app with its own sign-in page cannot be signed in this way. Look for a setting in the app that says sign-in is handled by a proxy. Sonarr and Radarr call it [External](/integrations/servarr).
:::

1. Open the rule and choose **Set up** next to **Sign in to the app for them**.
2. Enter the app's username and password. The password is stored encrypted.
3. Link the app to the rule, or add `?rule=` with its name to the address in your proxy.
4. Let your proxy pass on the `Authorization` header.

```yaml
http:
  middlewares:
    sonarr-auth:
      forwardAuth:
        address: "http://gatekeeper:8282/auth/verify?rule=sonarr"
        authResponseHeaders:
          - X-Auth-User
          - X-Auth-Email
          - X-Auth-Username
          - X-Auth-Groups
          - Authorization
```

Nginx:

```nginx
auth_request_set $auth_cred $upstream_http_authorization;
proxy_set_header Authorization $auth_cred;
```

Caddy:

```text
forward_auth gatekeeper:8282 {
    uri /auth/verify?rule=sonarr
    copy_headers X-Auth-User X-Auth-Email X-Auth-Username X-Auth-Groups Authorization
}
```
