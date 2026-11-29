---
title: Groups
sub: for your apps.
description: Apps can use groups to decide what someone may do.
---

Groups are sent to OIDC apps as the `groups` claim, and to forward-auth apps as the `X-Auth-Groups` header.

```json
{
  "sub": "user-id",
  "email": "user@example.com",
  "groups": ["admins", "media"]
}
```

You do not need to set a scope. Someone in no groups gets an empty list.

## Make a group

Open **Add**, then **Group**. Apps receive the name exactly as you type it, including capitals.

Add people on the group's page, or from a person's page.

## Groups or rules?

| | Groups | Rules |
|---|---|---|
| Decides | What someone may do inside an app | Whether they may open it |
| Sent to the app | Yes | No |
| Example | Grafana admin or viewer | Only family can open Immich |

## Grafana

```ini
[auth.generic_oauth]
enabled = true
name = GateKeeper
client_id = your-client-id
client_secret = your-client-secret
auth_url = https://auth.example.com/authorize
token_url = https://auth.example.com/oauth/token
api_url = https://auth.example.com/userinfo
scopes = openid email profile
role_attribute_path = contains(groups[*], 'grafana-admins') && 'Admin' || contains(groups[*], 'grafana-editors') && 'Editor' || 'Viewer'
```

## Jellyfin

In the SSO plugin, put the name of your admin group in **Admin Roles**.
