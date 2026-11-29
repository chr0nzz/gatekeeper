---
title: API
sub: key.
description: Let a dashboard or script read GateKeeper numbers.
---

Open **More**, then **My account**, and choose **Make one** next to **API key**. Copy it, it is not shown again. **Replace** makes a new one, and the old one stops working.

Send it in the `X-Api-Key` header to your admin address:

```bash
curl -H "X-Api-Key: your-api-key" https://admin.auth.example.com/api/dashboard-stats
```

| Address | Returns |
|---|---|
| `/api/dashboard-stats` | How many users, sign-ins, tokens and failures |
| `/api/activity` | Sign-ins over time |
| `/api/auth-methods` | Which sign-in methods are used |
| `/api/version-check` | The latest version |

Everything else is refused with `403`, and the attempt is in the log.

A key has no second factor, so treat it like a password. Use it only on a server, never in a web page.
