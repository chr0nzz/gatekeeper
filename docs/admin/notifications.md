---
title: Notifications
sub: where you want them.
description: Get a message when something happens.
---

Open **System**, then **Notifications**, then **Add one**. Choose where to send it and which events. Choosing no events sends everything.

| Send to | What you need |
|---|---|
| Discord | The webhook address from the channel settings |
| Slack | An incoming webhook address |
| Telegram | The bot token from BotFather, and the chat ID |
| ntfy.sh | A topic |
| Your own ntfy | The server address and a topic. Username and password if it needs them. |
| JSON to any address | An address that accepts a POST with JSON |
| Email | An address. Set up [email](/admin/system) first. |

Use **Test** to send a message now, **Change** to edit, and **Turn off** to pause it.

Each message has a short title, like "Ada signed in to Sonarr", and lists the event, the person, the app, the IP address, and any detail. The app line only appears when the event happened at an app.

## JSON

```json
{
  "event": "login.success",
  "title": "Ada signed in to Sonarr",
  "user_id": "abc123",
  "app": "Sonarr",
  "ip": "1.2.3.4",
  "detail": "",
  "timestamp": 1716000000,
  "source": "gatekeeper"
}
```

The event names are in the [log](/admin/log).

## On your own network

GateKeeper does not send to private addresses, so that someone who gets into the admin panel cannot use it to look around your network.

For **Your own ntfy** and **JSON**, tick **It is on my own network** to allow private and Tailscale addresses for that notification. The machine GateKeeper runs on and link-local addresses stay blocked, and redirects are not followed.
