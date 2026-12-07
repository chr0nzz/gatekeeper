<script setup lang="ts">
import { withBase } from 'vitepress'
import CopyLine from './CopyLine.vue'

const ring = 'M0-230H80A150 150 0 0 1 230-80V80A150 150 0 0 1 80 230H-80A150 150 0 0 1-230 80V-80A150 150 0 0 1-80-230Z'
const lit = new Set([0, 1, 2, 8, 9, 10, 14, 15, 16, 17, 18, 20, 21, 22, 23])

const icons: Record<string, string> = { Immich: 'immich', Nextcloud: 'nextcloud', Grafana: 'grafana', Gitea: 'gitea', Radarr: 'radarr', Vault: 'hashicorp-vault', Paperless: 'paperless-ngx', Komodo: 'komodo', Sonarr: 'sonarr' }
const apps = ['Immich', 'Nextcloud', 'Grafana', 'Gitea', 'Radarr', 'Vault']
const people = [
  { name: 'Sarah', how: 'Passkey', keys: 'uukkkn' },
  { name: 'Diego', how: 'Authenticator', keys: 'kunnkn' },
  { name: 'Priya', how: 'Email code only', keys: 'knnnun', weak: true },
  { name: 'Alex', how: 'Passkey', keys: 'kkukku' },
]
const states: Record<string, string> = { u: 'is-used', k: 'is-key', n: '' }

const doors = [
  { name: 'OIDC', text: 'The app sends people here to sign in', apps: ['Immich', 'Grafana', 'Gitea'], link: '/oidc/provider' },
  { name: 'Forward-auth', text: 'Your proxy asks before it opens the app', apps: ['Radarr', 'Vault', 'Komodo'], link: '/integrations/traefik-forwardauth' },
  { name: 'Forward-auth with sign-in', text: 'GateKeeper also signs in to the app for them', apps: ['Sonarr', 'Paperless'], link: '/admin/rules' },
]

const tiles = [
  { name: 'Backups', text: 'Encrypted, to a folder or S3', link: '/admin/backups' },
  { name: 'Log', text: 'Every sign-in, in plain words', link: '/admin/log' },
  { name: 'Notifications', text: 'Discord, Slack, Telegram, ntfy, email', link: '/admin/notifications' },
  { name: 'Social login', text: 'GitHub, Google, Discord', link: '/admin/social-login' },
  { name: 'Invites', text: 'A link that works once', link: '/admin/invites' },
  { name: 'Groups', text: 'Sent to apps that use them', link: '/admin/groups' },
  { name: 'Phone app', text: 'For Android and iOS', link: '/getting-started/mobile-app' },
  { name: 'Light and dark', text: 'Follows your device', link: '/screenshots' },
  { name: 'Open source', text: 'Free, GPL-3.0', link: 'https://github.com/chr0nzz/gatekeeper' },
]

const compose = `services:
  gatekeeper:
    image: ghcr.io/chr0nzz/gatekeeper:latest
    restart: unless-stopped
    environment:
      BASE_URL: "https://auth.example.com"
      ADMIN_URL: "https://admin.auth.example.com"
      SECRET_KEY: "your-64-char-hex-secret"
    volumes:
      - gatekeeper_data:/data
    ports:
      - "8282:8282"
      - "8283:8283"

volumes:
  gatekeeper_data:
`

function to(link: string) {
  return link.startsWith('/') ? withBase(link) : link
}
</script>

<template>
  <div class="site-home">
    <section class="band first">
      <div class="split">
        <div class="hero">
          <div class="kicker">GateKeeper</div>
          <h1>One lock.<br><span>Every app.</span></h1>
          <p class="lede">Sign in once and open everything you run at home. One container, no cloud.</p>
          <div class="btns"><a class="btn main" :href="withBase('/getting-started/installation')">Install it</a><a class="btn" :href="withBase('/screenshots')">Look around</a></div>
          <CopyLine text="docker pull ghcr.io/chr0nzz/gatekeeper:latest" />
        </div>
        <svg class="dial" viewBox="-330 -300 660 600" role="img" aria-label="A lock in a ring of 24 dashes, one for each hour. The lit ones are hours when someone signed in.">
          <path v-for="i in 24" :key="i" class="ring" :class="{ on: lit.has(i - 1) }" :style="{ '--i': i }" pathLength="24" :d="ring" stroke-dasharray="0.7 23.3" :stroke-dashoffset="(0.35 - (i - 1)).toFixed(2)" />
          <path class="lock" d="M-64-146H64A40 40 0 0 1 104-106V22A40 40 0 0 1 64 62H-64A40 40 0 0 1-104 22V-106A40 40 0 0 1-64-146Z" />
          <g class="hole" transform="translate(0 -40) scale(8.4)"><circle cy="-3.4" r="4.2" /><path d="M-2-1h4l1.7 9.5h-7.4z" /></g>
          <text x="0" y="-268">Midnight</text><text x="0" y="284">Noon</text>
          <text class="big" x="0" y="112">Sarah opened Immich</text><text x="0" y="140">16:44 with a passkey</text>
        </svg>
      </div>
    </section>

    <section class="band flip">
      <div class="split">
        <div class="hero">
          <div class="kicker">Signing in</div>
          <h2>Six ways in.<br><span>One page.</span></h2>
          <p class="lede">A passkey, a password, a code by email, an authenticator, your phone, or an account people already have. The page shows the app they are going to.</p>
          <div class="btns"><a class="btn" :href="withBase('/auth/passkeys')">Sign-in methods</a></div>
        </div>
        <div class="gate-card" aria-hidden="true">
          <span class="gate-logo"></span>
          <div class="gate-title">Sign in<br><span>to Immich</span></div>
          <span class="btn main">Use a passkey</span>
          <span class="way">Password</span>
          <span class="way">Email code</span>
          <span class="way">Phone QR</span>
        </div>
      </div>
    </section>

    <section class="band">
      <div class="split">
        <div class="hero">
          <div class="kicker">People</div>
          <h2>Who opens what.<br><span>At a glance.</span></h2>
          <p class="lede">Every person, every app, every key. Click a slot to give a key or take one back.</p>
          <div class="legend"><span><i class="slot is-used"></i>Used today</span><span><i class="slot is-key"></i>Has a key</span><span><i class="slot"></i>No key</span></div>
          <div class="btns"><a class="btn" :href="withBase('/admin/apps')">Apps and keys</a></div>
        </div>
        <div class="keys" aria-hidden="true">
          <div class="keys-row keys-head"><span></span><span v-for="a in apps" :key="a" class="keys-app"><img class="app-tile" :src="withBase(`/icons/${icons[a]}.webp`)" alt="" width="50" height="50"><small>{{ a }}</small></span></div>
          <div v-for="p in people" :key="p.name" class="keys-row">
            <span class="keys-who"><b>{{ p.name }}</b><small :class="{ warn: p.weak }">{{ p.how }}</small></span>
            <i v-for="(k, i) in p.keys" :key="i" class="slot" :class="states[k]"><svg viewBox="-6 -8 12 18"><circle cy="-3.4" r="4.2" /><path d="M-2-1h4l1.7 9.5h-7.4z" /></svg></i>
          </div>
        </div>
      </div>
    </section>

    <section class="band flip">
      <div class="split">
        <div class="hero">
          <div class="kicker">Apps</div>
          <h2>No sign-in<br><span>of its own?</span></h2>
          <p class="lede">Put it behind Traefik, Caddy or Nginx and GateKeeper guards the door. Apps that speak OIDC connect directly.</p>
          <div class="btns"><a class="btn" :href="withBase('/integrations/traefik-forwardauth')">Setup guides</a></div>
        </div>
        <div class="doors">
          <a v-for="d in doors" :key="d.name" class="slot-box wide" :href="to(d.link)"><span><b>{{ d.name }}</b><span>{{ d.text }}</span></span><span class="door-apps"><img v-for="a in d.apps" :key="a" class="app-tile" :src="withBase(`/icons/${icons[a]}.webp`)" :alt="a" width="50" height="50"></span></a>
        </div>
      </div>
    </section>

    <section class="band">
      <div class="split">
        <div class="hero">
          <div class="kicker">Phone app</div>
          <h2>Your keys,<br><span>in your pocket.</span></h2>
          <p class="lede">Open your apps, see how well you are locked, and scan a code to sign in on another screen. For Android and iOS.</p>
          <div class="btns"><a class="btn" :href="withBase('/getting-started/mobile-app')">About the app</a></div>
        </div>
        <div class="app-phones">
          <img class="dark-only" src="/screenshots/mobile-app-home-dark.png" width="780" height="1695" loading="lazy" alt="Home in the app"><img class="light-only" src="/screenshots/mobile-app-home-light.png" width="780" height="1695" loading="lazy" alt="Home in the app">
          <img class="dark-only" src="/screenshots/mobile-app-approve-dark.png" width="780" height="1695" loading="lazy" alt="Approving a sign-in in the app"><img class="light-only" src="/screenshots/mobile-app-approve-light.png" width="780" height="1695" loading="lazy" alt="Approving a sign-in in the app">
        </div>
      </div>
    </section>

    <section class="band flip">
      <div class="split">
        <div class="hero">
          <div class="kicker">In the box</div>
          <h2>Nothing else<br><span>to run.</span></h2>
          <p class="lede">One container and one database file. Almost everything is set from the admin panel.</p>
        </div>
        <div class="tiles"><a v-for="t in tiles" :key="t.name" class="slot-box" :href="to(t.link)"><b>{{ t.name }}</b><span>{{ t.text }}</span></a></div>
      </div>
    </section>

    <section class="band">
      <div class="split">
        <div class="hero">
          <div class="kicker">Install</div>
          <h2>Three steps.<br><span>Then sign in.</span></h2>
          <p class="lede">Copy a compose file, set your addresses and a secret key, start it, and make your admin account.</p>
          <div class="btns"><a class="btn main" :href="withBase('/getting-started/installation')">Read the guide</a><a class="btn" href="https://github.com/chr0nzz/gatekeeper" target="_blank" rel="noopener">Star on GitHub</a></div>
        </div>
        <div class="steps">
          <CopyLine label="1. Get the compose file" :text="compose" />
          <CopyLine label="2. Make a secret key" text="openssl rand -hex 32" />
          <CopyLine label="3. Start it" text="docker compose up -d" />
        </div>
      </div>
    </section>

    <footer class="site-foot"><span>GateKeeper, free and open source</span><span><a :href="withBase('/getting-started/installation')">Docs</a><a :href="withBase('/reference/changelog')">Changelog</a><a href="https://github.com/chr0nzz/gatekeeper" target="_blank" rel="noopener">GitHub</a><a href="https://discord.gg/eUb9CyuqHC" target="_blank" rel="noopener">Discord</a></span></footer>
  </div>
</template>
