import { defineConfig } from 'vitepress'
export default defineConfig({
  title: 'GateKeeper',
  description: 'One sign-in for everything you run at home.',

  head: [
    ['link', { rel: 'icon', href: '/favicon.svg', type: 'image/svg+xml' }],
    ['link', { rel: 'preload', href: '/fonts/schibsted-grotesk-latin-wght-normal.woff2', as: 'font', type: 'font/woff2', crossorigin: '' }],
    ['meta', { name: 'theme-color', content: '#0a1a1c' }],
  ],

  vite: {
    server: {
      allowedHosts: ['gatekeeper.xyzlab.dev'],
    },
  },

  themeConfig: {
    logo: '/favicon.svg',
    siteTitle: 'GateKeeper',

    sidebar: [
      {
        text: 'Start',
        items: [
          { text: 'Install', link: '/getting-started/installation' },
          { text: 'First sign-in', link: '/getting-started/first-login' },
          { text: 'Settings file', link: '/getting-started/configuration' },
          { text: 'Android and iPhone', link: '/getting-started/mobile-app' },
          { text: 'Browser app', link: '/getting-started/pwa' },
          { text: 'Screenshots', link: '/screenshots' },
        ],
      },
      {
        text: 'Signing in',
        items: [
          { text: 'Passkeys', link: '/auth/passkeys' },
          { text: 'Password and code', link: '/auth/password-otp' },
          { text: 'Email code only', link: '/auth/passwordless' },
          { text: 'Authenticator', link: '/auth/totp' },
          { text: 'Recovery codes', link: '/auth/totp-recovery' },
          { text: 'Phone QR', link: '/auth/qr-login' },
          { text: 'Forgot password', link: '/auth/password-recovery' },
          { text: 'Change password', link: '/auth/password-change' },
          { text: 'Your pages', link: '/auth/profile' },
        ],
      },
      {
        text: 'Connect apps',
        items: [
          { text: 'OIDC', link: '/oidc/provider' },
          { text: 'OIDC apps', link: '/admin/oidc-apps' },
          { text: 'Extra claims', link: '/admin/custom-claims' },
          { text: 'OIDC examples', link: '/integrations/oidc-client-examples' },
          { text: 'Traefik', link: '/integrations/traefik-forwardauth' },
          { text: 'Caddy', link: '/integrations/caddy' },
          { text: 'Nginx', link: '/integrations/nginx' },
          { text: 'Apps on another domain', link: '/integrations/cross-domain' },
          { text: 'A full example', link: '/integrations/example-app' },
        ],
      },
      {
        text: 'App guides',
        collapsed: true,
        items: [
          { text: 'All apps', link: '/integrations/apps' },
          { text: 'Audiobookshelf', link: '/integrations/audiobookshelf' },
          { text: 'Dozzle', link: '/integrations/dozzle' },
          { text: 'Gitea and Forgejo', link: '/integrations/gitea' },
          { text: 'Grafana', link: '/integrations/grafana' },
          { text: 'Home Assistant', link: '/integrations/home-assistant' },
          { text: 'Immich', link: '/integrations/immich' },
          { text: 'Komodo', link: '/integrations/komodo' },
          { text: 'Nextcloud', link: '/integrations/nextcloud' },
          { text: 'Paperless-ngx', link: '/integrations/paperless' },
          { text: 'Portainer', link: '/integrations/portainer' },
          { text: 'Proxmox VE', link: '/integrations/proxmox' },
          { text: 'Sonarr and Radarr', link: '/integrations/servarr' },
          { text: 'Traefik dashboard', link: '/integrations/traefik-dashboard' },
          { text: 'Traefik Manager', link: '/integrations/traefik-manager' },
          { text: 'Uptime Kuma', link: '/integrations/uptime-kuma' },
          { text: 'Vaultwarden', link: '/integrations/vaultwarden' },
        ],
      },
      {
        text: 'Run it',
        items: [
          { text: 'People', link: '/admin/people' },
          { text: 'Groups', link: '/admin/groups' },
          { text: 'Invites', link: '/admin/invites' },
          { text: 'Sign-up', link: '/admin/sign-up' },
          { text: 'Apps and keys', link: '/admin/apps' },
          { text: 'Rules', link: '/admin/rules' },
          { text: 'Log', link: '/admin/log' },
          { text: 'System', link: '/admin/system' },
          { text: 'Social login', link: '/admin/social-login' },
          { text: 'Notifications', link: '/admin/notifications' },
          { text: 'Backups', link: '/admin/backups' },
          { text: 'API key', link: '/admin/api-key' },
        ],
      },
      {
        text: 'Security',
        items: [
          { text: 'Overview', link: '/security/overview' },
          { text: 'Passwords', link: '/security/password-policy' },
          { text: 'Sessions', link: '/security/session-security' },
          { text: 'Email codes', link: '/security/otp-security' },
          { text: 'Authenticator', link: '/security/totp-security' },
          { text: 'Rate limits', link: '/security/rate-limiting' },
          { text: 'OIDC', link: '/security/oidc-security' },
          { text: 'App privacy', link: '/privacy' },
        ],
      },
      {
        text: 'Reference',
        items: [
          { text: 'Environment variables', link: '/reference/env-vars' },
          { text: 'Database', link: '/reference/database-schema' },
          { text: 'API', link: '/reference/api' },
          { text: 'Changelog', link: '/reference/changelog' },
        ],
      },
    ],

    socialLinks: [
      { icon: 'github', link: 'https://github.com/chr0nzz/gatekeeper' },
    ],

    outline: { label: 'On this page' },

    notFound: { title: 'Nothing here', quote: 'The page may have moved.', linkText: 'Go home' },

    search: {
      provider: 'local',
      options: {
        _render(src, env, md) {
          const html = md.render(src, env)
          const { title, sub, search } = env.frontmatter ?? {}
          if (search === false) return ''
          return title ? md.render('# ' + [title, sub].filter(Boolean).join(' '), {}) + html : html
        },
      },
    },

    editLink: {
      pattern: 'https://github.com/chr0nzz/gatekeeper/edit/main/docs/:path',
      text: 'Edit this page on GitHub',
    },
  },
})
