// Captures the documentation screenshots.
//
// Runs a real GateKeeper against a seeded database and photographs every page at
// two widths in both themes. See scripts/README.md for how to drive it.
//
//   node scripts/screenshots.mjs
//
// Environment:
//   PUBLIC_URL   public side, default http://localhost:18282
//   ADMIN_URL    admin side,  default http://localhost:18283
//   OUT_DIR      where PNGs are written, default docs/public/screenshots
//   COOKIES      JSON file holding {"user":"...","admin":"..."} session values
//   SETUP        1 photographs the setup of a new install instead, and makes its first admin

import puppeteer from 'puppeteer'
import fs from 'fs'
import path from 'path'

const PUBLIC = process.env.PUBLIC_URL || 'http://localhost:18282'
const ADMIN = process.env.ADMIN_URL || 'http://localhost:18283'
const OUT = process.env.OUT_DIR || 'docs/public/screenshots'
const COOKIES = process.env.COOKIES || 'cookies.json'

const SETUP = process.env.SETUP === '1'
const cookies = SETUP ? {} : JSON.parse(fs.readFileSync(COOKIES, 'utf8'))

const viewports = [
  { name: '', width: 1440, height: 900, scale: 2 },
  { name: '-mobile', width: 390, height: 844, scale: 2 },
]

const setupPages = [{ name: 'setup', url: ADMIN + '/setup', auth: null }]
const welcomePages = [{ name: 'welcome', url: ADMIN + '/', auth: 'admin' }]

const pages = [
  { name: 'login', url: PUBLIC + '/login', auth: null },
  { name: 'home', url: PUBLIC + '/', auth: 'user' },
  { name: 'security', url: PUBLIC + '/security', auth: 'user' },
  { name: 'devices', url: PUBLIC + '/devices', auth: 'user' },
  { name: 'today', url: ADMIN + '/', auth: 'admin' },
  { name: 'people', url: ADMIN + '/people', auth: 'admin', hover: 'tbody tr[data-search]:nth-child(5) td:nth-of-type(5) .slot' },
  { name: 'person', url: ADMIN + '/people', auth: 'admin', click: 'th[scope=row] a' },
  { name: 'apps', url: ADMIN + '/apps', auth: 'admin' },
  { name: 'app', url: ADMIN + '/apps/view?key=oidc%3Aimmich', auth: 'admin' },
  { name: 'rules', url: ADMIN + '/rules', auth: 'admin' },
  { name: 'log', url: ADMIN + '/log', auth: 'admin' },
  { name: 'system', url: ADMIN + '/system', auth: 'admin' },
]

const mobilePages = new Set(['login', 'home', 'today', 'people', 'setup', 'welcome'])

function wanted(page, viewport) {
  if (viewport.name === '-mobile') return mobilePages.has(page.name)
  return true
}

const wait = (ms) => new Promise((r) => setTimeout(r, ms))

// Closing a context occasionally races with the browser releasing it, which is
// not worth failing a capture run over.
async function closeQuietly(ctx) {
  try {
    await ctx.close()
  } catch {}
}

async function makeFirstAdmin() {
  const page = await fetch(ADMIN + '/setup')
  const csrf = (await page.text()).match(/name="csrf_token" value="([^"]+)"/)[1]
  const res = await fetch(ADMIN + '/setup', {
    method: 'POST',
    redirect: 'manual',
    headers: { Cookie: page.headers.getSetCookie()[0].split(';')[0] },
    body: new URLSearchParams({ csrf_token: csrf, email: 'alex@example.com', password: 'correct-horse-battery', confirm: 'correct-horse-battery' }),
  })
  const session = res.headers.getSetCookie().find((c) => c.startsWith('gk_admin='))
  if (!session) throw new Error('setup did not sign in, is this a new install?')
  cookies.admin = session.split(';')[0].slice('gk_admin='.length)
}

async function main() {
  fs.mkdirSync(OUT, { recursive: true })
  const browser = await puppeteer.launch({
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  })

  let taken = 0
  if (SETUP) {
    taken += await capture(browser, setupPages)
    await makeFirstAdmin()
    taken += await capture(browser, welcomePages)
  } else {
    taken += await capture(browser, pages)
  }

  await browser.close()
  console.log(`\n${taken} screenshots written to ${OUT}`)
}

async function capture(browser, list) {
  let taken = 0
  for (const theme of ['light', 'dark']) {
    for (const viewport of viewports) {
      for (const page of list) {
        if (!wanted(page, viewport)) continue

        // A fresh context per shot, so a signed-in session never leaks into the
        // public sign-in page capture.
        const ctx = browser.createBrowserContext
          ? await browser.createBrowserContext()
          : await browser.createIncognitoBrowserContext()
        const tab = await ctx.newPage()
        await tab.setViewport({
          width: viewport.width,
          height: viewport.height,
          deviceScaleFactor: viewport.scale,
          isMobile: viewport.name === '-mobile',
          hasTouch: viewport.name !== '',
        })

        // Headless Chrome reports no mouse, so the People hover card would never switch on.
        if (page.hover && viewport.name === '') {
          await tab.evaluateOnNewDocument(() => {
            const media = window.matchMedia.bind(window)
            window.matchMedia = (q) => (q.includes('hover: hover') ? { matches: true, media: q, addEventListener() {}, removeEventListener() {} } : media(q))
          })
        }

        const origin = page.url.startsWith(ADMIN) ? ADMIN : PUBLIC
        // The theme is read from local storage by an inline script on load.
        await tab.goto(origin + '/favicon.svg', { waitUntil: 'domcontentloaded' }).catch(() => {})
        await tab.evaluate((t) => localStorage.setItem('gk_theme', t), theme)

        if (page.auth === 'user') {
          await tab.setCookie({ name: 'gk_session', value: cookies.user, url: PUBLIC })
        } else if (page.auth === 'admin') {
          await tab.setCookie({ name: 'gk_admin', value: cookies.admin, url: ADMIN })
        }

        try {
          await tab.goto(page.url, { waitUntil: 'networkidle2', timeout: 20000 })
        } catch (err) {
          console.log(`skip ${page.name}${viewport.name} ${theme}: ${err.message}`)
          await closeQuietly(ctx)
          continue
        }
        if (page.click) {
          await Promise.all([tab.waitForNavigation({ waitUntil: 'networkidle2' }), tab.click(page.click)])
        }
        await wait(900)
        if (page.hover && viewport.name === '') {
          for (let i = 0; i < 5; i++) {
            await tab.mouse.move(0, 0)
            await tab.hover(page.hover)
            await wait(1000)
            if (await tab.$('.slot-card:not([hidden])')) break
          }
          await tab.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))))
        }

        const file = path.join(OUT, `${page.name}${viewport.name}-${theme}.png`)
        await tab.screenshot({ path: file, captureBeyondViewport: false })
        console.log(`${theme.padEnd(5)} ${(viewport.name || '-desktop').padEnd(9)} ${page.name}`)
        taken++
        await tab.close().catch(() => {})
        await closeQuietly(ctx)
      }
    }
  }
  return taken
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
