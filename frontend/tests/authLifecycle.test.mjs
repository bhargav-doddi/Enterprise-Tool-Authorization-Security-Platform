import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { extractApiError, validatePasswordStrength } from '../src/utils/passwordPolicy.js'
import {
  clearSessionState,
  getAccessToken,
  getCsrfToken,
  hasRefreshCandidate,
  setAccessToken,
  setCsrfToken,
} from '../src/services/authSession.js'
import { createApiClient, refreshAccessToken, registerAuthSessionCallbacks } from '../src/services/api.js'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const FRONTEND_DIR = path.resolve(__dirname, '..')

function makeMockStorage() {
  const map = new Map()
  return {
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => map.set(k, String(v)),
    removeItem: (k) => map.delete(k),
    _dump: () => Object.fromEntries(map.entries()),
  }
}

function setupMockBrowserEnv() {
  const localStorage = makeMockStorage()
  const sessionStorage = makeMockStorage()
  globalThis.window = { localStorage, sessionStorage }
  globalThis.document = { cookie: '' }
  return { localStorage, sessionStorage }
}

function buildMockAxiosHarness(handler) {
  const calls = []
  let reqInterceptor = null
  let resOnSuccess = null
  let resOnError = null

  const instance = async (config) => {
    let finalConfig = { ...config, headers: { ...(config.headers || {}) } }
    if (reqInterceptor) {
      finalConfig = await reqInterceptor(finalConfig)
    }
    calls.push({
      method: (finalConfig.method || 'GET').toUpperCase(),
      url: finalConfig.url,
      headers: { ...finalConfig.headers },
      withCredentials: finalConfig.withCredentials,
      data: finalConfig.data,
    })
    try {
      const response = await handler(finalConfig, calls.length)
      return resOnSuccess ? await resOnSuccess(response) : response
    } catch (err) {
      if (resOnError) {
        return await resOnError({ ...err, config: finalConfig })
      }
      throw err
    }
  }

  instance.post = (url, data, cfg = {}) => instance({ ...cfg, method: 'post', url, data })
  instance.get = (url, cfg = {}) => instance({ ...cfg, method: 'get', url })
  instance.delete = (url, cfg = {}) => instance({ ...cfg, method: 'delete', url })
  instance.put = (url, data, cfg = {}) => instance({ ...cfg, method: 'put', url, data })
  instance.interceptors = {
    request: {
      use: (fn) => {
        reqInterceptor = fn
      },
    },
    response: {
      use: (ok, err) => {
        resOnSuccess = ok
        resOnError = err
      },
    },
  }

  const fakeAxios = {
    create: () => instance,
  }
  return { fakeAxios, calls }
}

test('passwordPolicy enforces strength rules and formats 401/403/422/429/503 errors safely', () => {
  assert.equal(validatePasswordStrength('StrongPass!2026').valid, true)
  assert.equal(validatePasswordStrength('Short!1').valid, false)
  assert.equal(validatePasswordStrength('lowercase!2026').valid, false)
  assert.equal(validatePasswordStrength('UPPERCASE!2026').valid, false)
  assert.equal(validatePasswordStrength('NoDigitsHere!').valid, false)
  assert.equal(validatePasswordStrength('NoSpecial2026').valid, false)
  assert.equal(validatePasswordStrength('Has Space!2026').valid, false)

  assert.match(
    extractApiError({ response: { status: 503, data: {} } }),
    /unavailable/i
  )
  assert.match(
    extractApiError({ response: { status: 429, data: { detail: 'Rate limit exceeded.' } } }),
    /Rate limit exceeded/i
  )
  assert.equal(
    extractApiError({ response: { status: 422, data: { errors: [{ msg: 'Invalid email' }] } } }),
    'Invalid email'
  )
})

test('authSession keeps access tokens out of localStorage/sessionStorage and clears legacy keys', () => {
  const { localStorage, sessionStorage } = setupMockBrowserEnv()
  localStorage.setItem('etasp_token', 'legacy-leaked-token')
  localStorage.setItem('etasp_user', '{"username":"admin"}')

  setAccessToken('in-memory-access-jwt')
  setCsrfToken('csrf-header-token')

  assert.equal(getAccessToken(), 'in-memory-access-jwt')
  assert.equal(getCsrfToken(), 'csrf-header-token')
  assert.equal(hasRefreshCandidate(), true)

  // Legacy localStorage keys removed; access token NEVER written to localStorage or sessionStorage
  assert.equal(localStorage.getItem('etasp_token'), null)
  assert.equal(localStorage.getItem('etasp_user'), null)
  assert.equal(JSON.stringify(sessionStorage._dump()).includes('in-memory-access-jwt'), false)

  clearSessionState()
  assert.equal(getAccessToken(), null)
  assert.equal(getCsrfToken(), null)
  assert.equal(hasRefreshCandidate(), false)
})

test('api client performs single-flight refresh with credentials and CSRF header without infinite loops', async () => {
  setupMockBrowserEnv()
  setAccessToken('expired-access-1')
  setCsrfToken('csrf-1')

  let refreshCount = 0
  let expiredCalled = 0
  let refreshedUser = null

  registerAuthSessionCallbacks({
    onRefreshed: (data) => {
      refreshedUser = data.user
    },
    onExpired: () => {
      expiredCalled += 1
    },
  })

  const { fakeAxios, calls } = buildMockAxiosHarness(async (config) => {
    if (config.url === '/auth/refresh') {
      refreshCount += 1
      assert.equal(config.withCredentials, true)
      assert.equal(config.headers['X-CSRF-Token'], 'csrf-1')
      assert.equal(config.headers.Authorization, undefined)
      return {
        status: 200,
        headers: { 'x-csrf-token': 'csrf-2' },
        data: {
          access_token: 'fresh-access-2',
          expires_in: 900,
          user: { id: 1, username: 'admin', role_name: 'Admin' },
        },
      }
    }

    if (config.headers.Authorization === 'Bearer expired-access-1') {
      throw { response: { status: 401, data: { detail: 'Token expired' } } }
    }

    return {
      status: 200,
      headers: {},
      data: { ok: true, path: config.url },
    }
  })

  const client = createApiClient(fakeAxios)

  // Two simultaneous 401s coalesce into ONE /auth/refresh call (prevents concurrent rotation race)
  const [resA, resB] = await Promise.all([client.get('/users'), client.get('/auth/sessions')])
  assert.equal(resA.data.ok, true)
  assert.equal(resB.data.ok, true)
  assert.equal(refreshCount, 1)
  assert.equal(getAccessToken(), 'fresh-access-2')
  assert.equal(getCsrfToken(), 'csrf-2')
  assert.equal(refreshedUser.username, 'admin')
  assert.equal(expiredCalled, 0)

  // 403 and 503 NEVER trigger /auth/refresh
  const beforeCalls = calls.length
  const { fakeAxios: errAxios, calls: errCalls } = buildMockAxiosHarness(async (config) => {
    if (config.url === '/forbidden') throw { response: { status: 403, data: { detail: 'RBAC denied' } } }
    if (config.url === '/unavailable') throw { response: { status: 503, data: { detail: 'Redis down' } } }
    if (config.url === '/auth/refresh') throw { response: { status: 401, data: { detail: 'Revoked' } } }
    throw { response: { status: 401, data: { detail: 'Unauthorized' } } }
  })

  const errClient = createApiClient(errAxios)
  await assert.rejects(() => errClient.get('/forbidden'), (e) => e.response.status === 403)
  await assert.rejects(() => errClient.get('/unavailable'), (e) => e.response.status === 503)
  assert.equal(errCalls.filter((c) => c.url === '/auth/refresh').length, 0)

  // If /auth/refresh itself returns 401, it does NOT loop infinitely and clears session
  await assert.rejects(() => errClient.get('/protected'), (e) => e.response.status === 401)
  assert.equal(errCalls.filter((c) => c.url === '/auth/refresh').length, 1)
  assert.equal(expiredCalled, 1)
  assert.equal(getAccessToken(), null)
  assert.ok(beforeCalls >= 1)

  registerAuthSessionCallbacks({})
})

test('all Phase 3.7 auth pages, routes, and production bundle hygiene invariants hold', () => {
  const appSource = fs.readFileSync(path.join(FRONTEND_DIR, 'src', 'App.jsx'), 'utf8')
  for (const route of [
    '/login',
    '/register',
    '/verify-email',
    '/accept-invite',
    '/forgot-password',
    '/reset-password',
    'sessions',
  ]) {
    assert.ok(appSource.includes(route), `Missing route '${route}' in App.jsx`)
  }

  // Ensure RegisterPage never exposes role or account_status selection
  const registerSrc = fs.readFileSync(path.join(FRONTEND_DIR, 'src', 'pages', 'RegisterPage.jsx'), 'utf8')
  assert.equal(registerSrc.includes('<select'), false)
  assert.equal(registerSrc.includes('role_name'), false)
  assert.equal(registerSrc.includes('account_status'), false)

  // Ensure AcceptInvitationPage never allows selecting or submitting a role
  const inviteSrc = fs.readFileSync(path.join(FRONTEND_DIR, 'src', 'pages', 'AcceptInvitationPage.jsx'), 'utf8')
  assert.equal(inviteSrc.includes('<select'), false)
  assert.equal(inviteSrc.includes('role_name:'), false)

  // Ensure UserManagementPage does not include password creation form and supports secure re-invitation
  const usersSrc = fs.readFileSync(path.join(FRONTEND_DIR, 'src', 'pages', 'UserManagementPage.jsx'), 'utf8')
  assert.equal(usersSrc.includes("type=\"password\""), false)
  assert.ok(usersSrc.includes('inviteUser'))
  assert.ok(usersSrc.includes('approveUser'))
  assert.ok(usersSrc.includes('rejectUser'))
  assert.ok(usersSrc.includes('resendInvite'))
  assert.ok(usersSrc.includes('reinviteUser'))
  assert.ok(usersSrc.includes("u.account_status === 'rejected'"))
  assert.ok(usersSrc.includes('Re-invite'))

  const apiClientSrc = fs.readFileSync(path.join(FRONTEND_DIR, 'src', 'services', 'api.js'), 'utf8')
  assert.ok(apiClientSrc.includes('reinviteUser'))
  assert.ok(apiClientSrc.includes('/reinvite'))

  // Ensure LoginPage contains no demo credentials or dev credential helpers
  const loginSrc = fs.readFileSync(path.join(FRONTEND_DIR, 'src', 'pages', 'LoginPage.jsx'), 'utf8')
  assert.equal(loginSrc.includes('DevDemoCredentials'), false)
  assert.equal(loginSrc.includes('VITE_SHOW_DEMO_CREDENTIALS'), false)
  assert.equal(loginSrc.includes('Local Development Demo Accounts'), false)
  assert.equal(/AdminPass|AnalystPass|RedTeamPass|ViewerPass/i.test(loginSrc), false)

  // Verify production dist (if built) contains ZERO demo passwords or demo helpers
  const distDir = path.join(FRONTEND_DIR, 'dist')
  if (fs.existsSync(distDir)) {
    const jsFiles = fs.readdirSync(path.join(distDir, 'assets')).filter((f) => f.endsWith('.js'))
    const bundle = jsFiles.map((f) => fs.readFileSync(path.join(distDir, 'assets', f), 'utf8')).join('')
    assert.equal(/AdminPass|AnalystPass|RedTeamPass|ViewerPass/i.test(bundle), false, 'Demo credential leaked into production bundle!')
    assert.equal(bundle.includes('VITE_SHOW_DEMO_CREDENTIALS'), false)
  }
})

test('frontend/vercel.json configures SPA fallback to /index.html and defensive headers', () => {
  const vercelPath = path.join(FRONTEND_DIR, 'vercel.json')
  assert.equal(fs.existsSync(vercelPath), true, 'frontend/vercel.json is missing')
  const config = JSON.parse(fs.readFileSync(vercelPath, 'utf8'))

  assert.ok(Array.isArray(config.rewrites) && config.rewrites.length >= 1)
  const spaRule = config.rewrites.find((r) => r.destination === '/index.html')
  assert.ok(spaRule, 'Missing SPA rewrite rule targeting /index.html')

  // Convert Vercel path regex pattern (e.g. /((?!assets/).*)) to JS RegExp and test all SPA routes
  const patternBody = spaRule.source.replace(/^\//, '')
  const regex = new RegExp(`^/${patternBody}$`)
  for (const route of [
    '/',
    '/login',
    '/register',
    '/verify-email',
    '/accept-invite',
    '/forgot-password',
    '/reset-password',
    '/sessions',
    '/users',
    '/approvals',
  ]) {
    assert.equal(regex.test(route), true, `SPA rewrite pattern failed to match route '${route}'`)
  }
  assert.equal(regex.test('/assets/missing.js'), false, 'Static assets path should not rewrite to /index.html')

  assert.ok(Array.isArray(config.headers) && config.headers.length >= 1)
  const headerKeys = new Set(config.headers[0].headers.map((h) => h.key))
  assert.equal(headerKeys.has('X-Content-Type-Options'), true)
  assert.equal(headerKeys.has('X-Frame-Options'), true)
  assert.equal(headerKeys.has('Referrer-Policy'), true)
})

test('production SPA routing, Nginx fallback, ProtectedRoute, and API credential settings align', () => {
  // 1. Nginx container fallback & API reverse proxy headers
  const nginxConf = fs.readFileSync(
    path.resolve(FRONTEND_DIR, '..', 'deployment', 'nginx.conf'),
    'utf8'
  )
  assert.ok(nginxConf.includes('try_files $uri $uri/ /index.html;'))
  assert.ok(nginxConf.includes('location /api/'))
  assert.ok(nginxConf.includes('X-Forwarded-For'))
  assert.ok(nginxConf.includes('X-Forwarded-Proto'))

  // 2. React Router public vs ProtectedRoute boundary and wildcard fallback
  const appSrc = fs.readFileSync(path.join(FRONTEND_DIR, 'src', 'App.jsx'), 'utf8')
  assert.ok(appSrc.includes('if (!user) return <Navigate to="/login" replace />'))
  assert.ok(appSrc.includes('<ProtectedRoute>'))
  assert.ok(appSrc.includes('<Route path="*" element={<Navigate to="/" replace />} />'))

  // Ensure protected routes live inside the <ProtectedRoute> layout block
  const protectedStart = appSrc.indexOf('<ProtectedRoute>')
  const wildcardIdx = appSrc.indexOf('<Route path="*"')
  assert.ok(protectedStart > 0 && wildcardIdx > protectedStart)
  for (const protectedRoute of ['sessions', 'users', 'approvals', 'settings']) {
    const idx = appSrc.indexOf(`path="${protectedRoute}"`)
    assert.ok(idx > protectedStart && idx < wildcardIdx, `Route '${protectedRoute}' must be inside ProtectedRoute`)
  }

  // 3. LoginPage does NOT contain demo credentials or demo helper components
  const loginSrc = fs.readFileSync(path.join(FRONTEND_DIR, 'src', 'pages', 'LoginPage.jsx'), 'utf8')
  assert.equal(loginSrc.includes('DevDemoCredentials'), false)
  assert.equal(loginSrc.includes('VITE_SHOW_DEMO_CREDENTIALS'), false)
  assert.equal(loginSrc.includes('Local Development Demo Accounts'), false)

  // 4. API client configures VITE_API_BASE_URL and withCredentials: true
  const apiSrc = fs.readFileSync(path.join(FRONTEND_DIR, 'src', 'services', 'api.js'), 'utf8')
  assert.ok(apiSrc.includes('VITE_API_BASE_URL'))
  assert.ok(apiSrc.includes('withCredentials: true'))
})

test('frontend uses React.lazy route code splitting and keeps production chunks under 500 kB', () => {
  const appSrc = fs.readFileSync(path.join(FRONTEND_DIR, 'src', 'App.jsx'), 'utf8')
  assert.ok(appSrc.includes('lazy('))
  assert.ok(appSrc.includes('<Suspense'))

  const pageLazyMatches = appSrc.match(/lazy\(\(\) => import\('\.\/pages\/[A-Za-z]+Page'\)\)/g) || []
  assert.equal(pageLazyMatches.length, 23, 'Expected all 23 route page components to be lazy-loaded')

  const distDir = path.join(FRONTEND_DIR, 'dist')
  if (fs.existsSync(distDir)) {
    const indexHtml = fs.readFileSync(path.join(distDir, 'index.html'), 'utf8')
    assert.equal(indexHtml.includes('charts-vendor'), false, 'Charts chunk should not be preloaded on initial entry')

    const assetsDir = path.join(distDir, 'assets')
    const jsFiles = fs.readdirSync(assetsDir).filter((f) => f.endsWith('.js'))
    assert.ok(jsFiles.length >= 25, 'Expected split route and vendor chunks in dist/assets')
    for (const file of jsFiles) {
      const sizeKb = fs.statSync(path.join(assetsDir, file)).size / 1024
      assert.ok(sizeKb < 500, `Chunk ${file} (${sizeKb.toFixed(2)} kB) exceeds 500 kB limit`)
    }
  }
})
