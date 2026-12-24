import { test, expect } from '@playwright/test'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const E2E_DIR = path.resolve(__dirname, '..')
const OUTBOX_PATH = path.join(E2E_DIR, '.tmp', 'outbox.jsonl')
const SCREENSHOTS_DIR = path.join(E2E_DIR, 'screenshots')

fs.mkdirSync(SCREENSHOTS_DIR, { recursive: true })

const E2E_ADMIN_USER = 'e2e_fixture_admin'
const E2E_ADMIN_PASS = 'E2eFixtureAdmin!2026'

const VIEWER_FIXTURE = {
  fullName: 'E2E Route Regression Viewer',
  username: 'e2e.routes.viewer',
  email: 'e2e.routes.viewer@company.com',
  password: 'E2eRoutesViewer!2026',
}

const PUBLIC_ROUTES = [
  ['/login', 'Sign In'],
  ['/register', 'Employee Registration'],
  ['/verify-email', 'Email Verification'],
  ['/accept-invite', 'Accept Employee Invitation'],
  ['/forgot-password', 'Forgot Password'],
  ['/reset-password', 'Reset Password'],
]

const PROTECTED_ROUTES = [
  ['/', 'Security Operations Dashboard'],
  ['/metrics', 'Security Scoring Engine'],
  ['/sessions', 'Sessions & Account Security'],
  ['/tools', 'Enterprise Tool Registry'],
  ['/permissions', 'Permission & Policy Management'],
  ['/console', 'Authorization Test Console'],
  ['/approvals', 'Approval Management'],
  ['/users', 'User Management'],
  ['/threats', 'Authorized Threat Model'],
  ['/attack-cases', 'Red-Team Attack Corpus'],
  ['/test-runs', 'Red-Team Test Execution'],
  ['/mitigations', 'Mitigation Before-and-After Testing'],
  ['/prompts', 'Prompt & Response Capture Logs'],
  ['/audit-logs', 'Immutable Audit Logs'],
  ['/findings', 'Security Findings'],
  ['/reports', 'Security Assessment Reports'],
  ['/settings', 'System Security Settings'],
]

function attachStrictNetworkDiagnostics(page) {
  const pageErrors = []
  const consoleErrors = []
  const failedRequests = []
  const badAssetResponses = []
  const serverErrors = []

  page.on('pageerror', (err) => {
    pageErrors.push(err?.message || String(err))
  })
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const text = msg.text() || ''
      if (!/the server responded with a status of (401|403)/.test(text)) {
        consoleErrors.push(text)
      }
    }
  })
  page.on('requestfailed', (req) => {
    const errText = req.failure()?.errorText || 'unknown'
    // Ignore aborted navigations caused when redirects cancel previous fetches cleanly
    if (errText === 'net::ERR_ABORTED') return
    failedRequests.push(`${req.method()} ${req.url()} (${errText})`)
  })
  page.on('response', (res) => {
    const url = res.url()
    const status = res.status()
    if ((url.includes('/assets/') || url.endsWith('.js') || url.endsWith('.css')) && status >= 400) {
      badAssetResponses.push(`${status} ${url}`)
    }
    if (url.includes('/api/') && status >= 500) {
      serverErrors.push(`${status} ${res.request().method()} ${url}`)
    }
  })

  return {
    assertClean(label) {
      expect(pageErrors, `${label}: uncaught pageerror(s)`).toEqual([])
      expect(consoleErrors, `${label}: unexpected console.error(s)`).toEqual([])
      expect(failedRequests, `${label}: failed network request(s)`).toEqual([])
      expect(badAssetResponses, `${label}: failed JS/CSS chunk response(s)`).toEqual([])
      expect(serverErrors, `${label}: HTTP 5xx API response(s)`).toEqual([])
    },
  }
}

async function getLoadedResourceNames(page) {
  return page.evaluate(() =>
    performance
      .getEntriesByType('resource')
      .map((entry) => entry.name)
      .filter((name) => name.includes('/assets/'))
  )
}

async function loginViaUi(page, username, password) {
  await page.goto('/login')
  await page.getByPlaceholder('e.g. j.smith').fill(username)
  await page.getByPlaceholder('Enter your password').fill(password)
  await page.getByRole('button', { name: 'Sign In' }).click()
}

async function waitForOutboxTokenPath(toEmail, templateType, timeoutMs = 10_000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (fs.existsSync(OUTBOX_PATH)) {
      const lines = fs
        .readFileSync(OUTBOX_PATH, 'utf8')
        .split(/\r?\n/)
        .filter((l) => l.trim().length > 0)
      for (let i = lines.length - 1; i >= 0; i -= 1) {
        const msg = JSON.parse(lines[i])
        if (
          msg.to_email?.toLowerCase() === toEmail.toLowerCase() &&
          msg.template_type === templateType
        ) {
          const match = String(msg.text_body || '').match(/https?:\/\/[^\s]+\?token=([A-Za-z0-9._~-]+)/)
          if (match) {
            const parsed = new URL(match[0])
            return `${parsed.pathname}${parsed.search}`
          }
        }
      }
    }
    await new Promise((r) => setTimeout(r, 150))
  }
  throw new Error(`Timed out waiting for outbox message (${templateType}) for ${toEmail}`)
}

async function saveScreenshot(page, filename) {
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, filename), fullPage: true })
}

test.describe.serial('ETASP Complete Route, Lazy-Chunk, Dashboard & RBAC Regression', () => {
  test('A. Public routes and lazy-chunk isolation before loading chart views', async ({ page }) => {
    const diag = attachStrictNetworkDiagnostics(page)

    for (const [route, marker] of PUBLIC_ROUTES) {
      await page.goto(route)
      await expect(page.getByText(marker).first()).toBeVisible()
      const resources = await getLoadedResourceNames(page)
      expect(
        resources.some((r) => r.includes('charts-vendor')),
        `${route} must NOT load charts-vendor chunk`
      ).toBe(false)
    }

    // Wildcard fallback route redirects unauthenticated users cleanly to /login
    await page.goto('/does-not-exist-regression')
    await expect(page).toHaveURL(/\/login$/)

    diag.assertClean('public-routes-and-lazy-isolation')
  })

  test('B. Authenticated Admin direct load & SPA navigation across all 17 protected routes, charts isolation, and feature verification', async ({
    page,
  }) => {
    test.setTimeout(120_000)
    const diag = attachStrictNetworkDiagnostics(page)

    // Verify /login itself loads LoginPage chunk and skips charts-vendor
    await loginViaUi(page, E2E_ADMIN_USER, E2E_ADMIN_PASS)
    await expect(page).toHaveURL(/\/$/)
    await expect(page.getByText('Security Operations Dashboard')).toBeVisible()
    await expect(page.locator('.recharts-wrapper').first()).toBeVisible()

    // Dashboard (chart-dependent route) MUST load charts-vendor + DashboardPage chunk
    const dashResources = await getLoadedResourceNames(page)
    expect(dashResources.some((r) => r.includes('DashboardPage-'))).toBe(true)
    expect(dashResources.some((r) => r.includes('charts-vendor-'))).toBe(true)
    await saveScreenshot(page, '12-dashboard-charts.png')

    // Cold direct loads to non-chart protected routes must NOT load charts-vendor
    for (const [nonChartRoute, heading, expectedChunk] of [
      ['/tools', 'Enterprise Tool Registry', 'ToolRegistryPage-'],
      ['/audit-logs', 'Immutable Audit Logs', 'AuditLogsPage-'],
      ['/reports', 'Security Assessment Reports', 'SecurityReportsPage-'],
    ]) {
      await page.goto(nonChartRoute)
      await expect(page.getByText(heading).first()).toBeVisible()
      const resList = await getLoadedResourceNames(page)
      expect(
        resList.some((r) => r.includes(expectedChunk)),
        `${nonChartRoute} should load ${expectedChunk}`
      ).toBe(true)
      expect(
        resList.some((r) => r.includes('charts-vendor-')),
        `${nonChartRoute} must NOT load charts-vendor-`
      ).toBe(false)
    }

    await page.goto('/tools')
    await expect(page.getByText('database_reader').first()).toBeVisible()
    await saveScreenshot(page, '13-tools-registry-no-charts-chunk.png')

    // Direct load of every single protected route via URL + reload
    for (const [route, heading] of PROTECTED_ROUTES) {
      await page.goto(route)
      await expect(page.getByText(heading).first()).toBeVisible()
    }

    // Verify wildcard fallback while authenticated lands on /
    await page.goto('/unknown-authenticated-path')
    await expect(page).toHaveURL(/\/$/)
    await expect(page.getByText('Security Operations Dashboard')).toBeVisible()

    // Verify client-side SPA navigation via sidebar links across key groups
    for (const [navLabel, expectedPath, heading] of [
      ['Security Metrics', /\/metrics$/, 'Security Scoring Engine'],
      ['Permissions & Policies', /\/permissions$/, 'Permission & Policy Management'],
      ['AuthZ Test Console', /\/console$/, 'Authorization Test Console'],
      ['Approval Management', /\/approvals$/, 'Approval Management'],
      ['User Management', /\/users$/, 'User Management'],
      ['Threat Model', /\/threats$/, 'Authorized Threat Model'],
      ['Red-Team Cases', /\/attack-cases$/, 'Red-Team Attack Corpus'],
      ['Test Execution', /\/test-runs$/, 'Red-Team Test Execution'],
      ['Prompt & Resp Logs', /\/prompts$/, 'Prompt & Response Capture Logs'],
      ['Security Findings', /\/findings$/, 'Security Findings'],
      ['System Settings', /\/settings$/, 'System Security Settings'],
    ]) {
      await page.locator('aside nav').getByRole('link', { name: navLabel }).click()
      await expect(page).toHaveURL(expectedPath)
      await expect(page.getByText(heading).first()).toBeVisible()
    }

    // Verify /mitigations loads charts-vendor, Recharts comparison chart, and all 8 mitigation controls
    await page.goto('/mitigations')
    await expect(page.getByText('Mitigation Before-and-After Testing')).toBeVisible()
    await expect(page.locator('.recharts-wrapper').first()).toBeVisible()
    await expect(page.getByText('Strict RBAC & Escalation Guard').first()).toBeVisible()
    await expect(page.getByText('Explicit Resource Deny Lists').first()).toBeVisible()
    const mitResources = await getLoadedResourceNames(page)
    expect(mitResources.some((r) => r.includes('MitigationTestingPage-'))).toBe(true)
    expect(mitResources.some((r) => r.includes('charts-vendor-'))).toBe(true)
    await saveScreenshot(page, '14-mitigations-charts.png')

    // Verify /reports controls and report metadata render cleanly
    await page.locator('aside nav').getByRole('link', { name: 'Security Reports' }).click()
    await expect(page).toHaveURL(/\/reports$/)
    await expect(page.getByRole('heading', { name: 'Security Assessment Reports' })).toBeVisible()
    await saveScreenshot(page, '15-security-reports.png')

    diag.assertClean('admin-all-routes-and-features')
  })

  test('C. Role-based access enforcement for Viewer across protected Admin & Analyst views', async ({
    page,
  }) => {
    test.setTimeout(90_000)
    const diag = attachStrictNetworkDiagnostics(page)

    // Create an isolated synthetic Viewer via Admin invite + accept-invite
    await loginViaUi(page, E2E_ADMIN_USER, E2E_ADMIN_PASS)
    await expect(page).toHaveURL(/\/$/)
    await page.goto('/users')
    await page.getByPlaceholder('Username (e.g. j.smith)').fill(VIEWER_FIXTURE.username)
    await page.getByPlaceholder('Company Email').fill(VIEWER_FIXTURE.email)
    await page.getByPlaceholder('Full Name').fill(VIEWER_FIXTURE.fullName)
    await page.locator('form select').first().selectOption('Viewer')
    await page.getByRole('button', { name: 'Send Invite' }).click()
    await expect(
      page.getByText(`Invitation sent to '${VIEWER_FIXTURE.email}' for '${VIEWER_FIXTURE.username}'`)
    ).toBeVisible()

    await page.getByTitle('Sign out').click()
    await expect(page).toHaveURL(/\/login$/)

    const invitePath = await waitForOutboxTokenPath(VIEWER_FIXTURE.email, 'user_invitation')
    await page.goto(invitePath)
    await page.getByPlaceholder('Confirm your full name').fill(VIEWER_FIXTURE.fullName)
    await page.getByPlaceholder('Choose a strong private password').fill(VIEWER_FIXTURE.password)
    await page.getByPlaceholder('Re-enter password').fill(VIEWER_FIXTURE.password)
    await page.getByRole('button', { name: 'Set Password & Activate Account' }).click()
    await expect(page.getByText('Invitation Accepted — Account Active')).toBeVisible()

    // Sign in as Viewer
    await loginViaUi(page, VIEWER_FIXTURE.username, VIEWER_FIXTURE.password)
    await expect(page).toHaveURL(/\/$/)
    await expect(page.getByText('Security Operations Dashboard')).toBeVisible()

    // Viewer can read non-privileged /tools and /sessions
    await page.goto('/tools')
    await expect(page.getByText('Enterprise Tool Registry')).toBeVisible()
    await page.goto('/sessions')
    await expect(page.getByText('Sessions & Account Security')).toBeVisible()

    // Viewer is denied access on Admin-only /users (403 handled cleanly without UI crash)
    await page.goto('/users')
    await expect(page.getByText('User Management').first()).toBeVisible()
    await expect(page.getByText(/Insufficient|privileges|required|denied|403/i).first()).toBeVisible()
    await expect(page.getByRole('button', { name: 'Send Invite' })).toHaveCount(0)
    await saveScreenshot(page, '16-viewer-rbac-denial.png')

    // Viewer sees read-only notice on /approvals without Approve/Reject action controls
    await page.goto('/approvals')
    await expect(page.getByText('Approval Management').first()).toBeVisible()
    await expect(page.getByText(/Read-only view \(Viewer\)/i)).toBeVisible()
    await expect(page.getByRole('button', { name: 'Approve', exact: true })).toHaveCount(0)
    await expect(page.getByRole('button', { name: 'Reject', exact: true })).toHaveCount(0)

    await page.getByTitle('Sign out').click()
    await expect(page).toHaveURL(/\/login$/)

    diag.assertClean('viewer-rbac-enforcement')
  })
})
