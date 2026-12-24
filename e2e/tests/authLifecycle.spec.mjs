import { test, expect } from '@playwright/test'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const E2E_DIR = path.resolve(__dirname, '..')
const OUTBOX_PATH = path.join(E2E_DIR, '.tmp', 'outbox.jsonl')
const SCREENSHOTS_DIR = path.join(E2E_DIR, 'screenshots')

fs.mkdirSync(SCREENSHOTS_DIR, { recursive: true })

// Synthetic E2E-only test credentials created inside isolated e2e/.tmp/etasp_e2e.db
const E2E_ADMIN_USER = 'e2e_fixture_admin'
const E2E_ADMIN_PASS = 'E2eFixtureAdmin!2026'

const SELF_REG_USER = {
  fullName: 'E2E Registered Employee',
  username: 'e2e.selfreg',
  email: 'e2e.selfreg@company.com',
  password: 'E2eSelfReg!2026',
}

const INVITED_USER = {
  fullName: 'E2E Invited Analyst',
  username: 'e2e.invited',
  email: 'e2e.invited@company.com',
  role: 'Security Analyst',
  initialPassword: 'E2eInviteInit!2026',
  resetPassword: 'E2eInviteReset!2026',
  changedPassword: 'E2eInviteChanged!2026',
}

function attachBrowserDiagnostics(page) {
  const pageErrors = []
  const unexpectedConsoleErrors = []
  const expectedHttpAuthConsoleNoise = []

  page.on('pageerror', (err) => {
    pageErrors.push(err?.message || String(err))
  })
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      const text = msg.text() || ''
      if (/the server responded with a status of (401|403)/.test(text)) {
        expectedHttpAuthConsoleNoise.push(text)
      } else {
        unexpectedConsoleErrors.push(text)
      }
    }
  })

  return {
    pageErrors,
    unexpectedConsoleErrors,
    expectedHttpAuthConsoleNoise,
    assertClean(label) {
      expect(pageErrors, `${label}: uncaught pageerror(s)`).toEqual([])
      expect(unexpectedConsoleErrors, `${label}: unexpected console.error(s)`).toEqual([])
    },
  }
}

async function saveScreenshot(page, filename) {
  await page.screenshot({ path: path.join(SCREENSHOTS_DIR, filename), fullPage: true })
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

async function loginViaUi(page, username, password) {
  await page.goto('/login')
  await page.getByPlaceholder('e.g. j.smith').fill(username)
  await page.getByPlaceholder('Enter your password').fill(password)
  await page.getByRole('button', { name: 'Sign In' }).click()
}

test.describe.serial('ETASP Isolated Playwright E2E Auth & SPA Lifecycle', () => {
  test('1. Protected routes, direct SPA navigation, page refresh, and production demo-banner hygiene', async ({
    page,
  }) => {
    const diag = attachBrowserDiagnostics(page)

    // Protected routes must redirect unauthenticated users to /login
    for (const protectedPath of ['/', '/sessions', '/users', '/approvals']) {
      await page.goto(protectedPath)
      await expect(page).toHaveURL(/\/login$/)
      await expect(page.getByRole('button', { name: 'Sign In' })).toBeVisible()
    }

    // Login page must NEVER expose demo credentials banner or demo account hints
    await expect(page.getByText('Local Development Demo Accounts')).toHaveCount(0)
    await expect(page.getByText(/AdminPass!2026|AnalystPass!2026|RedTeamPass!2026|ViewerPass!2026/)).toHaveCount(0)
    await saveScreenshot(page, '01-login-production-no-demo.png')

    // Direct navigation & browser refresh across public SPA routes
    for (const [route, heading] of [
      ['/register', 'Employee Registration'],
      ['/verify-email', 'Email Verification'],
      ['/accept-invite', 'Accept Employee Invitation'],
      ['/forgot-password', 'Forgot Password'],
      ['/reset-password', 'Reset Password'],
    ]) {
      await page.goto(route)
      await expect(page.getByText(heading).first()).toBeVisible()
      await page.reload()
      await expect(page.getByText(heading).first()).toBeVisible()
    }

    diag.assertClean('test-1')
  })

  test('2. Login, HttpOnly+Secure cookie attributes, token storage hygiene, refresh rotation on reload, CSRF header, and logout', async ({
    page,
    context,
  }) => {
    const diag = attachBrowserDiagnostics(page)
    const csrfHeadersObserved = new Map()

    page.on('request', (req) => {
      const url = req.url()
      if (url.includes('/api/v1/auth/refresh') || url.includes('/api/v1/auth/logout')) {
        const hdrs = req.headers()
        csrfHeadersObserved.set(new URL(url).pathname, hdrs['x-csrf-token'] || '')
      }
    })

    await loginViaUi(page, E2E_ADMIN_USER, E2E_ADMIN_PASS)
    await expect(page).toHaveURL(/\/$/)
    await expect(page.getByText(E2E_ADMIN_USER).first()).toBeVisible()
    await saveScreenshot(page, '02-authenticated-dashboard.png')

    // Verify refresh cookie is HttpOnly, Secure, SameSite=None, Path=/api/v1/auth
    const initialCookies = await context.cookies()
    const initialRefresh = initialCookies.find((c) => c.name === 'etasp_refresh_token')
    expect(initialRefresh).toBeTruthy()
    expect(initialRefresh.httpOnly).toBe(true)
    expect(initialRefresh.secure).toBe(true)
    expect(initialRefresh.sameSite).toBe('None')
    expect(initialRefresh.path).toBe('/api/v1/auth')

    const initialCsrf = initialCookies.find((c) => c.name === 'etasp_csrf_token')
    expect(initialCsrf).toBeTruthy()
    expect(initialCsrf.secure).toBe(true)
    expect(initialCsrf.httpOnly).toBe(false)

    // Verify refresh token is invisible to JS and access JWT is absent from Web Storage
    const storageCheck = await page.evaluate(() => {
      const ls = Object.fromEntries(
        Object.keys(window.localStorage).map((k) => [k, window.localStorage.getItem(k)])
      )
      const ss = Object.fromEntries(
        Object.keys(window.sessionStorage).map((k) => [k, window.sessionStorage.getItem(k)])
      )
      return {
        docCookie: document.cookie,
        localStorageDump: JSON.stringify(ls),
        sessionStorageDump: JSON.stringify(ss),
      }
    })
    expect(storageCheck.docCookie).not.toContain('etasp_refresh_token')
    expect(storageCheck.docCookie).toContain('etasp_csrf_token')
    expect(storageCheck.localStorageDump).not.toContain('eyJ')
    expect(storageCheck.localStorageDump).not.toContain('etasp_token')
    expect(storageCheck.sessionStorageDump).not.toContain('eyJ')

    // Direct SPA navigation to /sessions + browser reload triggers automatic refresh-token rotation
    await page.goto('/sessions')
    await expect(page.getByText('Sessions & Account Security')).toBeVisible()

    const refreshResponsePromise = page.waitForResponse(
      (res) => res.url().includes('/api/v1/auth/refresh') && res.request().method() === 'POST'
    )
    await page.reload()
    const refreshResponse = await refreshResponsePromise
    expect(refreshResponse.status()).toBe(200)
    await expect(page.getByText('Sessions & Account Security')).toBeVisible()
    await saveScreenshot(page, '03-sessions-after-refresh-rotation.png')

    // Verify CSRF header was sent on refresh AND refresh cookie value rotated
    expect((csrfHeadersObserved.get('/api/v1/auth/refresh') || '').length).toBeGreaterThan(10)
    const rotatedCookies = await context.cookies()
    const rotatedRefresh = rotatedCookies.find((c) => c.name === 'etasp_refresh_token')
    expect(rotatedRefresh).toBeTruthy()
    expect(rotatedRefresh.value).not.toBe(initialRefresh.value)

    // Logout via UI -> sends CSRF header, clears refresh cookie, redirects to /login
    const logoutResponsePromise = page.waitForResponse(
      (res) => res.url().includes('/api/v1/auth/logout') && res.request().method() === 'POST'
    )
    await page.getByTitle('Sign out').click()
    const logoutResponse = await logoutResponsePromise
    expect(logoutResponse.status()).toBe(200)
    await expect(page).toHaveURL(/\/login$/)
    expect((csrfHeadersObserved.get('/api/v1/auth/logout') || '').length).toBeGreaterThan(10)

    const postLogoutCookies = await context.cookies()
    expect(postLogoutCookies.find((c) => c.name === 'etasp_refresh_token')).toBeFalsy()

    diag.assertClean('test-2')
  })

  test('3. Employee registration, email verification, blocked pre-approval login, Admin approval, and active login', async ({
    page,
  }) => {
    const diag = attachBrowserDiagnostics(page)

    // Employee self-registration
    await page.goto('/register')
    await page.getByPlaceholder('Jane Doe').fill(SELF_REG_USER.fullName)
    await page.getByPlaceholder('j.doe').fill(SELF_REG_USER.username)
    await page.getByPlaceholder('jane.doe@company.com').fill(SELF_REG_USER.email)
    await page.getByPlaceholder('Create a strong password').fill(SELF_REG_USER.password)
    await page.getByPlaceholder('Re-enter password').fill(SELF_REG_USER.password)
    await page.getByRole('button', { name: 'Register Account' }).click()

    await expect(page.getByText('Registration Received — Email Verification Required')).toBeVisible()
    await saveScreenshot(page, '04-register-pending-verification.png')

    // Read verification link from isolated outbox & verify email in browser
    const verifyPath = await waitForOutboxTokenPath(SELF_REG_USER.email, 'email_verification')
    await page.goto(verifyPath)
    await expect(page.getByText('Email Verified Successfully')).toBeVisible()
    await expect(page.getByText('Pending Admin Approval').first()).toBeVisible()
    await saveScreenshot(page, '05-email-verified-pending-approval.png')

    // Login MUST remain blocked while pending Admin approval
    await loginViaUi(page, SELF_REG_USER.username, SELF_REG_USER.password)
    await expect(page.getByText(/pending|approval/i).first()).toBeVisible()
    await expect(page).toHaveURL(/\/login$/)

    // Admin signs in and approves the self-registered employee
    await loginViaUi(page, E2E_ADMIN_USER, E2E_ADMIN_PASS)
    await expect(page).toHaveURL(/\/$/)
    await page.goto('/users')
    await expect(page.getByText('User Management').first()).toBeVisible()

    const pendingRow = page.locator('tbody tr', { hasText: SELF_REG_USER.username })
    await expect(pendingRow).toBeVisible()
    await pendingRow.getByRole('button', { name: 'Approve' }).click()
    await expect(page.getByText(`Approved '${SELF_REG_USER.username}' as 'Viewer'`)).toBeVisible()
    await saveScreenshot(page, '06-admin-approved-user.png')

    // Admin logs out; newly approved Viewer signs in successfully
    await page.getByTitle('Sign out').click()
    await expect(page).toHaveURL(/\/login$/)

    await loginViaUi(page, SELF_REG_USER.username, SELF_REG_USER.password)
    await expect(page).toHaveURL(/\/$/)
    await expect(page.getByText(SELF_REG_USER.username).first()).toBeVisible()

    await page.getByTitle('Sign out').click()
    await expect(page).toHaveURL(/\/login$/)

    diag.assertClean('test-3')
  })

  test('4. Admin invitation, invitation acceptance without role selector, and invited user login', async ({
    page,
  }) => {
    const diag = attachBrowserDiagnostics(page)

    await loginViaUi(page, E2E_ADMIN_USER, E2E_ADMIN_PASS)
    await expect(page).toHaveURL(/\/$/)
    await page.goto('/users')

    // Fill Admin invite form
    await page.getByPlaceholder('Username (e.g. j.smith)').fill(INVITED_USER.username)
    await page.getByPlaceholder('Company Email').fill(INVITED_USER.email)
    await page.getByPlaceholder('Full Name').fill(INVITED_USER.fullName)
    await page.locator('form select').first().selectOption(INVITED_USER.role)
    await page.getByRole('button', { name: 'Send Invite' }).click()

    await expect(
      page.getByText(`Invitation sent to '${INVITED_USER.email}' for '${INVITED_USER.username}'`)
    ).toBeVisible()

    await page.getByTitle('Sign out').click()
    await expect(page).toHaveURL(/\/login$/)

    // Follow isolated invitation email link
    const invitePath = await waitForOutboxTokenPath(INVITED_USER.email, 'user_invitation')
    await page.goto(invitePath)
    await expect(page.getByText('Accept Employee Invitation')).toBeVisible()
    await expect(page.locator('select')).toHaveCount(0)

    await page.getByPlaceholder('Confirm your full name').fill(INVITED_USER.fullName)
    await page.getByPlaceholder('Choose a strong private password').fill(INVITED_USER.initialPassword)
    await page.getByPlaceholder('Re-enter password').fill(INVITED_USER.initialPassword)
    await page.getByRole('button', { name: 'Set Password & Activate Account' }).click()

    await expect(page.getByText('Invitation Accepted — Account Active')).toBeVisible()
    await expect(page.getByText(INVITED_USER.role).first()).toBeVisible()
    await saveScreenshot(page, '07-invitation-accepted.png')

    // Invited user signs in with the password they set
    await loginViaUi(page, INVITED_USER.username, INVITED_USER.initialPassword)
    await expect(page).toHaveURL(/\/$/)
    await expect(page.getByText(INVITED_USER.username).first()).toBeVisible()

    await page.getByTitle('Sign out').click()
    await expect(page).toHaveURL(/\/login$/)

    diag.assertClean('test-4')
  })

  test('5. Forgot password, reset password, and authenticated password change', async ({ page }) => {
    const diag = attachBrowserDiagnostics(page)

    // Forgot password request
    await page.goto('/forgot-password')
    await page.getByPlaceholder('you@company.com').fill(INVITED_USER.email)
    await page.getByRole('button', { name: 'Send Reset Link' }).click()
    await expect(
      page.getByText(/If an eligible account with that email exists/i)
    ).toBeVisible()

    // Follow isolated password reset email link
    const resetPath = await waitForOutboxTokenPath(INVITED_USER.email, 'password_reset')
    await page.goto(resetPath)
    await expect(page.getByText('Choose a new password for your ETASP account')).toBeVisible()
    await page.getByPlaceholder('Enter a strong new password').fill(INVITED_USER.resetPassword)
    await page.getByPlaceholder('Re-enter new password').fill(INVITED_USER.resetPassword)
    await page.getByRole('button', { name: 'Reset Password' }).click()

    await expect(page.getByText('Password Reset Successful')).toBeVisible()
    await saveScreenshot(page, '08-password-reset-success.png')

    // Old password rejected, reset password accepted
    await loginViaUi(page, INVITED_USER.username, INVITED_USER.initialPassword)
    await expect(page.getByText(/invalid/i).first()).toBeVisible()

    await loginViaUi(page, INVITED_USER.username, INVITED_USER.resetPassword)
    await expect(page).toHaveURL(/\/$/)

    // Authenticated Change Password on /sessions
    await page.goto('/sessions')
    const pwForm = page.locator('form').filter({ hasText: 'Update Password & Re-Authenticate' })
    const pwInputs = pwForm.locator('input[type="password"]')
    await pwInputs.nth(0).fill(INVITED_USER.resetPassword)
    await pwInputs.nth(1).fill(INVITED_USER.changedPassword)
    await pwInputs.nth(2).fill(INVITED_USER.changedPassword)
    await pwForm.getByRole('button', { name: 'Update Password & Re-Authenticate' }).click()

    await expect(page).toHaveURL(/\/login\?pwChanged=1$/)
    await expect(page.getByText(/Password updated\. All previous sessions were revoked/i)).toBeVisible()
    await saveScreenshot(page, '09-password-changed-redirect.png')

    // Reset password no longer works; newly changed password logs in
    await loginViaUi(page, INVITED_USER.username, INVITED_USER.resetPassword)
    await expect(page.getByText(/invalid/i).first()).toBeVisible()

    await loginViaUi(page, INVITED_USER.username, INVITED_USER.changedPassword)
    await expect(page).toHaveURL(/\/$/)

    await page.getByTitle('Sign out').click()
    await expect(page).toHaveURL(/\/login$/)

    diag.assertClean('test-5')
  })

  test('6. Multi-session listing, individual session revocation, and Logout All Devices', async ({
    browser,
  }) => {
    const contextA = await browser.newContext({ ignoreHTTPSErrors: true })
    const contextB = await browser.newContext({ ignoreHTTPSErrors: true })
    const pageA = await contextA.newPage()
    const pageB = await contextB.newPage()

    const diagA = attachBrowserDiagnostics(pageA)
    const diagB = attachBrowserDiagnostics(pageB)

    const logoutAllCsrfHeaders = []
    pageB.on('request', (req) => {
      if (req.url().includes('/api/v1/auth/logout-all')) {
        logoutAllCsrfHeaders.push(req.headers()['x-csrf-token'] || '')
      }
    })

    try {
      // Session A login
      await loginViaUi(pageA, INVITED_USER.username, INVITED_USER.changedPassword)
      await expect(pageA).toHaveURL(/\/$/)

      // Session B login -> open /sessions
      await loginViaUi(pageB, INVITED_USER.username, INVITED_USER.changedPassword)
      await expect(pageB).toHaveURL(/\/$/)
      await pageB.goto('/sessions')
      await expect(pageB.getByRole('heading', { name: 'Active Refresh Sessions' })).toBeVisible()

      const sessionRows = pageB.locator('tbody tr')
      await expect(sessionRows).toHaveCount(2)
      await saveScreenshot(pageB, '10-multi-session-list.png')

      // Revoke the non-current session (Session A) from Session B
      const nonCurrentRow = sessionRows.filter({ hasNotText: 'Current' }).first()
      await nonCurrentRow.getByRole('button', { name: 'Revoke' }).click()
      await expect(pageB.getByText(/Revoked session #/i)).toBeVisible()
      await expect(sessionRows).toHaveCount(1)

      // Session A reload must fail refresh (401) and redirect to /login
      await pageA.goto('/sessions')
      await expect(pageA).toHaveURL(/\/login$/)

      // Session B reloads cleanly (refresh token still valid), then performs Logout All Devices
      await pageB.reload()
      await expect(pageB.getByRole('heading', { name: 'Active Refresh Sessions' })).toBeVisible()

      const logoutAllPromise = pageB.waitForResponse(
        (res) => res.url().includes('/api/v1/auth/logout-all') && res.request().method() === 'POST'
      )
      await Promise.all([
        logoutAllPromise,
        pageB.getByRole('button', { name: 'Logout All Devices' }).click(),
      ])
      const logoutAllRes = await logoutAllPromise
      expect(logoutAllRes.status()).toBe(200)
      expect((logoutAllCsrfHeaders[0] || '').length).toBeGreaterThan(10)
      await expect(pageB).toHaveURL(/\/login$/)
      await saveScreenshot(pageB, '11-logout-all-redirect.png')

      // Protected route must remain inaccessible after logout-all
      await pageB.goto('/sessions')
      await expect(pageB).toHaveURL(/\/login$/)

      diagA.assertClean('test-6-contextA')
      diagB.assertClean('test-6-contextB')
    } finally {
      await contextA.close()
      await contextB.close()
    }
  })
})
