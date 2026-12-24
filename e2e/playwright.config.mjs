import { defineConfig } from '@playwright/test'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const ROOT_DIR = path.resolve(__dirname, '..')
const PYTHON_EXE = path.join(ROOT_DIR, '.venv', 'Scripts', 'python.exe')
const FE_PORT = process.env.ETASP_E2E_FE_PORT || '18444'

process.env.PLAYWRIGHT_BROWSERS_PATH = path.join(__dirname, '.browsers')

export default defineConfig({
  testDir: './tests',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 45_000,
  expect: {
    timeout: 10_000,
  },
  reporter: [['list']],
  use: {
    baseURL: `https://127.0.0.1:${FE_PORT}`,
    browserName: 'chromium',
    headless: true,
    ignoreHTTPSErrors: true,
    viewport: { width: 1280, height: 800 },
    screenshot: 'only-on-failure',
    trace: 'retain-on-failure',
  },
  webServer: {
    command: `"${PYTHON_EXE}" "${path.join(__dirname, 'run_e2e_servers.py')}"`,
    url: `https://127.0.0.1:${FE_PORT}/health`,
    ignoreHTTPSErrors: true,
    reuseExistingServer: false,
    timeout: 60_000,
  },
})
