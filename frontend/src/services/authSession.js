const CSRF_COOKIE_NAME = 'etasp_csrf_token'
const CSRF_STORAGE_KEY = 'etasp_csrf_token'
const SESSION_HINT_KEY = 'etasp_has_session'

// Keep access JWT strictly in memory (never in localStorage or sessionStorage).
// Refresh tokens live exclusively in HttpOnly server cookies and are never touched by JS.
let inMemoryAccessToken = null
let inMemoryCsrfToken = null

function hasDomStorage() {
  return typeof window !== 'undefined' && typeof window.sessionStorage !== 'undefined'
}

function readCookieValue(name) {
  if (typeof document === 'undefined' || !document.cookie) return null
  const prefix = `${name}=`
  const parts = document.cookie.split(';')
  for (const part of parts) {
    const trimmed = part.trim()
    if (trimmed.startsWith(prefix)) {
      return decodeURIComponent(trimmed.slice(prefix.length))
    }
  }
  return null
}

function clearLegacyLocalStorage() {
  if (typeof window === 'undefined' || typeof window.localStorage === 'undefined') return
  try {
    window.localStorage.removeItem('etasp_token')
    window.localStorage.removeItem('etasp_user')
  } catch {
    // Ignore storage access errors in restricted environments
  }
}

export function getAccessToken() {
  return inMemoryAccessToken
}

export function setAccessToken(token) {
  inMemoryAccessToken = token || null
  if (inMemoryAccessToken && hasDomStorage()) {
    try {
      window.sessionStorage.setItem(SESSION_HINT_KEY, '1')
    } catch {
      // Ignore storage access errors
    }
  }
  clearLegacyLocalStorage()
}

export function getCsrfToken() {
  const fromCookie = readCookieValue(CSRF_COOKIE_NAME)
  if (fromCookie) {
    inMemoryCsrfToken = fromCookie
    return fromCookie
  }
  if (inMemoryCsrfToken) return inMemoryCsrfToken
  if (hasDomStorage()) {
    try {
      return window.sessionStorage.getItem(CSRF_STORAGE_KEY)
    } catch {
      return null
    }
  }
  return null
}

export function setCsrfToken(token) {
  if (!token) return
  inMemoryCsrfToken = token
  if (hasDomStorage()) {
    try {
      window.sessionStorage.setItem(CSRF_STORAGE_KEY, token)
    } catch {
      // Ignore storage access errors
    }
  }
}

export function hasRefreshCandidate() {
  if (inMemoryAccessToken) return true
  if (readCookieValue(CSRF_COOKIE_NAME)) return true
  if (hasDomStorage()) {
    try {
      return (
        window.sessionStorage.getItem(SESSION_HINT_KEY) === '1' ||
        Boolean(window.sessionStorage.getItem(CSRF_STORAGE_KEY))
      )
    } catch {
      return false
    }
  }
  return false
}

export function clearSessionState() {
  inMemoryAccessToken = null
  inMemoryCsrfToken = null
  clearLegacyLocalStorage()
  if (hasDomStorage()) {
    try {
      window.sessionStorage.removeItem(CSRF_STORAGE_KEY)
      window.sessionStorage.removeItem(SESSION_HINT_KEY)
    } catch {
      // Ignore storage access errors
    }
  }
}
