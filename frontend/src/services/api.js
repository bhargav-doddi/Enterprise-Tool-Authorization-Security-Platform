import axios from 'axios'
import {
  clearSessionState,
  getAccessToken,
  getCsrfToken,
  setAccessToken,
  setCsrfToken,
} from './authSession.js'

const API_BASE_URL =
  (typeof import.meta !== 'undefined' && import.meta.env?.VITE_API_BASE_URL) || '/api/v1'

const NON_REFRESHABLE_AUTH_PATHS = [
  '/auth/login',
  '/auth/register',
  '/auth/verify-email',
  '/auth/resend-verification',
  '/auth/invitations/accept',
  '/auth/forgot-password',
  '/auth/reset-password',
  '/auth/refresh',
  '/auth/logout',
]

const CSRF_AUTH_PATHS = ['/auth/refresh', '/auth/logout', '/auth/logout-all']

let refreshPromise = null
let onRefreshedCallback = null
let onExpiredCallback = null

export function registerAuthSessionCallbacks({ onRefreshed, onExpired } = {}) {
  onRefreshedCallback = onRefreshed || null
  onExpiredCallback = onExpired || null
}

function createApiClient(axiosInstance = axios) {
  const client = axiosInstance.create({
    baseURL: API_BASE_URL,
    withCredentials: true,
    timeout: 30000,
  })

  client.interceptors.request.use((config) => {
    const nextConfig = config || {}
    nextConfig.headers = nextConfig.headers || {}
    nextConfig.withCredentials = true

    const token = getAccessToken()
    const url = String(nextConfig.url || '')
    const isRefreshEndpoint = url.includes('/auth/refresh')

    if (token && !isRefreshEndpoint) {
      nextConfig.headers.Authorization = `Bearer ${token}`
    }

    if (CSRF_AUTH_PATHS.some((path) => url.includes(path))) {
      const csrf = getCsrfToken()
      if (csrf) {
        nextConfig.headers['X-CSRF-Token'] = csrf
      }
    }

    return nextConfig
  })

  client.interceptors.response.use(
    (response) => {
      const headerCsrf = response?.headers?.['x-csrf-token']
      if (headerCsrf) {
        setCsrfToken(headerCsrf)
      }
      return response
    },
    async (error) => {
      const originalConfig = error?.config
      const status = error?.response?.status
      const url = String(originalConfig?.url || '')

      const isNonRefreshable =
        !originalConfig ||
        originalConfig._retry === true ||
        originalConfig._skipAuthRefresh === true ||
        NON_REFRESHABLE_AUTH_PATHS.some((path) => url.includes(path))

      if (status === 401 && !isNonRefreshable) {
        originalConfig._retry = true
        try {
          const newAccessToken = await refreshAccessToken(client)
          originalConfig.headers = originalConfig.headers || {}
          originalConfig.headers.Authorization = `Bearer ${newAccessToken}`
          return client(originalConfig)
        } catch (refreshErr) {
          return Promise.reject(refreshErr)
        }
      }

      return Promise.reject(error)
    }
  )

  return client
}

const api = createApiClient()

export function refreshAccessToken(client = api) {
  if (refreshPromise) {
    return refreshPromise
  }

  refreshPromise = (async () => {
    try {
      const csrf = getCsrfToken()
      const headers = csrf ? { 'X-CSRF-Token': csrf } : {}
      const res = await client.post('/auth/refresh', null, {
        headers,
        withCredentials: true,
        _skipAuthRefresh: true,
      })

      const headerCsrf = res?.headers?.['x-csrf-token']
      if (headerCsrf) {
        setCsrfToken(headerCsrf)
      }

      const nextToken = res?.data?.access_token
      if (!nextToken) {
        throw new Error('Missing access token from refresh response.')
      }

      setAccessToken(nextToken)
      if (onRefreshedCallback) {
        onRefreshedCallback(res.data)
      }
      return nextToken
    } catch (err) {
      clearSessionState()
      if (onExpiredCallback) {
        onExpiredCallback(err)
      }
      throw err
    } finally {
      refreshPromise = null
    }
  })()

  return refreshPromise
}

export const authApi = {
  login: (payload) => api.post('/auth/login', payload, { _skipAuthRefresh: true }),
  register: (payload) => api.post('/auth/register', payload, { _skipAuthRefresh: true }),
  verifyEmail: (token) =>
    api.post('/auth/verify-email', { token }, { _skipAuthRefresh: true }),
  resendVerification: (email) =>
    api.post('/auth/resend-verification', { email }, { _skipAuthRefresh: true }),
  acceptInvitation: (payload) =>
    api.post('/auth/invitations/accept', payload, { _skipAuthRefresh: true }),
  forgotPassword: (email) =>
    api.post('/auth/forgot-password', { email }, { _skipAuthRefresh: true }),
  resetPassword: (payload) =>
    api.post('/auth/reset-password', payload, { _skipAuthRefresh: true }),
  changePassword: (payload) => api.post('/auth/change-password', payload),
  logout: () => api.post('/auth/logout', null, { _skipAuthRefresh: true }),
  logoutAll: () => api.post('/auth/logout-all', null, { _skipAuthRefresh: true }),
  getMe: () => api.get('/auth/me'),
  listSessions: () => api.get('/auth/sessions'),
  revokeSession: (sessionId) => api.delete(`/auth/sessions/${sessionId}`),
  inviteUser: (payload) => api.post('/users/invite', payload),
  resendInvite: (userId) => api.post(`/users/${userId}/resend-invite`),
  reinviteUser: (userId, payload) => api.post(`/users/${userId}/reinvite`, payload || {}),
  approveUser: (userId, roleName) =>
    api.post(`/users/${userId}/approve`, roleName ? { role_name: roleName } : {}),
  rejectUser: (userId, reason) => api.post(`/users/${userId}/reject`, { reason }),
}

export { createApiClient }
export default api
