import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react'
import { authApi, refreshAccessToken, registerAuthSessionCallbacks } from '../services/api'
import {
  clearSessionState,
  getAccessToken,
  hasRefreshCandidate,
  setAccessToken,
  setCsrfToken,
} from '../services/authSession'

const AuthContext = createContext(null)

let bootPromise = null

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null)
  const [loading, setLoading] = useState(true)
  const refreshTimerRef = useRef(null)

  const clearRefreshTimer = useCallback(() => {
    if (refreshTimerRef.current) {
      clearTimeout(refreshTimerRef.current)
      refreshTimerRef.current = null
    }
  }, [])

  const scheduleProactiveRefresh = useCallback(
    (expiresInSeconds = 900) => {
      clearRefreshTimer()
      const delayMs = Math.max(30_000, (Number(expiresInSeconds || 900) - 60) * 1000)
      refreshTimerRef.current = setTimeout(() => {
        refreshAccessToken().catch(() => {
          // Handled via onExpired callback
        })
      }, delayMs)
    },
    [clearRefreshTimer]
  )

  const clearSession = useCallback(() => {
    clearRefreshTimer()
    clearSessionState()
    setUser(null)
  }, [clearRefreshTimer])

  useEffect(() => {
    registerAuthSessionCallbacks({
      onRefreshed: (data) => {
        if (data?.user) {
          setUser(data.user)
        }
        if (data?.expires_in) {
          scheduleProactiveRefresh(data.expires_in)
        }
      },
      onExpired: () => {
        clearRefreshTimer()
        setUser(null)
      },
    })

    return () => {
      registerAuthSessionCallbacks({})
      clearRefreshTimer()
    }
  }, [clearRefreshTimer, scheduleProactiveRefresh])

  useEffect(() => {
    let cancelled = false

    const restoreSession = async () => {
      if (getAccessToken()) {
        try {
          const meRes = await authApi.getMe()
          if (!cancelled) setUser(meRes.data)
        } catch {
          if (!cancelled) clearSession()
        } finally {
          if (!cancelled) setLoading(false)
        }
        return
      }

      if (!hasRefreshCandidate()) {
        if (!cancelled) {
          clearSessionState()
          setUser(null)
          setLoading(false)
        }
        return
      }

      if (!bootPromise) {
        bootPromise = refreshAccessToken().finally(() => {
          bootPromise = null
        })
      }

      try {
        await bootPromise
      } catch {
        if (!cancelled) clearSession()
      } finally {
        if (!cancelled) setLoading(false)
      }
    }

    restoreSession()
    return () => {
      cancelled = true
    }
  }, [clearSession])

  const login = async (username, password) => {
    const res = await authApi.login({ username, password })
    const headerCsrf = res?.headers?.['x-csrf-token']
    if (headerCsrf) {
      setCsrfToken(headerCsrf)
    }
    setAccessToken(res.data.access_token)
    setUser(res.data.user)
    scheduleProactiveRefresh(res.data.expires_in)
    return res.data.user
  }

  const register = async (payload) => {
    const res = await authApi.register(payload)
    return res.data
  }

  const logout = async () => {
    clearRefreshTimer()
    try {
      await authApi.logout()
    } catch {
      // Always clear local client auth state even if backend logout returns 401/503
    } finally {
      clearSessionState()
      setUser(null)
    }
  }

  const logoutAll = async () => {
    clearRefreshTimer()
    try {
      await authApi.logoutAll()
    } finally {
      clearSessionState()
      setUser(null)
    }
  }

  const hasPermission = (perm) => {
    if (!user) return false
    return (user.permissions || []).includes(perm)
  }

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        login,
        register,
        logout,
        logoutAll,
        clearSession,
        hasPermission,
      }}
    >
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  return useContext(AuthContext)
}
