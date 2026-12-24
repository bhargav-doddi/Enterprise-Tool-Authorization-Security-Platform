import React, { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { KeyRound, LogOut, MonitorSmartphone, RefreshCw, ShieldAlert, Trash2 } from 'lucide-react'
import PasswordStrengthChecklist from '../components/PasswordStrengthChecklist'
import {
  EmptyState,
  ErrorBanner,
  InfoCallout,
  LoadingState,
  PageHeader,
  StatusBadge,
  SuccessBanner,
} from '../components/UI'
import { useAuth } from '../context/AuthContext'
import { authApi } from '../services/api'
import { clearSessionState } from '../services/authSession'
import { extractApiError, validatePasswordStrength } from '../utils/passwordPolicy'

export default function SessionsPage() {
  const { logoutAll, clearSession } = useAuth()
  const navigate = useNavigate()

  const [sessions, setSessions] = useState([])
  const [loading, setLoading] = useState(true)
  const [revokingId, setRevokingId] = useState(null)
  const [loggingOutAll, setLoggingOutAll] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [pwError, setPwError] = useState('')
  const [changingPw, setChangingPw] = useState(false)
  const redirectingToLoginRef = useRef(false)

  useEffect(
    () => () => {
      if (redirectingToLoginRef.current) {
        clearSession()
      }
    },
    [clearSession]
  )

  const loadSessions = async () => {
    setLoading(true)
    setError('')
    try {
      const res = await authApi.listSessions()
      setSessions(res.data || [])
    } catch (err) {
      setError(extractApiError(err, 'Failed to load active sessions.'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadSessions()
  }, [])

  const handleRevokeSession = async (sessionItem) => {
    setError('')
    setSuccess('')
    setRevokingId(sessionItem.id)
    try {
      const res = await authApi.revokeSession(sessionItem.id)
      if (res.data?.cookies_cleared || sessionItem.is_current) {
        clearSession()
        navigate('/login')
        return
      }
      setSessions((prev) => prev.filter((item) => item.id !== sessionItem.id))
      setSuccess(`Revoked session #${sessionItem.id}.`)
    } catch (err) {
      setError(extractApiError(err, 'Failed to revoke session.'))
    } finally {
      setRevokingId(null)
    }
  }

  const handleLogoutAll = async () => {
    setError('')
    setSuccess('')
    setLoggingOutAll(true)
    try {
      await logoutAll()
      navigate('/login')
    } catch (err) {
      setError(extractApiError(err, 'Unable to sign out all devices.'))
      setLoggingOutAll(false)
    }
  }

  const handleChangePassword = async (e) => {
    e.preventDefault()
    setPwError('')

    const strength = validatePasswordStrength(newPassword)
    if (!strength.valid) {
      setPwError(strength.errors[0])
      return
    }
    if (newPassword !== confirmPassword) {
      setPwError('New password confirmation does not match.')
      return
    }

    setChangingPw(true)
    try {
      await authApi.changePassword({
        current_password: currentPassword,
        new_password: newPassword,
      })
      setCurrentPassword('')
      setNewPassword('')
      setConfirmPassword('')
      // Clear tokens synchronously, then finalize user=null on unmount so ProtectedRoute
      // does not race React Router v7's transition and strip ?pwChanged=1.
      clearSessionState()
      redirectingToLoginRef.current = true
      navigate('/login?pwChanged=1', { replace: true })
    } catch (err) {
      setPwError(extractApiError(err, 'Unable to update password.'))
    } finally {
      setChangingPw(false)
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Sessions & Account Security"
        subtitle="Review active refresh sessions, revoke unrecognized devices, or rotate your password."
        actions={
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={loadSessions}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200"
            >
              <RefreshCw className="w-3.5 h-3.5" /> Refresh
            </button>
            <button
              type="button"
              disabled={loggingOutAll}
              onClick={handleLogoutAll}
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/15 hover:bg-rose-500/25 disabled:opacity-50 px-3.5 py-1.5 text-xs font-semibold text-rose-200"
            >
              <LogOut className="w-3.5 h-3.5" />
              {loggingOutAll ? 'Signing Out All...' : 'Logout All Devices'}
            </button>
          </div>
        }
      />

      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-sm font-semibold text-white flex items-center gap-2">
            <MonitorSmartphone className="w-4 h-4 text-indigo-400" /> Active Refresh Sessions
          </h2>
          <span className="text-[11px] text-slate-400">
            Tokens are stored exclusively in HttpOnly cookies; hashes are never exposed.
          </span>
        </div>

        {loading ? (
          <LoadingState message="Loading active sessions..." />
        ) : sessions.length === 0 ? (
          <EmptyState
            title="No active refresh sessions"
            description="Sign in again if you need a fresh refresh session cookie."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/60 text-slate-400 uppercase">
                <tr>
                  <th className="px-4 py-3">Session</th>
                  <th className="px-4 py-3">Device / User Agent</th>
                  <th className="px-4 py-3">IP Address</th>
                  <th className="px-4 py-3">Created</th>
                  <th className="px-4 py-3">Expires</th>
                  <th className="px-4 py-3">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {sessions.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-800/40">
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <span className="font-semibold text-white">#{s.id}</span>
                        {s.is_current && <StatusBadge value="Current" />}
                      </div>
                      <div className="text-[11px] text-slate-500 mt-0.5">
                        Family: {String(s.family_id || '').slice(0, 8)}...
                      </div>
                    </td>
                    <td className="px-4 py-3 text-slate-300 max-w-xs break-words">
                      {s.user_agent || 'Browser / API Client'}
                    </td>
                    <td className="px-4 py-3 text-slate-300">{s.ip_address || '-'}</td>
                    <td className="px-4 py-3 text-slate-400">
                      {s.created_at ? new Date(s.created_at).toLocaleString() : '-'}
                    </td>
                    <td className="px-4 py-3 text-slate-400">
                      {s.expires_at ? new Date(s.expires_at).toLocaleString() : '-'}
                    </td>
                    <td className="px-4 py-3">
                      <button
                        type="button"
                        disabled={revokingId === s.id}
                        onClick={() => handleRevokeSession(s)}
                        className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 hover:bg-rose-500/20 disabled:opacity-50 px-2.5 py-1 text-xs font-medium text-rose-300"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        {revokingId === s.id ? 'Revoking...' : 'Revoke'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 max-w-xl">
        <h2 className="text-sm font-semibold text-white mb-3 flex items-center gap-2">
          <KeyRound className="w-4 h-4 text-indigo-400" /> Change Password
        </h2>
        <ErrorBanner message={pwError} onDismiss={() => setPwError('')} />

        <form onSubmit={handleChangePassword} className="space-y-3.5">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Current Password</label>
            <input
              type="password"
              required
              autoComplete="current-password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">New Password</label>
            <input
              type="password"
              required
              autoComplete="new-password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
            />
            <PasswordStrengthChecklist password={newPassword} />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">Confirm New Password</label>
            <input
              type="password"
              required
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
            />
          </div>

          <InfoCallout>
            <span className="inline-flex items-center gap-1 font-medium text-indigo-200">
              <ShieldAlert className="w-3.5 h-3.5" />
            </span>{' '}
            Changing your password revokes all active sessions and invalidates existing access tokens, requiring a fresh sign-in.
          </InfoCallout>

          <button
            type="submit"
            disabled={changingPw}
            className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-white transition"
          >
            <KeyRound className="w-3.5 h-3.5" />
            {changingPw ? 'Updating Password...' : 'Update Password & Re-Authenticate'}
          </button>
        </form>
      </div>
    </div>
  )
}
