import React, { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { CheckCircle2, KeyRound } from 'lucide-react'
import AuthShell from '../components/AuthShell'
import PasswordStrengthChecklist from '../components/PasswordStrengthChecklist'
import { ErrorBanner, InfoCallout } from '../components/UI'
import { authApi } from '../services/api'
import { extractApiError, validatePasswordStrength } from '../utils/passwordPolicy'

export default function ResetPasswordPage() {
  const [searchParams] = useSearchParams()
  const queryToken = searchParams.get('token') || ''

  const [token, setToken] = useState(queryToken)
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [completed, setCompleted] = useState(false)

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')

    const cleanToken = token.trim()
    if (!cleanToken) {
      setError('A password reset token is required.')
      return
    }
    const strength = validatePasswordStrength(newPassword)
    if (!strength.valid) {
      setError(strength.errors[0])
      return
    }
    if (newPassword !== confirmPassword) {
      setError('Passwords do not match.')
      return
    }

    setSubmitting(true)
    try {
      await authApi.resetPassword({
        token: cleanToken,
        new_password: newPassword,
      })
      setNewPassword('')
      setConfirmPassword('')
      setCompleted(true)
    } catch (err) {
      setError(extractApiError(err, 'Password reset failed.'))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <AuthShell
      title="Reset Password"
      subtitle="Choose a new password for your ETASP account"
      footer={
        <div className="flex items-center justify-between">
          <Link to="/login" className="text-indigo-400 hover:text-indigo-300 font-medium">
            Back to Sign In
          </Link>
          <Link to="/forgot-password" className="text-slate-400 hover:text-white">
            Request new link
          </Link>
        </div>
      }
    >
      {completed ? (
        <div className="space-y-4">
          <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-100">
            <div className="flex items-center gap-2 font-semibold text-emerald-300 mb-1.5">
              <CheckCircle2 className="w-4 h-4" />
              Password Reset Successful
            </div>
            <p className="text-xs text-slate-200 leading-relaxed">
              Your password has been updated and all prior active sessions were revoked. Sign in with your new password.
            </p>
          </div>
          <Link
            to="/login"
            className="block w-full text-center rounded-lg bg-indigo-600 hover:bg-indigo-500 py-2.5 text-sm font-semibold text-white transition"
          >
            Sign In Now
          </Link>
        </div>
      ) : (
        <>
          <ErrorBanner message={error} onDismiss={() => setError('')} />
          <form onSubmit={handleSubmit} className="space-y-3.5">
            {!queryToken && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Reset Token</label>
                <input
                  type="text"
                  required
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  placeholder="Paste reset token from email"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">New Password</label>
              <input
                type="password"
                required
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="Enter a strong new password"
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
                placeholder="Re-enter new password"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
              />
            </div>

            <InfoCallout>
              Resetting your password invalidates all existing access tokens and signs out all active sessions.
            </InfoCallout>

            <button
              type="submit"
              disabled={submitting}
              className="w-full flex items-center justify-center gap-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 py-2.5 text-sm font-semibold text-white transition"
            >
              <KeyRound className="w-4 h-4" />
              {submitting ? 'Resetting Password...' : 'Reset Password'}
            </button>
          </form>
        </>
      )}
    </AuthShell>
  )
}
