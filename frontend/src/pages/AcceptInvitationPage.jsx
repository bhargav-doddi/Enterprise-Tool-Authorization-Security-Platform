import React, { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { CheckCircle2, KeyRound } from 'lucide-react'
import AuthShell from '../components/AuthShell'
import PasswordStrengthChecklist from '../components/PasswordStrengthChecklist'
import { ErrorBanner, InfoCallout } from '../components/UI'
import { authApi } from '../services/api'
import { extractApiError, validatePasswordStrength } from '../utils/passwordPolicy'

export default function AcceptInvitationPage() {
  const [searchParams] = useSearchParams()
  const queryToken = searchParams.get('token') || ''

  const [token, setToken] = useState(queryToken)
  const [fullName, setFullName] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [acceptedUser, setAcceptedUser] = useState(null)

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')

    const cleanToken = token.trim()
    if (!cleanToken) {
      setError('A valid invitation token is required.')
      return
    }
    const strength = validatePasswordStrength(password)
    if (!strength.valid) {
      setError(strength.errors[0])
      return
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.')
      return
    }

    setSubmitting(true)
    try {
      const payload = { token: cleanToken, password }
      if (fullName.trim()) {
        payload.full_name = fullName.trim()
      }
      const res = await authApi.acceptInvitation(payload)
      setAcceptedUser(res.data)
      setPassword('')
      setConfirmPassword('')
    } catch (err) {
      setError(extractApiError(err, 'Unable to accept invitation.'))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <AuthShell
      title="Accept Employee Invitation"
      subtitle="Set your personal password to activate your invited ETASP account"
      footer={
        <div className="flex items-center justify-between">
          <Link to="/login" className="text-indigo-400 hover:text-indigo-300 font-medium">
            Already activated? Sign In
          </Link>
        </div>
      }
    >
      {acceptedUser ? (
        <div className="space-y-4">
          <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-100">
            <div className="flex items-center gap-2 font-semibold text-emerald-300 mb-1.5">
              <CheckCircle2 className="w-4 h-4" />
              Invitation Accepted — Account Active
            </div>
            <p className="text-xs text-slate-200 leading-relaxed">
              Account <span className="font-semibold text-white">{acceptedUser.username}</span> is active with assigned role{' '}
              <span className="font-semibold text-indigo-300">{acceptedUser.role_name}</span>.
            </p>
          </div>
          <Link
            to="/login"
            className="block w-full text-center rounded-lg bg-indigo-600 hover:bg-indigo-500 py-2.5 text-sm font-semibold text-white transition"
          >
            Sign In with Your Password
          </Link>
        </div>
      ) : (
        <>
          <ErrorBanner message={error} onDismiss={() => setError('')} />
          <form onSubmit={handleSubmit} className="space-y-3.5">
            {!queryToken && (
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Invitation Token</label>
                <input
                  type="text"
                  required
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                  placeholder="Paste invitation token"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
                />
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Full Name <span className="text-slate-500">(optional update)</span>
              </label>
              <input
                type="text"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Confirm your full name"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">New Password</label>
              <input
                type="password"
                required
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Choose a strong private password"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
              />
              <PasswordStrengthChecklist password={password} />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Confirm Password</label>
              <input
                type="password"
                required
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Re-enter password"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
              />
            </div>

            <InfoCallout>
              Your role was assigned by the inviting Administrator. Invitation links are single-use and expire automatically.
            </InfoCallout>

            <button
              type="submit"
              disabled={submitting}
              className="w-full flex items-center justify-center gap-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 py-2.5 text-sm font-semibold text-white transition"
            >
              <KeyRound className="w-4 h-4" />
              {submitting ? 'Activating Account...' : 'Set Password & Activate Account'}
            </button>
          </form>
        </>
      )}
    </AuthShell>
  )
}
