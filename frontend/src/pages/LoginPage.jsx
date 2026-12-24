import React, { useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { Lock } from 'lucide-react'
import AuthShell from '../components/AuthShell'
import { ErrorBanner, SuccessBanner } from '../components/UI'
import { useAuth } from '../context/AuthContext'
import { extractApiError } from '../utils/passwordPolicy'

export default function LoginPage() {
  const { login } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  const params = new URLSearchParams(location.search)
  const initialNotice = params.get('pwChanged')
    ? 'Password updated. All previous sessions were revoked; please sign in again.'
    : ''

  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [success, setSuccess] = useState(initialNotice)
  const [submitting, setSubmitting] = useState(false)

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')
    setSuccess('')
    setSubmitting(true)
    try {
      await login(username.trim(), password)
      navigate('/')
    } catch (err) {
      setError(extractApiError(err, 'Authentication failed.'))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <AuthShell
      footer={
        <div className="flex flex-wrap items-center justify-between gap-2">
          <Link to="/register" className="text-indigo-400 hover:text-indigo-300 font-medium">
            Create employee account
          </Link>
          <div className="flex items-center gap-3">
            <Link to="/verify-email" className="text-slate-400 hover:text-white">
              Verify email
            </Link>
            <Link to="/forgot-password" className="text-slate-400 hover:text-white">
              Forgot password?
            </Link>
          </div>
        </div>
      }
    >
      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1">Username</label>
          <input
            type="text"
            required
            autoComplete="username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder="e.g. j.smith"
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1">Password</label>
          <input
            type="password"
            required
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            placeholder="Enter your password"
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <button
          type="submit"
          disabled={submitting}
          className="w-full flex items-center justify-center gap-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 py-2.5 text-sm font-semibold text-white transition"
        >
          <Lock className="w-4 h-4" />
          {submitting ? 'Signing In...' : 'Sign In'}
        </button>
      </form>
    </AuthShell>
  )
}
