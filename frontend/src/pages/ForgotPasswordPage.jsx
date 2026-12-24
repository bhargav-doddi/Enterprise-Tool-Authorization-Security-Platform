import React, { useState } from 'react'
import { Link } from 'react-router-dom'
import { Mail } from 'lucide-react'
import AuthShell from '../components/AuthShell'
import { ErrorBanner, InfoCallout, SuccessBanner } from '../components/UI'
import { authApi } from '../services/api'
import { extractApiError } from '../utils/passwordPolicy'

export default function ForgotPasswordPage() {
  const [email, setEmail] = useState('')
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [submitting, setSubmitting] = useState(false)

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')
    setSuccess('')
    setSubmitting(true)
    try {
      const res = await authApi.forgotPassword(email.trim())
      setSuccess(
        res.data?.message ||
          'If an eligible account with that email exists, a password reset link has been sent.'
      )
    } catch (err) {
      setError(extractApiError(err, 'Unable to submit password reset request.'))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <AuthShell
      title="Forgot Password"
      subtitle="Request a single-use password reset link"
      footer={
        <div className="flex items-center justify-between">
          <Link to="/login" className="text-indigo-400 hover:text-indigo-300 font-medium">
            Back to Sign In
          </Link>
          <Link to="/reset-password" className="text-slate-400 hover:text-white">
            Have a reset token?
          </Link>
        </div>
      }
    >
      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1">Company Email Address</label>
          <input
            type="email"
            required
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="you@company.com"
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <InfoCallout>
          For security, confirmation responses are identical whether or not an account exists or is eligible for reset.
        </InfoCallout>

        <button
          type="submit"
          disabled={submitting}
          className="w-full flex items-center justify-center gap-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 py-2.5 text-sm font-semibold text-white transition"
        >
          <Mail className="w-4 h-4" />
          {submitting ? 'Submitting Request...' : 'Send Reset Link'}
        </button>
      </form>
    </AuthShell>
  )
}
