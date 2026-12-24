import React, { useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { CheckCircle2, Loader2, Mail, ShieldAlert } from 'lucide-react'
import AuthShell from '../components/AuthShell'
import { ErrorBanner, InfoCallout, SuccessBanner } from '../components/UI'
import { authApi } from '../services/api'
import { extractApiError } from '../utils/passwordPolicy'

function classifyVerifyFailure(detail = '') {
  const lower = detail.toLowerCase()
  if (lower.includes('expired')) return 'expired'
  if (lower.includes('already been used')) return 'used'
  if (lower.includes('revoked')) return 'revoked'
  return 'invalid'
}

export default function VerifyEmailPage() {
  const [searchParams] = useSearchParams()
  const queryToken = searchParams.get('token') || ''

  const [tokenInput, setTokenInput] = useState(queryToken)
  const [status, setStatus] = useState(queryToken ? 'verifying' : 'idle')
  const [failureKind, setFailureKind] = useState('')
  const [error, setError] = useState('')
  const [verifiedUser, setVerifiedUser] = useState(null)

  const [resendEmail, setResendEmail] = useState('')
  const [resendSuccess, setResendSuccess] = useState('')
  const [resendError, setResendError] = useState('')
  const [resending, setResending] = useState(false)

  const autoAttemptedRef = useRef(false)

  const runVerification = async (rawToken) => {
    const clean = (rawToken || '').trim()
    if (!clean) {
      setError('Please enter your verification token.')
      setStatus('error')
      setFailureKind('invalid')
      return
    }
    setStatus('verifying')
    setError('')
    setFailureKind('')
    try {
      const res = await authApi.verifyEmail(clean)
      setVerifiedUser(res.data)
      setStatus('success')
    } catch (err) {
      const msg = extractApiError(err, 'Email verification failed.')
      setError(msg)
      setFailureKind(classifyVerifyFailure(msg))
      setStatus('error')
    }
  }

  useEffect(() => {
    if (queryToken && !autoAttemptedRef.current) {
      autoAttemptedRef.current = true
      runVerification(queryToken)
    }
  }, [queryToken])

  const handleResend = async (e) => {
    e.preventDefault()
    setResendError('')
    setResendSuccess('')
    setResending(true)
    try {
      const res = await authApi.resendVerification(resendEmail.trim())
      setResendSuccess(
        res.data?.message || 'If your email is pending verification, a new verification link has been sent.'
      )
    } catch (err) {
      setResendError(extractApiError(err, 'Unable to resend verification email.'))
    } finally {
      setResending(false)
    }
  }

  return (
    <AuthShell
      title="Email Verification"
      subtitle="Verify your company email address to continue onboarding"
      footer={
        <div className="flex items-center justify-between">
          <Link to="/login" className="text-indigo-400 hover:text-indigo-300 font-medium">
            Back to Sign In
          </Link>
          <Link to="/register" className="text-slate-400 hover:text-white">
            Register account
          </Link>
        </div>
      }
    >
      {status === 'verifying' && (
        <div className="flex flex-col items-center py-8 text-slate-300">
          <Loader2 className="w-7 h-7 animate-spin text-indigo-400 mb-3" />
          <p className="text-sm font-medium">Validating verification token...</p>
        </div>
      )}

      {status === 'success' && (
        <div className="space-y-4">
          <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-100">
            <div className="flex items-center gap-2 font-semibold text-emerald-300 mb-1.5">
              <CheckCircle2 className="w-4 h-4" />
              Email Verified Successfully
            </div>
            <p className="text-xs text-slate-200 leading-relaxed">
              Your email for <span className="font-semibold text-white">{verifiedUser?.username || 'your account'}</span> is now verified.
            </p>
          </div>
          <InfoCallout>
            Your account status is now <span className="font-semibold text-white">Pending Admin Approval</span>. An Administrator must approve your registration before you can sign in.
          </InfoCallout>
          <Link
            to="/login"
            className="block w-full text-center rounded-lg bg-indigo-600 hover:bg-indigo-500 py-2.5 text-sm font-semibold text-white transition"
          >
            Go to Sign In
          </Link>
        </div>
      )}

      {status === 'error' && (
        <div className="space-y-3 mb-4">
          <ErrorBanner message={error} />
          <div className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 text-xs text-slate-300 flex items-start gap-2">
            <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div>
              {failureKind === 'expired' && 'This verification link has expired. Request a new verification email below.'}
              {failureKind === 'used' && 'This verification token has already been used. If your email is verified, wait for Admin approval or try signing in.'}
              {failureKind === 'revoked' && 'This verification token was superseded by a newer link. Use the most recent email in your inbox or request a new one below.'}
              {failureKind === 'invalid' && 'The verification token is invalid or malformed. Check your email link or request a fresh verification email.'}
            </div>
          </div>
        </div>
      )}

      {status !== 'verifying' && status !== 'success' && (
        <div className="space-y-5">
          <form
            onSubmit={(e) => {
              e.preventDefault()
              runVerification(tokenInput)
            }}
            className="space-y-3"
          >
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Verification Token</label>
              <input
                type="text"
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
                placeholder="Paste token from verification email"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
              />
            </div>
            <button
              type="submit"
              className="w-full rounded-lg bg-indigo-600 hover:bg-indigo-500 py-2 text-xs font-semibold text-white transition"
            >
              Verify Email
            </button>
          </form>

          <div className="border-t border-slate-800 pt-4">
            <h2 className="text-xs font-semibold text-slate-300 mb-2 flex items-center gap-1.5">
              <Mail className="w-3.5 h-3.5 text-indigo-400" />
              Need a new verification link?
            </h2>
            <ErrorBanner message={resendError} onDismiss={() => setResendError('')} />
            <SuccessBanner message={resendSuccess} onDismiss={() => setResendSuccess('')} />
            <form onSubmit={handleResend} className="flex gap-2">
              <input
                type="email"
                required
                value={resendEmail}
                onChange={(e) => setResendEmail(e.target.value)}
                placeholder="you@company.com"
                className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white focus:border-indigo-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={resending}
                className="rounded-lg border border-indigo-500/40 bg-indigo-600/20 hover:bg-indigo-600/30 disabled:opacity-50 px-3 py-2 text-xs font-semibold text-indigo-200 transition"
              >
                {resending ? 'Sending...' : 'Resend'}
              </button>
            </form>
          </div>
        </div>
      )}
    </AuthShell>
  )
}
