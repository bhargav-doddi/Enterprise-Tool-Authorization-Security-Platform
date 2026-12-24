import React, { useState } from 'react'
import { Link } from 'react-router-dom'
import { MailCheck, UserPlus } from 'lucide-react'
import AuthShell from '../components/AuthShell'
import PasswordStrengthChecklist from '../components/PasswordStrengthChecklist'
import { ErrorBanner, InfoCallout } from '../components/UI'
import { useAuth } from '../context/AuthContext'
import { extractApiError, validatePasswordStrength } from '../utils/passwordPolicy'

export default function RegisterPage() {
  const { register } = useAuth()
  const [fullName, setFullName] = useState('')
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [registeredAccount, setRegisteredAccount] = useState(null)

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')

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
      const account = await register({
        full_name: fullName.trim(),
        username: username.trim(),
        email: email.trim(),
        password,
      })
      setRegisteredAccount(account)
      setPassword('')
      setConfirmPassword('')
    } catch (err) {
      setError(extractApiError(err, 'Registration failed.'))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <AuthShell
      title="Employee Registration"
      subtitle="Register with your approved company email address"
      footer={
        <div className="flex items-center justify-between gap-2">
          <Link to="/login" className="text-indigo-400 hover:text-indigo-300 font-medium">
            Already verified and approved? Sign In
          </Link>
          <Link to="/verify-email" className="text-slate-400 hover:text-white">
            Verify email
          </Link>
        </div>
      }
    >
      {registeredAccount ? (
        <div className="space-y-4">
          <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-100">
            <div className="flex items-center gap-2 font-semibold text-emerald-300 mb-1.5">
              <MailCheck className="w-4 h-4" />
              Registration Received — Email Verification Required
            </div>
            <p className="text-xs text-slate-200 leading-relaxed">
              Account <span className="font-semibold text-white">{registeredAccount.username}</span> ({registeredAccount.email}) was created in{' '}
              <span className="font-semibold text-amber-300">Pending Email Verification</span> status with least-privilege Viewer defaults.
            </p>
          </div>
          <InfoCallout>
            Check your company inbox for the verification link. After verifying your email, an Administrator must still approve your account before you can sign in.
          </InfoCallout>
          <div className="flex flex-wrap gap-2">
            <Link
              to="/verify-email"
              className="flex-1 text-center rounded-lg bg-indigo-600 hover:bg-indigo-500 px-4 py-2 text-xs font-semibold text-white transition"
            >
              Verify Email Token
            </Link>
            <Link
              to="/login"
              className="flex-1 text-center rounded-lg border border-slate-700 hover:bg-slate-800 px-4 py-2 text-xs font-medium text-slate-200 transition"
            >
              Back to Sign In
            </Link>
          </div>
        </div>
      ) : (
        <>
          <ErrorBanner message={error} onDismiss={() => setError('')} />
          <form onSubmit={handleSubmit} className="space-y-3.5">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Full Name</label>
              <input
                type="text"
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Jane Doe"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Username</label>
              <input
                type="text"
                required
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="j.doe"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Company Email</label>
              <input
                type="email"
                required
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="jane.doe@company.com"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-indigo-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Password</label>
              <input
                type="password"
                required
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Create a strong password"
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
              New self-registered accounts are assigned the least-privileged Viewer role and require both email verification and Administrator approval.
            </InfoCallout>

            <button
              type="submit"
              disabled={submitting}
              className="w-full flex items-center justify-center gap-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 py-2.5 text-sm font-semibold text-white transition"
            >
              <UserPlus className="w-4 h-4" />
              {submitting ? 'Submitting Registration...' : 'Register Account'}
            </button>
          </form>
        </>
      )}
    </AuthShell>
  )
}
