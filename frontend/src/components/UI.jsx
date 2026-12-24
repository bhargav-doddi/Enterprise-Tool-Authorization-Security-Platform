import React from 'react'
import { AlertTriangle, CheckCircle2, Info, Loader2, ShieldAlert } from 'lucide-react'

export function PageHeader({ title, subtitle, actions }) {
  return (
    <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between mb-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-white">{title}</h1>
        {subtitle && <p className="text-sm text-slate-400 mt-1">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}

export function StatCard({ label, value, sublabel, icon: Icon, tone = 'blue' }) {
  const toneClasses = {
    blue: 'border-blue-500/30 bg-blue-500/10 text-blue-400',
    emerald: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-400',
    amber: 'border-amber-500/30 bg-amber-500/10 text-amber-400',
    rose: 'border-rose-500/30 bg-rose-500/10 text-rose-400',
    indigo: 'border-indigo-500/30 bg-indigo-500/10 text-indigo-400',
  }
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 shadow-sm">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium uppercase tracking-wider text-slate-400">{label}</span>
        {Icon && (
          <div className={`p-2 rounded-lg border ${toneClasses[tone] || toneClasses.blue}`}>
            <Icon className="w-4 h-4" />
          </div>
        )}
      </div>
      <div className="mt-2 text-2xl font-bold text-white">{value}</div>
      {sublabel && <div className="mt-1 text-xs text-slate-400">{sublabel}</div>}
    </div>
  )
}

export function StatusBadge({ value }) {
  const v = String(value || '').toUpperCase()
  const styles = {
    ALLOWED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    APPROVED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    EXECUTED: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
    ACTIVE: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    INVITED: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/30',
    PENDING_EMAIL_VERIFICATION: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    PENDING_ADMIN_APPROVAL: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    SUSPENDED: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    PASSED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    IMPROVED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    MITIGATED: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    CLOSED: 'bg-slate-500/20 text-slate-300 border-slate-600',
    INACTIVE: 'bg-slate-700/40 text-slate-300 border-slate-600',
    NOT_EXECUTED: 'bg-slate-700/40 text-slate-300 border-slate-600',
    NOT_REQUIRED: 'bg-slate-700/40 text-slate-400 border-slate-600',
    DENIED: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    REJECTED: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    FAILED: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    REGRESSED: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    CRITICAL: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
    HIGH: 'bg-orange-500/15 text-orange-300 border-orange-500/30',
    PENDING_APPROVAL: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    PENDING: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    MEDIUM: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    OPEN: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    'NOT EVALUATED': 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    LOW: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
    INFO: 'bg-slate-500/20 text-slate-300 border-slate-600',
    INFORMATIONAL: 'bg-slate-500/20 text-slate-300 border-slate-600',
    POLICY_ERROR: 'bg-purple-500/20 text-purple-300 border-purple-500/40',
  }
  const cls = styles[v] || 'bg-slate-700/50 text-slate-300 border-slate-600'
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-md text-xs font-medium border ${cls}`}>
      {value}
    </span>
  )
}

export function LoadingState({ message = 'Loading security telemetry...' }) {
  return (
    <div className="flex flex-col items-center justify-center py-16 text-slate-400">
      <Loader2 className="w-7 h-7 animate-spin text-indigo-400 mb-3" />
      <span className="text-sm">{message}</span>
    </div>
  )
}

export function ErrorBanner({ message, onDismiss }) {
  if (!message) return null
  return (
    <div className="mb-4 flex items-start gap-3 rounded-xl border border-rose-500/40 bg-rose-500/10 p-3.5 text-sm text-rose-200">
      <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
      <div className="flex-1">{message}</div>
      {onDismiss && (
        <button onClick={onDismiss} className="text-xs text-rose-300 hover:text-white">
          Dismiss
        </button>
      )}
    </div>
  )
}

export function SuccessBanner({ message, onDismiss }) {
  if (!message) return null
  return (
    <div className="mb-4 flex items-start gap-3 rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-3.5 text-sm text-emerald-200">
      <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
      <div className="flex-1">{message}</div>
      {onDismiss && (
        <button onClick={onDismiss} className="text-xs text-emerald-300 hover:text-white">
          Dismiss
        </button>
      )}
    </div>
  )
}

export function EmptyState({ title = 'No records found', description = 'Try adjusting your filters or running a new evaluation.' }) {
  return (
    <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/40 p-10 text-center">
      <ShieldAlert className="w-8 h-8 text-slate-500 mx-auto mb-2" />
      <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
      <p className="text-xs text-slate-400 mt-1">{description}</p>
    </div>
  )
}

export function InfoCallout({ children }) {
  return (
    <div className="flex items-start gap-2.5 rounded-lg border border-indigo-500/30 bg-indigo-500/10 p-3 text-xs text-indigo-200">
      <Info className="w-4 h-4 text-indigo-400 shrink-0 mt-0.5" />
      <div>{children}</div>
    </div>
  )
}
