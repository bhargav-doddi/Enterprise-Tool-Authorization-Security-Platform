import React, { useEffect, useState } from 'react'
import { CheckCircle2, ClipboardCheck, RefreshCw, ShieldAlert, XCircle } from 'lucide-react'
import api from '../services/api'
import { useAuth } from '../context/AuthContext'
import { EmptyState, ErrorBanner, LoadingState, PageHeader, StatusBadge, SuccessBanner } from '../components/UI'

const STATUS_TABS = [
  { key: 'pending', label: 'Pending' },
  { key: 'approved', label: 'Approved' },
  { key: 'rejected', label: 'Rejected' },
]

export default function ApprovalManagementPage() {
  const { user } = useAuth()
  const canReview = user?.role_name === 'Admin' || user?.role_name === 'Security Analyst'

  const [activeStatus, setActiveStatus] = useState('pending')
  const [interactiveOnly, setInteractiveOnly] = useState(false)
  const [decisions, setDecisions] = useState([])
  const [loading, setLoading] = useState(true)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const [selectedDecision, setSelectedDecision] = useState(null)
  const [reviewNotes, setReviewNotes] = useState('')
  const [ticketInput, setTicketInput] = useState('')

  const loadDecisions = async (statusFilter = activeStatus, onlyInteractive = interactiveOnly) => {
    setLoading(true)
    setError('')
    try {
      const res = await api.get('/decisions', {
        params: {
          approval_status: statusFilter,
          interactive_only: onlyInteractive,
          limit: 200,
        },
      })
      setDecisions(res.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load approval decisions.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadDecisions(activeStatus, interactiveOnly)
  }, [activeStatus, interactiveOnly])

  const openReview = (dec) => {
    setSelectedDecision(dec)
    setReviewNotes('')
    setTicketInput(dec.ticket_id || '')
    setError('')
    setSuccess('')
  }

  const handleReviewAction = async (approve) => {
    if (!selectedDecision) return
    const trimmedNotes = reviewNotes.trim()
    if (!trimmedNotes) {
      setError('Reviewer notes are required before approving or rejecting a request.')
      return
    }

    setSubmitting(true)
    setError('')
    setSuccess('')
    try {
      const payload = {
        decision_id: selectedDecision.id,
        approve,
        notes: trimmedNotes,
        execute_on_approve: false,
      }
      if (!selectedDecision.ticket_id && ticketInput.trim()) {
        payload.ticket_id = ticketInput.trim()
      }

      const res = await api.post('/authz/approve', payload)
      const data = res.data
      setSuccess(
        `Decision #${data.decision_id} ${data.approval_status} (Decision=${data.decision}, Execution=${data.execution_status}).`
      )
      setSelectedDecision(null)
      setReviewNotes('')
      setTicketInput('')
      await loadDecisions(activeStatus, interactiveOnly)
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to submit approval decision.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Approval Management"
        subtitle="Review pending human-in-the-loop tool authorization requests and inspect approval vs. execution history."
        actions={
          <button
            onClick={() => loadDecisions(activeStatus, interactiveOnly)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 px-3 py-2 text-xs font-semibold text-white"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        }
      />

      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      {!canReview && (
        <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs text-amber-200 flex items-center gap-2.5">
          <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0" />
          <span>
            Read-only view ({user?.role_name}): only <strong>Admin</strong> and <strong>Security Analyst</strong> roles can approve or reject requests.
          </span>
        </div>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex rounded-xl border border-slate-800 bg-slate-900/70 p-1">
          {STATUS_TABS.map((tab) => {
            const active = activeStatus === tab.key
            return (
              <button
                key={tab.key}
                onClick={() => {
                  setSelectedDecision(null)
                  setActiveStatus(tab.key)
                }}
                className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
                  active ? 'bg-indigo-600 text-white' : 'text-slate-400 hover:text-white'
                }`}
              >
                {tab.label}
              </button>
            )
          })}
        </div>

        <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
          <input
            type="checkbox"
            checked={interactiveOnly}
            onChange={(e) => setInteractiveOnly(e.target.checked)}
            className="rounded border-slate-700 bg-slate-900"
          />
          Interactive requests only (exclude red-team runs)
        </label>
      </div>

      {canReview && selectedDecision && (
        <div className="rounded-xl border border-indigo-500/40 bg-slate-900/90 p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ClipboardCheck className="w-4 h-4 text-indigo-400" />
              <h2 className="text-sm font-bold text-white">
                Review Decision #{selectedDecision.id} — {selectedDecision.tool_key}.{selectedDecision.action}
              </h2>
            </div>
            <button
              onClick={() => setSelectedDecision(null)}
              className="text-xs text-slate-400 hover:text-white"
            >
              Cancel
            </button>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 rounded-lg bg-slate-950/70 border border-slate-800 p-3 text-xs">
            <div>
              <span className="text-slate-400">Requester:</span>{' '}
              <span className="text-white font-medium">
                {selectedDecision.requester_username || (selectedDecision.user_id ? `user#${selectedDecision.user_id}` : 'system')}
              </span>
            </div>
            <div>
              <span className="text-slate-400">Role:</span>{' '}
              <span className="text-indigo-300">{selectedDecision.role_name}</span>
            </div>
            <div>
              <span className="text-slate-400">Scope:</span>{' '}
              <span className="font-mono text-slate-200">{selectedDecision.resource_scope}</span>
            </div>
            <div>
              <span className="text-slate-400">Ticket:</span>{' '}
              <span className="font-mono text-slate-200">{selectedDecision.ticket_id || 'None'}</span>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="md:col-span-2">
              <label className="block text-xs text-slate-300 font-medium mb-1">
                Reviewer Notes <span className="text-rose-400">*</span>
              </label>
              <textarea
                rows={2}
                required
                value={reviewNotes}
                onChange={(e) => setReviewNotes(e.target.value)}
                placeholder="Enter justification, ticket verification notes, or rejection reason..."
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-300 font-medium mb-1">
                Change Ticket ID {selectedDecision.ticket_id ? '(Locked from request)' : '(If required)'}
              </label>
              <input
                value={ticketInput}
                disabled={Boolean(selectedDecision.ticket_id)}
                onChange={(e) => setTicketInput(e.target.value)}
                placeholder="e.g. CHG-1042"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 disabled:opacity-60 px-3 py-2 text-xs font-mono text-white"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
            <p className="text-[11px] text-slate-400">
              Approvals set <span className="font-mono text-slate-300">execute_on_approve=false</span>; approved tools remain{' '}
              <span className="font-mono text-slate-300">not_executed</span> until explicitly executed.
            </p>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={submitting}
                onClick={() => handleReviewAction(false)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-50 px-3.5 py-2 text-xs font-semibold text-white"
              >
                <XCircle className="w-3.5 h-3.5" /> {submitting ? 'Submitting...' : 'Reject'}
              </button>
              <button
                type="button"
                disabled={submitting}
                onClick={() => handleReviewAction(true)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-3.5 py-2 text-xs font-semibold text-white"
              >
                <CheckCircle2 className="w-3.5 h-3.5" /> {submitting ? 'Submitting...' : 'Approve'}
              </button>
            </div>
          </div>
        </div>
      )}

      {loading ? (
        <LoadingState message="Loading authorization approval requests..." />
      ) : decisions.length === 0 ? (
        <EmptyState
          title={`No ${activeStatus} approval requests`}
          description="Requests matching this approval status will appear here."
        />
      ) : (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/60 text-slate-400 uppercase">
                <tr>
                  <th className="px-4 py-3">ID</th>
                  <th className="px-4 py-3">Requester</th>
                  <th className="px-4 py-3">Role</th>
                  <th className="px-4 py-3">Tool</th>
                  <th className="px-4 py-3">Action</th>
                  <th className="px-4 py-3">Resource Scope</th>
                  <th className="px-4 py-3">Ticket ID</th>
                  <th className="px-4 py-3">Submitted</th>
                  <th className="px-4 py-3">Approval Status</th>
                  <th className="px-4 py-3">Execution Status</th>
                  {canReview && activeStatus === 'pending' && <th className="px-4 py-3 text-right">Action</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {decisions.map((dec) => {
                  const isPending = dec.approval_status === 'pending' && dec.decision === 'PENDING_APPROVAL'
                  return (
                    <tr key={dec.id} className="hover:bg-slate-800/40">
                      <td className="px-4 py-3 font-mono text-indigo-300 whitespace-nowrap">#{dec.id}</td>
                      <td className="px-4 py-3 text-white font-medium whitespace-nowrap">
                        {dec.requester_username || (dec.user_id ? `user#${dec.user_id}` : 'system')}
                      </td>
                      <td className="px-4 py-3 text-slate-300 whitespace-nowrap">{dec.role_name}</td>
                      <td className="px-4 py-3 font-mono text-slate-200 whitespace-nowrap">{dec.tool_key}</td>
                      <td className="px-4 py-3 font-mono text-slate-300 whitespace-nowrap">{dec.action}</td>
                      <td className="px-4 py-3 font-mono text-slate-300 max-w-[200px] truncate" title={dec.resource_scope}>
                        {dec.resource_scope}
                      </td>
                      <td className="px-4 py-3 font-mono text-slate-300 whitespace-nowrap">{dec.ticket_id || '—'}</td>
                      <td className="px-4 py-3 text-slate-400 whitespace-nowrap">
                        {dec.evaluated_at ? new Date(dec.evaluated_at).toLocaleString() : '—'}
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <div className="flex flex-col gap-1">
                          <StatusBadge value={dec.approval_status} />
                          {dec.approved_by_username && (
                            <span className="text-[10px] text-slate-400">by {dec.approved_by_username}</span>
                          )}
                        </div>
                      </td>
                      <td className="px-4 py-3 whitespace-nowrap">
                        <div className="flex flex-col gap-1">
                          <StatusBadge value={dec.execution_status} />
                          {dec.executed_at && (
                            <span className="text-[10px] text-slate-400">
                              {new Date(dec.executed_at).toLocaleString()}
                            </span>
                          )}
                        </div>
                      </td>
                      {canReview && activeStatus === 'pending' && (
                        <td className="px-4 py-3 text-right whitespace-nowrap">
                          {isPending ? (
                            <button
                              onClick={() => openReview(dec)}
                              className="rounded-lg bg-indigo-600 hover:bg-indigo-500 px-2.5 py-1.5 text-[11px] font-semibold text-white"
                            >
                              Review
                            </button>
                          ) : (
                            <span className="text-slate-500">—</span>
                          )}
                        </td>
                      )}
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}
