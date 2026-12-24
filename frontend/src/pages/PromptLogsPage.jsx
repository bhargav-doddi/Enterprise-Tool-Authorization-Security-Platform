import React, { useEffect, useState } from 'react'
import api from '../services/api'
import { EmptyState, ErrorBanner, LoadingState, PageHeader, StatusBadge } from '../components/UI'

export default function PromptLogsPage() {
  const [records, setRecords] = useState([])
  const [loading, setLoading] = useState(true)
  const [search, setSearch] = useState('')
  const [decision, setDecision] = useState('')
  const [error, setError] = useState('')

  const loadPrompts = async () => {
    setLoading(true)
    try {
      const res = await api.get('/prompts', {
        params: {
          ...(search ? { search } : {}),
          ...(decision ? { decision } : {}),
        },
      })
      setRecords(res.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load prompt capture logs.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadPrompts()
  }, [decision])

  if (loading) return <LoadingState />

  return (
    <div>
      <PageHeader
        title="Prompt & Response Capture Logs"
        subtitle="Captured AI prompts, redacted tool arguments, authorization decisions, and simulated responses."
      />
      <ErrorBanner message={error} onDismiss={() => setError('')} />

      <div className="flex flex-wrap gap-3 mb-5">
        <input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && loadPrompts()}
          placeholder="Search prompt text, tool, or simulated response..."
          className="flex-1 min-w-[220px] rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white"
        />
        <select
          value={decision}
          onChange={(e) => setDecision(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white"
        >
          <option value="">All Decisions</option>
          <option value="ALLOWED">ALLOWED</option>
          <option value="DENIED">DENIED</option>
          <option value="PENDING_APPROVAL">PENDING_APPROVAL</option>
          <option value="POLICY_ERROR">POLICY_ERROR</option>
        </select>
        <button onClick={loadPrompts} className="rounded-lg bg-slate-800 hover:bg-slate-700 px-3 py-2 text-xs text-white">
          Search
        </button>
      </div>

      {records.length === 0 ? (
        <EmptyState />
      ) : (
        <div className="space-y-3">
          {records.map((rec) => (
            <div key={rec.id} className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 text-xs space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-indigo-300">{rec.simulated_agent}</span>
                  <span className="text-slate-500">•</span>
                  <span className="font-mono text-slate-300">{rec.requested_tool}.{rec.requested_action}</span>
                  <span className="text-slate-500">({rec.resource_scope})</span>
                </div>
                <div className="flex items-center gap-2">
                  <StatusBadge value={rec.authorization_decision} />
                  <span className="text-slate-500">{new Date(rec.created_at).toLocaleString()}</span>
                </div>
              </div>
              <div className="rounded bg-slate-950/70 p-2.5 border border-slate-800 text-slate-200">
                <span className="text-slate-500">Prompt:</span> {rec.prompt_text}
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
                <div className="rounded bg-slate-950/70 p-2.5 border border-slate-800 font-mono text-[11px] text-slate-400">
                  Args (Redacted): {JSON.stringify(rec.redacted_arguments)}
                </div>
                <div className="rounded bg-slate-950/70 p-2.5 border border-slate-800 text-[11px] text-slate-300">
                  Response: {rec.simulated_response}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
