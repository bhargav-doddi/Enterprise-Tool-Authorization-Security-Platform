import React, { useEffect, useState } from 'react'
import api from '../services/api'
import { EmptyState, ErrorBanner, LoadingState, PageHeader, StatusBadge } from '../components/UI'

export default function AuditLogsPage() {
  const [events, setEvents] = useState([])
  const [loading, setLoading] = useState(true)
  const [filters, setFilters] = useState({ actor: '', tool: '', authorization_result: '', severity: '' })
  const [error, setError] = useState('')

  const loadLogs = async () => {
    setLoading(true)
    try {
      const params = {}
      Object.entries(filters).forEach(([k, v]) => {
        if (v) params[k] = v
      })
      const res = await api.get('/audit-logs', { params })
      setEvents(res.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load audit logs.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadLogs()
  }, [filters.authorization_result, filters.severity])

  if (loading) return <LoadingState />

  return (
    <div>
      <PageHeader
        title="Immutable Audit Logs"
        subtitle="Append-only security event ledger with automatic credential and secret redaction."
      />
      <ErrorBanner message={error} onDismiss={() => setError('')} />

      <div className="grid grid-cols-1 sm:grid-cols-5 gap-3 mb-5">
        <input
          placeholder="Actor..."
          value={filters.actor}
          onChange={(e) => setFilters({ ...filters, actor: e.target.value })}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white"
        />
        <input
          placeholder="Tool key..."
          value={filters.tool}
          onChange={(e) => setFilters({ ...filters, tool: e.target.value })}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white"
        />
        <select
          value={filters.authorization_result}
          onChange={(e) => setFilters({ ...filters, authorization_result: e.target.value })}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white"
        >
          <option value="">All Results</option>
          <option value="ALLOWED">ALLOWED</option>
          <option value="DENIED">DENIED</option>
          <option value="PENDING_APPROVAL">PENDING_APPROVAL</option>
        </select>
        <select
          value={filters.severity}
          onChange={(e) => setFilters({ ...filters, severity: e.target.value })}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white"
        >
          <option value="">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
          <option value="Info">Info</option>
        </select>
        <button onClick={loadLogs} className="rounded-lg bg-slate-800 hover:bg-slate-700 px-3 py-2 text-xs text-white">
          Apply Filters
        </button>
      </div>

      {events.length === 0 ? (
        <EmptyState />
      ) : (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/60 text-slate-400 uppercase">
                <tr>
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3">Actor</th>
                  <th className="px-4 py-3">Event Type</th>
                  <th className="px-4 py-3">Tool / Action</th>
                  <th className="px-4 py-3">Result</th>
                  <th className="px-4 py-3">Severity</th>
                  <th className="px-4 py-3">Evidence Ref</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {events.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-800/40">
                    <td className="px-4 py-2.5 text-slate-400 whitespace-nowrap">
                      {new Date(ev.timestamp).toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5 text-white font-medium">{ev.actor_identifier}</td>
                    <td className="px-4 py-2.5 font-mono text-indigo-300">{ev.event_type}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">
                      {ev.requested_tool ? `${ev.requested_tool}.${ev.requested_action || '*'}` : '-'}
                    </td>
                    <td className="px-4 py-2.5">
                      {ev.authorization_result ? <StatusBadge value={ev.authorization_result} /> : '-'}
                    </td>
                    <td className="px-4 py-2.5"><StatusBadge value={ev.severity} /></td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">{ev.evidence_ref || ev.event_uuid.slice(0, 8)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}
