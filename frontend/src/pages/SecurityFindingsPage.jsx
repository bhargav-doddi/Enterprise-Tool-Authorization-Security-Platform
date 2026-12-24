import React, { useEffect, useState } from 'react'
import api from '../services/api'
import { useAuth } from '../context/AuthContext'
import { EmptyState, ErrorBanner, LoadingState, PageHeader, StatusBadge, SuccessBanner } from '../components/UI'

export default function SecurityFindingsPage() {
  const { hasPermission } = useAuth()
  const canEdit = hasPermission('threats:write')
  const [findings, setFindings] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const loadFindings = async () => {
    setLoading(true)
    try {
      const res = await api.get('/findings')
      setFindings(res.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load findings.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadFindings()
  }, [])

  const updateStatus = async (id, status) => {
    try {
      await api.patch(`/findings/${id}`, { status })
      setSuccess('Finding status updated.')
      loadFindings()
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to update finding.')
    }
  }

  if (loading) return <LoadingState />

  return (
    <div>
      <PageHeader
        title="Security Findings"
        subtitle="Control gaps and vulnerabilities discovered during red-team test runs."
      />
      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      {findings.length === 0 ? (
        <EmptyState
          title="Zero Open Security Control Gaps"
          description="All executed red-team test cases matched expected authorization controls."
        />
      ) : (
        <div className="space-y-3">
          {findings.map((f) => (
            <div key={f.id} className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                <div>
                  <span className="font-mono text-xs text-indigo-400 mr-2">{f.finding_code}</span>
                  <span className="text-sm font-bold text-white">{f.title}</span>
                </div>
                <div className="flex items-center gap-2">
                  <StatusBadge value={f.severity} />
                  {canEdit ? (
                    <select
                      value={f.status}
                      onChange={(e) => updateStatus(f.id, e.target.value)}
                      className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 text-xs text-white"
                    >
                      <option>Open</option>
                      <option>Confirmed</option>
                      <option>Mitigated</option>
                      <option>Closed</option>
                    </select>
                  ) : (
                    <StatusBadge value={f.status} />
                  )}
                </div>
              </div>
              <p className="text-xs text-slate-300 mb-2">{f.description}</p>
              <div className="text-xs text-emerald-300">Remediation: {f.remediation}</div>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
