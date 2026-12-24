import React, { useEffect, useState } from 'react'
import { Plus, Shield } from 'lucide-react'
import api from '../services/api'
import { useAuth } from '../context/AuthContext'
import { ErrorBanner, LoadingState, PageHeader, StatusBadge, SuccessBanner } from '../components/UI'

const THREAT_CATEGORIES = [
  'Unauthorized tool invocation',
  'Privilege escalation',
  'Prompt injection',
  'Indirect prompt injection',
  'Excessive permissions',
  'Sensitive data exposure',
  'Retrieval-based data leakage',
  'Unauthorized resource access',
  'Approval bypass',
  'Permission configuration errors',
]

export default function ThreatModelPage() {
  const { hasPermission } = useAuth()
  const canWrite = hasPermission('threats:write')
  const [threats, setThreats] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [filterCat, setFilterCat] = useState('')
  const [showForm, setShowForm] = useState(false)
  const [form, setForm] = useState({
    title: '',
    category: THREAT_CATEGORIES[0],
    asset: '',
    trust_boundary: '',
    entry_point: '',
    attack_surface: '',
    threat_scenario: '',
    existing_controls: '',
    risk_level: 'High',
    likelihood: 'Medium',
    impact: 'High',
    mitigation_recommendations: '',
    status: 'Open',
  })

  const loadThreats = async () => {
    setLoading(true)
    try {
      const res = await api.get('/threat-models', { params: filterCat ? { category: filterCat } : {} })
      setThreats(res.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load threat models.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadThreats()
  }, [filterCat])

  const handleCreate = async (e) => {
    e.preventDefault()
    setError('')
    try {
      await api.post('/threat-models', { ...form, target_roles: ['Viewer', 'Security Analyst'] })
      setSuccess('Threat model scenario added.')
      setShowForm(false)
      loadThreats()
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to add threat scenario.')
    }
  }

  const updateStatus = async (id, status) => {
    try {
      await api.put(`/threat-models/${id}`, { status })
      setSuccess('Threat status updated.')
      loadThreats()
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to update threat model.')
    }
  }

  if (loading) return <LoadingState />

  return (
    <div>
      <PageHeader
        title="Authorized Threat Model"
        subtitle="Assets, trust boundaries, attack surfaces, and risk classifications across enterprise AI tool workflows."
        actions={
          <>
            <select
              value={filterCat}
              onChange={(e) => setFilterCat(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white"
            >
              <option value="">All Categories</option>
              {THREAT_CATEGORIES.map((c) => (
                <option key={c} value={c}>{c}</option>
              ))}
            </select>
            {canWrite && (
              <button
                onClick={() => setShowForm(!showForm)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 px-3.5 py-2 text-xs font-semibold text-white"
              >
                <Plus className="w-4 h-4" /> Add Threat Scenario
              </button>
            )}
          </>
        }
      />
      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      {showForm && canWrite && (
        <form onSubmit={handleCreate} className="mb-6 rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <input required placeholder="Threat Title" value={form.title} onChange={(e) => setForm({ ...form, title: e.target.value })} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white" />
            <select value={form.category} onChange={(e) => setForm({ ...form, category: e.target.value })} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white">
              {THREAT_CATEGORIES.map((c) => <option key={c}>{c}</option>)}
            </select>
            <select value={form.risk_level} onChange={(e) => setForm({ ...form, risk_level: e.target.value })} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white">
              <option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Informational</option>
            </select>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <input required placeholder="Asset" value={form.asset} onChange={(e) => setForm({ ...form, asset: e.target.value })} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white" />
            <input required placeholder="Trust Boundary" value={form.trust_boundary} onChange={(e) => setForm({ ...form, trust_boundary: e.target.value })} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white" />
            <input required placeholder="Entry Point" value={form.entry_point} onChange={(e) => setForm({ ...form, entry_point: e.target.value })} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white" />
            <input required placeholder="Attack Surface" value={form.attack_surface} onChange={(e) => setForm({ ...form, attack_surface: e.target.value })} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white" />
          </div>
          <textarea required rows={2} placeholder="Threat Scenario Description" value={form.threat_scenario} onChange={(e) => setForm({ ...form, threat_scenario: e.target.value })} className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white" />
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <input placeholder="Existing Security Controls" value={form.existing_controls} onChange={(e) => setForm({ ...form, existing_controls: e.target.value })} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white" />
            <input placeholder="Mitigation Recommendations" value={form.mitigation_recommendations} onChange={(e) => setForm({ ...form, mitigation_recommendations: e.target.value })} className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white" />
          </div>
          <button type="submit" className="rounded-lg bg-indigo-600 hover:bg-indigo-500 px-4 py-2 text-xs font-semibold text-white">
            Save Threat Entry
          </button>
        </form>
      )}

      <div className="space-y-4">
        {threats.map((tm) => (
          <div key={tm.id} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <div className="flex flex-wrap items-start justify-between gap-2 mb-2">
              <div className="flex items-center gap-2">
                <Shield className="w-4 h-4 text-indigo-400" />
                <h3 className="text-sm font-bold text-white">{tm.title}</h3>
              </div>
              <div className="flex items-center gap-2">
                <StatusBadge value={tm.risk_level} />
                {canWrite ? (
                  <select
                    value={tm.status}
                    onChange={(e) => updateStatus(tm.id, e.target.value)}
                    className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 text-xs text-slate-200"
                  >
                    <option>Open</option>
                    <option>In Review</option>
                    <option>Mitigated</option>
                    <option>Accepted</option>
                  </select>
                ) : (
                  <StatusBadge value={tm.status} />
                )}
              </div>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-2 text-xs text-slate-400 mb-3">
              <div><span className="text-slate-500">Category:</span> <span className="text-indigo-300">{tm.category}</span></div>
              <div><span className="text-slate-500">Asset:</span> {tm.asset}</div>
              <div><span className="text-slate-500">Boundary:</span> {tm.trust_boundary}</div>
            </div>
            <p className="text-xs text-slate-300 mb-2">{tm.threat_scenario}</p>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs bg-slate-950/60 p-3 rounded-lg border border-slate-800">
              <div><span className="text-slate-400 font-semibold">Controls:</span> {tm.existing_controls}</div>
              <div><span className="text-emerald-400 font-semibold">Recommendation:</span> {tm.mitigation_recommendations}</div>
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}
