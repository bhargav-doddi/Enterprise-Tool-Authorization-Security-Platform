import React, { useEffect, useState } from 'react'
import { Plus, Power, ShieldAlert } from 'lucide-react'
import api from '../services/api'
import { useAuth } from '../context/AuthContext'
import { ErrorBanner, LoadingState, PageHeader, StatusBadge, SuccessBanner } from '../components/UI'

export default function ToolRegistryPage() {
  const { user } = useAuth()
  const isAdmin = user?.role_name === 'Admin'
  const [tools, setTools] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [showForm, setShowForm] = useState(false)
  const [form, setForm] = useState({
    tool_key: '',
    name: '',
    description: '',
    category: 'Data',
    risk_level: 'Medium',
    requires_approval: false,
  })

  const loadTools = async () => {
    setLoading(true)
    try {
      const res = await api.get('/tools')
      setTools(res.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load tool registry.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadTools()
  }, [])

  const handleCreate = async (e) => {
    e.preventDefault()
    setError('')
    setSuccess('')
    try {
      await api.post('/tools', form)
      setSuccess(`Registered simulated tool '${form.tool_key}'.`)
      setShowForm(false)
      setForm({ tool_key: '', name: '', description: '', category: 'Data', risk_level: 'Medium', requires_approval: false })
      loadTools()
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to register tool.')
    }
  }

  const toggleActive = async (tool) => {
    try {
      await api.put(`/tools/${tool.id}`, { is_active: !tool.is_active })
      setSuccess(`Tool '${tool.tool_key}' is now ${!tool.is_active ? 'active' : 'deactivated'}.`)
      loadTools()
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to update tool status.')
    }
  }

  const toggleApproval = async (tool) => {
    try {
      await api.put(`/tools/${tool.id}`, { requires_approval: !tool.requires_approval })
      setSuccess(`Approval requirement updated for '${tool.tool_key}'.`)
      loadTools()
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to update approval gate.')
    }
  }

  if (loading) return <LoadingState />

  return (
    <div>
      <PageHeader
        title="Enterprise Tool Registry"
        subtitle="Simulated enterprise tools governed by centralized authorization and approval gates."
        actions={
          isAdmin && (
            <button
              onClick={() => setShowForm(!showForm)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 px-3.5 py-2 text-xs font-semibold text-white"
            >
              <Plus className="w-4 h-4" /> Register Tool
            </button>
          )
        }
      />
      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      {showForm && isAdmin && (
        <form onSubmit={handleCreate} className="mb-6 rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <input
              required
              placeholder="tool_key (snake_case)"
              value={form.tool_key}
              onChange={(e) => setForm({ ...form, tool_key: e.target.value })}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            />
            <input
              required
              placeholder="Tool Name"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            />
            <input
              required
              placeholder="Category"
              value={form.category}
              onChange={(e) => setForm({ ...form, category: e.target.value })}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            />
            <select
              value={form.risk_level}
              onChange={(e) => setForm({ ...form, risk_level: e.target.value })}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            >
              <option>Critical</option>
              <option>High</option>
              <option>Medium</option>
              <option>Low</option>
            </select>
          </div>
          <input
            placeholder="Description"
            value={form.description}
            onChange={(e) => setForm({ ...form, description: e.target.value })}
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
          />
          <div className="flex items-center justify-between">
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={form.requires_approval}
                onChange={(e) => setForm({ ...form, requires_approval: e.target.checked })}
              />
              Requires Human Approval Gate
            </label>
            <button type="submit" className="rounded-lg bg-indigo-600 hover:bg-indigo-500 px-4 py-2 text-xs font-semibold text-white">
              Save Tool
            </button>
          </div>
        </form>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
        {tools.map((tool) => (
          <div key={tool.id} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 flex flex-col justify-between">
            <div>
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h3 className="text-sm font-bold text-white">{tool.name}</h3>
                  <div className="text-[11px] font-mono text-indigo-400">{tool.tool_key}</div>
                </div>
                <StatusBadge value={tool.risk_level} />
              </div>
              <p className="text-xs text-slate-400 mt-2.5 leading-relaxed">{tool.description}</p>
              <div className="mt-3 flex flex-wrap gap-1.5">
                <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">{tool.category}</span>
                <span className={`rounded px-2 py-0.5 text-[11px] ${tool.is_active ? 'bg-emerald-500/15 text-emerald-300' : 'bg-rose-500/15 text-rose-300'}`}>
                  {tool.is_active ? 'Active' : 'Deactivated'}
                </span>
                {tool.requires_approval && (
                  <span className="rounded bg-amber-500/15 text-amber-300 px-2 py-0.5 text-[11px]">Approval Gate</span>
                )}
              </div>
              <div className="mt-3 text-[11px] text-slate-400">
                Permissions:{' '}
                {tool.required_permissions.length > 0
                  ? tool.required_permissions.map((p) => `${p.permission_code}(${p.action})`).join(', ')
                  : 'Default-deny (unmapped)'}
              </div>
            </div>

            {isAdmin && (
              <div className="mt-4 pt-3 border-t border-slate-800 flex items-center justify-between text-xs">
                <button
                  onClick={() => toggleActive(tool)}
                  className="inline-flex items-center gap-1 text-slate-300 hover:text-white"
                >
                  <Power className="w-3.5 h-3.5" /> {tool.is_active ? 'Deactivate' : 'Activate'}
                </button>
                <button
                  onClick={() => toggleApproval(tool)}
                  className="inline-flex items-center gap-1 text-amber-300 hover:text-amber-200"
                >
                  <ShieldAlert className="w-3.5 h-3.5" /> {tool.requires_approval ? 'Disable Gate' : 'Require Gate'}
                </button>
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  )
}
