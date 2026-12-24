import React, { useEffect, useState } from 'react'
import api from '../services/api'
import { useAuth } from '../context/AuthContext'
import { ErrorBanner, LoadingState, PageHeader, StatusBadge, SuccessBanner } from '../components/UI'

export default function PermissionManagementPage() {
  const { user } = useAuth()
  const isAdmin = user?.role_name === 'Admin'
  const [roles, setRoles] = useState([])
  const [scopes, setScopes] = useState([])
  const [policies, setPolicies] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const loadAll = async () => {
    setLoading(true)
    try {
      const [rRes, sRes, pRes] = await Promise.all([
        api.get('/roles'),
        api.get('/scopes'),
        api.get('/policies'),
      ])
      setRoles(rRes.data)
      setScopes(sRes.data)
      setPolicies(pRes.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load permissions and policies.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadAll()
  }, [])

  const togglePolicy = async (id) => {
    try {
      await api.patch(`/policies/${id}/toggle`)
      setSuccess('Policy state updated.')
      loadAll()
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to toggle policy.')
    }
  }

  if (loading) return <LoadingState />

  return (
    <div className="space-y-6">
      <PageHeader
        title="Permission & Policy Management"
        subtitle="Least-privilege RBAC matrices, resource-level allow/deny scopes, and priority security policies."
      />
      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
        <h2 className="text-sm font-semibold text-white mb-4">Role-Based Permission Assignments</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {roles.map((r) => (
            <div key={r.id} className="rounded-lg border border-slate-800 bg-slate-950/60 p-4">
              <div className="flex items-center justify-between mb-1">
                <span className="text-sm font-bold text-indigo-300">{r.name}</span>
                <span className="text-xs text-slate-400">{r.permissions.length} permissions</span>
              </div>
              <p className="text-xs text-slate-400 mb-3">{r.description}</p>
              <div className="flex flex-wrap gap-1.5">
                {r.permissions.map((p) => (
                  <span key={p.id} className="rounded bg-slate-800 px-2 py-0.5 text-[11px] font-mono text-slate-300">
                    {p.code}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800">
          <h2 className="text-sm font-semibold text-white">Resource-Level Access Scopes</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 text-slate-400 uppercase">
              <tr>
                <th className="px-4 py-3">Scope Name</th>
                <th className="px-4 py-3">Role</th>
                <th className="px-4 py-3">Tool</th>
                <th className="px-4 py-3">Allowed Patterns</th>
                <th className="px-4 py-3">Denied Patterns</th>
                <th className="px-4 py-3">Max Records</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {scopes.map((s) => (
                <tr key={s.id} className="hover:bg-slate-800/40">
                  <td className="px-4 py-3 font-medium text-white">{s.name}</td>
                  <td className="px-4 py-3 text-indigo-300">{s.role_name || 'Any'}</td>
                  <td className="px-4 py-3 font-mono text-slate-300">{s.tool_key}</td>
                  <td className="px-4 py-3 font-mono text-emerald-300">{(s.allowed_resources || []).join(', ')}</td>
                  <td className="px-4 py-3 font-mono text-rose-300">{(s.denied_resources || []).join(', ') || '-'}</td>
                  <td className="px-4 py-3 text-slate-300">{s.max_records ?? 'Unbounded'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800">
          <h2 className="text-sm font-semibold text-white">Security Policies</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 text-slate-400 uppercase">
              <tr>
                <th className="px-4 py-3">Priority</th>
                <th className="px-4 py-3">Key</th>
                <th className="px-4 py-3">Name</th>
                <th className="px-4 py-3">Effect</th>
                <th className="px-4 py-3">Tool</th>
                <th className="px-4 py-3">Status</th>
                {isAdmin && <th className="px-4 py-3">Toggle</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {policies.map((p) => (
                <tr key={p.id} className="hover:bg-slate-800/40">
                  <td className="px-4 py-3 text-slate-400">{p.priority}</td>
                  <td className="px-4 py-3 font-mono text-indigo-300">{p.policy_key}</td>
                  <td className="px-4 py-3 text-white font-medium">{p.name}</td>
                  <td className="px-4 py-3"><StatusBadge value={p.effect} /></td>
                  <td className="px-4 py-3 font-mono text-slate-300">{p.tool_key || '*'}</td>
                  <td className="px-4 py-3"><StatusBadge value={p.is_active ? 'ALLOWED' : 'DENIED'} /></td>
                  {isAdmin && (
                    <td className="px-4 py-3">
                      <button onClick={() => togglePolicy(p.id)} className="text-indigo-400 hover:text-indigo-300">
                        {p.is_active ? 'Disable' : 'Enable'}
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
