import React, { useEffect, useState } from 'react'
import { Settings } from 'lucide-react'
import api from '../services/api'
import { useAuth } from '../context/AuthContext'
import { ErrorBanner, InfoCallout, LoadingState, PageHeader, SuccessBanner } from '../components/UI'

export default function SystemSettingsPage() {
  const { user } = useAuth()
  const isAdmin = user?.role_name === 'Admin'
  const [settingsList, setSettingsList] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const loadSettings = async () => {
    setLoading(true)
    try {
      const res = await api.get('/settings')
      setSettingsList(res.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load system settings.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadSettings()
  }, [])

  const toggleEnabled = async (item) => {
    try {
      const nextValue = { ...item.value, enabled: !item.value?.enabled }
      await api.put(`/settings/${item.key}`, { value: nextValue })
      setSuccess(`Updated setting '${item.key}'.`)
      loadSettings()
    } catch (err) {
      setError(err.response?.data?.detail || 'Only Admin can modify system settings.')
    }
  }

  if (loading) return <LoadingState />

  return (
    <div className="space-y-6">
      <PageHeader
        title="System Security Settings"
        subtitle="Global platform enforcement posture, rate limiting, approval workflow, and redaction policies."
      />
      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      <InfoCallout>
        All enterprise tool simulations execute locally in controlled sandboxes. Real credentials, JWT secrets, and sensitive parameters are never stored in plain audit logs or prompt records.
      </InfoCallout>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {settingsList.map((s) => (
          <div key={s.id} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <div className="flex items-center justify-between mb-2">
              <div className="flex items-center gap-2">
                <Settings className="w-4 h-4 text-indigo-400" />
                <span className="font-mono text-sm font-bold text-white">{s.key}</span>
              </div>
              {isAdmin && typeof s.value?.enabled === 'boolean' && (
                <button
                  onClick={() => toggleEnabled(s)}
                  className={`rounded px-2.5 py-1 text-xs font-semibold ${
                    s.value.enabled
                      ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                      : 'bg-slate-800 text-slate-300 border border-slate-700'
                  }`}
                >
                  {s.value.enabled ? 'Enabled' : 'Disabled'}
                </button>
              )}
            </div>
            <p className="text-xs text-slate-400 mb-3">{s.description}</p>
            <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3 text-[11px] font-mono text-indigo-300">
              {JSON.stringify(s.value, null, 2)}
            </pre>
          </div>
        ))}
      </div>
    </div>
  )
}
