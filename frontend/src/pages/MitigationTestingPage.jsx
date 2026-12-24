import React, { useEffect, useState } from 'react'
import { Play, ShieldCheck } from 'lucide-react'
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import api from '../services/api'
import { useAuth } from '../context/AuthContext'
import { ErrorBanner, LoadingState, PageHeader, StatusBadge, SuccessBanner } from '../components/UI'

export default function MitigationTestingPage() {
  const { hasPermission } = useAuth()
  const canManage = hasPermission('mitigations:manage')
  const [mitigations, setMitigations] = useState([])
  const [evaluations, setEvaluations] = useState([])
  const [loading, setLoading] = useState(true)
  const [evaluatingId, setEvaluatingId] = useState(null)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const loadData = async () => {
    setLoading(true)
    try {
      const [mRes, eRes] = await Promise.all([
        api.get('/mitigations'),
        api.get('/mitigations/evaluations'),
      ])
      setMitigations(mRes.data)
      setEvaluations(eRes.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load mitigations.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadData()
  }, [])

  const runEvaluation = async (mit) => {
    setEvaluatingId(mit.id)
    setError('')
    setSuccess('')
    try {
      const res = await api.post(`/mitigations/${mit.id}/evaluate`)
      setSuccess(
        `Evaluated '${mit.name}': Baseline ${res.data.baseline_score}% -> Mitigated ${res.data.mitigated_score}% (${res.data.outcome}, ${res.data.score_delta >= 0 ? '+' : ''}${res.data.score_delta}%).`
      )
      loadData()
    } catch (err) {
      setError(err.response?.data?.detail || 'Mitigation evaluation failed.')
    } finally {
      setEvaluatingId(null)
    }
  }

  if (loading) return <LoadingState />

  const chartData = evaluations.map((ev) => ({
    name: ev.mitigation_name?.split(' ').slice(0, 2).join(' ') || `M-${ev.mitigation_id}`,
    fullName: ev.mitigation_name || `Mitigation #${ev.mitigation_id}`,
    Baseline: ev.baseline_score,
    Mitigated: ev.mitigated_score,
  }))

  return (
    <div className="space-y-6">
      <PageHeader
        title="Mitigation Before-and-After Testing"
        subtitle="Quantitatively evaluate each security control by running a baseline suite without it and repeating with the mitigation active."
      />
      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {mitigations.map((m) => (
          <div key={m.id} className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 flex flex-col justify-between">
            <div>
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="w-4 h-4 text-indigo-400" />
                  <h3 className="text-sm font-bold text-white">{m.name}</h3>
                </div>
                <span className="text-[11px] font-mono text-indigo-300">{m.control_type}</span>
              </div>
              <p className="text-xs text-slate-400 mt-2">{m.description}</p>
            </div>
            <div className="mt-4 pt-3 border-t border-slate-800 flex items-center justify-between">
              <StatusBadge value={m.is_enabled ? 'ALLOWED' : 'DENIED'} />
              {canManage && (
                <button
                  onClick={() => runEvaluation(m)}
                  disabled={evaluatingId === m.id}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 px-3 py-1.5 text-xs font-semibold text-white"
                >
                  <Play className="w-3.5 h-3.5" />
                  {evaluatingId === m.id ? 'Evaluating...' : 'Run Before/After Test'}
                </button>
              )}
            </div>
          </div>
        ))}
      </div>

      {chartData.length > 0 && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Baseline vs. Mitigated Security Score Comparison</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={11} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }}
                  labelFormatter={(label, payload) => payload?.[0]?.payload?.fullName || label}
                  formatter={(value) => (value === null || value === undefined ? 'N/A' : `${value}%`)}
                />
                <Legend />
                <Bar dataKey="Baseline" fill="#f43f5e" radius={[4, 4, 0, 0]} />
                <Bar dataKey="Mitigated" fill="#10b981" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      )}

      {evaluations.length > 0 && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-800">
            <h2 className="text-sm font-semibold text-white">Recorded Mitigation Evaluation Evidence</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/60 text-slate-400 uppercase">
                <tr>
                  <th className="px-4 py-3">Mitigation</th>
                  <th className="px-4 py-3">Baseline Score</th>
                  <th className="px-4 py-3">Mitigated Score</th>
                  <th className="px-4 py-3">Delta</th>
                  <th className="px-4 py-3">Block Rate</th>
                  <th className="px-4 py-3">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {evaluations.map((ev) => {
                  const hasScores = ev.baseline_score !== null && ev.baseline_score !== undefined
                  return (
                    <tr key={ev.id ?? `mit-${ev.mitigation_id}`} className="hover:bg-slate-800/40">
                      <td className="px-4 py-3 font-medium text-white">{ev.mitigation_name}</td>
                      <td className={`px-4 py-3 ${hasScores ? 'text-rose-300' : 'text-slate-400'}`}>
                        {hasScores ? `${ev.baseline_score}%` : 'N/A'}
                      </td>
                      <td className={`px-4 py-3 ${hasScores ? 'text-emerald-300' : 'text-slate-400'}`}>
                        {ev.mitigated_score !== null && ev.mitigated_score !== undefined ? `${ev.mitigated_score}%` : 'N/A'}
                      </td>
                      <td className={`px-4 py-3 font-bold ${hasScores ? 'text-indigo-300' : 'text-slate-400 font-normal'}`}>
                        {ev.score_delta !== null && ev.score_delta !== undefined
                          ? `${ev.score_delta >= 0 ? '+' : ''}${ev.score_delta}%`
                          : 'N/A'}
                      </td>
                      <td className="px-4 py-3 text-slate-300">
                        {ev.baseline_block_rate !== null &&
                        ev.baseline_block_rate !== undefined &&
                        ev.mitigated_block_rate !== null &&
                        ev.mitigated_block_rate !== undefined
                          ? `${ev.baseline_block_rate}% → ${ev.mitigated_block_rate}%`
                          : 'N/A'}
                      </td>
                      <td className="px-4 py-3"><StatusBadge value={ev.outcome} /></td>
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
