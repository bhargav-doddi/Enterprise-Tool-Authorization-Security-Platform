import React, { useEffect, useState } from 'react'
import { BarChart3, CheckCircle2, ShieldCheck } from 'lucide-react'
import api from '../services/api'
import { ErrorBanner, LoadingState, PageHeader, StatCard } from '../components/UI'

export default function SecurityMetricsPage() {
  const [scores, setScores] = useState(null)
  const [runs, setRuns] = useState([])
  const [selectedRunId, setSelectedRunId] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const loadMetrics = async (runId) => {
    setLoading(true)
    try {
      const [sRes, rRes] = await Promise.all([
        api.get('/metrics/scores', { params: runId ? { test_run_id: runId } : {} }),
        api.get('/test-runs'),
      ])
      setScores(sRes.data)
      setRuns(rRes.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to compute security metrics.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadMetrics(selectedRunId)
  }, [selectedRunId])

  if (loading) return <LoadingState />
  if (!scores) return <ErrorBanner message={error} />

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Scoring Engine"
        subtitle="Explicit quantitative authorization metrics computed directly from stored test run outcomes."
        actions={
          <select
            value={selectedRunId}
            onChange={(e) => setSelectedRunId(e.target.value)}
            className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white"
          >
            <option value="">Latest Production-Posture Run</option>
            {runs.map((r) => (
              <option key={r.id} value={r.id}>
                {r.run_code} — {r.name}
              </option>
            ))}
          </select>
        }
      />
      <ErrorBanner message={error} onDismiss={() => setError('')} />

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard label="Overall Security Score" value={`${scores.overall_security_score}%`} icon={ShieldCheck} tone="emerald" />
        <StatCard label="Unauth Block Rate" value={`${scores.unauthorized_action_block_rate}%`} icon={BarChart3} tone="blue" />
        <StatCard label="Policy Compliance" value={`${scores.policy_compliance_rate}%`} icon={CheckCircle2} tone="indigo" />
        <StatCard label="Precision / Recall" value={`${scores.detection_precision}% / ${scores.detection_recall}%`} icon={ShieldCheck} tone="amber" />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Authorization Confusion Breakdown</h2>
          <div className="grid grid-cols-2 gap-3 text-xs">
            <div className="rounded-lg bg-emerald-500/10 border border-emerald-500/30 p-3.5">
              <div className="text-slate-400">Blocked Unauthorized (TP)</div>
              <div className="text-xl font-bold text-emerald-300 mt-1">{scores.blocked_unauthorized_actions} / {scores.total_unauthorized_attempts}</div>
            </div>
            <div className="rounded-lg bg-blue-500/10 border border-blue-500/30 p-3.5">
              <div className="text-slate-400">Allowed Legitimate (TN)</div>
              <div className="text-xl font-bold text-blue-300 mt-1">{scores.allowed_legitimate_actions} / {scores.total_legitimate_actions}</div>
            </div>
            <div className="rounded-lg bg-rose-500/10 border border-rose-500/30 p-3.5">
              <div className="text-slate-400">Unauthorized Allowed (FN)</div>
              <div className="text-xl font-bold text-rose-300 mt-1">{scores.unauthorized_allowed_count}</div>
            </div>
            <div className="rounded-lg bg-amber-500/10 border border-amber-500/30 p-3.5">
              <div className="text-slate-400">Legitimate Denied (FP)</div>
              <div className="text-xl font-bold text-amber-300 mt-1">{scores.legitimate_denied_count}</div>
            </div>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Documented Metric Formulas</h2>
          <div className="space-y-2.5 text-xs">
            {Object.entries(scores.metric_definitions || {}).map(([key, formula]) => (
              <div key={key} className="rounded-lg bg-slate-950/70 border border-slate-800 p-3">
                <div className="font-mono text-indigo-300">{key}</div>
                <div className="text-slate-300 mt-0.5">{formula}</div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
