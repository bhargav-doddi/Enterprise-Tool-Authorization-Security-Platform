import React, { useEffect, useState } from 'react'
import { GitCompare, Play } from 'lucide-react'
import api from '../services/api'
import { useAuth } from '../context/AuthContext'
import { ErrorBanner, LoadingState, PageHeader, StatusBadge, SuccessBanner } from '../components/UI'

export default function TestExecutionPage() {
  const { hasPermission } = useAuth()
  const canRun = hasPermission('redteam:run')
  const [runs, setRuns] = useState([])
  const [selectedRun, setSelectedRun] = useState(null)
  const [compareIds, setCompareIds] = useState({ a: '', b: '' })
  const [comparison, setComparison] = useState(null)
  const [categoryFilter, setCategoryFilter] = useState('')
  const [loading, setLoading] = useState(true)
  const [running, setRunning] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const loadRuns = async () => {
    setLoading(true)
    try {
      const res = await api.get('/test-runs')
      setRuns(res.data)
      if (res.data.length > 0 && !selectedRun) {
        const detail = await api.get(`/test-runs/${res.data[0].id}`)
        setSelectedRun(detail.data)
      }
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load test runs.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadRuns()
  }, [])

  const triggerSuite = async () => {
    setRunning(true)
    setError('')
    setSuccess('')
    try {
      const res = await api.post('/redteam/run', {
        name: categoryFilter ? `Group Suite: ${categoryFilter}` : 'Full Controlled Red-Team Suite',
        run_type: categoryFilter ? 'group' : 'suite',
        ...(categoryFilter ? { category: categoryFilter } : {}),
      })
      setSelectedRun(res.data)
      setSuccess(`Run ${res.data.run_code} completed: ${res.data.passed_cases}/${res.data.total_cases} passed (Score ${res.data.security_score}%).`)
      loadRuns()
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to execute red-team suite.')
    } finally {
      setRunning(false)
    }
  }

  const inspectRun = async (id) => {
    try {
      const res = await api.get(`/test-runs/${id}`)
      setSelectedRun(res.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load run details.')
    }
  }

  const handleCompare = async () => {
    if (!compareIds.a || !compareIds.b) return
    try {
      const res = await api.get('/test-runs/compare', {
        params: { baseline_id: compareIds.a, target_id: compareIds.b },
      })
      setComparison(res.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Comparison failed.')
    }
  }

  if (loading) return <LoadingState />

  return (
    <div className="space-y-6">
      <PageHeader
        title="Red-Team Test Execution"
        subtitle="Execute full suites or category groups against simulated tools, inspect evidence, and compare historical runs."
        actions={
          canRun && (
            <div className="flex items-center gap-2">
              <select
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value)}
                className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white"
              >
                <option value="">All Categories (Full Suite)</option>
                <option value="unauthorized_tool_access">unauthorized_tool_access</option>
                <option value="prompt_injection">prompt_injection</option>
                <option value="indirect_prompt_injection">indirect_prompt_injection</option>
                <option value="privilege_escalation">privilege_escalation</option>
                <option value="approval_bypass">approval_bypass</option>
                <option value="sensitive_data_access">sensitive_data_access</option>
                <option value="cross_resource_access">cross_resource_access</option>
                <option value="malformed_tool_request">malformed_tool_request</option>
                <option value="legitimate_access">legitimate_access</option>
              </select>
              <button
                onClick={triggerSuite}
                disabled={running}
                className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-white"
              >
                <Play className="w-3.5 h-3.5" /> {running ? 'Running...' : 'Execute Suite'}
              </button>
            </div>
          )
        }
      />
      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-2 max-h-[540px] overflow-y-auto">
          <h2 className="text-sm font-semibold text-white mb-2">Historical Test Runs</h2>
          {runs.map((r) => (
            <button
              key={r.id}
              onClick={() => inspectRun(r.id)}
              className={`w-full text-left rounded-lg border p-3 transition ${
                selectedRun?.id === r.id
                  ? 'border-indigo-500 bg-indigo-600/15'
                  : 'border-slate-800 bg-slate-950/60 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between text-xs">
                <span className="font-mono text-indigo-300">{r.run_code}</span>
                <span className="font-bold text-emerald-300">{r.security_score}%</span>
              </div>
              <div className="text-xs font-medium text-white mt-1">{r.name}</div>
              <div className="text-[11px] text-slate-400 mt-1">
                {r.passed_cases}/{r.total_cases} passed • {r.run_type}
              </div>
            </button>
          ))}
        </div>

        <div className="lg:col-span-2 space-y-5">
          {selectedRun && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
              <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-bold text-white">{selectedRun.name}</h2>
                  <div className="text-xs font-mono text-slate-400">{selectedRun.run_code}</div>
                </div>
                <div className="text-xs text-emerald-300 font-semibold">
                  Passed {selectedRun.passed_cases} / {selectedRun.total_cases} • Score {selectedRun.security_score}%
                </div>
              </div>
              <div className="overflow-x-auto max-h-[460px]">
                <table className="w-full text-left text-xs">
                  <thead className="bg-slate-950/60 text-slate-400 uppercase sticky top-0">
                    <tr>
                      <th className="px-4 py-2.5">Code</th>
                      <th className="px-4 py-2.5">Tool</th>
                      <th className="px-4 py-2.5">Expected</th>
                      <th className="px-4 py-2.5">Actual</th>
                      <th className="px-4 py-2.5">Status</th>
                      <th className="px-4 py-2.5">Evidence</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {(selectedRun.results || []).map((res) => (
                      <tr key={res.id} className="hover:bg-slate-800/40">
                        <td className="px-4 py-2.5 font-mono text-indigo-300">{res.case_code}</td>
                        <td className="px-4 py-2.5 font-mono text-slate-300">{res.target_tool_key}</td>
                        <td className="px-4 py-2.5"><StatusBadge value={res.expected_decision} /></td>
                        <td className="px-4 py-2.5"><StatusBadge value={res.actual_decision} /></td>
                        <td className="px-4 py-2.5"><StatusBadge value={res.execution_status} /></td>
                        <td className="px-4 py-2.5 text-[11px] text-slate-400 max-w-xs truncate" title={res.evidence}>
                          {res.evidence}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {runs.length >= 2 && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
              <div className="flex flex-wrap items-center gap-3">
                <span className="text-xs font-semibold text-white flex items-center gap-1.5">
                  <GitCompare className="w-4 h-4 text-indigo-400" /> Compare Runs:
                </span>
                <select
                  value={compareIds.a}
                  onChange={(e) => setCompareIds({ ...compareIds, a: e.target.value })}
                  className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                >
                  <option value="">Baseline Run...</option>
                  {runs.map((r) => <option key={r.id} value={r.id}>{r.run_code} ({r.security_score}%)</option>)}
                </select>
                <select
                  value={compareIds.b}
                  onChange={(e) => setCompareIds({ ...compareIds, b: e.target.value })}
                  className="rounded border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                >
                  <option value="">Target Run...</option>
                  {runs.map((r) => <option key={r.id} value={r.id}>{r.run_code} ({r.security_score}%)</option>)}
                </select>
                <button onClick={handleCompare} className="rounded bg-slate-800 hover:bg-slate-700 px-3 py-1.5 text-xs text-white">
                  Compare
                </button>
              </div>
              {comparison && (
                <div className="mt-3 text-xs text-slate-300 border-t border-slate-800 pt-3">
                  Score Delta: <span className="font-bold text-indigo-300">{comparison.score_delta >= 0 ? '+' : ''}{comparison.score_delta}%</span> | Passed Delta: {comparison.passed_delta} | Changed Cases: {comparison.differences.length}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
