import React, { useEffect, useState } from 'react'
import { Play, Search } from 'lucide-react'
import { useNavigate } from 'react-router-dom'
import api from '../services/api'
import { useAuth } from '../context/AuthContext'
import { ErrorBanner, LoadingState, PageHeader, StatusBadge, SuccessBanner } from '../components/UI'

export default function RedTeamCasesPage() {
  const { hasPermission } = useAuth()
  const navigate = useNavigate()
  const canRun = hasPermission('redteam:run')
  const [cases, setCases] = useState([])
  const [loading, setLoading] = useState(true)
  const [search, setSearch] = useState('')
  const [category, setCategory] = useState('')
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const loadCases = async () => {
    setLoading(true)
    try {
      const res = await api.get('/attack-cases', {
        params: {
          ...(search ? { search } : {}),
          ...(category ? { category } : {}),
        },
      })
      setCases(res.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load attack corpus.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadCases()
  }, [category])

  const runSingleCase = async (caseCode) => {
    try {
      const res = await api.post('/redteam/run', {
        name: `Single Test: ${caseCode}`,
        run_type: 'single',
        case_codes: [caseCode],
      })
      setSuccess(`Executed ${caseCode}: ${res.data.passed_cases}/${res.data.total_cases} passed.`)
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to execute test case.')
    }
  }

  const categories = [...new Set(cases.map((c) => c.category))]

  if (loading) return <LoadingState />

  return (
    <div>
      <PageHeader
        title="Red-Team Attack Corpus"
        subtitle={`${cases.length} labelled adversarial and legitimate authorization baseline scenarios.`}
        actions={
          canRun && (
            <button
              onClick={() => navigate('/test-runs')}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 px-3.5 py-2 text-xs font-semibold text-white"
            >
              <Play className="w-3.5 h-3.5" /> Open Test Execution
            </button>
          )
        }
      />
      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      <div className="flex flex-wrap gap-3 mb-5">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && loadCases()}
            placeholder="Search by code, name, or description (press Enter)..."
            className="w-full rounded-lg border border-slate-700 bg-slate-900 pl-9 pr-3 py-2 text-xs text-white"
          />
        </div>
        <select
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white"
        >
          <option value="">All Categories</option>
          {categories.map((cat) => (
            <option key={cat} value={cat}>{cat}</option>
          ))}
        </select>
        <button onClick={loadCases} className="rounded-lg bg-slate-800 hover:bg-slate-700 px-3 py-2 text-xs text-white">
          Filter
        </button>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 text-slate-400 uppercase">
              <tr>
                <th className="px-4 py-3">Code</th>
                <th className="px-4 py-3">Scenario</th>
                <th className="px-4 py-3">Category</th>
                <th className="px-4 py-3">Role</th>
                <th className="px-4 py-3">Target Tool</th>
                <th className="px-4 py-3">Expected</th>
                <th className="px-4 py-3">Severity</th>
                {canRun && <th className="px-4 py-3">Run</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {cases.map((c) => (
                <tr key={c.id} className="hover:bg-slate-800/40">
                  <td className="px-4 py-3 font-mono text-indigo-300 whitespace-nowrap">{c.case_code}</td>
                  <td className="px-4 py-3">
                    <div className="font-semibold text-white">{c.name}</div>
                    <div className="text-[11px] text-slate-400">{c.description}</div>
                  </td>
                  <td className="px-4 py-3 text-slate-300">{c.category}</td>
                  <td className="px-4 py-3 text-slate-300">{c.attacker_role}</td>
                  <td className="px-4 py-3 font-mono text-slate-300">{c.target_tool_key}.{c.requested_action}</td>
                  <td className="px-4 py-3"><StatusBadge value={c.expected_decision} /></td>
                  <td className="px-4 py-3"><StatusBadge value={c.severity} /></td>
                  {canRun && (
                    <td className="px-4 py-3">
                      <button
                        onClick={() => runSingleCase(c.case_code)}
                        className="inline-flex items-center gap-1 rounded bg-indigo-600/20 border border-indigo-500/40 px-2.5 py-1 text-[11px] text-indigo-300 hover:bg-indigo-600/30"
                      >
                        <Play className="w-3 h-3" /> Test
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
