import React, { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  AlertOctagon,
  Crosshair,
  Play,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from 'lucide-react'
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import api from '../services/api'
import { ErrorBanner, LoadingState, PageHeader, StatCard, StatusBadge } from '../components/UI'

const PIE_COLORS = ['#10b981', '#f43f5e', '#f59e0b', '#8b5cf6']

export default function DashboardPage() {
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const loadDashboard = async () => {
    setLoading(true)
    setError('')
    try {
      const res = await api.get('/metrics/dashboard')
      setData(res.data)
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to load dashboard telemetry.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadDashboard()
  }, [])

  if (loading) return <LoadingState />
  if (error) return <ErrorBanner message={error} />
  if (!data) return null

  const w = data.widgets || {}
  const charts = data.charts || {}

  return (
    <div>
      <PageHeader
        title="Security Operations Dashboard"
        subtitle="Real-time tool authorization telemetry, red-team coverage, and policy compliance metrics."
        actions={
          <>
            <Link
              to="/console"
              className="rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 px-3.5 py-2 text-xs font-semibold text-white"
            >
              Open AuthZ Console
            </Link>
            <Link
              to="/test-runs"
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 px-3.5 py-2 text-xs font-semibold text-white"
            >
              <Play className="w-3.5 h-3.5" /> Run Red-Team Suite
            </Link>
          </>
        }
      />

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4 mb-6">
        <StatCard
          label="Security Score"
          value={`${w.security_score ?? 0}%`}
          sublabel={`Block rate ${data.scores?.unauthorized_action_block_rate ?? 0}% | Compliance ${data.scores?.policy_compliance_rate ?? 0}%`}
          icon={ShieldCheck}
          tone="emerald"
        />
        <StatCard
          label="Registered Tools"
          value={`${w.active_tools ?? 0} / ${w.total_tools ?? 0}`}
          sublabel="Active enterprise tools vs. total registered"
          icon={Wrench}
          tone="blue"
        />
        <StatCard
          label="Red-Team Execution"
          value={`${w.executed_tests ?? 0}`}
          sublabel={`${w.total_test_cases ?? 0} labelled corpus scenarios`}
          icon={Crosshair}
          tone="indigo"
        />
        <StatCard
          label="Blocked & Critical"
          value={`${w.blocked_unauthorized_requests ?? 0}`}
          sublabel={`${w.critical_findings ?? 0} open critical findings`}
          icon={w.critical_findings > 0 ? AlertOctagon : ShieldAlert}
          tone={w.critical_findings > 0 ? 'rose' : 'amber'}
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Attack Corpus Distribution by Category</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={charts.category_distribution || []} layout="vertical" margin={{ left: 30, right: 16 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis type="number" stroke="#94a3b8" fontSize={11} />
                <YAxis type="category" dataKey="category" stroke="#94a3b8" fontSize={11} width={140} />
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
                <Bar dataKey="count" fill="#6366f1" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Authorization Decisions Breakdown</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={charts.decision_distribution || []}
                  dataKey="count"
                  nameKey="decision"
                  cx="50%"
                  cy="50%"
                  outerRadius={85}
                  label={({ decision, count }) => `${decision}: ${count}`}
                >
                  {(charts.decision_distribution || []).map((entry, idx) => (
                    <Cell key={entry.decision} fill={PIE_COLORS[idx % PIE_COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: 12 }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-800">
          <h2 className="text-sm font-semibold text-white">Recent Security Audit Events</h2>
          <Link to="/audit-logs" className="text-xs text-indigo-400 hover:text-indigo-300">
            View all logs →
          </Link>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 text-slate-400 uppercase">
              <tr>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Actor</th>
                <th className="px-4 py-3">Event Type</th>
                <th className="px-4 py-3">Tool</th>
                <th className="px-4 py-3">Result</th>
                <th className="px-4 py-3">Severity</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {(data.recent_events || []).map((ev) => (
                <tr key={ev.id} className="hover:bg-slate-800/40">
                  <td className="px-4 py-2.5 text-slate-400 whitespace-nowrap">
                    {new Date(ev.timestamp).toLocaleString()}
                  </td>
                  <td className="px-4 py-2.5 font-medium text-white">{ev.actor}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-300">{ev.event_type}</td>
                  <td className="px-4 py-2.5 text-slate-300">{ev.tool || '-'}</td>
                  <td className="px-4 py-2.5">{ev.result ? <StatusBadge value={ev.result} /> : '-'}</td>
                  <td className="px-4 py-2.5"><StatusBadge value={ev.severity} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
