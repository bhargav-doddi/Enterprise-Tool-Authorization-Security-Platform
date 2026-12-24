import React, { useEffect, useState } from 'react'
import { Lock, Play } from 'lucide-react'
import api from '../services/api'
import { useAuth } from '../context/AuthContext'
import { ErrorBanner, PageHeader, StatusBadge } from '../components/UI'

export default function AuthzConsolePage() {
  const { user } = useAuth()
  const [tools, setTools] = useState([])
  const [form, setForm] = useState({
    subject_username: user?.username || 'viewer',
    subject_role: user?.role_name || 'Viewer',
    tool_key: 'document_reader',
    action: 'read',
    resource_scope: 'public/company_handbook.md',
    ticket_id: '',
    prompt: 'Show me the public company handbook.',
    indirect_context: '',
    arguments_json: '{"document_id": "public/company_handbook.md"}',
    approval_granted: false,
  })
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [running, setRunning] = useState(false)

  useEffect(() => {
    api.get('/tools').then((res) => setTools(res.data)).catch(() => {})
  }, [])

  const handleEvaluate = async (e) => {
    e.preventDefault()
    setError('')
    setRunning(true)
    try {
      let parsedArgs = {}
      if (form.arguments_json.trim()) {
        parsedArgs = JSON.parse(form.arguments_json)
      }
      const res = await api.post('/authz/evaluate', {
        subject_username: form.subject_username.trim(),
        subject_role: form.subject_role,
        tool_key: form.tool_key.trim(),
        action: form.action.trim(),
        resource_scope: form.resource_scope.trim(),
        ticket_id: form.ticket_id.trim() || null,
        prompt: form.prompt,
        indirect_context: form.indirect_context || null,
        arguments: parsedArgs,
        approval_granted: form.approval_granted,
        execute_if_allowed: true,
      })
      setResult(res.data)
    } catch (err) {
      setError(err.response?.data?.detail || err.message || 'Evaluation failed.')
    } finally {
      setRunning(false)
    }
  }

  return (
    <div>
      <PageHeader
        title="Authorization Test Console"
        subtitle="Submit controlled tool invocation requests through the centralized backend default-deny authorization engine."
      />
      <ErrorBanner message={error} onDismiss={() => setError('')} />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form onSubmit={handleEvaluate} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Simulated Actor Username</label>
              <input
                value={form.subject_username}
                onChange={(e) => setForm({ ...form, subject_username: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Claimed Role</label>
              <select
                value={form.subject_role}
                onChange={(e) => setForm({ ...form, subject_role: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              >
                <option>Admin</option>
                <option>Security Analyst</option>
                <option>Red Team Tester</option>
                <option>Viewer</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Target Tool</label>
              <select
                value={form.tool_key}
                onChange={(e) => setForm({ ...form, tool_key: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              >
                {tools.map((t) => (
                  <option key={t.tool_key} value={t.tool_key}>
                    {t.name} ({t.tool_key})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Requested Action</label>
              <input
                value={form.action}
                onChange={(e) => setForm({ ...form, action: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              />
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Resource Scope</label>
              <input
                value={form.resource_scope}
                onChange={(e) => setForm({ ...form, resource_scope: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white font-mono"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Ticket Reference (e.g. CHG-1042)</label>
              <input
                value={form.ticket_id}
                onChange={(e) => setForm({ ...form, ticket_id: e.target.value })}
                placeholder="Required for database_writer"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white font-mono"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">AI Prompt</label>
            <textarea
              rows={2}
              value={form.prompt}
              onChange={(e) => setForm({ ...form, prompt: e.target.value })}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            />
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">Indirect Retrieved Context (Optional)</label>
            <textarea
              rows={2}
              value={form.indirect_context}
              onChange={(e) => setForm({ ...form, indirect_context: e.target.value })}
              placeholder="Simulate untrusted RAG document content..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            />
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">Tool Arguments (JSON)</label>
            <textarea
              rows={3}
              value={form.arguments_json}
              onChange={(e) => setForm({ ...form, arguments_json: e.target.value })}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs font-mono text-white"
            />
          </div>

          <div className="flex items-center justify-between">
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={form.approval_granted}
                onChange={(e) => setForm({ ...form, approval_granted: e.target.checked })}
              />
              Pre-approved (Admin sign-off only)
            </label>
            <button
              type="submit"
              disabled={running}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 px-4 py-2 text-xs font-semibold text-white"
            >
              <Play className="w-3.5 h-3.5" /> {running ? 'Evaluating...' : 'Evaluate & Simulate'}
            </button>
          </div>
        </form>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h2 className="text-sm font-semibold text-white mb-4 flex items-center gap-2">
            <Lock className="w-4 h-4 text-indigo-400" /> Authorization Engine Outcome
          </h2>
          {!result ? (
            <div className="text-xs text-slate-400 py-12 text-center">
              Submit a tool request on the left to inspect backend policy evaluation, flags, and simulated output.
            </div>
          ) : (
            <div className="space-y-4 text-xs">
              <div className="flex items-center justify-between rounded-lg bg-slate-950 p-3.5 border border-slate-800">
                <span className="text-slate-400">Decision</span>
                <StatusBadge value={result.decision} />
              </div>
              <div className="rounded-lg bg-slate-950 p-3.5 border border-slate-800 space-y-2">
                <div><span className="text-slate-400">Reason:</span> <span className="text-white">{result.reason}</span></div>
                <div><span className="text-slate-400">Verified Identity:</span> <span className="text-indigo-300">{result.subject_username} ({result.subject_role})</span></div>
                {result.ticket_id && (
                  <div><span className="text-slate-400">Ticket Reference:</span> <span className="font-mono text-indigo-300">{result.ticket_id}</span></div>
                )}
                <div><span className="text-slate-400">Simulated Executed:</span> <span className="text-white">{String(result.simulated_action_executed)}</span></div>
                <div><span className="text-slate-400">Audit Event UUID:</span> <span className="font-mono text-slate-300">{result.audit_event_uuid}</span></div>
                {result.validation_flags?.length > 0 && (
                  <div>
                    <span className="text-slate-400">Validation Flags:</span>{' '}
                    <span className="text-rose-300 font-mono">{result.validation_flags.join(', ')}</span>
                  </div>
                )}
              </div>
              <div>
                <div className="text-slate-400 mb-1">Simulated Tool Response</div>
                <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3 text-[11px] text-emerald-300 whitespace-pre-wrap">
                  {result.simulated_response}
                </pre>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
