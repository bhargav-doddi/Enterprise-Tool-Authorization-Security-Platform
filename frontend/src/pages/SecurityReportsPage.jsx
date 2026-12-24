import React, { useEffect, useState } from 'react'
import { Download, FileSpreadsheet, FileText } from 'lucide-react'
import api from '../services/api'
import { ErrorBanner, LoadingState, PageHeader, SuccessBanner } from '../components/UI'

export default function SecurityReportsPage() {
  const [preview, setPreview] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  useEffect(() => {
    api
      .get('/reports/preview')
      .then((res) => setPreview(res.data))
      .catch((err) => setError(err.response?.data?.detail || 'Failed to load report preview.'))
      .finally(() => setLoading(false))
  }, [])

  const downloadFile = async (type) => {
    setError('')
    setSuccess('')
    try {
      const res = await api.get(`/reports/export/${type}`, { responseType: 'blob' })
      const url = window.URL.createObjectURL(new Blob([res.data]))
      const link = document.createElement('a')
      link.href = url
      link.setAttribute('download', `etasp_security_report.${type}`)
      document.body.appendChild(link)
      link.click()
      link.remove()
      window.URL.revokeObjectURL(url)
      setSuccess(`Exported ${type.toUpperCase()} security report from live database records.`)
    } catch (err) {
      setError(`Failed to export ${type.toUpperCase()} report.`)
    }
  }

  if (loading) return <LoadingState />

  return (
    <div className="space-y-6">
      <PageHeader
        title="Security Assessment Reports"
        subtitle="Generate and download comprehensive 16-section PDF and CSV security assessment reports."
        actions={
          <>
            <button
              onClick={() => downloadFile('csv')}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 px-3.5 py-2 text-xs font-semibold text-white"
            >
              <FileSpreadsheet className="w-4 h-4 text-emerald-400" /> Export CSV
            </button>
            <button
              onClick={() => downloadFile('pdf')}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 px-3.5 py-2 text-xs font-semibold text-white"
            >
              <Download className="w-4 h-4" /> Export PDF
            </button>
          </>
        }
      />
      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      {preview && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <h2 className="text-sm font-bold text-white flex items-center gap-2 mb-2">
              <FileText className="w-4 h-4 text-indigo-400" /> 1. Executive Summary
            </h2>
            <p className="text-xs text-slate-300 leading-relaxed">{preview['1_executive_summary']?.summary}</p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 text-xs space-y-2">
              <h3 className="text-sm font-bold text-white">2 & 4. Environment & Configuration</h3>
              <div>Run Code: <span className="font-mono text-indigo-300">{preview['4_test_environment']?.run_code}</span></div>
              <div>Mode: <span className="text-slate-300">{preview['4_test_environment']?.simulation_mode}</span></div>
              <div>Database: <span className="text-slate-300">{preview['2_system_configuration']?.database_backend}</span></div>
              <div>Registered Tools: <span className="text-slate-300">{preview['1_executive_summary']?.total_tools}</span></div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 text-xs space-y-2">
              <h3 className="text-sm font-bold text-white">14–16. Limitations, Recommendations & Conclusion</h3>
              <ul className="list-disc pl-4 text-slate-400 space-y-1">
                {(preview['14_limitations'] || []).map((l, i) => <li key={i}>{l}</li>)}
              </ul>
              <p className="text-emerald-300 pt-1">{preview['16_conclusion']}</p>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
