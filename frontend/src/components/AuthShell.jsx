import React from 'react'
import { ShieldCheck } from 'lucide-react'

export default function AuthShell({ title = 'Enterprise Tool Authorization', subtitle = 'Security & Red-Team Evaluation Platform', children, footer }) {
  return (
    <div className="min-h-screen flex items-center justify-center bg-slate-950 px-4 py-10">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900/90 p-7 shadow-2xl">
        <div className="flex items-center gap-3 mb-6">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl bg-indigo-600/20 border border-indigo-500/40 text-indigo-400">
            <ShieldCheck className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-lg font-bold text-white">{title}</h1>
            <p className="text-xs text-slate-400">{subtitle}</p>
          </div>
        </div>
        {children}
        {footer && <div className="mt-5 pt-4 border-t border-slate-800 text-xs text-slate-400">{footer}</div>}
      </div>
    </div>
  )
}
