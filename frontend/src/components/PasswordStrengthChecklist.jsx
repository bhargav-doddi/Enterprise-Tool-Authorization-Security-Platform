import React from 'react'
import { Check, Circle } from 'lucide-react'
import { validatePasswordStrength } from '../utils/passwordPolicy'

const RULES = [
  { key: 'length', label: '8–128 characters' },
  { key: 'upper', label: 'Uppercase letter (A–Z)' },
  { key: 'lower', label: 'Lowercase letter (a–z)' },
  { key: 'digit', label: 'Number (0–9)' },
  { key: 'special', label: 'Special character (!@#$...)' },
  { key: 'noSpaces', label: 'No spaces' },
]

export default function PasswordStrengthChecklist({ password }) {
  const { checks } = validatePasswordStrength(password || '')
  return (
    <div className="mt-2 grid grid-cols-1 sm:grid-cols-2 gap-1.5 rounded-lg border border-slate-800 bg-slate-950/70 p-2.5 text-[11px]">
      {RULES.map((rule) => {
        const passed = Boolean(checks[rule.key])
        return (
          <div
            key={rule.key}
            className={`flex items-center gap-1.5 ${passed ? 'text-emerald-300' : 'text-slate-400'}`}
          >
            {passed ? <Check className="w-3 h-3 text-emerald-400 shrink-0" /> : <Circle className="w-3 h-3 text-slate-600 shrink-0" />}
            <span>{rule.label}</span>
          </div>
        )
      })}
    </div>
  )
}
