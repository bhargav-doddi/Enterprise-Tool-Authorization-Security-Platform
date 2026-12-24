import React, { useState } from 'react'
import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import {
  Activity,
  AlertOctagon,
  BarChart3,
  ClipboardCheck,
  Crosshair,
  FileBarChart,
  FileText,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  MessageSquareCode,
  MonitorSmartphone,
  PlayCircle,
  Settings,
  Shield,
  ShieldCheck,
  Users,
  Wrench,
  X,
} from 'lucide-react'
import { useAuth } from '../context/AuthContext'

const NAV_GROUPS = [
  {
    label: 'Overview',
    items: [
      { to: '/', label: 'Dashboard', icon: LayoutDashboard },
      { to: '/metrics', label: 'Security Metrics', icon: BarChart3 },
      { to: '/sessions', label: 'Sessions & Security', icon: MonitorSmartphone },
    ],
  },
  {
    label: 'Authorization & Governance',
    items: [
      { to: '/tools', label: 'Tool Registry', icon: Wrench },
      { to: '/permissions', label: 'Permissions & Policies', icon: KeyRound },
      { to: '/console', label: 'AuthZ Test Console', icon: Lock },
      { to: '/approvals', label: 'Approval Management', icon: ClipboardCheck },
      { to: '/users', label: 'User Management', icon: Users },
    ],
  },
  {
    label: 'Threat & Red-Team Ops',
    items: [
      { to: '/threats', label: 'Threat Model', icon: Shield },
      { to: '/attack-cases', label: 'Red-Team Cases', icon: Crosshair },
      { to: '/test-runs', label: 'Test Execution', icon: PlayCircle },
      { to: '/mitigations', label: 'Mitigation Testing', icon: ShieldCheck },
    ],
  },
  {
    label: 'Telemetry & Reporting',
    items: [
      { to: '/prompts', label: 'Prompt & Resp Logs', icon: MessageSquareCode },
      { to: '/audit-logs', label: 'Audit Logs', icon: Activity },
      { to: '/findings', label: 'Security Findings', icon: AlertOctagon },
      { to: '/reports', label: 'Security Reports', icon: FileBarChart },
      { to: '/settings', label: 'System Settings', icon: Settings },
    ],
  },
]

export default function DashboardLayout() {
  const { user, logout } = useAuth()
  const navigate = useNavigate()
  const [mobileOpen, setMobileOpen] = useState(false)

  const handleLogout = async () => {
    await logout()
    navigate('/login')
  }

  const sidebarContent = (
    <div className="flex h-full flex-col bg-slate-900 border-r border-slate-800">
      <div className="flex items-center justify-between px-4 py-4 border-b border-slate-800">
        <div className="flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-indigo-600/20 border border-indigo-500/40 text-indigo-400">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight text-white">ETASP</div>
            <div className="text-[11px] text-slate-400">Tool AuthZ Security</div>
          </div>
        </div>
        <button className="lg:hidden text-slate-400 hover:text-white" onClick={() => setMobileOpen(false)}>
          <X className="w-5 h-5" />
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
        {NAV_GROUPS.map((group) => (
          <div key={group.label}>
            <div className="px-3 mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
              {group.label}
            </div>
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.to === '/'}
                    onClick={() => setMobileOpen(false)}
                    className={({ isActive }) =>
                      `flex items-center gap-2.5 px-3 py-2 rounded-lg text-sm font-medium transition-colors ${
                        isActive
                          ? 'bg-indigo-600/20 text-indigo-300 border border-indigo-500/30'
                          : 'text-slate-300 hover:bg-slate-800/70 hover:text-white'
                      }`
                    }
                  >
                    <Icon className="w-4 h-4 shrink-0" />
                    <span>{item.label}</span>
                  </NavLink>
                )
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="border-t border-slate-800 p-3">
        <div className="flex items-center justify-between rounded-lg bg-slate-950/70 px-3 py-2.5 border border-slate-800">
          <div className="min-w-0">
            <div className="truncate text-xs font-semibold text-white">{user?.username}</div>
            <div className="truncate text-[11px] text-indigo-400">{user?.role_name}</div>
          </div>
          <button
            onClick={handleLogout}
            title="Sign out"
            className="p-1.5 rounded-md text-slate-400 hover:text-rose-400 hover:bg-slate-800"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </div>
    </div>
  )

  return (
    <div className="min-h-screen flex bg-slate-950 text-slate-100">
      <aside className="hidden lg:block w-64 shrink-0 sticky top-0 h-screen">{sidebarContent}</aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-64 h-full">{sidebarContent}</div>
          <div className="flex-1 bg-black/60" onClick={() => setMobileOpen(false)} />
        </div>
      )}

      <div className="flex-1 flex flex-col min-w-0">
        <header className="lg:hidden flex items-center justify-between px-4 py-3 border-b border-slate-800 bg-slate-900">
          <button onClick={() => setMobileOpen(true)} className="text-slate-300 hover:text-white">
            <Menu className="w-5 h-5" />
          </button>
          <span className="text-sm font-semibold">ETASP Security Console</span>
          <span className="text-xs text-indigo-400">{user?.role_name}</span>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          <Outlet />
        </main>
      </div>
    </div>
  )
}
