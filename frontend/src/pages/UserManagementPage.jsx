import React, { useEffect, useMemo, useState } from 'react'
import {
  CheckCircle2,
  MailCheck,
  RefreshCw,
  Send,
  ShieldCheck,
  UserCheck,
  UserPlus,
  UserX,
  XCircle,
} from 'lucide-react'
import api, { authApi } from '../services/api'
import { useAuth } from '../context/AuthContext'
import { ErrorBanner, LoadingState, PageHeader, StatusBadge, SuccessBanner } from '../components/UI'
import { extractApiError } from '../utils/passwordPolicy'

const ROLES = ['Viewer', 'Red Team Tester', 'Security Analyst', 'Admin']

const STATUS_FILTERS = [
  { key: 'all', label: 'All' },
  { key: 'pending_admin_approval', label: 'Pending Approval' },
  { key: 'pending_email_verification', label: 'Pending Verification' },
  { key: 'invited', label: 'Invited' },
  { key: 'active', label: 'Active' },
  { key: 'rejected', label: 'Rejected' },
  { key: 'suspended', label: 'Suspended' },
]

function formatStatusLabel(accountStatus) {
  const map = {
    active: 'Active',
    invited: 'Invited',
    pending_email_verification: 'Pending Verification',
    pending_admin_approval: 'Pending Approval',
    rejected: 'Rejected',
    suspended: 'Suspended',
  }
  return map[accountStatus] || accountStatus || 'Unknown'
}

export default function UserManagementPage() {
  const { user: currentUser, hasPermission } = useAuth()
  const [users, setUsers] = useState([])
  const [loading, setLoading] = useState(true)
  const [statusFilter, setStatusFilter] = useState('all')
  const [pendingUserId, setPendingUserId] = useState(null)
  const [submittingInvite, setSubmittingInvite] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const [inviteForm, setInviteForm] = useState({
    username: '',
    email: '',
    full_name: '',
    role_name: 'Viewer',
  })

  // Approval / rejection / re-invitation inline drawer state
  const [approveRoleOverrides, setApproveRoleOverrides] = useState({})
  const [rejectTarget, setRejectTarget] = useState(null)
  const [rejectReason, setRejectReason] = useState('')
  const [reinviteTarget, setReinviteTarget] = useState(null)
  const [reinviteForm, setReinviteForm] = useState({
    username: '',
    full_name: '',
    role_name: 'Viewer',
  })

  const canManageUsers = currentUser?.role_name === 'Admin' && hasPermission('users:manage')

  const loadUsers = async () => {
    setLoading(true)
    setError('')
    try {
      const res = await api.get('/users')
      setUsers(res.data)
    } catch (err) {
      setError(extractApiError(err, 'Insufficient privileges to view user directory.'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadUsers()
  }, [])

  const usersById = useMemo(() => {
    const map = {}
    for (const u of users) {
      map[u.id] = u
    }
    return map
  }, [users])

  const statusCounts = useMemo(() => {
    const counts = { all: users.length }
    for (const f of STATUS_FILTERS) {
      if (f.key !== 'all') counts[f.key] = 0
    }
    for (const u of users) {
      const st = u.account_status || 'active'
      counts[st] = (counts[st] || 0) + 1
    }
    return counts
  }, [users])

  const filteredUsers = useMemo(() => {
    if (statusFilter === 'all') return users
    return users.filter((u) => u.account_status === statusFilter)
  }, [users, statusFilter])

  const replaceUserRow = (updated) => {
    setUsers((prev) => prev.map((item) => (item.id === updated.id ? updated : item)))
  }

  const handleInvite = async (e) => {
    e.preventDefault()
    if (!canManageUsers) return
    setError('')
    setSuccess('')
    setSubmittingInvite(true)
    try {
      const res = await authApi.inviteUser({
        username: inviteForm.username.trim(),
        email: inviteForm.email.trim(),
        full_name: inviteForm.full_name.trim(),
        role_name: inviteForm.role_name,
      })
      setUsers((prev) => [...prev, res.data])
      setSuccess(
        `Invitation sent to '${res.data.email}' for '${res.data.username}' (${res.data.role_name}).`
      )
      setInviteForm({ username: '', email: '', full_name: '', role_name: 'Viewer' })
    } catch (err) {
      setError(extractApiError(err, 'Failed to send employee invitation.'))
    } finally {
      setSubmittingInvite(false)
    }
  }

  const handleResendInvite = async (targetUser) => {
    setError('')
    setSuccess('')
    setPendingUserId(targetUser.id)
    try {
      const res = await authApi.resendInvite(targetUser.id)
      replaceUserRow(res.data)
      setSuccess(`Fresh invitation email dispatched to '${res.data.email}'.`)
    } catch (err) {
      setError(extractApiError(err, 'Failed to resend invitation.'))
    } finally {
      setPendingUserId(null)
    }
  }

  const handleApprove = async (targetUser) => {
    setError('')
    setSuccess('')
    setPendingUserId(targetUser.id)
    try {
      const chosenRole = approveRoleOverrides[targetUser.id] || targetUser.role_name
      const res = await authApi.approveUser(targetUser.id, chosenRole)
      replaceUserRow(res.data)
      setSuccess(`Approved '${res.data.username}' as '${res.data.role_name}'.`)
    } catch (err) {
      setError(extractApiError(err, 'Failed to approve user account.'))
    } finally {
      setPendingUserId(null)
    }
  }

  const handleRejectSubmit = async (e) => {
    e.preventDefault()
    if (!rejectTarget) return
    const cleaned = rejectReason.trim()
    if (!cleaned) {
      setError('A rejection reason is required.')
      return
    }
    setError('')
    setSuccess('')
    setPendingUserId(rejectTarget.id)
    try {
      const res = await authApi.rejectUser(rejectTarget.id, cleaned)
      replaceUserRow(res.data)
      setSuccess(`Account '${res.data.username}' rejected.`)
      setRejectTarget(null)
      setRejectReason('')
    } catch (err) {
      setError(extractApiError(err, 'Failed to reject user account.'))
    } finally {
      setPendingUserId(null)
    }
  }

  const openReinviteDrawer = (targetUser) => {
    setError('')
    setSuccess('')
    setRejectTarget(null)
    setRejectReason('')
    setReinviteTarget(targetUser)
    setReinviteForm({
      username: targetUser.username || '',
      full_name: targetUser.full_name || '',
      role_name: targetUser.role_name || 'Viewer',
    })
  }

  const handleReinviteSubmit = async (e) => {
    e.preventDefault()
    if (!reinviteTarget || !canManageUsers) return
    const cleanedUsername = reinviteForm.username.trim()
    if (!cleanedUsername || cleanedUsername.length < 3) {
      setError('Username must be at least 3 characters.')
      return
    }
    setError('')
    setSuccess('')
    setPendingUserId(reinviteTarget.id)
    try {
      const res = await authApi.reinviteUser(reinviteTarget.id, {
        username: cleanedUsername,
        full_name: reinviteForm.full_name.trim(),
        role_name: reinviteForm.role_name,
      })
      replaceUserRow(res.data)
      setSuccess(
        `Re-invitation email dispatched to '${res.data.email}' for '${res.data.username}' (${res.data.role_name}).`
      )
      setReinviteTarget(null)
    } catch (err) {
      setError(extractApiError(err, 'Failed to re-invite rejected user.'))
    } finally {
      setPendingUserId(null)
    }
  }

  const handleRoleChange = async (uid, role_name) => {
    if (uid === currentUser?.id) return
    setError('')
    setSuccess('')
    setPendingUserId(uid)
    try {
      const res = await api.put(`/users/${uid}`, { role_name })
      replaceUserRow(res.data)
      setSuccess(`Updated role for '${res.data.username}' to '${res.data.role_name}'.`)
    } catch (err) {
      setError(extractApiError(err, 'Failed to update role.'))
    } finally {
      setPendingUserId(null)
    }
  }

  const handleStatusToggle = async (targetUser) => {
    const action = targetUser.is_active ? 'deactivate' : 'activate'
    setError('')
    setSuccess('')
    setPendingUserId(targetUser.id)
    try {
      const res = await api.post(`/users/${targetUser.id}/${action}`)
      replaceUserRow(res.data)
      setSuccess(
        `User '${res.data.username}' ${res.data.is_active ? 'activated' : 'suspended'} successfully.`
      )
    } catch (err) {
      setError(extractApiError(err, `Failed to ${action} user.`))
    } finally {
      setPendingUserId(null)
    }
  }

  if (loading) return <LoadingState />

  return (
    <div>
      <PageHeader
        title="User Management"
        subtitle="Invite employees securely, review pending registrations, and enforce least-privilege RBAC lifecycle controls."
        actions={
          <button
            type="button"
            onClick={loadUsers}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Refresh
          </button>
        }
      />
      <ErrorBanner message={error} onDismiss={() => setError('')} />
      <SuccessBanner message={success} onDismiss={() => setSuccess('')} />

      {canManageUsers && (
        <form onSubmit={handleInvite} className="mb-6 rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 mb-4">
            <h2 className="text-sm font-semibold text-white flex items-center gap-2">
              <UserPlus className="w-4 h-4 text-indigo-400" /> Invite Employee (Admin Only)
            </h2>
            <span className="text-[11px] text-slate-400">
              Employees set their own private password via single-use invitation link.
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <input
              required
              placeholder="Username (e.g. j.smith)"
              value={inviteForm.username}
              onChange={(e) => setInviteForm({ ...inviteForm, username: e.target.value })}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            />
            <input
              required
              type="email"
              placeholder="Company Email"
              value={inviteForm.email}
              onChange={(e) => setInviteForm({ ...inviteForm, email: e.target.value })}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            />
            <input
              placeholder="Full Name"
              value={inviteForm.full_name}
              onChange={(e) => setInviteForm({ ...inviteForm, full_name: e.target.value })}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
            />
            <div className="flex gap-2">
              <select
                value={inviteForm.role_name}
                onChange={(e) => setInviteForm({ ...inviteForm, role_name: e.target.value })}
                className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-2 text-xs text-white"
              >
                {ROLES.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
              <button
                type="submit"
                disabled={submittingInvite}
                className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 px-3.5 py-2 text-xs font-semibold text-white"
              >
                <Send className="w-3.5 h-3.5" />
                {submittingInvite ? 'Inviting...' : 'Send Invite'}
              </button>
            </div>
          </div>
        </form>
      )}

      {rejectTarget && canManageUsers && (
        <form
          onSubmit={handleRejectSubmit}
          className="mb-6 rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 space-y-3"
        >
          <div className="flex items-center justify-between">
            <div className="text-xs font-semibold text-rose-200">
              Reject Account: <span className="text-white">{rejectTarget.username}</span> ({rejectTarget.email})
            </div>
            <button
              type="button"
              onClick={() => {
                setRejectTarget(null)
                setRejectReason('')
              }}
              className="text-xs text-slate-400 hover:text-white"
            >
              Cancel
            </button>
          </div>
          <div className="flex flex-col sm:flex-row gap-2">
            <input
              type="text"
              required
              value={rejectReason}
              onChange={(e) => setRejectReason(e.target.value)}
              placeholder="Mandatory rejection reason (recorded in audit log)..."
              className="flex-1 rounded-lg border border-rose-500/40 bg-slate-950 px-3 py-2 text-xs text-white focus:outline-none"
            />
            <button
              type="submit"
              disabled={pendingUserId === rejectTarget.id}
              className="rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-white"
            >
              Confirm Rejection
            </button>
          </div>
        </form>
      )}

      {reinviteTarget && canManageUsers && (
        <form
          onSubmit={handleReinviteSubmit}
          className="mb-6 rounded-xl border border-indigo-500/40 bg-indigo-500/10 p-4 space-y-3"
        >
          <div className="flex items-center justify-between">
            <div className="text-xs font-semibold text-indigo-200">
              Re-invite Rejected Account:{' '}
              <span className="text-white">{reinviteTarget.email}</span>
              <span className="ml-2 text-[11px] font-normal text-slate-400">
                (Reuses existing user record; revokes prior tokens)
              </span>
            </div>
            <button
              type="button"
              onClick={() => setReinviteTarget(null)}
              className="text-xs text-slate-400 hover:text-white"
            >
              Cancel
            </button>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-2.5">
            <input
              type="text"
              required
              value={reinviteForm.username}
              onChange={(e) => setReinviteForm({ ...reinviteForm, username: e.target.value })}
              placeholder="Username"
              className="rounded-lg border border-indigo-500/40 bg-slate-950 px-3 py-2 text-xs text-white focus:outline-none"
            />
            <input
              type="text"
              value={reinviteForm.full_name}
              onChange={(e) => setReinviteForm({ ...reinviteForm, full_name: e.target.value })}
              placeholder="Full Name"
              className="rounded-lg border border-indigo-500/40 bg-slate-950 px-3 py-2 text-xs text-white focus:outline-none"
            />
            <select
              aria-label="Re-invite role"
              value={reinviteForm.role_name}
              onChange={(e) => setReinviteForm({ ...reinviteForm, role_name: e.target.value })}
              className="rounded-lg border border-indigo-500/40 bg-slate-950 px-3 py-2 text-xs text-white focus:outline-none"
            >
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
            <button
              type="submit"
              disabled={pendingUserId === reinviteTarget.id}
              className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-white"
            >
              <Send className="w-3.5 h-3.5" />
              {pendingUserId === reinviteTarget.id ? 'Sending...' : 'Send Re-invitation'}
            </button>
          </div>
        </form>
      )}

      <div className="mb-4 flex flex-wrap gap-2">
        {STATUS_FILTERS.map((f) => {
          const active = statusFilter === f.key
          return (
            <button
              key={f.key}
              type="button"
              onClick={() => setStatusFilter(f.key)}
              className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                active
                  ? 'border-indigo-500/50 bg-indigo-600/20 text-indigo-200'
                  : 'border-slate-800 bg-slate-900/70 text-slate-400 hover:text-white'
              }`}
            >
              {f.label} <span className="ml-1 text-[11px] opacity-80">({statusCounts[f.key] || 0})</span>
            </button>
          )
        })}
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/60 text-slate-400 uppercase">
              <tr>
                <th className="px-4 py-3">User</th>
                <th className="px-4 py-3">Role</th>
                <th className="px-4 py-3">Lifecycle Status</th>
                <th className="px-4 py-3">Reviewer & Audit</th>
                <th className="px-4 py-3">Permissions</th>
                {canManageUsers && <th className="px-4 py-3">Actions</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {filteredUsers.map((u) => {
                const isSelf = u.id === currentUser?.id
                const reviewerName = u.approved_by
                  ? usersById[u.approved_by]?.username || `Admin #${u.approved_by}`
                  : null
                const canApprove =
                  canManageUsers && !isSelf && u.account_status === 'pending_admin_approval'
                const canReject =
                  canManageUsers &&
                  !isSelf &&
                  ['pending_admin_approval', 'pending_email_verification', 'invited'].includes(
                    u.account_status
                  )
                const canResendInvite = canManageUsers && u.account_status === 'invited'
                const canReinvite = canManageUsers && !isSelf && u.account_status === 'rejected'
                const canToggleActive =
                  canManageUsers &&
                  !isSelf &&
                  ['active', 'suspended'].includes(u.account_status)

                return (
                  <tr key={u.id} className="hover:bg-slate-800/40 align-top">
                    <td className="px-4 py-3">
                      <div className="font-semibold text-white">{u.username}</div>
                      <div className="text-slate-300">{u.full_name || '-'}</div>
                      <div className="text-slate-400 text-[11px]">{u.email}</div>
                    </td>

                    <td className="px-4 py-3">
                      {canManageUsers && !isSelf ? (
                        <select
                          value={u.role_name}
                          disabled={pendingUserId === u.id}
                          onChange={(e) => handleRoleChange(u.id, e.target.value)}
                          className="rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-indigo-300 disabled:opacity-60"
                        >
                          {ROLES.map((r) => (
                            <option key={r} value={r}>
                              {r}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <span className="text-indigo-300 font-medium">{u.role_name}</span>
                      )}
                    </td>

                    <td className="px-4 py-3 space-y-1.5">
                      <div>
                        <StatusBadge value={formatStatusLabel(u.account_status)} />
                      </div>
                      <div className="flex items-center gap-1 text-[11px] text-slate-400">
                        <MailCheck
                          className={`w-3 h-3 ${
                            u.email_verified ? 'text-emerald-400' : 'text-slate-500'
                          }`}
                        />
                        {u.email_verified ? 'Email verified' : 'Email unverified'}
                      </div>
                      {u.rejection_reason && (
                        <div className="text-[11px] text-rose-300 max-w-xs">
                          Reason: {u.rejection_reason}
                        </div>
                      )}
                    </td>

                    <td className="px-4 py-3 text-[11px] text-slate-400 space-y-0.5">
                      <div>
                        Reviewer:{' '}
                        <span className="text-slate-200">{reviewerName || '-'}</span>
                      </div>
                      <div>
                        Timestamp:{' '}
                        <span className="text-slate-300">
                          {u.approved_at ? new Date(u.approved_at).toLocaleString() : '-'}
                        </span>
                      </div>
                    </td>

                    <td className="px-4 py-3 text-slate-400">
                      {(u.permissions || []).length} grants
                    </td>

                    {canManageUsers && (
                      <td className="px-4 py-3">
                        {isSelf ? (
                          <span
                            title="Current active administrator session cannot modify or deactivate self"
                            className="inline-flex items-center gap-1 text-[11px] text-slate-500"
                          >
                            <ShieldCheck className="w-3.5 h-3.5" /> Current Admin
                          </span>
                        ) : (
                          <div className="flex flex-wrap items-center gap-1.5">
                            {canApprove && (
                              <>
                                <select
                                  aria-label={`Approval role for ${u.username}`}
                                  value={approveRoleOverrides[u.id] || u.role_name}
                                  onChange={(e) =>
                                    setApproveRoleOverrides((prev) => ({
                                      ...prev,
                                      [u.id]: e.target.value,
                                    }))
                                  }
                                  className="rounded border border-slate-700 bg-slate-950 px-1.5 py-1 text-[11px] text-slate-200"
                                >
                                  {ROLES.map((r) => (
                                    <option key={r} value={r}>
                                      {r}
                                    </option>
                                  ))}
                                </select>
                                <button
                                  type="button"
                                  disabled={pendingUserId === u.id}
                                  onClick={() => handleApprove(u)}
                                  className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50"
                                >
                                  <CheckCircle2 className="w-3.5 h-3.5" /> Approve
                                </button>
                              </>
                            )}

                            {canReject && (
                              <button
                                type="button"
                                disabled={pendingUserId === u.id}
                                onClick={() => {
                                  setRejectTarget(u)
                                  setRejectReason('')
                                }}
                                className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-300 hover:bg-rose-500/20 disabled:opacity-50"
                              >
                                <XCircle className="w-3.5 h-3.5" /> Reject
                              </button>
                            )}

                            {canResendInvite && (
                              <button
                                type="button"
                                disabled={pendingUserId === u.id}
                                onClick={() => handleResendInvite(u)}
                                className="inline-flex items-center gap-1 rounded-md border border-indigo-500/30 bg-indigo-500/10 px-2.5 py-1 text-xs font-medium text-indigo-300 hover:bg-indigo-500/20 disabled:opacity-50"
                              >
                                <Send className="w-3.5 h-3.5" /> Resend Invite
                              </button>
                            )}

                            {canReinvite && (
                              <button
                                type="button"
                                disabled={pendingUserId === u.id}
                                onClick={() => openReinviteDrawer(u)}
                                className="inline-flex items-center gap-1 rounded-md border border-indigo-500/30 bg-indigo-500/10 px-2.5 py-1 text-xs font-medium text-indigo-300 hover:bg-indigo-500/20 disabled:opacity-50"
                              >
                                <Send className="w-3.5 h-3.5" /> Re-invite
                              </button>
                            )}

                            {canToggleActive &&
                              (u.is_active ? (
                                <button
                                  type="button"
                                  disabled={pendingUserId === u.id}
                                  onClick={() => handleStatusToggle(u)}
                                  className="inline-flex items-center gap-1 rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-xs font-medium text-rose-300 hover:bg-rose-500/20 disabled:opacity-50"
                                >
                                  <UserX className="w-3.5 h-3.5" /> Suspend
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  disabled={pendingUserId === u.id}
                                  onClick={() => handleStatusToggle(u)}
                                  className="inline-flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50"
                                >
                                  <UserCheck className="w-3.5 h-3.5" /> Activate
                                </button>
                              ))}
                          </div>
                        )}
                      </td>
                    )}
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
