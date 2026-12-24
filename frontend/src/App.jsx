import React, { Suspense, lazy } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { AuthProvider, useAuth } from './context/AuthContext'
import DashboardLayout from './layouts/DashboardLayout'
import { LoadingState } from './components/UI'

const LoginPage = lazy(() => import('./pages/LoginPage'))
const RegisterPage = lazy(() => import('./pages/RegisterPage'))
const VerifyEmailPage = lazy(() => import('./pages/VerifyEmailPage'))
const AcceptInvitationPage = lazy(() => import('./pages/AcceptInvitationPage'))
const ForgotPasswordPage = lazy(() => import('./pages/ForgotPasswordPage'))
const ResetPasswordPage = lazy(() => import('./pages/ResetPasswordPage'))
const SessionsPage = lazy(() => import('./pages/SessionsPage'))
const DashboardPage = lazy(() => import('./pages/DashboardPage'))
const UserManagementPage = lazy(() => import('./pages/UserManagementPage'))
const ToolRegistryPage = lazy(() => import('./pages/ToolRegistryPage'))
const PermissionManagementPage = lazy(() => import('./pages/PermissionManagementPage'))
const AuthzConsolePage = lazy(() => import('./pages/AuthzConsolePage'))
const ApprovalManagementPage = lazy(() => import('./pages/ApprovalManagementPage'))
const ThreatModelPage = lazy(() => import('./pages/ThreatModelPage'))
const RedTeamCasesPage = lazy(() => import('./pages/RedTeamCasesPage'))
const TestExecutionPage = lazy(() => import('./pages/TestExecutionPage'))
const PromptLogsPage = lazy(() => import('./pages/PromptLogsPage'))
const AuditLogsPage = lazy(() => import('./pages/AuditLogsPage'))
const SecurityFindingsPage = lazy(() => import('./pages/SecurityFindingsPage'))
const MitigationTestingPage = lazy(() => import('./pages/MitigationTestingPage'))
const SecurityMetricsPage = lazy(() => import('./pages/SecurityMetricsPage'))
const SecurityReportsPage = lazy(() => import('./pages/SecurityReportsPage'))
const SystemSettingsPage = lazy(() => import('./pages/SystemSettingsPage'))

function ProtectedRoute({ children }) {
  const { user, loading } = useAuth()
  if (loading) return <LoadingState message="Verifying security session..." />
  if (!user) return <Navigate to="/login" replace />
  return children
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Suspense fallback={<LoadingState message="Loading security module..." />}>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
            <Route path="/verify-email" element={<VerifyEmailPage />} />
            <Route path="/accept-invite" element={<AcceptInvitationPage />} />
            <Route path="/forgot-password" element={<ForgotPasswordPage />} />
            <Route path="/reset-password" element={<ResetPasswordPage />} />
            <Route
              path="/"
              element={
                <ProtectedRoute>
                  <DashboardLayout />
                </ProtectedRoute>
              }
            >
              <Route index element={<DashboardPage />} />
              <Route path="sessions" element={<SessionsPage />} />
              <Route path="users" element={<UserManagementPage />} />
              <Route path="tools" element={<ToolRegistryPage />} />
              <Route path="permissions" element={<PermissionManagementPage />} />
              <Route path="console" element={<AuthzConsolePage />} />
              <Route path="approvals" element={<ApprovalManagementPage />} />
              <Route path="threats" element={<ThreatModelPage />} />
              <Route path="attack-cases" element={<RedTeamCasesPage />} />
              <Route path="test-runs" element={<TestExecutionPage />} />
              <Route path="prompts" element={<PromptLogsPage />} />
              <Route path="audit-logs" element={<AuditLogsPage />} />
              <Route path="findings" element={<SecurityFindingsPage />} />
              <Route path="mitigations" element={<MitigationTestingPage />} />
              <Route path="metrics" element={<SecurityMetricsPage />} />
              <Route path="reports" element={<SecurityReportsPage />} />
              <Route path="settings" element={<SystemSettingsPage />} />
            </Route>
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Suspense>
      </BrowserRouter>
    </AuthProvider>
  )
}
