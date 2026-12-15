import { Routes, Route } from 'react-router-dom';

import ProtectedRoute from '@/components/ProtectedRoute';
import AppLayout from '@/layouts/AppLayout';
import Login from '@/pages/Login';
import Dashboard from '@/pages/Dashboard';
import Assets from '@/pages/Assets';
import Applications from '@/pages/Applications';
import Policies from '@/pages/Policies';
import AccessRequests from '@/pages/AccessRequests';
import AccessRequestNew from '@/pages/AccessRequestNew';
import AccessRequestDetail from '@/pages/AccessRequestDetail';
import ApprovalsPage from '@/pages/Approvals';
import AuditLogs from '@/pages/AuditLogs';
import VaultReferences from '@/pages/VaultReferences';
import Sessions from '@/pages/Sessions';
import AdminSessions from '@/pages/AdminSessions';
import Recordings from '@/pages/Recordings';
import SettingsPage from '@/pages/SettingsPage';
import Users from '@/pages/Users';
import Roles from '@/pages/Roles';
import RiskCenter from '@/pages/RiskCenter';
import AssetActivityPage from '@/pages/AssetActivity';
import NotFound from '@/pages/NotFound';

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />

      <Route
        element={
          <ProtectedRoute>
            <AppLayout />
          </ProtectedRoute>
        }
      >
        <Route path="/" element={<Dashboard />} />
        <Route
          path="/access-requests"
          element={
            <ProtectedRoute requiredPermissions={['access_requests:read', 'access_requests:read_own']}>
              <AccessRequests />
            </ProtectedRoute>
          }
        />
        <Route
          path="/access-requests/new"
          element={
            <ProtectedRoute requiredPermissions={['access_requests:create']}>
              <AccessRequestNew />
            </ProtectedRoute>
          }
        />
        <Route
          path="/access-requests/:id"
          element={
            <ProtectedRoute requiredPermissions={['access_requests:read', 'access_requests:read_own']}>
              <AccessRequestDetail />
            </ProtectedRoute>
          }
        />
        <Route
          path="/sessions"
          element={
            <ProtectedRoute requiredPermissions={['sessions:read', 'sessions:read_own', 'sessions:create']}>
              <Sessions />
            </ProtectedRoute>
          }
        />
        <Route
          path="/admin/sessions"
          element={
            <ProtectedRoute requiredRoles={['ADMIN']}>
              <AdminSessions />
            </ProtectedRoute>
          }
        />
        <Route
          path="/assets"
          element={
            <ProtectedRoute requiredPermissions={['assets:read']}>
              <Assets />
            </ProtectedRoute>
          }
        />
        <Route
          path="/applications"
          element={
            <ProtectedRoute requiredPermissions={['applications:read']}>
              <Applications />
            </ProtectedRoute>
          }
        />
        <Route
          path="/approvals"
          element={
            <ProtectedRoute requiredRoles={['ADMIN', 'APPROVER', 'AUDITOR']}>
              <ApprovalsPage />
            </ProtectedRoute>
          }
        />
        <Route
          path="/recordings"
          element={
            <ProtectedRoute requiredRoles={['ADMIN', 'AUDITOR']}>
              <Recordings />
            </ProtectedRoute>
          }
        />
        <Route
          path="/audit"
          element={
            <ProtectedRoute requiredRoles={['ADMIN', 'AUDITOR']}>
              <AuditLogs />
            </ProtectedRoute>
          }
        />
        <Route
          path="/risk"
          element={
            <ProtectedRoute requiredRoles={['ADMIN', 'APPROVER', 'AUDITOR']}>
              <RiskCenter />
            </ProtectedRoute>
          }
        />
        <Route
          path="/policies"
          element={
            <ProtectedRoute requiredRoles={['ADMIN', 'APPROVER', 'AUDITOR']}>
              <Policies />
            </ProtectedRoute>
          }
        />
        <Route
          path="/vault"
          element={
            <ProtectedRoute requiredRoles={['ADMIN']}>
              <VaultReferences />
            </ProtectedRoute>
          }
        />
        <Route
          path="/users"
          element={
            <ProtectedRoute requiredRoles={['ADMIN']}>
              <Users />
            </ProtectedRoute>
          }
        />
        <Route
          path="/roles"
          element={
            <ProtectedRoute requiredRoles={['ADMIN']}>
              <Roles />
            </ProtectedRoute>
          }
        />
        <Route path="/settings" element={<SettingsPage />} />
        <Route
          path="/admin/asset-activity"
          element={
            <ProtectedRoute requiredRoles={['ADMIN', 'AUDITOR']}>
              <AssetActivityPage />
            </ProtectedRoute>
          }
        />
      </Route>

      <Route path="*" element={<NotFound />} />
    </Routes>
  );
}
