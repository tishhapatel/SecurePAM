import { describe, expect, it, vi, beforeEach } from 'vitest';
import { screen } from '@testing-library/react';
import { renderPage } from './render';

const api = vi.hoisted(() => ({
  assetsApi: { list: vi.fn() },
  applicationsApi: { list: vi.fn() },
  accessRequestsApi: { create: vi.fn() },
}));
vi.mock('@/api', () => api);

const authState = vi.hoisted(() => ({
  roles: ['OPERATOR'],
  permissions: new Set<string>([
    'dashboard:read',
    'assets:read',
    'applications:read',
    'access_requests:create',
    'access_requests:read_own',
    'sessions:read_own',
    'sessions:create',
  ]),
}));

vi.mock('@/hooks/useAuth', () => ({
  useAuth: () => ({
    user: { id: 'u1', username: 'test', roles: authState.roles, permissions: [...authState.permissions] },
    isAuthenticated: true,
    isLoading: false,
    hasRole: (r: string) => authState.roles.includes(r),
    hasAnyRole: (rs: string[]) => rs.some((r) => authState.roles.includes(r)),
    hasPermission: (p: string) => authState.roles.includes('ADMIN') || authState.permissions.has(p),
  }),
}));

import Sidebar from '@/components/Sidebar';
import ProtectedRoute from '@/components/ProtectedRoute';
import AccessRequestNew from '@/pages/AccessRequestNew';

const page = <T,>(items: T[]) => ({ items, total: items.length, page: 1, page_size: 100, pages: 1 });
const never = () => new Promise(() => {});
const axiosError = (status: number, detail: string) =>
  Object.assign(new Error(detail), { isAxiosError: true, response: { status, data: { detail } } });

beforeEach(() => {
  vi.resetAllMocks();
  authState.roles = ['OPERATOR'];
  authState.permissions = new Set([
    'dashboard:read',
    'assets:read',
    'applications:read',
    'access_requests:create',
    'access_requests:read_own',
    'sessions:read_own',
    'sessions:create',
  ]);
  api.applicationsApi.list.mockResolvedValue(page([]));
});

describe('RBAC navigation and route protection', () => {
  it('hides Applications and privileged items for VIEWER without applications:read', () => {
    authState.roles = ['VIEWER'];
    authState.permissions = new Set(['dashboard:read', 'assets:read']);
    renderPage(<Sidebar />);
    expect(screen.getByText('Dashboard')).toBeInTheDocument();
    expect(screen.getByText('Assets')).toBeInTheDocument();
    expect(screen.queryByText('Applications')).toBeNull();
    expect(screen.queryByText('Access Requests')).toBeNull();
    expect(screen.queryByText('My Sessions')).toBeNull();
    expect(screen.queryByText('Vault')).toBeNull();
  });

  it('shows Applications and Access Requests for OPERATOR', () => {
    renderPage(<Sidebar />);
    expect(screen.getByText('Applications')).toBeInTheDocument();
    expect(screen.getByText('Access Requests')).toBeInTheDocument();
    expect(screen.getByText('Assets')).toBeInTheDocument();
  });

  it('blocks direct route access when requiredPermissions are absent', () => {
    authState.roles = ['VIEWER'];
    authState.permissions = new Set(['dashboard:read', 'assets:read']);
    renderPage(
      <ProtectedRoute requiredPermissions={['applications:read']}>
        <div>Sensitive Applications Page</div>
      </ProtectedRoute>,
    );
    expect(screen.queryByText('Sensitive Applications Page')).toBeNull();
    expect(screen.getByText('Access Denied')).toBeInTheDocument();
  });
});

describe('AccessRequestNew target dropdown states', () => {
  it('renders loading state while assets load', () => {
    api.assetsApi.list.mockReturnValue(never());
    renderPage(<AccessRequestNew />);
    expect(screen.getByText('Loading registered assets...')).toBeInTheDocument();
    expect(screen.getByRole('combobox')).toBeDisabled();
  });

  it('renders explicit authorization denied error on 403', async () => {
    api.assetsApi.list.mockRejectedValue(axiosError(403, 'Missing permission: assets:read'));
    renderPage(<AccessRequestNew />);
    expect(await screen.findByText(/Authorization denied: you do not have permission to view assets/)).toBeInTheDocument();
    expect(screen.getByRole('combobox')).toBeDisabled();
  });

  it('renders backend unavailable error and retry button on 503', async () => {
    api.assetsApi.list.mockRejectedValue(axiosError(503, 'Database unavailable'));
    renderPage(<AccessRequestNew />);
    expect(await screen.findByText(/Backend unavailable: Database unavailable/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Retry loading assets/ })).toBeInTheDocument();
  });

  it('renders no registered assets vs no eligible assets cleanly', async () => {
    api.assetsApi.list.mockResolvedValue(page([]));
    const first = renderPage(<AccessRequestNew />);
    expect(await screen.findByText(/No registered assets found/)).toBeInTheDocument();
    first.unmount();

    api.assetsApi.list.mockResolvedValue(
      page([
        {
          id: 'a1', name: 'Maintenance Server', protocol: 'SSH',
          environment: 'PRODUCTION', criticality: 'HIGH', enabled: false, status: 'INACTIVE',
        },
      ]),
    );
    renderPage(<AccessRequestNew />);
    expect(await screen.findByText(/No eligible assets available \(1 registered/)).toBeInTheDocument();
  });

  it('lists only active enabled targets in dropdown', async () => {
    api.assetsApi.list.mockResolvedValue(
      page([
        {
          id: 'a1', name: 'Ubuntu Production Server', protocol: 'SSH',
          environment: 'PRODUCTION', criticality: 'HIGH', enabled: true, status: 'ACTIVE',
        },
        {
          id: 'a2', name: 'Disabled Lab Server', protocol: 'SSH',
          environment: 'DEVELOPMENT', criticality: 'LOW', enabled: false, status: 'ACTIVE',
        },
      ]),
    );
    renderPage(<AccessRequestNew />);
    expect(await screen.findByText('Ubuntu Production Server (SSH, PRODUCTION, HIGH)')).toBeInTheDocument();
    expect(screen.queryByText(/Disabled Lab Server/)).toBeNull();
  });
});
