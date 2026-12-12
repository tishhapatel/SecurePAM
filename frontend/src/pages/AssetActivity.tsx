import { Fragment, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Terminal, LogIn, LogOut, AlertTriangle, Activity } from 'lucide-react';
import { assetActivityApi, assetsApi } from '@/api';
import { getApiErrorMessage } from '@/api/errors';
import { ErrorBanner, EmptyState, Skeleton } from '@/components/Feedback';
import type { ActivityType, AssetActivity, Severity } from '@/types';

const SEVERITY_BADGE: Record<string, string> = {
  INFO: 'badge-neutral',
  LOW: 'badge-info',
  MEDIUM: 'badge-warning',
  HIGH: 'badge-danger',
  CRITICAL: 'badge-danger',
};

const RESULT_BADGE: Record<string, string> = {
  SUCCESS: 'badge-success',
  FAILURE: 'badge-danger',
  ALERT: 'badge-warning',
};

const SEVERITIES: Severity[] = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
const ACTIVITY_TYPES: ActivityType[] = ['COMMAND', 'LOGIN', 'LOGOUT', 'FILE_ACCESS', 'PROCESS_START', 'ALERT', 'OTHER'];

function ActivityTypeCell({ type }: { type: ActivityType }) {
  const iconMap: Record<string, React.ReactNode> = {
    COMMAND: <Terminal size={13} className="inline mr-1" />,
    LOGIN: <LogIn size={13} className="inline mr-1" />,
    LOGOUT: <LogOut size={13} className="inline mr-1" />,
    ALERT: <AlertTriangle size={13} className="inline mr-1 text-red-400" />,
  };
  const icon = iconMap[type] ?? <Activity size={13} className="inline mr-1" />;
  return (
    <span className="badge-neutral inline-flex items-center gap-0.5">
      {icon}{type}
    </span>
  );
}

export default function AssetActivityPage() {
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const [assetId, setAssetId] = useState('');
  const [activityType, setActivityType] = useState('');
  const [severity, setSeverity] = useState('');
  const [expanded, setExpanded] = useState<string | null>(null);

  const activityQuery = useQuery({
    queryKey: ['asset-activity', { page, search, assetId, activityType, severity }],
    queryFn: () =>
      assetActivityApi.list({
        page,
        page_size: 25,
        ...(search.trim() && { search: search.trim() }),
        ...(assetId && { asset_id: assetId }),
        ...(activityType && { activity_type: activityType }),
        ...(severity && { severity }),
      }),
  });

  const assetsQuery = useQuery({
    queryKey: ['assets-dropdown'],
    queryFn: () => assetsApi.list({ page: 1, page_size: 200 }),
  });

  function resetPage() {
    setPage(1);
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-gray-100">Asset Activity</h1>
        <p className="mt-0.5 text-sm text-gray-500">
          Commands and security events recorded from Wazuh and monitored assets.
        </p>
      </div>

      <div className="flex flex-wrap gap-3">
        <input
          className="input w-64"
          placeholder="Search actor or command…"
          value={search}
          onChange={(e) => { setSearch(e.target.value); resetPage(); }}
        />
        <select
          className="input w-auto"
          value={assetId}
          onChange={(e) => { setAssetId(e.target.value); resetPage(); }}
        >
          <option value="">All assets</option>
          {assetsQuery.data?.items.map((a) => (
            <option key={a.id} value={a.id}>{a.name}</option>
          ))}
        </select>
        <select
          className="input w-auto"
          value={activityType}
          onChange={(e) => { setActivityType(e.target.value); resetPage(); }}
        >
          <option value="">All types</option>
          {ACTIVITY_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
        </select>
        <select
          className="input w-auto"
          value={severity}
          onChange={(e) => { setSeverity(e.target.value); resetPage(); }}
        >
          <option value="">All severities</option>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
      </div>

      {activityQuery.isError && (
        <ErrorBanner message={getApiErrorMessage(activityQuery.error, 'Failed to load asset activity.')} />
      )}

      <div className="card overflow-hidden">
        {activityQuery.isLoading ? (
          <div className="space-y-2 p-4">
            {Array.from({ length: 6 }).map((_, i) => <Skeleton key={i} className="h-10" />)}
          </div>
        ) : activityQuery.data && activityQuery.data.items.length === 0 ? (
          <EmptyState message="No activity events match these filters." />
        ) : (
          <div className="table-container">
            <table className="table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Asset</th>
                  <th>Actor</th>
                  <th>Type</th>
                  <th>Command / Detail</th>
                  <th>Severity</th>
                  <th>Result</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {activityQuery.data?.items.map((event: AssetActivity) => {
                  const hasDetail =
                    event.wazuh_rule_id ||
                    event.wazuh_rule_description ||
                    event.wazuh_level != null ||
                    event.source_ip ||
                    event.extra;
                  return (
                    <Fragment key={event.id}>
                      <tr>
                        <td className="whitespace-nowrap text-gray-500">
                          {new Date(event.occurred_at).toLocaleString()}
                        </td>
                        <td className="text-gray-300">
                          {event.asset_name ?? event.asset_id.slice(0, 8)}
                        </td>
                        <td className="text-gray-300">
                          {event.actor_username ?? '—'}
                        </td>
                        <td>
                          <ActivityTypeCell type={event.activity_type} />
                        </td>
                        <td className="font-mono text-xs text-gray-400 max-w-xs truncate">
                          {event.command ?? event.wazuh_rule_description ?? '—'}
                        </td>
                        <td>
                          <span className={SEVERITY_BADGE[event.severity] ?? 'badge-neutral'}>
                            {event.severity}
                          </span>
                        </td>
                        <td>
                          <span className={RESULT_BADGE[event.result] ?? 'badge-neutral'}>
                            {event.result}
                          </span>
                        </td>
                        <td className="text-right">
                          {hasDetail && (
                            <button
                              className="btn-ghost px-2 py-1 text-xs"
                              onClick={() => setExpanded(expanded === event.id ? null : event.id)}
                            >
                              {expanded === event.id ? 'Hide' : 'Details'}
                            </button>
                          )}
                        </td>
                      </tr>
                      {expanded === event.id && (
                        <tr>
                          <td colSpan={8}>
                            <div className="grid grid-cols-2 gap-x-6 gap-y-1 px-2 py-2 text-xs text-gray-400">
                              {event.wazuh_rule_id && (
                                <>
                                  <span className="font-semibold text-gray-500">Wazuh Rule ID</span>
                                  <span>{event.wazuh_rule_id}</span>
                                </>
                              )}
                              {event.wazuh_rule_description && (
                                <>
                                  <span className="font-semibold text-gray-500">Rule Description</span>
                                  <span>{event.wazuh_rule_description}</span>
                                </>
                              )}
                              {event.wazuh_level != null && (
                                <>
                                  <span className="font-semibold text-gray-500">Wazuh Level</span>
                                  <span>{event.wazuh_level}</span>
                                </>
                              )}
                              {event.source_ip && (
                                <>
                                  <span className="font-semibold text-gray-500">Source IP</span>
                                  <span>{event.source_ip}</span>
                                </>
                              )}
                            </div>
                            {event.extra && (
                              <pre className="overflow-x-auto whitespace-pre-wrap px-2 pb-2 text-xs text-gray-400">
                                {JSON.stringify(event.extra, null, 2)}
                              </pre>
                            )}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {activityQuery.data && activityQuery.data.pages > 1 && (
        <div className="flex items-center justify-between text-sm text-gray-500">
          <span>
            Page {activityQuery.data.page} of {activityQuery.data.pages} ({activityQuery.data.total} total)
          </span>
          <div className="flex gap-2">
            <button
              className="btn-secondary"
              disabled={page <= 1}
              onClick={() => setPage((p) => p - 1)}
            >
              Previous
            </button>
            <button
              className="btn-secondary"
              disabled={page >= activityQuery.data.pages}
              onClick={() => setPage((p) => p + 1)}
            >
              Next
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
