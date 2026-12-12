import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ExternalLink, KeyRound, RefreshCw, ShieldCheck, ShieldAlert } from 'lucide-react';
import Modal from '@/components/Modal';
import { ErrorBanner } from '@/components/Feedback';
import { authApi } from '@/api';
import { getApiErrorMessage } from '@/api/errors';
import keycloak from '@/auth/keycloak';

interface Props {
  onClose: () => void;
  onSynced?: () => void;
}

/**
 * Keycloak-managed TOTP MFA enrollment & step-up verification modal.
 *
 * Never creates or stores a local TOTP secret in SecurePAM; delegates QR-code
 * enrollment and credential storage exclusively to the trusted Keycloak flow
 * (`CONFIGURE_TOTP`) and synchronizes status back from Keycloak / OIDC claims.
 */
export default function MfaEnrollmentModal({ onClose, onSynced }: Props) {
  const queryClient = useQueryClient();
  const [notice, setNotice] = useState<string | null>(null);

  const statusQuery = useQuery({
    queryKey: ['mfa-status'],
    queryFn: authApi.getMfaStatus,
  });

  const enrollMutation = useMutation({
    mutationFn: () => authApi.startMfaEnrollment(),
    onSuccess: (data) => {
      if (keycloak.authenticated) {
        void keycloak.login({
          action: 'CONFIGURE_TOTP',
          redirectUri: window.location.href,
        });
        return;
      }
      if (data.enrollment_url) {
        window.location.assign(data.enrollment_url);
      }
    },
  });

  const syncMutation = useMutation({
    mutationFn: () => authApi.syncMfaStatus(),
    onSuccess: (data) => {
      setNotice(
        data.mfa_enabled
          ? 'MFA status synchronized: TOTP authenticator is active in Keycloak.'
          : 'MFA status synchronized: no enrolled TOTP authenticator detected yet.',
      );
      void queryClient.invalidateQueries({ queryKey: ['mfa-status'] });
      void queryClient.invalidateQueries({ queryKey: ['auth-me'] });
      onSynced?.();
    },
  });

  const triggerStepUp = () => {
    if (keycloak.authenticated) {
      void keycloak.login({
        maxAge: 0,
        redirectUri: window.location.href,
      });
    }
  };

  const st = statusQuery.data;

  return (
    <Modal title="Multi-Factor Authentication (Keycloak TOTP)" onClose={onClose}>
      <div className="space-y-4 text-sm">
        {statusQuery.isError && (
          <ErrorBanner message={getApiErrorMessage(statusQuery.error, 'Could not load MFA status.')} />
        )}
        {enrollMutation.isError && (
          <ErrorBanner message={getApiErrorMessage(enrollMutation.error, 'Could not start Keycloak TOTP enrollment.')} />
        )}
        {syncMutation.isError && (
          <ErrorBanner message={getApiErrorMessage(syncMutation.error, 'Could not synchronize MFA status.')} />
        )}

        {st && (
          <div className="rounded-lg border border-navy-700 bg-navy-950 p-3.5 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs uppercase tracking-wide text-gray-400">Current MFA State</span>
              {st.mfa_enabled ? (
                <span className="inline-flex items-center gap-1.5 text-emerald-400 font-medium">
                  <ShieldCheck size={15} /> Enrolled (Keycloak TOTP)
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 text-amber-400 font-medium">
                  <ShieldAlert size={15} /> Not Enrolled
                </span>
              )}
            </div>
            <p className="text-xs text-gray-400">
              Identity provider: <span className="text-gray-200 font-mono">{st.managed_by}</span>
              {' · '}Step-up enforcement:{' '}
              <span className="text-gray-200">{st.step_up_enforced ? `Enabled (${st.step_up_max_age_seconds}s)` : 'Disabled'}</span>
            </p>
            {st.token_amr.length > 0 && (
              <p className="text-xs text-gray-400">
                Session assurance (<code className="text-blue-400">amr</code>):{' '}
                <span className="font-mono text-gray-200">{st.token_amr.join(', ')}</span>
              </p>
            )}
          </div>
        )}

        <p className="text-gray-300">
          Enroll Microsoft Authenticator, Google Authenticator, or Aegis via Keycloak&apos;s trusted QR-code flow.
          SecurePAM never stores local TOTP secrets.
        </p>

        {notice && (
          <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-300">
            {notice}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-end gap-2 pt-2">
          <button
            type="button"
            className="btn-secondary"
            disabled={syncMutation.isPending || st?.managed_by === 'dev_mode'}
            onClick={() => syncMutation.mutate()}
          >
            <RefreshCw size={14} className={syncMutation.isPending ? 'animate-spin' : ''} />
            Sync Status
          </button>

          {st?.step_up_enforced && keycloak.authenticated && (
            <button type="button" className="btn-secondary" onClick={triggerStepUp}>
              Re-authenticate (Step-Up MFA)
            </button>
          )}

          {st?.account_security_url && (
            <a
              className="btn-secondary inline-flex items-center gap-1.5"
              href={st.account_security_url}
              target="_blank"
              rel="noopener noreferrer"
            >
              Keycloak Security <ExternalLink size={13} />
            </a>
          )}

          <button
            type="button"
            className="btn-primary"
            disabled={enrollMutation.isPending || st?.managed_by === 'dev_mode'}
            onClick={() => enrollMutation.mutate()}
          >
            <KeyRound size={15} />
            {enrollMutation.isPending ? 'Redirecting…' : 'Enroll TOTP via Keycloak'}
          </button>
        </div>
      </div>
    </Modal>
  );
}
