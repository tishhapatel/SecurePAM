import { useEffect, useState } from 'react';
import { ExternalLink, Globe, ShieldCheck } from 'lucide-react';
import apiClient from '@/api/client';
import SessionWatermark from '@/components/SessionWatermark';

export type StandardWebClientState = 'connecting' | 'connected' | 'closed' | 'error';

interface Props {
  sessionId: string;
  sessionNumber: string;
  ticket: string;
  proxyUrl: string;
  username: string;
  applicationName?: string;
  onStateChange?: (state: StandardWebClientState, message?: string) => void;
}

/**
 * Standard Web Access Gateway client (STANDARD_PROXY).
 * Connects over WebSocket with a one-time ticket for live JIT session keepalive, and loads the
 * server-pinned HTTP(S) proxy route strictly by session_id (never an arbitrary ?url=).
 */
export default function StandardWebClient({
  sessionId,
  sessionNumber,
  ticket,
  proxyUrl,
  username,
  applicationName,
  onStateChange,
}: Props) {
  const [state, setState] = useState<StandardWebClientState>('connecting');
  const [message, setMessage] = useState('Establishing standard web proxy session…');

  useEffect(() => {
    const report = (next: StandardWebClientState, text: string) => {
      setState(next);
      setMessage(text);
      onStateChange?.(next, text);
    };
    const scheme = window.location.protocol === 'https:' ? 'wss' : 'ws';
    const socket = new WebSocket(`${scheme}://${window.location.host}/api/v1/sessions/web-proxy/${sessionId}/ws`);

    socket.onopen = () => socket.send(JSON.stringify({ type: 'auth', ticket }));
    socket.onmessage = async (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === 'ready') {
          try {
            await apiClient.post(`/sessions/web-proxy/${sessionId}/browser-session`, null, { withCredentials: true });
            report('connected', `Connected to ${applicationName ?? 'application'} via STANDARD_PROXY gateway.`);
          } catch {
            report('error', 'Failed to establish authenticated web proxy browser cookie.');
          }
        }
      } catch {
        // ignore non-json control frames
      }
    };
    socket.onerror = () => report('error', 'Standard web proxy control channel failed.');
    socket.onclose = () => report('closed', 'The web proxy session has ended.');
    return () => {
      try { socket.close(); } catch { /* ignore */ }
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const apiOrigin = import.meta.env.VITE_API_URL || '';
  const resolvedProxyUrl = `${apiOrigin}${proxyUrl}`;

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between rounded-md border border-navy-700 bg-navy-900 px-3 py-2 text-xs text-gray-300">
        <span className="inline-flex items-center gap-2">
          <Globe size={14} className="text-blue-400" />
          <span>{message}</span>
        </span>
        {state === 'connected' && (
          <a
            href={resolvedProxyUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-blue-400 hover:text-blue-300"
          >
            <ExternalLink size={13} /> Open proxied tab
          </a>
        )}
      </div>

      <div className="relative h-[600px] overflow-hidden rounded-lg border border-navy-700 bg-[#020617]" data-testid="standard-proxy-stage">
        {state === 'connected' ? (
          <iframe
            title={`Proxied session ${sessionNumber}`}
            src={resolvedProxyUrl}
            className="h-full w-full bg-white"
            sandbox="allow-forms allow-scripts allow-same-origin"
          />
        ) : (
          <div className={`flex h-full items-center justify-center p-6 text-sm ${state === 'error' ? 'text-red-400' : 'text-gray-400'}`}>
            {message}
          </div>
        )}
        <SessionWatermark username={username} sessionNumber={sessionNumber} />
      </div>

      <p className="inline-flex items-center gap-1.5 text-xs text-gray-500">
        <ShieldCheck size={13} /> Requests route strictly through SecurePAM&apos;s IP-pinned gateway and are logged per request.
      </p>
    </div>
  );
}
