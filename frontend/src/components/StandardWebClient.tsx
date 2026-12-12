import { useEffect, useRef, useState } from 'react';
import { ExternalLink, Globe, ShieldCheck } from 'lucide-react';
import SessionWatermark from '@/components/SessionWatermark';

export type StandardWebClientState = 'connecting' | 'connected' | 'closed' | 'error';

interface Props {
  sessionId: string;
  sessionNumber: string;
  ticket: string;
  bootstrapTicket?: string;
  bootstrapUrl?: string;
  proxyUrl: string;
  username: string;
  applicationName?: string;
  onStateChange?: (state: StandardWebClientState, message?: string) => void;
}

/**
 * Standard Web Access Gateway client (STANDARD_PROXY).
 *
 * Uses a short-lived, single-use bootstrap ticket redeemed via a secure hidden POST form
 * (never placing JWTs or tickets in URLs) to establish a path-scoped HttpOnly cookie on the
 * dedicated proxy origin, plus a WebSocket keepalive that enforces live JIT expiry.
 */
export default function StandardWebClient({
  sessionId,
  sessionNumber,
  ticket,
  bootstrapTicket,
  bootstrapUrl,
  proxyUrl,
  username,
  applicationName,
  onStateChange,
}: Props) {
  const [state, setState] = useState<StandardWebClientState>('connecting');
  const [message, setMessage] = useState('Establishing standard web proxy session…');
  const [bootstrapped, setBootstrapped] = useState(false);
  const formRef = useRef<HTMLFormElement>(null);
  const iframeName = `sp-proxy-frame-${sessionId}`;

  useEffect(() => {
    const report = (next: StandardWebClientState, text: string) => {
      setState(next);
      setMessage(text);
      onStateChange?.(next, text);
    };
    const scheme = window.location.protocol === 'https:' ? 'wss' : 'ws';
    const socket = new WebSocket(`${scheme}://${window.location.host}/api/v1/sessions/web-proxy/${sessionId}/ws`);

    socket.onopen = () => socket.send(JSON.stringify({ type: 'auth', ticket }));
    socket.onmessage = (event) => {
      try {
        const msg = JSON.parse(event.data);
        if (msg.type === 'ready') {
          report('connected', `Connected to ${applicationName ?? 'application'} via STANDARD_PROXY gateway.`);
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
  const resolvedProxyUrl = proxyUrl.startsWith('http') ? proxyUrl : `${apiOrigin}${proxyUrl}`;
  const resolvedBootstrapUrl = bootstrapUrl
    ? (bootstrapUrl.startsWith('http') ? bootstrapUrl : `${apiOrigin}${bootstrapUrl}`)
    : '';

  useEffect(() => {
    if (state === 'connected' && !bootstrapped && bootstrapTicket && resolvedBootstrapUrl && formRef.current) {
      formRef.current.submit();
      setBootstrapped(true);
    }
  }, [state, bootstrapped, bootstrapTicket, resolvedBootstrapUrl]);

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

      {bootstrapTicket && resolvedBootstrapUrl && (
        <form
          ref={formRef}
          method="post"
          action={resolvedBootstrapUrl}
          target={iframeName}
          className="hidden"
        >
          <input type="hidden" name="ticket" value={bootstrapTicket} />
        </form>
      )}

      <div className="relative h-[600px] overflow-hidden rounded-lg border border-navy-700 bg-[#020617]" data-testid="standard-proxy-stage">
        {state === 'connected' ? (
          <iframe
            name={iframeName}
            title={`Proxied session ${sessionNumber}`}
            src={bootstrapTicket && resolvedBootstrapUrl ? 'about:blank' : resolvedProxyUrl}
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
        <ShieldCheck size={13} /> Requests route through SecurePAM&apos;s IP-pinned gateway with isolated per-session cookies and live JIT enforcement.
      </p>
    </div>
  );
}
