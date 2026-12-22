import { useCallback, useEffect, useState } from 'react';
import { EventStream } from './components/EventStream';
import { HitlModal } from './components/HitlModal';
import { NodeGraph } from './components/NodeGraph';
import { SessionHistory } from './components/SessionHistory';
import { TopBar } from './components/TopBar';
import type {
  PendingInterceptInfo,
  RecordedEvent,
  SessionSummary,
  SystemStatus,
  WsMessage,
} from './types';

const DEFAULT_STATUS: SystemStatus = {
  total_cost_usd: 0,
  budget_usd: 5.0,
  burn_rate_per_min: 0,
  active_sessions: 0,
  killed: false,
  pending_intercepts: 0,
  bind_addr: '127.0.0.1:4242',
  uptime_secs: 0,
};

export default function App() {
  const [status, setStatus] = useState<SystemStatus>(DEFAULT_STATUS);
  const [events, setEvents] = useState<RecordedEvent[]>([]);
  const [pendingIntercepts, setPendingIntercepts] = useState<PendingInterceptInfo[]>([]);
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [selectedSessionId, setSelectedSessionId] = useState<string | null>(null);
  const [sessionEvents, setSessionEvents] = useState<RecordedEvent[] | null>(null);
  const [connected, setConnected] = useState(false);
  const [busyKill, setBusyKill] = useState(false);

  const fetchSessions = useCallback(async () => {
    try {
      const resp = await fetch('/api/sessions');
      if (resp.ok) {
        const data = (await resp.json()) as { sessions: SessionSummary[] };
        setSessions(data.sessions ?? []);
      }
    } catch {
      // Ignore transient offline errors during reconnect
    }
  }, []);

  useEffect(() => {
    fetchSessions();
  }, [fetchSessions]);

  useEffect(() => {
    let ws: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let closed = false;

    const connect = () => {
      if (closed) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const url = `${proto}//${window.location.host}/ws/telemetry`;
      ws = new WebSocket(url);

      ws.onopen = () => {
        setConnected(true);
      };

      ws.onmessage = (msg) => {
        try {
          const parsed = JSON.parse(msg.data) as WsMessage;
          if (parsed.type === 'SNAPSHOT') {
            setStatus(parsed.data.status);
            setEvents(parsed.data.recent_events ?? []);
            setPendingIntercepts(parsed.data.pending_intercepts ?? []);
          } else if (parsed.type === 'EVENT') {
            setEvents((prev) => [...prev.slice(-299), parsed.data]);
            fetchSessions();
          } else if (parsed.type === 'INTERCEPT_PENDING') {
            setPendingIntercepts((prev) => {
              if (prev.some((i) => i.intercept_id === parsed.data.intercept_id)) return prev;
              return [...prev, parsed.data];
            });
          } else if (parsed.type === 'INTERCEPT_RESOLVED') {
            setPendingIntercepts((prev) =>
              prev.filter((i) => i.intercept_id !== parsed.data.intercept_id),
            );
          } else if (parsed.type === 'STATUS_UPDATE') {
            setStatus(parsed.data);
          }
        } catch {
          // Ignore malformed frame
        }
      };

      ws.onclose = () => {
        setConnected(false);
        if (!closed) {
          reconnectTimer = window.setTimeout(connect, 1500);
        }
      };

      ws.onerror = () => {
        ws?.close();
      };
    };

    connect();

    return () => {
      closed = true;
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, [fetchSessions]);

  const handleKillAll = async () => {
    setBusyKill(true);
    try {
      const resp = await fetch('/api/kill-all', { method: 'POST' });
      if (resp.ok) {
        const data = (await resp.json()) as { status: SystemStatus };
        if (data.status) setStatus(data.status);
        setPendingIntercepts([]);
      }
    } finally {
      setBusyKill(false);
    }
  };

  const handleResetKill = async () => {
    setBusyKill(true);
    try {
      const resp = await fetch('/api/reset-kill', { method: 'POST' });
      if (resp.ok) {
        const data = (await resp.json()) as { status: SystemStatus };
        if (data.status) setStatus(data.status);
      }
    } finally {
      setBusyKill(false);
    }
  };

  const handleSelectSession = async (sessionId: string) => {
    if (selectedSessionId === sessionId) {
      setSelectedSessionId(null);
      setSessionEvents(null);
      return;
    }
    setSelectedSessionId(sessionId);
    try {
      const resp = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}/events`);
      if (resp.ok) {
        const data = (await resp.json()) as { events: RecordedEvent[] };
        setSessionEvents(data.events ?? []);
      }
    } catch {
      setSessionEvents(null);
    }
  };

  const displayedEvents = sessionEvents ?? events;

  return (
    <div className="min-h-screen text-slate-100">
      <TopBar
        status={status}
        connected={connected}
        onKillAll={handleKillAll}
        onResetKill={handleResetKill}
        busyKill={busyKill}
      />

      <main className="mx-auto max-w-[1600px] space-y-5 px-5 py-5">
        {selectedSessionId && (
          <div className="flex items-center justify-between rounded-md border border-cyan-500/40 bg-cyan-950/30 px-4 py-2 text-xs text-cyan-200">
            <span>
              Viewing historical session: <strong>{selectedSessionId}</strong>
            </span>
            <button
              type="button"
              onClick={() => {
                setSelectedSessionId(null);
                setSessionEvents(null);
              }}
              className="cursor-pointer rounded border border-cyan-400/50 px-2.5 py-0.5 text-[11px] font-bold hover:bg-cyan-500/20"
            >
              Return to Live Stream
            </button>
          </div>
        )}

        <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
          <div className="xl:col-span-8">
            <NodeGraph
              events={displayedEvents}
              killed={status.killed}
              pendingCount={pendingIntercepts.length}
            />
          </div>
          <div className="xl:col-span-4">
            <SessionHistory
              sessions={sessions}
              onRefresh={fetchSessions}
              onSelectSession={handleSelectSession}
              selectedSessionId={selectedSessionId}
            />
          </div>
        </div>

        <EventStream events={displayedEvents} />
      </main>

      <HitlModal
        intercepts={pendingIntercepts}
        onResolved={(id) =>
          setPendingIntercepts((prev) => prev.filter((i) => i.intercept_id !== id))
        }
      />
    </div>
  );
}
