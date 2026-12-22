import { Download, History, RefreshCw } from 'lucide-react';
import type { SessionSummary } from '../types';

interface SessionHistoryProps {
  sessions: SessionSummary[];
  onRefresh: () => void;
  onSelectSession: (sessionId: string) => void;
  selectedSessionId: string | null;
}

export function SessionHistory({
  sessions,
  onRefresh,
  onSelectSession,
  selectedSessionId,
}: SessionHistoryProps) {
  return (
    <div className="rounded-lg border border-slate-800/90 bg-[#090d16]/90">
      <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
        <div className="flex items-center gap-2">
          <History className="h-4 w-4 text-cyan-400" />
          <h2 className="text-xs font-bold uppercase tracking-[0.18em] text-cyan-300">
            Session History &amp; Replay Export
          </h2>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          className="inline-flex cursor-pointer items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300 transition hover:border-cyan-500/60 hover:text-cyan-200"
        >
          <RefreshCw className="h-3 w-3" />
          Refresh
        </button>
      </div>

      <div className="max-h-[340px] divide-y divide-slate-800/70 overflow-y-auto">
        {sessions.length === 0 ? (
          <div className="px-4 py-10 text-center text-xs text-slate-500">
            No recorded sessions in SQLite yet.
          </div>
        ) : (
          sessions.map((s) => {
            const active = selectedSessionId === s.id;
            const statusColor =
              s.status === 'budget_halted'
                ? 'text-rose-400'
                : s.status === 'active'
                  ? 'text-emerald-400'
                  : 'text-slate-400';

            return (
              <div
                key={s.id}
                className={`flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs transition ${
                  active ? 'bg-cyan-950/25' : 'hover:bg-slate-800/30'
                }`}
              >
                <button
                  type="button"
                  onClick={() => onSelectSession(s.id)}
                  className="min-w-0 flex-1 cursor-pointer text-left"
                >
                  <div className="flex items-center gap-2">
                    <span className="truncate font-bold text-slate-100">{s.id}</span>
                    <span className={`text-[10px] font-bold uppercase ${statusColor}`}>
                      {s.status}
                    </span>
                  </div>
                  <div className="mt-0.5 text-[11px] text-slate-400 tabular-nums">
                    {s.event_count} events •{' '}
                    {(s.total_input_tokens + s.total_output_tokens).toLocaleString()} tok •{' '}
                    <span className="text-cyan-300">${s.total_cost_usd.toFixed(4)}</span>
                  </div>
                </button>

                <a
                  href={`/api/sessions/${encodeURIComponent(s.id)}/replay`}
                  download={`leash-replay-${s.id}.html`}
                  className="inline-flex items-center gap-1.5 rounded border border-cyan-500/50 bg-cyan-500/10 px-2.5 py-1.5 text-[11px] font-bold text-cyan-200 transition hover:bg-cyan-500/25"
                >
                  <Download className="h-3.5 w-3.5" />
                  Export HTML
                </a>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
