import { useMemo, useState } from 'react';
import { AlertTriangle, Cpu, ShieldCheck, Terminal, X } from 'lucide-react';
import type { EventType, RecordedEvent } from '../types';

interface EventStreamProps {
  events: RecordedEvent[];
}

type FilterMode = 'ALL' | 'LLM' | 'MCP' | 'ALERTS';

const ALERT_TYPES: EventType[] = [
  'POLICY_DENY',
  'SECRET_REDACTED',
  'INJECTION_BLOCKED',
  'LOOP_DETECTED',
  'BUDGET_HALT',
  'INTERCEPT_PENDING',
  'INTERCEPT_RESOLVED',
  'KILL_ALL',
];

function badgeStyle(et: EventType): string {
  switch (et) {
    case 'BUDGET_HALT':
    case 'LOOP_DETECTED':
    case 'POLICY_DENY':
    case 'INJECTION_BLOCKED':
    case 'KILL_ALL':
      return 'border-rose-500/60 bg-rose-500/15 text-rose-300';
    case 'SECRET_REDACTED':
    case 'INTERCEPT_PENDING':
      return 'border-amber-500/60 bg-amber-500/15 text-amber-300';
    case 'INTERCEPT_RESOLVED':
      return 'border-fuchsia-500/60 bg-fuchsia-500/15 text-fuchsia-300';
    case 'LLM_REQUEST':
    case 'LLM_RESPONSE':
      return 'border-cyan-500/50 bg-cyan-500/10 text-cyan-300';
    default:
      return 'border-emerald-500/50 bg-emerald-500/10 text-emerald-300';
  }
}

export function EventStream({ events }: EventStreamProps) {
  const [filter, setFilter] = useState<FilterMode>('ALL');
  const [selected, setSelected] = useState<RecordedEvent | null>(null);

  const filtered = useMemo(() => {
    const rev = [...events].reverse();
    return rev.filter((ev) => {
      if (filter === 'LLM') return ev.event_type.startsWith('LLM_');
      if (filter === 'MCP') return ev.event_type.startsWith('MCP_');
      if (filter === 'ALERTS') return ALERT_TYPES.includes(ev.event_type);
      return true;
    });
  }, [events, filter]);

  return (
    <div className="flex flex-col rounded-lg border border-slate-800/90 bg-[#090d16]/90">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
        <div className="flex items-center gap-2">
          <Terminal className="h-4 w-4 text-cyan-400" />
          <h2 className="text-xs font-bold uppercase tracking-[0.18em] text-cyan-300">
            Live Flight Recorder Stream
          </h2>
          <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
            {filtered.length}
          </span>
        </div>
        <div className="flex items-center gap-1.5">
          {(['ALL', 'LLM', 'MCP', 'ALERTS'] as FilterMode[]).map((mode) => (
            <button
              key={mode}
              type="button"
              onClick={() => setFilter(mode)}
              className={`cursor-pointer rounded px-2.5 py-1 text-[11px] font-bold transition ${
                filter === mode
                  ? 'border border-cyan-500/70 bg-cyan-500/15 text-cyan-200'
                  : 'border border-slate-800 bg-[#0d1320] text-slate-400 hover:text-slate-200'
              }`}
            >
              {mode}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 divide-y divide-slate-800 lg:grid-cols-12 lg:divide-x lg:divide-y-0">
        {/* Feed List */}
        <div
          className={`max-h-[460px] divide-y divide-slate-800/60 overflow-y-auto ${
            selected ? 'lg:col-span-7' : 'lg:col-span-12'
          }`}
        >
          {filtered.length === 0 ? (
            <div className="flex flex-col items-center justify-center py-16 text-center text-xs text-slate-500">
              <ShieldCheck className="mb-2 h-7 w-7 text-slate-700" />
              <div>Awaiting live agent traffic on 127.0.0.1:4242...</div>
              <div className="mt-1 text-[11px] text-slate-600">
                Run <code className="text-cyan-400">leash demo</code> to simulate a rogue agent swarm.
              </div>
            </div>
          ) : (
            filtered.map((ev) => {
              const isSelected = selected?.id === ev.id;
              const isAlert = ALERT_TYPES.includes(ev.event_type);
              const subject = ev.tool_name || ev.model || ev.provider || 'system';
              return (
                <button
                  key={ev.id}
                  type="button"
                  onClick={() => setSelected(ev)}
                  className={`flex w-full cursor-pointer items-center justify-between gap-3 px-4 py-2.5 text-left transition hover:bg-slate-800/40 ${
                    isSelected ? 'bg-cyan-950/30' : ''
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    {isAlert ? (
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-rose-400" />
                    ) : (
                      <Cpu className="h-3.5 w-3.5 shrink-0 text-cyan-400/80" />
                    )}
                    <span
                      className={`shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-bold tracking-wider ${badgeStyle(
                        ev.event_type,
                      )}`}
                    >
                      {ev.event_type}
                    </span>
                    <span className="truncate text-xs font-semibold text-slate-200">{subject}</span>
                    <span className="hidden truncate text-[11px] text-slate-500 sm:inline">
                      [{ev.session_id}]
                    </span>
                  </div>

                  <div className="flex shrink-0 items-center gap-2 text-[11px] tabular-nums">
                    {ev.latency_ms > 0 && (
                      <span className="rounded bg-slate-800/90 px-1.5 py-0.5 text-slate-300">
                        {ev.latency_ms}ms
                      </span>
                    )}
                    {ev.cost_usd > 0 && (
                      <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 font-semibold text-cyan-300">
                        ${ev.cost_usd.toFixed(4)}
                      </span>
                    )}
                    <span className="text-slate-500">
                      {new Date(ev.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                </button>
              );
            })
          )}
        </div>

        {/* Payload Inspector Drawer */}
        {selected && (
          <div className="flex max-h-[460px] flex-col bg-[#060910] p-4 lg:col-span-5">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-[11px] font-bold uppercase tracking-wider text-cyan-300">
                Event Payload Inspector
              </span>
              <button
                type="button"
                onClick={() => setSelected(null)}
                className="cursor-pointer rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-slate-200"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
            <div className="mb-2 grid grid-cols-2 gap-1.5 text-[11px] text-slate-400">
              <div>
                Action: <span className="text-slate-200">{selected.action}</span>
              </div>
              <div>
                Status: <span className="text-slate-200">{selected.status}</span>
              </div>
              <div>
                Tokens:{' '}
                <span className="text-slate-200">
                  {selected.input_tokens} in / {selected.output_tokens} out
                </span>
              </div>
              <div>
                Cost: <span className="text-cyan-300">${selected.cost_usd.toFixed(4)}</span>
              </div>
            </div>
            <pre className="flex-1 overflow-auto rounded border border-slate-800 bg-[#04060a] p-3 text-[11px] leading-relaxed text-emerald-300/90">
              {JSON.stringify(selected.payload, null, 2)}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}
